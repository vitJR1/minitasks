#include "signature.h"

#include <windows.h>
// WIN32_LEAN_AND_MEAN leaves out wincrypt.h, which these need first.
#include <wincrypt.h>
#include <wintrust.h>
#include <softpub.h>
#include <mscat.h>

#include <condition_variable>
#include <deque>
#include <mutex>
#include <thread>
#include <unordered_map>
#include <vector>

#include "util.h"

namespace {

std::mutex g_mutex;
std::condition_variable g_cv;
std::unordered_map<std::wstring, SigInfo> g_cache;  // lowercase path -> result
std::deque<std::wstring> g_queue;
std::unordered_map<std::wstring, bool> g_queued;
std::thread g_worker;
bool g_stop = false;

std::string SignerOf(HANDLE stateData) {
    CRYPT_PROVIDER_DATA* pd = WTHelperProvDataFromStateData(stateData);
    if (!pd) return {};
    CRYPT_PROVIDER_SGNR* sgnr = WTHelperGetProvSignerFromChain(pd, 0, FALSE, 0);
    if (!sgnr || !sgnr->csCertChain || !sgnr->pasCertChain || !sgnr->pasCertChain[0].pCert) return {};
    wchar_t name[256] = {};
    CertGetNameStringW(sgnr->pasCertChain[0].pCert, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, nullptr, name, 256);
    return ToUtf8(name);
}

// Runs WinVerifyTrust on a file or a catalog member; fills `signer` on success.
LONG VerifyTrust(const wchar_t* path, const wchar_t* memberTag, const wchar_t* catalog, BYTE* hash, DWORD hashLen,
                 std::string* signer) {
    GUID action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    WINTRUST_DATA wd{sizeof(wd)};
    WINTRUST_FILE_INFO fi{sizeof(fi)};
    WINTRUST_CATALOG_INFO ci{sizeof(ci)};
    wd.dwUIChoice = WTD_UI_NONE;
    wd.fdwRevocationChecks = WTD_REVOKE_NONE;
    wd.dwStateAction = WTD_STATEACTION_VERIFY;
    wd.dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_REVOCATION_CHECK_NONE;
    if (!catalog) {
        fi.pcwszFilePath = path;
        wd.dwUnionChoice = WTD_CHOICE_FILE;
        wd.pFile = &fi;
    } else {
        ci.pcwszCatalogFilePath = catalog;
        ci.pcwszMemberFilePath = path;
        ci.pcwszMemberTag = memberTag;
        ci.pbCalculatedFileHash = hash;
        ci.cbCalculatedFileHash = hashLen;
        wd.dwUnionChoice = WTD_CHOICE_CATALOG;
        wd.pCatalog = &ci;
    }
    const LONG r = WinVerifyTrust(nullptr, &action, &wd);
    if (r == ERROR_SUCCESS && signer) *signer = SignerOf(wd.hWVTStateData);
    wd.dwStateAction = WTD_STATEACTION_CLOSE;
    WinVerifyTrust(nullptr, &action, &wd);
    return r;
}

bool CatalogCheck(const std::wstring& path, HCATADMIN admin, std::string* signer) {
    if (!admin) return false;
    HANDLE f = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
                           OPEN_EXISTING, 0, nullptr);
    if (f == INVALID_HANDLE_VALUE) return false;
    BYTE hash[64];
    DWORD len = sizeof(hash);
    bool ok = false;
    if (CryptCATAdminCalcHashFromFileHandle2(admin, f, &len, hash, 0)) {
        std::wstring tag;
        for (DWORD i = 0; i < len; ++i) {
            wchar_t b[3];
            swprintf_s(b, L"%02X", hash[i]);
            tag += b;
        }
        if (HCATINFO cat = CryptCATAdminEnumCatalogFromHash(admin, hash, len, 0, nullptr)) {
            CATALOG_INFO info{sizeof(info)};
            ok = CryptCATCatalogInfoFromContext(cat, &info, 0) &&
                 VerifyTrust(path.c_str(), tag.c_str(), info.wszCatalogFile, hash, len, signer) == ERROR_SUCCESS;
            CryptCATAdminReleaseCatalogContext(admin, cat, 0);
        }
    }
    CloseHandle(f);
    return ok;
}

SigInfo VerifyUncached(const std::wstring& path) {
    SigInfo out;
    if (GetFileAttributesW(path.c_str()) == INVALID_FILE_ATTRIBUTES) {
        out.state = SigState::Unsigned;
        return out;
    }
    // Store packages: the folder is writable only by TrustedInstaller; files are
    // covered by the package signature, not individually.
    const std::wstring lower = ToLowerW(path);
    if (lower.find(L"\\program files\\windowsapps\\") != std::wstring::npos ||
        lower.find(L"\\windows\\systemapps\\") != std::wstring::npos) {
        out.state = SigState::Package;
        out.signer = "пакет Microsoft Store";
        return out;
    }
    const LONG r = VerifyTrust(path.c_str(), nullptr, nullptr, nullptr, 0, &out.signer);
    if (r == ERROR_SUCCESS) {
        out.state = SigState::Signed;
        return out;
    }
    const bool noEmbedded = r == TRUST_E_NOSIGNATURE || r == TRUST_E_SUBJECT_FORM_UNKNOWN || r == TRUST_E_PROVIDER_UNKNOWN;
    // Catalog contexts are per thread (cheap after the first call).
    thread_local HCATADMIN sha256 = [] {
        HCATADMIN h = nullptr;
        CryptCATAdminAcquireContext2(&h, nullptr, BCRYPT_SHA256_ALGORITHM, nullptr, 0);
        return h;
    }();
    thread_local HCATADMIN sha1 = [] {
        HCATADMIN h = nullptr;
        CryptCATAdminAcquireContext(&h, nullptr, 0);
        return h;
    }();
    if (CatalogCheck(path, sha256, &out.signer) || CatalogCheck(path, sha1, &out.signer)) {
        out.state = SigState::Catalog;
        return out;
    }
    out.signer.clear();
    out.state = noEmbedded ? SigState::Unsigned : SigState::Invalid;
    return out;
}

void WorkerMain() {
    SetThreadPriority(GetCurrentThread(), THREAD_MODE_BACKGROUND_BEGIN);  // low CPU and disk priority
    for (;;) {
        std::wstring path;
        {
            std::unique_lock lock(g_mutex);
            g_cv.wait(lock, [] { return g_stop || !g_queue.empty(); });
            if (g_stop) return;
            path = std::move(g_queue.front());
            g_queue.pop_front();
        }
        const SigInfo info = VerifyUncached(path);
        std::lock_guard lock(g_mutex);
        const std::wstring key = ToLowerW(path);
        g_cache[key] = info;
        g_queued.erase(key);
    }
}

}  // namespace

namespace signature {

SigInfo Lookup(const std::wstring& path) {
    if (path.empty()) return {};
    const std::wstring key = ToLowerW(path);
    std::lock_guard lock(g_mutex);
    if (auto it = g_cache.find(key); it != g_cache.end()) return it->second;
    if (!g_queued.count(key) && !g_stop) {
        g_queued[key] = true;
        g_queue.push_back(path);
        if (!g_worker.joinable()) g_worker = std::thread(WorkerMain);
        g_cv.notify_one();
    }
    return {};
}

SigInfo Verify(const std::wstring& path) {
    if (path.empty()) return {};
    const std::wstring key = ToLowerW(path);
    {
        std::lock_guard lock(g_mutex);
        if (auto it = g_cache.find(key); it != g_cache.end()) return it->second;
    }
    const SigInfo info = VerifyUncached(path);
    std::lock_guard lock(g_mutex);
    g_cache[key] = info;
    return info;
}

bool IsMicrosoft(const SigInfo& s) {
    return s.Trusted() && (s.signer.find("Microsoft") != std::string::npos || s.state == SigState::Package);
}

const char* StateText(SigState s) {
    switch (s) {
        case SigState::Signed: return "подписан";
        case SigState::Catalog: return "подписан (каталог Windows)";
        case SigState::Package: return "пакет Store";
        case SigState::Unsigned: return "без подписи";
        case SigState::Invalid: return "подпись недействительна";
        default: return "проверяется…";
    }
}

void Shutdown() {
    {
        std::lock_guard lock(g_mutex);
        g_stop = true;
    }
    g_cv.notify_all();
    if (g_worker.joinable()) g_worker.join();
}

}  // namespace signature
