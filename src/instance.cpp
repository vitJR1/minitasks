#include "instance.h"

#include <shellapi.h>

#include <cstdio>
#include <ctime>
#include <cwchar>
#include <vector>

#include "util.h"

namespace {

uint32_t StampFromHeaders(const BYTE* base, size_t size) {
    if (size < sizeof(IMAGE_DOS_HEADER)) return 0;
    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(base);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE || dos->e_lfanew <= 0 ||
        (size_t)dos->e_lfanew + sizeof(IMAGE_NT_HEADERS) > size)
        return 0;
    const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS*>(base + dos->e_lfanew);
    return nt->Signature == IMAGE_NT_SIGNATURE ? nt->FileHeader.TimeDateStamp : 0;
}

std::wstring ProcessPath(DWORD pid) {
    std::wstring out;
    if (HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid)) {
        wchar_t buf[MAX_PATH * 2];
        DWORD n = (DWORD)std::size(buf);
        if (QueryFullProcessImageNameW(h, 0, buf, &n)) out.assign(buf, n);
        CloseHandle(h);
    }
    return out;
}

// The tray icon of a process we kill would linger until hovered.
void RemoveTrayIcon(HWND host) {
    NOTIFYICONDATAW nid{sizeof(nid)};
    nid.hWnd = host;
    nid.uID = 1;
    Shell_NotifyIconW(NIM_DELETE, &nid);
}

std::wstring OwnPath() {
    wchar_t exe[MAX_PATH];
    const DWORD n = GetModuleFileNameW(nullptr, exe, MAX_PATH);
    return std::wstring(exe, n);
}

}  // namespace

uint32_t OwnBuildStamp() {
    const auto* base = reinterpret_cast<const BYTE*>(GetModuleHandleW(nullptr));
    return StampFromHeaders(base, 4096);
}

uint32_t FileBuildStamp(const std::wstring& exe) {
    HANDLE f = CreateFileW(exe.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
                           OPEN_EXISTING, 0, nullptr);
    if (f == INVALID_HANDLE_VALUE) return 0;
    std::vector<BYTE> buf(4096);
    DWORD read = 0;
    ReadFile(f, buf.data(), (DWORD)buf.size(), &read, nullptr);
    CloseHandle(f);
    return StampFromHeaders(buf.data(), read);
}

std::string FormatBuildStamp(uint32_t stamp) {
    if (!stamp) return "?";
    time_t t = (time_t)stamp;
    tm lt{};
    localtime_s(&lt, &t);
    char b[32];
    strftime(b, sizeof(b), "%d.%m.%Y %H:%M", &lt);
    return b;
}

bool HandOverToRunning(HWND other, bool background, UINT showMsg) {
    DWORD pid = 0;
    GetWindowThreadProcessId(other, &pid);
    AllowSetForegroundWindow(pid);

    ReplaceRequest r{};
    r.magic = (uint32_t)kCopyDataReplace;
    r.version = 1;
    r.stamp = OwnBuildStamp();
    r.wantWindow = background ? 0 : 1;
    wcsncpy_s(r.exe, OwnPath().c_str(), _TRUNCATE);
    COPYDATASTRUCT cds{kCopyDataReplace, (DWORD)sizeof(r), &r};
    DWORD_PTR res = 0;
    if (SendMessageTimeoutW(other, WM_COPYDATA, 0, (LPARAM)&cds, SMTO_ABORTIFHUNG | SMTO_BLOCK, 5000, &res) && res != 0)
        return true;  // the running instance handled it (shows itself or starts us)

    // An older instance without this protocol (or one we cannot message).
    const std::wstring oldExe = ProcessPath(pid);
    const uint32_t oldStamp = oldExe.empty() ? 0 : FileBuildStamp(oldExe);
    if ((oldStamp && oldStamp >= r.stamp) || background) {
        if (!background) PostMessageW(other, showMsg, 0, 0);
        return true;
    }
    wchar_t text[512];
    swprintf_s(text,
               L"Уже запущена более старая версия minitasks (сборка от %s).\n\n"
               L"Заменить её этой версией (сборка от %s)?",
               FromUtf8(FormatBuildStamp(oldStamp)).c_str(), FromUtf8(FormatBuildStamp(r.stamp)).c_str());
    if (MessageBoxW(nullptr, text, L"minitasks", MB_YESNO | MB_ICONQUESTION | MB_SETFOREGROUND) != IDYES) {
        PostMessageW(other, showMsg, 0, 0);
        return true;
    }
    // Same rights: close it ourselves and continue starting up.
    if (HANDLE h = OpenProcess(PROCESS_TERMINATE | SYNCHRONIZE, FALSE, pid)) {
        RemoveTrayIcon(other);
        TerminateProcess(h, 0);
        WaitForSingleObject(h, 5000);
        CloseHandle(h);
        return false;
    }
    // The old one runs as administrator: start ourselves elevated to replace it.
    wchar_t params[64];
    swprintf_s(params, L"--replace-pid=%lu", pid);
    const std::wstring exe = OwnPath();
    SHELLEXECUTEINFOW sei{sizeof(sei)};
    sei.lpVerb = L"runas";
    sei.lpFile = exe.c_str();
    sei.lpParameters = params;
    sei.nShow = SW_SHOWNORMAL;
    if (!ShellExecuteExW(&sei)) PostMessageW(other, showMsg, 0, 0);  // UAC declined: keep the old one
    return true;
}

LRESULT ParseReplaceRequest(LPARAM lp, std::wstring& exe, bool& wantWindow) {
    const auto* cds = reinterpret_cast<const COPYDATASTRUCT*>(lp);
    if (!cds || cds->dwData != kCopyDataReplace || cds->cbData != sizeof(ReplaceRequest) || !cds->lpData) return 0;
    const auto* r = static_cast<const ReplaceRequest*>(cds->lpData);
    if (r->magic != (uint32_t)kCopyDataReplace) return 0;
    wantWindow = r->wantWindow != 0;
    if (r->stamp > OwnBuildStamp()) {
        exe.assign(r->exe, wcsnlen(r->exe, MAX_PATH));
        return 1;
    }
    return 2;
}

bool StartReplacement(const std::wstring& exe, bool wantWindow) {
    std::wstring cmd = L"\"" + exe + L"\" --wait-pid=" + std::to_wstring(GetCurrentProcessId());
    if (!wantWindow) cmd += L" --background";
    STARTUPINFOW si{sizeof(si)};
    PROCESS_INFORMATION pi{};
    // Started by us, it inherits our rights: an elevated instance stays elevated.
    if (!CreateProcessW(exe.c_str(), cmd.data(), nullptr, nullptr, FALSE, 0, nullptr, nullptr, &si, &pi)) return false;
    AllowSetForegroundWindow(pi.dwProcessId);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return true;
}

void TerminateOldInstance(const wchar_t* cmdLine, const wchar_t* hostClass) {
    const wchar_t* p = cmdLine ? wcsstr(cmdLine, L"--replace-pid=") : nullptr;
    if (!p) return;
    const DWORD pid = wcstoul(p + 14, nullptr, 10);
    // Its host window, to remove the tray icon.
    for (HWND w = FindWindowExW(nullptr, nullptr, hostClass, nullptr); w; w = FindWindowExW(nullptr, w, hostClass, nullptr)) {
        DWORD owner = 0;
        GetWindowThreadProcessId(w, &owner);
        if (owner == pid) RemoveTrayIcon(w);
    }
    if (HANDLE h = OpenProcess(PROCESS_TERMINATE | SYNCHRONIZE, FALSE, pid)) {
        TerminateProcess(h, 0);
        WaitForSingleObject(h, 5000);
        CloseHandle(h);
    }
}
