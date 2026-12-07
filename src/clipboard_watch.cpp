#include "clipboard_watch.h"

#include <algorithm>
#include <ctime>
#include <cwctype>
#include <functional>

#include "util.h"

namespace {

constexpr UINT WM_STOP = WM_APP + 1;
constexpr double kReplaceWindowSec = 3.0;  // a clipper rewrites within milliseconds; be generous
constexpr DWORD kReaderPollMs = 350;       // how long to watch for readers after a change

bool IsBase58(wchar_t c) {
    return (c >= L'1' && c <= L'9') || (c >= L'A' && c <= L'H') || (c >= L'J' && c <= L'N') || (c >= L'P' && c <= L'Z') ||
           (c >= L'a' && c <= L'k') || (c >= L'm' && c <= L'z');
}
bool AllOf(const std::wstring& s, size_t from, bool (*pred)(wchar_t)) {
    for (size_t i = from; i < s.size(); ++i)
        if (!pred(s[i])) return false;
    return true;
}
bool IsHex(wchar_t c) { return iswxdigit(c) != 0; }
bool IsBech32(wchar_t c) { return (c >= L'0' && c <= L'9') || (c >= L'a' && c <= L'z'); }
bool IsB64Url(wchar_t c) { return iswalnum(c) || c == L'-' || c == L'_'; }

std::string ProcName(uint32_t pid, std::string* exe) {
    std::string name = "PID " + std::to_string(pid);
    if (HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid)) {
        wchar_t buf[MAX_PATH * 2];
        DWORD n = (DWORD)std::size(buf);
        if (QueryFullProcessImageNameW(h, 0, buf, &n)) {
            const std::wstring path(buf, n);
            if (exe) *exe = ToUtf8(path);
            name = ToUtf8(path.substr(path.find_last_of(L'\\') + 1));
        }
        CloseHandle(h);
    }
    return name;
}

}  // namespace

std::string CryptoAddressKind(const std::wstring& raw) {
    std::wstring s = raw;
    while (!s.empty() && iswspace(s.back())) s.pop_back();
    size_t b = 0;
    while (b < s.size() && iswspace(s[b])) ++b;
    s = s.substr(b);
    const size_t n = s.size();
    if (n < 25 || n > 110 || s.find_first_of(L" \t\r\n") != std::wstring::npos) return {};
    if (n == 42 && s[0] == L'0' && (s[1] == L'x' || s[1] == L'X') && AllOf(s, 2, IsHex)) return "ETH/BSC";
    if ((s.rfind(L"bc1", 0) == 0 || s.rfind(L"BC1", 0) == 0) && n >= 42 && n <= 62 && AllOf(ToLowerW(s), 3, IsBech32)) return "BTC";
    if ((s[0] == L'1' || s[0] == L'3') && n >= 26 && n <= 35 && AllOf(s, 0, IsBase58)) return "BTC";
    if (s.rfind(L"ltc1", 0) == 0 && n >= 43 && AllOf(s, 4, IsBech32)) return "LTC";
    if ((s[0] == L'L' || s[0] == L'M') && n >= 26 && n <= 35 && AllOf(s, 0, IsBase58)) return "LTC";
    if (s[0] == L'T' && n == 34 && AllOf(s, 0, IsBase58)) return "TRX/USDT";
    if (s[0] == L'D' && n == 34 && AllOf(s, 0, IsBase58)) return "DOGE";
    if ((s[0] == L'4' || s[0] == L'8') && (n == 95 || n == 106) && AllOf(s, 0, IsBase58)) return "XMR";
    if ((s.rfind(L"EQ", 0) == 0 || s.rfind(L"UQ", 0) == 0) && n == 48 && AllOf(s, 0, IsB64Url)) return "TON";
    if (n >= 32 && n <= 44 && AllOf(s, 0, IsBase58)) return "SOL";
    return {};
}

void ClipboardWatch::Start() {
    if (thread_.joinable()) return;
    thread_ = std::thread([this] { Run(); });
}

void ClipboardWatch::Stop() {
    if (!thread_.joinable()) return;
    PostThreadMessageW(threadId_, WM_STOP, 0, 0);
    thread_.join();
}

std::vector<ClipActor> ClipboardWatch::Actors() const {
    std::lock_guard lock(mutex_);
    std::vector<ClipActor> out;
    for (const auto& [pid, a] : actors_) out.push_back(a);
    return out;
}

int ClipboardWatch::Changes() const {
    std::lock_guard lock(mutex_);
    return changes_;
}

std::vector<Finding> ClipboardWatch::TakeAlerts() {
    std::lock_guard lock(mutex_);
    std::vector<Finding> out;
    out.swap(alerts_);
    return out;
}

ClipActor& ClipboardWatch::Actor(uint32_t pid) {
    ClipActor& a = actors_[pid];
    if (a.pid == 0) {
        a.pid = pid;
        a.name = ProcName(pid, &a.exe);
    }
    return a;
}

LRESULT CALLBACK ClipboardWatch::WndProc(HWND h, UINT msg, WPARAM wp, LPARAM lp) {
    if (msg == WM_CLIPBOARDUPDATE) {
        if (auto* self = reinterpret_cast<ClipboardWatch*>(GetWindowLongPtrW(h, GWLP_USERDATA))) self->OnUpdate();
        return 0;
    }
    return DefWindowProcW(h, msg, wp, lp);
}

void ClipboardWatch::Run() {
    threadId_ = GetCurrentThreadId();
    WNDCLASSW wc{};
    wc.lpfnWndProc = WndProc;
    wc.hInstance = GetModuleHandleW(nullptr);
    wc.lpszClassName = L"MinitasksClipWatch";
    RegisterClassW(&wc);
    hwnd_ = CreateWindowExW(0, wc.lpszClassName, L"", 0, 0, 0, 0, 0, HWND_MESSAGE, nullptr, wc.hInstance, nullptr);
    if (!hwnd_) return;
    SetWindowLongPtrW(hwnd_, GWLP_USERDATA, (LONG_PTR)this);
    AddClipboardFormatListener(hwnd_);
    MSG m;
    while (GetMessageW(&m, nullptr, 0, 0) > 0) {
        if (m.message == WM_STOP) break;
        DispatchMessageW(&m);
    }
    RemoveClipboardFormatListener(hwnd_);
    DestroyWindow(hwnd_);
    hwnd_ = nullptr;
}

void ClipboardWatch::OnUpdate() {
    const double now = NowSeconds();
    const DWORD self = GetCurrentProcessId();

    // Writer: the clipboard owner window.
    uint32_t owner = 0;
    if (HWND w = GetClipboardOwner()) {
        DWORD pid = 0;
        GetWindowThreadProcessId(w, &pid);
        owner = pid;
    }

    // Classify the text (kept only as a kind + hash, never stored).
    std::string kind;
    size_t hash = 0;
    for (int attempt = 0; attempt < 5; ++attempt) {
        if (OpenClipboard(hwnd_)) {
            if (HANDLE data = GetClipboardData(CF_UNICODETEXT)) {
                if (auto* text = static_cast<const wchar_t*>(GlobalLock(data))) {
                    std::wstring s(text, wcsnlen(text, 200));
                    kind = CryptoAddressKind(s);
                    hash = std::hash<std::wstring>()(s);
                    GlobalUnlock(data);
                }
            }
            CloseClipboard();
            break;
        }
        Sleep(5);
    }

    {
        std::lock_guard lock(mutex_);
        ++changes_;
        if (owner && owner != self) {
            ClipActor& a = Actor(owner);
            a.writes++;
            a.lastWrite = (int64_t)std::time(nullptr);
        }
        // Clipper: an address copied, then replaced by a different process with another address.
        // The writer may be unknown (clipboard opened without a window): then the
        // processes that read the clipboard right after the copy are the suspects.
        if (!kind.empty() && !lastKind_.empty() && now - lastTime_ < kReplaceWindowSec && hash != lastHash_ &&
            owner != self && (owner == 0 || owner != lastOwner_)) {
            Finding f;
            f.time = (int64_t)std::time(nullptr);
            f.severity = 3;
            f.kind = "clipper";
            f.title = "Подмена адреса в буфере обмена";
            f.detail = "Скопирован адрес " + lastKind_ + ", и почти сразу (≤ " + std::to_string((int)((now - lastTime_) * 1000)) +
                       " мс) другой процесс заменил его на другой адрес " + kind;
            if (owner) {
                f.pid = owner;
                f.name = Actor(owner).name;
                f.exe = Actor(owner).exe;
            } else {
                f.name = "неизвестный процесс";
                std::string suspects;
                for (uint32_t pid : lastReaders_) suspects += (suspects.empty() ? "" : ", ") + Actor(pid).name;
                f.detail += suspects.empty() ? ". Писатель не установлен (буфер открыт без окна)."
                                             : ". Писатель скрыт; сразу после копирования буфер читали: " + suspects;
                if (lastReaders_.size() == 1) {
                    f.pid = lastReaders_.front();
                    f.name = Actor(f.pid).name;
                    f.exe = Actor(f.pid).exe;
                }
            }
            f.active = true;
            alerts_.push_back(f);
        }
        lastTime_ = now;
        lastOwner_ = owner;
        lastKind_ = kind;
        lastHash_ = hash;
    }

    // Readers: processes that open the clipboard right after the change.
    HANDLE timer = CreateWaitableTimerExW(nullptr, nullptr, CREATE_WAITABLE_TIMER_HIGH_RESOLUTION, TIMER_ALL_ACCESS);
    uint32_t lastReader = 0;
    std::vector<uint32_t> readers;
    const double until = NowSeconds() + kReaderPollMs / 1000.0;
    while (NowSeconds() < until) {
        if (HWND w = GetOpenClipboardWindow()) {
            DWORD pid = 0;
            GetWindowThreadProcessId(w, &pid);
            if (pid && pid != self && pid != lastReader && pid != owner) {
                std::lock_guard lock(mutex_);
                ClipActor& a = Actor(pid);
                a.reads++;
                a.lastRead = (int64_t)std::time(nullptr);
                if (std::find(readers.begin(), readers.end(), pid) == readers.end()) readers.push_back(pid);
            }
            lastReader = pid;
        }
        if (timer) {
            LARGE_INTEGER due;
            due.QuadPart = -5000;  // 0.5 ms
            SetWaitableTimer(timer, &due, 0, nullptr, nullptr, FALSE);
            WaitForSingleObject(timer, 5);
        } else {
            Sleep(1);
        }
    }
    if (timer) CloseHandle(timer);
    std::lock_guard lock(mutex_);
    lastReaders_ = std::move(readers);
}
