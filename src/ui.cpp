#include "ui.h"

#include <d3d11.h>
#include <dwmapi.h>
#include <windowsx.h>
#include <shellapi.h>

#include <algorithm>
#include <cfloat>
#include <cmath>
#include <cstdio>

#include "autostart.h"
#include "imgui.h"
#include "imgui_impl_dx11.h"
#include "imgui_impl_win32.h"
#include "monitor.h"
#include "tray.h"
#include "ui_helpers.h"
#include "ui_theme.h"
#include "security.h"
#include "signature.h"
#include "elevation.h"
#include "avatar.h"
#include "../assets/resource.h"
#include "instance.h"
#include "util.h"

extern IMGUI_IMPL_API LRESULT ImGui_ImplWin32_WndProcHandler(HWND, UINT, WPARAM, LPARAM);

using namespace uih;

namespace {

constexpr wchar_t kUiClass[] = L"MinitasksUi";
constexpr double kActiveAfterInputSec = 1.0;  // keep rendering this long after the last input

// Column user IDs; also the declaration order (TableSetColumnIndex uses it).
// Group tables use the first 8, the "All processes" table all 10.
enum Col : ImGuiID {
    ColPin = 0, ColName, ColCount, ColCpu, ColMem, ColGpu, ColGpuMem, ColDisk, ColNet, ColThreads, ColHandles, ColParent, ColPath,
    ColSigner
};

int CompareGroups(const AppGroup& a, const AppGroup& b, ImGuiID col) {
    switch (col) {
        case ColName: return a.displayLower.compare(b.displayLower);
        case ColCount: return Cmp(a.procs.size(), b.procs.size());
        case ColCpu: return Cmp(a.cpu, b.cpu);
        case ColMem: return Cmp(a.mem, b.mem);
        case ColGpu: return Cmp(a.gpu, b.gpu);
        case ColGpuMem: return Cmp(a.gpuMem, b.gpuMem);
        case ColDisk: return Cmp(a.ioBps, b.ioBps);
        case ColNet: return Cmp(a.netRecvBps + a.netSendBps, b.netRecvBps + b.netSendBps);
        case ColThreads: return Cmp(a.threads, b.threads);
        case ColHandles: return Cmp(a.handles, b.handles);
        default: return 0;
    }
}

int CompareProcs(const ProcInfo& a, const ProcInfo& b, ImGuiID col) {
    switch (col) {
        case ColName: return a.nameLower.compare(b.nameLower);
        case ColCount: return Cmp(a.pid, b.pid);
        case ColCpu: return Cmp(a.cpu, b.cpu);
        case ColMem: return Cmp(a.privateWs, b.privateWs);
        case ColGpu: return Cmp(a.gpu, b.gpu);
        case ColGpuMem: return Cmp(a.gpuMem, b.gpuMem);
        case ColDisk: return Cmp(a.ioBps, b.ioBps);
        case ColNet: return Cmp(a.netRecvBps + a.netSendBps, b.netRecvBps + b.netSendBps);
        case ColThreads: return Cmp(a.threads, b.threads);
        case ColHandles: return Cmp(a.handles, b.handles);
        case ColPath: return _wcsicmp(a.path.c_str(), b.path.c_str());
        case ColSigner: return a.sigState != b.sigState ? Cmp(a.sigState, b.sigState) : a.signer.compare(b.signer);
        default: return 0;
    }
}

// Same as CompareProcs, plus the "Parent" column which needs the snapshot.
auto ProcComparer(const Snapshot& s) {
    return [&s](const ProcInfo& a, const ProcInfo& b, ImGuiID col) {
        if (col != ColParent) return CompareProcs(a, b, col);
        static const std::string kNone;
        const std::string& na = a.parent >= 0 ? s.procs[a.parent].nameLower : kNone;
        const std::string& nb = b.parent >= 0 ? s.procs[b.parent].nameLower : kNone;
        const int c = na.compare(nb);
        return c != 0 ? c : Cmp(a.ppid, b.ppid);
    };
}

// Sort values for calm sorting (see CalmSortRows): loads in percent steps,
// bytes and rates on a log scale, counters exact, names as text.
SortKind GroupSortValue(const AppGroup& g, ImGuiID col, double& v) {
    switch (col) {
        case ColCount: v = (double)g.procs.size(); return SortKind::Exact;
        case ColCpu: v = g.cpu; return SortKind::Percent;
        case ColMem: v = (double)g.mem; return SortKind::Log;
        case ColGpu: v = g.gpu; return SortKind::Percent;
        case ColGpuMem: v = (double)g.gpuMem; return SortKind::Log;
        case ColDisk: v = g.ioBps; return SortKind::Log;
        case ColNet: v = g.netRecvBps + g.netSendBps; return SortKind::Log;
        case ColThreads: v = g.threads; return SortKind::Exact;
        case ColHandles: v = g.handles; return SortKind::Exact;
        default: return SortKind::Text;
    }
}

SortKind ProcSortValue(const ProcInfo& p, ImGuiID col, double& v) {
    switch (col) {
        case ColCount: v = p.pid; return SortKind::Exact;
        case ColCpu: v = p.cpu; return SortKind::Percent;
        case ColMem: v = (double)p.privateWs; return SortKind::Log;
        case ColGpu: v = p.gpu; return SortKind::Percent;
        case ColGpuMem: v = (double)p.gpuMem; return SortKind::Log;
        case ColDisk: v = p.ioBps; return SortKind::Log;
        case ColNet: v = p.netRecvBps + p.netSendBps; return SortKind::Log;
        case ColThreads: v = p.threads; return SortKind::Exact;
        case ColHandles: v = p.handles; return SortKind::Exact;
        default: return SortKind::Text;
    }
}

uint64_t GroupSortKey(const AppGroup& g) { return HashKey(g.key); }
uint64_t ProcSortKey(const ProcInfo& p) { return p.createTime * 31 + p.pid; }

// The process and all its descendants, depth first.
void CollectSubtree(const Snapshot& s, int i, std::vector<int>& out) {
    out.push_back(i);
    for (int c : s.procs[i].children) CollectSubtree(s, c, out);
}

// Pinned rows first, then the table's sort specs, then stable original order.
template <class T, class ColCmp, class PinFn>
void SortRows(std::vector<int>& rows, const std::vector<T>& items, ImGuiTableSortSpecs* specs, ColCmp colCmp, PinFn isPinned) {
    std::sort(rows.begin(), rows.end(), [&](int ia, int ib) {
        const T& a = items[ia];
        const T& b = items[ib];
        const bool pa = isPinned(a), pb = isPinned(b);
        if (pa != pb) return pa;
        if (specs) {
            for (int n = 0; n < specs->SpecsCount; ++n) {
                const ImGuiTableColumnSortSpecs& s = specs->Specs[n];
                const int c = colCmp(a, b, s.ColumnUserID);
                if (c != 0) return s.SortDirection == ImGuiSortDirection_Ascending ? c < 0 : c > 0;
            }
        }
        return ia < ib;
    });
    if (specs) specs->SpecsDirty = false;
}

// Task Manager-like warm cell background, `frac` in [0, 1].
void HeatBg(double frac) {
    if (frac < 0.02) return;
    const float f = (float)std::min(frac, 1.0);
    ImGui::TableSetBgColor(ImGuiTableBgTarget_CellBg,
                           ImGui::GetColorU32(ImVec4(0.95f, 0.65f - 0.30f * f, 0.15f, 0.08f + 0.40f * f)));
}

// Network cell: total rate, details in the tooltip; "—" without ETW.
void NetCell(double recv, double send, uint64_t recvTotal, uint64_t sendTotal, bool available) {
    if (!available) {
        TextRight("—");
        if (ItemHoveredRaw()) ImGui::SetTooltip("Скорость по процессам видна с правами администратора (ETW)");
        return;
    }
    HeatBg((recv + send) / (10.0 * 1024 * 1024));
    TextRight(FormatRate(recv + send).c_str());
    if (ItemHoveredRaw())
        ImGui::SetTooltip("Сейчас:  ↓ %s   ↑ %s\nС запуска minitasks:  принято %s,  отдано %s,  всего %s",
                          FormatRate(recv).c_str(), FormatRate(send).c_str(), FormatBytes(recvTotal).c_str(),
                          FormatBytes(sendTotal).c_str(), FormatBytes(recvTotal + sendTotal).c_str());
}

ImVec4 LoadColor(float frac) {
    if (frac < 0.5f) return ImVec4(0.24f, 0.70f, 0.45f, 1.0f);
    if (frac < 0.8f) return ImVec4(0.85f, 0.65f, 0.20f, 1.0f);
    return ImVec4(0.85f, 0.30f, 0.28f, 1.0f);
}

std::string ReasonText(uint32_t r) {
    std::string s;
    auto add = [&](const char* t) {
        if (!s.empty()) s += ", ";
        s += t;
    };
    if (r & HR_Cpu) add("ЦП");
    if (r & HR_Ram) add("память");
    if (r & HR_Leak) add("растёт память");
    if (r & HR_Gpu) add("GPU");
    return s;
}

bool IsCriticalProc(const ProcInfo& p) {
    if (p.pid <= 4 || p.pid == GetCurrentProcessId()) return true;
    static const char* kNames[] = {"csrss.exe",    "wininit.exe",        "smss.exe",      "services.exe",
                                   "lsass.exe",    "winlogon.exe",       "registry",      "memory compression",
                                   "system",       "secure system",      "lsaiso.exe"};
    for (const char* n : kNames)
        if (p.nameLower == n) return true;
    return false;
}

uint64_t FileTimeToU64(const FILETIME& f) { return ((uint64_t)f.dwHighDateTime << 32) | f.dwLowDateTime; }

struct CloseCtx {
    std::vector<uint32_t> pids;
    int count = 0;
};

BOOL CALLBACK CloseWindowCb(HWND h, LPARAM lp) {
    auto* c = reinterpret_cast<CloseCtx*>(lp);
    DWORD pid = 0;
    GetWindowThreadProcessId(h, &pid);
    if (IsWindowVisible(h) && !GetWindow(h, GW_OWNER) &&
        std::find(c->pids.begin(), c->pids.end(), pid) != c->pids.end()) {
        PostMessageW(h, WM_CLOSE, 0, 0);
        ++c->count;
    }
    return TRUE;
}

}  // namespace

// ---------------------------------------------------------------------------
// Lifecycle

Ui::Ui(Config& cfg, Monitor& mon) : cfg_(cfg), mon_(mon) {
    pinned_.insert(cfg_.pins.begin(), cfg_.pins.end());
}

Ui::~Ui() { Close(); }

void Ui::Open() {
    if (hwnd_) {
        if (IsIconic(hwnd_)) ShowWindow(hwnd_, SW_RESTORE);
        ShowWindow(hwnd_, SW_SHOW);
        SetForegroundWindow(hwnd_);
        framesPending_ = 2;
        return;
    }

    HINSTANCE inst = GetModuleHandleW(nullptr);
    static bool registered = false;
    if (!registered) {
        WNDCLASSEXW wc{sizeof(wc)};
        wc.lpfnWndProc = WndProcThunk;
        wc.hInstance = inst;
        wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
        wc.lpszClassName = kUiClass;
        wc.hIcon = LoadIconW(inst, MAKEINTRESOURCEW(IDI_APP));
        RegisterClassExW(&wc);
        registered = true;
    }

    // Open on the monitor under the cursor (usually the one with the tray).
    POINT pt;
    GetCursorPos(&pt);
    HMONITOR mon = MonitorFromPoint(pt, MONITOR_DEFAULTTONEAREST);
    dpiScale_ = ImGui_ImplWin32_GetDpiScaleForMonitor(mon);
    MONITORINFO mi{sizeof(mi)};
    GetMonitorInfoW(mon, &mi);
    const RECT wa = mi.rcWork;
    const int ww = wa.right - wa.left, wh = wa.bottom - wa.top;
    const int w = std::min((int)(1480 * dpiScale_), ww * 92 / 100);
    const int h = std::min((int)(940 * dpiScale_), wh * 92 / 100);

    hwnd_ = CreateWindowExW(0, kUiClass, L"minitasks", WS_OVERLAPPEDWINDOW,
                            wa.left + (ww - w) / 2, wa.top + (wh - h) / 2, w, h, nullptr, nullptr, inst, this);
    if (!hwnd_) return;
    // Custom frame: no Windows title bar (WM_NCCALCSIZE), but keep the DWM shadow,
    // rounded corners (Windows 11), snapping and resizing.
    {
        const BOOL dark = TRUE;
        DwmSetWindowAttribute(hwnd_, 20 /*DWMWA_USE_IMMERSIVE_DARK_MODE*/, &dark, sizeof(dark));
        const int round = 2 /*DWMWCP_ROUND*/;
        DwmSetWindowAttribute(hwnd_, 33 /*DWMWA_WINDOW_CORNER_PREFERENCE*/, &round, sizeof(round));
        const MARGINS m = {0, 0, 1, 0};
        DwmExtendFrameIntoClientArea(hwnd_, &m);
        SetWindowPos(hwnd_, nullptr, 0, 0, 0, 0, SWP_FRAMECHANGED | SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE);
    }
    if (!CreateDevice()) {
        DestroyDevice();
        DestroyWindow(hwnd_);
        hwnd_ = nullptr;
        MessageBoxW(nullptr, L"Не удалось инициализировать Direct3D 11.", L"minitasks", MB_ICONERROR);
        return;
    }

    iconBig_ = (HICON)LoadImageW(inst, MAKEINTRESOURCEW(IDI_APP), IMAGE_ICON, GetSystemMetrics(SM_CXICON),
                                 GetSystemMetrics(SM_CYICON), 0);
    iconSmall_ = (HICON)LoadImageW(inst, MAKEINTRESOURCEW(IDI_APP), IMAGE_ICON, GetSystemMetrics(SM_CXSMICON),
                                   GetSystemMetrics(SM_CYSMICON), 0);
    CreateAvatarTexture();
    SendMessageW(hwnd_, WM_SETICON, ICON_BIG, (LPARAM)iconBig_);
    SendMessageW(hwnd_, WM_SETICON, ICON_SMALL, (LPARAM)iconSmall_);

    IMGUI_CHECKVERSION();
    ImGui::CreateContext();
    ImGuiIO& io = ImGui::GetIO();
    io.IniFilename = nullptr;
    io.LogFilename = nullptr;
    io.ConfigFlags |= ImGuiConfigFlags_NavEnableKeyboard;
    ApplyStyle(dpiScale_);
    LoadFonts();
    ImGui_ImplWin32_Init(hwnd_);
    ImGui_ImplDX11_Init(device_, context_);

    closeRequested_ = false;
    occluded_ = false;
    framesPending_ = 3;
    lastInput_ = NowSeconds();
    openSeenEventId_ = lastSeenEventId_;
    journalInit_ = false;
#ifndef NDEBUG
    // Test hooks for screenshot checks without input: MINITASKS_TEST_TAB=all|history, --test-tab=history
    if (wchar_t tab[16]; GetEnvironmentVariableW(L"MINITASKS_TEST_TAB", tab, 16) > 0) {
        if (wcscmp(tab, L"history") == 0) page_ = Page::History;
        else if (wcscmp(tab, L"autoruns") == 0) page_ = Page::Autoruns;
        else if (wcscmp(tab, L"security") == 0) page_ = Page::Security;
        else if (wcscmp(tab, L"settings") == 0) page_ = Page::Settings;
        else if (wcscmp(tab, L"network") == 0) page_ = Page::Network;
        else if (wcscmp(tab, L"watch") == 0) page_ = Page::Watch;
        else page_ = Page::All;
    }
    if (const wchar_t* t = wcsstr(GetCommandLineW(), L"--test-tab=")) {
        const std::wstring tab = std::wstring(t + 11).substr(0, std::wstring(t + 11).find(L' '));
        if (tab == L"history") page_ = Page::History;
        else if (tab == L"autoruns") page_ = Page::Autoruns;
        else if (tab == L"network") page_ = Page::Network;
        else if (tab == L"watch") page_ = Page::Watch;
        else if (tab == L"cpu") openDetails_ = DetCpu;
        else if (tab == L"mem") openDetails_ = DetMem;
        else if (tab == L"gpu") openDetails_ = DetGpu;
        else if (tab == L"disk") openDetails_ = DetDisk;
        else if (tab == L"net") openDetails_ = DetNet;
        else if (tab == L"security") page_ = Page::Security;
        else if (tab == L"settings") page_ = Page::Settings;
        else if (tab == L"all") page_ = Page::All;
        else if (tab == L"background") page_ = Page::Background;
    }
    if (const wchar_t* t = wcsstr(GetCommandLineW(), L"--test-watch-tab=")) watchTab_ = _wtoi(t + 17);
    if (const wchar_t* t = wcsstr(GetCommandLineW(), L"--test-capture=")) {
        const std::wstring exe = std::wstring(t + 15).substr(0, std::wstring(t + 15).find(L' '));
        testCapture_ = LowerUtf8(ToUtf8(L"\\" + exe));
    }
#endif

    ShowWindow(hwnd_, SW_SHOWNORMAL);
    SetForegroundWindow(hwnd_);
}

void Ui::Close() {
    closeRequested_ = false;
    if (!hwnd_) return;
    if (snap_ && !snap_->events.empty()) lastSeenEventId_ = snap_->events.back().id;
#ifndef NDEBUG
    // Test hook: how much rows moved (calm sorting vs. plain sorting by live values).
    if (wcsstr(GetCommandLineW(), L"--test-sortlog")) {
        wchar_t path[MAX_PATH];
        GetTempPathW(MAX_PATH, path);
        wcscat_s(path, L"minitasks-sort-test.txt");
        if (FILE* f = _wfopen(path, L"w")) {
            for (const auto& [name, st] : calm_)
                fprintf(f, "%s: sorts %llu, rows moved: calm %llu, plain %llu\n", name.c_str(), (unsigned long long)st.sorts,
                        (unsigned long long)st.movesCalm, (unsigned long long)st.movesRaw);
            fputs(testTopRows_.c_str(), f);
            fclose(f);
        }
    }
    // Test hook: summary of a capture for checks without screenshots.
    if (captureView_ && wcsstr(GetCommandLineW(), L"--test-capture=")) {
        wchar_t path[MAX_PATH];
        GetTempPathW(MAX_PATH, path);
        wcscat_s(path, L"minitasks-capture-test.txt");
        if (FILE* f = _wfopen(path, L"w")) {
            fprintf(f, "error: %s\nrunning: %d\nseen frames: %llu\nmatched: %zu\n", captureError_.c_str(), capture_ ? 1 : 0,
                    capture_ ? (unsigned long long)capture_->Seen() : 0ull, packets_.size());
            int n = 0;
            for (const CapturedPacket& p : packets_) {
                if (n++ >= 25) break;
                fprintf(f, "%s %s %s:%u -> %s:%u len %u | %s\n", p.out ? "OUT" : "IN ", ProtoName(p.proto), p.src.c_str(), p.sport,
                        p.dst.c_str(), p.dport, p.len, p.info.c_str());
            }
            for (const CapturedPacket& p : packets_)
                if (p.info.find("ClientHello") != std::string::npos) fprintf(f, "SNI: %s\n", p.info.c_str());
            fclose(f);
        }
    }
#endif
    StopCapture();
    captureView_ = false;

    ImGui_ImplDX11_Shutdown();
    ImGui_ImplWin32_Shutdown();
    ImGui::DestroyContext();
    DestroyDevice();
    DestroyWindow(hwnd_);
    hwnd_ = nullptr;
    if (iconBig_) DestroyIcon(iconBig_);
    if (iconSmall_) DestroyIcon(iconSmall_);
    iconBig_ = iconSmall_ = nullptr;
    snap_.reset();

    // Give the UI's pages back to the system right away.
    SetProcessWorkingSetSize(GetCurrentProcess(), (SIZE_T)-1, (SIZE_T)-1);
}

void Ui::OnSnapshot(std::shared_ptr<const Snapshot> s) {
    snap_ = std::move(s);
    auto push = [](std::deque<float>& d, float v) {
        d.push_back(v);
        while (d.size() > 90) d.pop_front();
    };
    double disk = 0;
    for (const auto& p : snap_->procs) disk += p.ioBps;
    push(hCpu_, snap_->cpuTotal);
    hCores_.resize(snap_->cores.size());
    for (size_t i = 0; i < snap_->cores.size(); ++i) push(hCores_[i], snap_->cores[i].load);
    for (const DiskInfo& d : snap_->disks) push(hDetail_["disk" + std::to_string(d.index)], d.active);
    for (const NetAdapterInfo& a : snap_->adapters) push(hDetail_["net:" + a.name], (float)((a.recvBps + a.sendBps) / 1048576.0));
    for (const auto& [name, v] : snap_->gpuEngines) push(hDetail_["eng:" + name], v);
#ifndef NDEBUG
    if (wcsstr(GetCommandLineW(), L"--test-cpudump")) {  // per-core samples for checks without a screen
        wchar_t path[MAX_PATH];
        GetTempPathW(MAX_PATH, path);
        if (FILE* f = _wfopen((std::wstring(path) + L"minitasks-cpudump.txt").c_str(), L"a")) {
            fprintf(f, "total %.1f kernel %.1f dpc %.1f mhz %.0f up %lld |", snap_->cpuTotal, snap_->cpuKernel, snap_->cpuDpc,
                    snap_->cpuMhz, (long long)snap_->uptime);
            for (const CpuCore& c : snap_->cores) fprintf(f, " %d/%d%s:%.0f%%@%.0f", c.core, c.thread, c.eff ? "P" : "", c.load, c.mhz);
            if (snap_->cpuInfo)
                fprintf(f, " | %s base %.0f cores %d logical %d sockets %d L1 %llu L2 %llu L3 %llu hybrid %d", snap_->cpuInfo->name.c_str(),
                        snap_->cpuInfo->baseMhz, snap_->cpuInfo->cores, snap_->cpuInfo->logical, snap_->cpuInfo->sockets,
                        (unsigned long long)snap_->cpuInfo->l1, (unsigned long long)snap_->cpuInfo->l2,
                        (unsigned long long)snap_->cpuInfo->l3, snap_->cpuInfo->hybrid);
            fprintf(f, "\n");
            fclose(f);
        }
    }
#endif
    push(hMem_, snap_->memTotal ? (float)(100.0 * snap_->memUsed / snap_->memTotal) : 0);
    push(hGpu_, snap_->gpuTotal);
    push(hVram_, snap_->gpuMemTotal ? (float)(100.0 * snap_->gpuMemUsed / snap_->gpuMemTotal) : 0);
    push(hDisk_, (float)(disk / (1024.0 * 1024.0)));
    push(hNet_, (float)((snap_->netRecvBps + snap_->netSendBps) / (1024.0 * 1024.0)));
    dirty_ = true;
}

bool Ui::WantsFrame() const {
    if (!hwnd_ || IsIconic(hwnd_)) return false;
    return dirty_ || framesPending_ > 0 || NowSeconds() - lastInput_ < kActiveAfterInputSec;
}

void Ui::Frame() {
    if (!hwnd_) return;
#ifndef NDEBUG
    static const bool keepDrawing = wcsstr(GetCommandLineW(), L"--test-sortlog") != nullptr;  // measurements run hidden
    if (keepDrawing) occluded_ = false;
#endif
    if (occluded_) {
        if (swapChain_->Present(0, DXGI_PRESENT_TEST) == DXGI_STATUS_OCCLUDED) {
            dirty_ = false;
            framesPending_ = 0;
            lastInput_ = 0;
            return;
        }
        occluded_ = false;
    }
    if (pendingDpiScale_ > 0) {
        ApplyStyle(pendingDpiScale_);
        pendingDpiScale_ = 0;
    }
    if (resizeW_ && resizeH_) {
        DestroyRenderTarget();
        swapChain_->ResizeBuffers(0, resizeW_, resizeH_, DXGI_FORMAT_UNKNOWN, 0);
        resizeW_ = resizeH_ = 0;
        CreateRenderTarget();
    }

    ImGui_ImplDX11_NewFrame();
    ImGui_ImplWin32_NewFrame();
    ImGui::NewFrame();
    Draw();
    ImGui::Render();

    const float clear[4] = {theme::kBg.x, theme::kBg.y, theme::kBg.z, 1.0f};
    context_->OMSetRenderTargets(1, &rtv_, nullptr);
    context_->ClearRenderTargetView(rtv_, clear);
    ImGui_ImplDX11_RenderDrawData(ImGui::GetDrawData());
    const HRESULT hr = swapChain_->Present(1, 0);
    occluded_ = hr == DXGI_STATUS_OCCLUDED;
    dirty_ = false;
    if (framesPending_ > 0) --framesPending_;
}

// ---------------------------------------------------------------------------
// Win32 / D3D11

LRESULT CALLBACK Ui::WndProcThunk(HWND h, UINT msg, WPARAM wp, LPARAM lp) {
    Ui* self = nullptr;
    if (msg == WM_NCCREATE) {
        self = static_cast<Ui*>(reinterpret_cast<CREATESTRUCTW*>(lp)->lpCreateParams);
        SetWindowLongPtrW(h, GWLP_USERDATA, (LONG_PTR)self);
    } else {
        self = reinterpret_cast<Ui*>(GetWindowLongPtrW(h, GWLP_USERDATA));
    }
    return self ? self->WndProc(h, msg, wp, lp) : DefWindowProcW(h, msg, wp, lp);
}

LRESULT Ui::WndProc(HWND h, UINT msg, WPARAM wp, LPARAM lp) {
    if ((msg >= WM_MOUSEFIRST && msg <= WM_MOUSELAST) || (msg >= WM_KEYFIRST && msg <= WM_KEYLAST) ||
        msg == WM_SIZE || msg == WM_ACTIVATE || msg == WM_SETFOCUS || msg == WM_KILLFOCUS ||
        msg == WM_MOUSELEAVE || msg == WM_DPICHANGED)
        lastInput_ = NowSeconds();

    if (msg == WM_APP + 10) {  // background autostart scan finished
        dirty_ = true;
        return 0;
    }
    if (ImGui::GetCurrentContext() && ImGui_ImplWin32_WndProcHandler(h, msg, wp, lp)) return 1;

    switch (msg) {
        case WM_SIZE:
            if (wp != SIZE_MINIMIZED) {
                resizeW_ = LOWORD(lp);
                resizeH_ = HIWORD(lp);
            }
            return 0;
        case WM_NCCALCSIZE:
            if (wp) {
                // Whole window is client area. When maximized, Windows places the window
                // partly off-screen by the frame size: pull the client back in.
                if (IsZoomed(h)) {
                    auto* p = reinterpret_cast<NCCALCSIZE_PARAMS*>(lp);
                    const UINT dpi = GetDpiForWindow(h);
                    const int fx = GetSystemMetricsForDpi(SM_CXFRAME, dpi) + GetSystemMetricsForDpi(SM_CXPADDEDBORDER, dpi);
                    const int fy = GetSystemMetricsForDpi(SM_CYFRAME, dpi) + GetSystemMetricsForDpi(SM_CXPADDEDBORDER, dpi);
                    p->rgrc[0].left += fx;
                    p->rgrc[0].right -= fx;
                    p->rgrc[0].top += fy;
                    p->rgrc[0].bottom -= fy;
                }
                return 0;
            }
            break;
        case WM_NCHITTEST: {
            POINT pt{GET_X_LPARAM(lp), GET_Y_LPARAM(lp)};
            ScreenToClient(h, &pt);
            RECT rc;
            GetClientRect(h, &rc);
            if (!IsZoomed(h)) {
                const int b = (int)(6 * dpiScale_);
                const bool l = pt.x < b, r = pt.x >= rc.right - b, t = pt.y < b, d = pt.y >= rc.bottom - b;
                if (t && l) return HTTOPLEFT;
                if (t && r) return HTTOPRIGHT;
                if (d && l) return HTBOTTOMLEFT;
                if (d && r) return HTBOTTOMRIGHT;
                if (l) return HTLEFT;
                if (r) return HTRIGHT;
                if (t) return HTTOP;
                if (d) return HTBOTTOM;
            }
            if (pt.y < titleBarH_ && pt.x < captionRight_) return HTCAPTION;  // drag, snap, double-click
            return HTCLIENT;
        }
        case WM_NCACTIVATE:
            return DefWindowProcW(h, msg, wp, -1);  // do not paint the old frame
        case WM_GETMINMAXINFO:
            reinterpret_cast<MINMAXINFO*>(lp)->ptMinTrackSize = {(LONG)(720 * dpiScale_), (LONG)(440 * dpiScale_)};
            return 0;
        case WM_DPICHANGED: {
            pendingDpiScale_ = HIWORD(wp) / 96.0f;
            const RECT* r = reinterpret_cast<RECT*>(lp);
            SetWindowPos(h, nullptr, r->left, r->top, r->right - r->left, r->bottom - r->top,
                         SWP_NOZORDER | SWP_NOACTIVATE);
            return 0;
        }
        case WM_PAINT:
            ValidateRect(h, nullptr);
            dirty_ = true;
            return 0;
        case WM_ERASEBKGND:
            return 1;
        case WM_CLOSE:
            closeRequested_ = true;  // the main loop destroys us outside of message dispatch
            return 0;
        case WM_SYSCOMMAND:
            if ((wp & 0xfff0) == SC_KEYMENU) return 0;
            break;
    }
    return DefWindowProcW(h, msg, wp, lp);
}

bool Ui::CreateDevice() {
    DXGI_SWAP_CHAIN_DESC sd{};
    sd.BufferCount = 2;
    sd.BufferDesc.Format = DXGI_FORMAT_R8G8B8A8_UNORM;
    sd.BufferUsage = DXGI_USAGE_RENDER_TARGET_OUTPUT;
    sd.OutputWindow = hwnd_;
    sd.SampleDesc.Count = 1;
    sd.Windowed = TRUE;
    sd.SwapEffect = DXGI_SWAP_EFFECT_DISCARD;

    const D3D_FEATURE_LEVEL levels[] = {D3D_FEATURE_LEVEL_11_0, D3D_FEATURE_LEVEL_10_0};
    D3D_FEATURE_LEVEL got;
    HRESULT hr = D3D11CreateDeviceAndSwapChain(nullptr, D3D_DRIVER_TYPE_HARDWARE, nullptr, 0, levels, 2,
                                               D3D11_SDK_VERSION, &sd, &swapChain_, &device_, &got, &context_);
    if (hr == DXGI_ERROR_UNSUPPORTED)
        hr = D3D11CreateDeviceAndSwapChain(nullptr, D3D_DRIVER_TYPE_WARP, nullptr, 0, levels, 2, D3D11_SDK_VERSION,
                                           &sd, &swapChain_, &device_, &got, &context_);
    if (FAILED(hr)) return false;
    CreateRenderTarget();
    return true;
}

// The avatar as a D3D11 texture with mipmaps (it is drawn much smaller than 256 px).
void Ui::CreateAvatarTexture() {
    std::vector<uint8_t> rgba;
    int w = 0, h = 0;
    if (!device_ || !LoadAvatarRGBA(rgba, w, h)) return;
    D3D11_TEXTURE2D_DESC td{};
    td.Width = (UINT)w;
    td.Height = (UINT)h;
    td.MipLevels = 0;  // full chain
    td.ArraySize = 1;
    td.Format = DXGI_FORMAT_R8G8B8A8_UNORM;
    td.SampleDesc.Count = 1;
    td.Usage = D3D11_USAGE_DEFAULT;
    td.BindFlags = D3D11_BIND_SHADER_RESOURCE | D3D11_BIND_RENDER_TARGET;
    td.MiscFlags = D3D11_RESOURCE_MISC_GENERATE_MIPS;
    ID3D11Texture2D* tex = nullptr;
    if (FAILED(device_->CreateTexture2D(&td, nullptr, &tex))) return;
    context_->UpdateSubresource(tex, 0, nullptr, rgba.data(), (UINT)w * 4, 0);
    D3D11_SHADER_RESOURCE_VIEW_DESC sd{};
    sd.Format = td.Format;
    sd.ViewDimension = D3D11_SRV_DIMENSION_TEXTURE2D;
    sd.Texture2D.MipLevels = (UINT)-1;
    if (SUCCEEDED(device_->CreateShaderResourceView(tex, &sd, &avatarSrv_))) context_->GenerateMips(avatarSrv_);
    tex->Release();
}

void Ui::DrawAvatar(ImDrawList* dl, const ImVec2& p, float size) const {
    if (avatarSrv_) {
        dl->AddImage(ImTextureRef((ImTextureID)(intptr_t)avatarSrv_), p, ImVec2(p.x + size, p.y + size));
    } else {  // fallback: accent circle
        dl->AddCircleFilled(ImVec2(p.x + size * 0.5f, p.y + size * 0.5f), size * 0.5f, ImGui::GetColorU32(theme::kAccent), 48);
    }
}

void Ui::DestroyDevice() {
    if (avatarSrv_) {
        avatarSrv_->Release();
        avatarSrv_ = nullptr;
    }
    DestroyRenderTarget();
    if (swapChain_) { swapChain_->Release(); swapChain_ = nullptr; }
    if (context_) { context_->Release(); context_ = nullptr; }
    if (device_) { device_->Release(); device_ = nullptr; }
}

void Ui::CreateRenderTarget() {
    ID3D11Texture2D* back = nullptr;
    swapChain_->GetBuffer(0, IID_PPV_ARGS(&back));
    if (back) {
        device_->CreateRenderTargetView(back, nullptr, &rtv_);
        back->Release();
    }
}

void Ui::DestroyRenderTarget() {
    if (rtv_) { rtv_->Release(); rtv_ = nullptr; }
}

void Ui::ApplyStyle(float scale) {
    dpiScale_ = scale;
    theme::Apply(scale);
}

void Ui::LoadFonts() {
    ImGuiIO& io = ImGui::GetIO();
    wchar_t winDir[MAX_PATH];
    GetWindowsDirectoryW(winDir, MAX_PATH);
    const std::wstring dir = std::wstring(winDir) + L"\\Fonts\\";
    auto add = [&](const wchar_t* file, bool merge) -> ImFont* {
        const std::wstring path = dir + file;
        if (GetFileAttributesW(path.c_str()) == INVALID_FILE_ATTRIBUTES) return nullptr;
        ImFontConfig cfg;
        cfg.MergeMode = merge;
        return io.Fonts->AddFontFromFileTTF(ToUtf8(path).c_str(), 0.0f, &cfg);
    };
    // Icons (Segoe Fluent Icons on Windows 11, MDL2 Assets on 10) and symbols (★ ▶ ⚠)
    // are merged into the last added font.
    auto addIcons = [&] {
        if (!add(L"SegoeIcons.ttf", true)) add(L"segmdl2.ttf", true);
        add(L"seguisym.ttf", true);
    };
    ImFont* main = nullptr;
    for (const wchar_t* f : {L"segoeui.ttf", L"arial.ttf", L"tahoma.ttf"})
        if ((main = add(f, false)) != nullptr) break;
    if (!main) {
        io.Fonts->AddFontDefault();
        theme::SetBoldFont(nullptr);
        return;
    }
    addIcons();
    ImFont* bold = add(L"seguisb.ttf", false);
    if (!bold) bold = add(L"segoeuib.ttf", false);
    if (bold) addIcons();
    theme::SetBoldFont(bold ? bold : main);
    theme::SetMonoFont(add(L"consola.ttf", false));
}

// ---------------------------------------------------------------------------
// Actions

void Ui::TogglePin(const std::string& key) {
    if (!pinned_.erase(key)) pinned_.insert(key);
    cfg_.pins.assign(pinned_.begin(), pinned_.end());
    std::sort(cfg_.pins.begin(), cfg_.pins.end());
    cfg_.Save();
}

void Ui::ToggleExpanded(const std::string& key) {
    if (!expanded_.erase(key)) expanded_.insert(key);
}

bool Ui::MatchProc(const ProcInfo& p) const {
    if (filterLower_.empty()) return true;
    if (p.nameLower.find(filterLower_) != std::string::npos) return true;
    if (std::to_string(p.pid).rfind(filterLower_, 0) == 0) return true;
    if (p.group >= 0 && snap_->groups[p.group].key.find(filterLower_) != std::string::npos) return true;
    return false;
}

bool Ui::MatchGroup(const AppGroup& g) const {
    if (filterLower_.empty()) return true;
    if (g.displayLower.find(filterLower_) != std::string::npos) return true;
    if (g.key.find(filterLower_) != std::string::npos) return true;
    for (int i : g.procs)
        if (MatchProc(snap_->procs[i])) return true;
    return false;
}

Ui::Target Ui::MakeTarget(const AppGroup& g) const {
    Target t;
    t.isGroup = true;
    t.key = g.key;
    t.name = g.displayName;
    t.path = g.path;
    t.hasWindow = g.hasWindow;
    for (int i : g.procs) {
        const ProcInfo& p = snap_->procs[i];
        t.pids.push_back({p.pid, p.createTime});
        t.critical |= IsCriticalProc(p);
    }
    FillParent(t, snap_->procs[GroupRoot(g)]);
    return t;
}

void Ui::FillParent(Target& t, const ProcInfo& p) const {
    t.parentPid = p.pid == 4 ? 0 : p.ppid;
    t.parentAlive = p.parent >= 0;
    if (t.parentAlive) {
        const ProcInfo& par = snap_->procs[p.parent];
        t.parentCreate = par.createTime;
        t.parentName = par.name;
    }
}

// Earliest process of the group whose parent is outside the group
// (for Chrome: the browser process, not one of its renderers).
int Ui::GroupRoot(const AppGroup& g) const {
    const auto& procs = snap_->procs;
    int best = -1;
    for (int i : g.procs) {
        const ProcInfo& p = procs[i];
        if (p.parent >= 0 && procs[p.parent].group == p.group) continue;
        if (best < 0 || p.createTime < procs[best].createTime) best = i;
    }
    return best >= 0 ? best : g.procs.front();
}

std::string Ui::ParentLabel(const ProcInfo& p) const {
    if (p.parent >= 0) {
        const ProcInfo& par = snap_->procs[p.parent];
        return par.name + " (" + std::to_string(par.pid) + ")";
    }
    if (p.ppid == 0 || p.pid == 4) return "—";
    return "завершён (" + std::to_string(p.ppid) + ")";
}

// "game.exe ← steam.exe ← explorer.exe ← [завершён, PID 812]"
std::string Ui::ParentChain(const ProcInfo& p) const {
    std::string s = p.name;
    const ProcInfo* cur = &p;
    for (int depth = 0; depth < 16; ++depth) {
        if (cur->parent < 0) {
            if (cur->ppid != 0 && cur->pid != 4) s += "  ←  [завершён, PID " + std::to_string(cur->ppid) + "]";
            break;
        }
        cur = &snap_->procs[cur->parent];
        s += "  ←  " + cur->name;
    }
    return s;
}

void Ui::DrawProcTooltip(const ProcInfo& p, const char* title) const {
    ImGui::BeginTooltip();
    if (title) ImGui::TextUnformatted(title);
    ImGui::TextDisabled("%s", p.path.empty() ? "путь недоступен (нужны права администратора)" : ToUtf8(p.path).c_str());
    if (p.sigState) {
        const SigInfo sig{(SigState)p.sigState, p.signer};
        if (sig.Trusted()) ImGui::TextColored(theme::kGreen, "Подпись: %s", sig.signer.c_str());
        else ImGui::TextColored(theme::kRed, "Подпись: %s", signature::StateText(sig.state));
    }
    if (int sev = 0; !SuspicionText(p.suspicion, &sev).empty() && sev >= 2)
        ImGui::TextColored(sev >= 3 ? theme::kRed : theme::kYellow, "Подозрительно: %s", SuspicionText(p.suspicion).c_str());
    if (p.gpu >= 0.1f || p.gpuMem)
        ImGui::Text("GPU %.1f%% (%s)   ·   видеопамять %s", p.gpu, p.gpuEngine.empty() ? "—" : p.gpuEngine.c_str(),
                    FormatBytes(p.gpuMem).c_str());
    ImGui::Text("PID %u   ·   запущен из:", p.pid);
    ImGui::TextColored(kColNew, "%s", ParentChain(p).c_str());
    ImGui::EndTooltip();
}

void Ui::GoToProcess(uint32_t pid, uint64_t create) {
    const auto& procs = snap_->procs;
    int idx = -1;
    for (int i = 0; i < (int)procs.size(); ++i)
        if (procs[i].pid == pid && procs[i].createTime == create) idx = i;
    if (idx < 0) {
        SetStatus("Процесс уже завершился", true);
        return;
    }
    const ProcInfo& p = procs[idx];
    if (!MatchProc(p)) {
        filter_[0] = 0;
        filterLower_.clear();
    }
    for (int i = p.parent; i >= 0; i = procs[i].parent) collapsed_.erase(TreeKey(procs[i]));
    selPid_ = p.pid;
    selKey_ = p.group >= 0 ? snap_->groups[p.group].key : p.nameLower;
    gotoPid_ = pid;
    gotoCreate_ = create;
    gotoPending_ = true;
    selectAllTab_ = true;
}

Ui::Target Ui::MakeTarget(const ProcInfo& p) const {
    Target t;
    t.key = p.group >= 0 ? snap_->groups[p.group].key : std::string();
    t.name = p.name + " (PID " + std::to_string(p.pid) + ")";
    t.path = p.path;
    t.hasWindow = p.hasWindow;
    t.pids.push_back({p.pid, p.createTime});
    t.critical = IsCriticalProc(p);
    FillParent(t, p);
    std::vector<int> sub;
    CollectSubtree(*snap_, (int)(&p - snap_->procs.data()), sub);
    for (int i : sub) {
        const ProcInfo& q = snap_->procs[i];
        t.treePids.push_back({q.pid, q.createTime});
        t.treeCritical |= IsCriticalProc(q);
    }
    return t;
}

void Ui::OpenContextMenu(Target t) {
    ctx_ = std::move(t);
    openCtx_ = true;
}

void Ui::Terminate(const Target& t) {
    int ok = 0, fail = 0;
    for (auto [pid, create] : t.pids) {
        HANDLE h = OpenProcess(PROCESS_TERMINATE | PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
        if (!h) {
            ++fail;
            continue;
        }
        FILETIME c, e, k, u;
        // Make sure the PID was not reused by another process since the snapshot.
        const bool same = GetProcessTimes(h, &c, &e, &k, &u) && FileTimeToU64(c) == create;
        if (same) {
            if (TerminateProcess(h, 1)) ++ok;
            else ++fail;
        }
        CloseHandle(h);
    }
    char buf[160];
    if (fail == 0) {
        snprintf(buf, sizeof(buf), "Завершено процессов: %d", ok);
        SetStatus(buf, false);
    } else {
        snprintf(buf, sizeof(buf), "Не удалось завершить %d из %zu (нужны права администратора?)", fail, t.pids.size());
        SetStatus(buf, true);
    }
}

void Ui::CloseWindows(const Target& t) {
    CloseCtx c;
    for (auto& p : t.pids) c.pids.push_back(p.first);
    EnumWindows(CloseWindowCb, (LPARAM)&c);
    char buf[96];
    snprintf(buf, sizeof(buf), "Запрос на закрытие отправлен (окон: %d)", c.count);
    SetStatus(buf, c.count == 0);
}

void Ui::SetStatus(std::string text, bool error) {
    status_ = std::move(text);
    statusError_ = error;
    statusUntil_ = NowSeconds() + 6.0;
}

// ---------------------------------------------------------------------------
// Drawing

void Ui::Draw() {
    const ImGuiViewport* vp = ImGui::GetMainViewport();
    const float sc = dpiScale_;
    const float gap = 18 * sc;
    ImGui::SetNextWindowPos(vp->WorkPos);
    ImGui::SetNextWindowSize(vp->WorkSize);
    ImGui::PushStyleVar(ImGuiStyleVar_WindowPadding, ImVec2(gap, gap));
    ImGui::Begin("##root", nullptr,
                 ImGuiWindowFlags_NoDecoration | ImGuiWindowFlags_NoMove | ImGuiWindowFlags_NoSavedSettings |
                     ImGuiWindowFlags_NoBringToFrontOnFocus | ImGuiWindowFlags_NoBackground);
    ImGui::PopStyleVar();
    if (selectAllTab_) {
        page_ = Page::All;
        selectAllTab_ = false;
    }
    DrawTitleBar();
    if (!testCapture_.empty() && snap_) {  // Debug test hook
        for (const AppGroup& g : snap_->groups)
            if (g.key.size() >= testCapture_.size() && g.key.compare(g.key.size() - testCapture_.size(), testCapture_.size(), testCapture_) == 0) {
                std::vector<uint32_t> pids;
                for (int i : g.procs) pids.push_back(snap_->procs[i].pid);
                StartCapture(g.key, g.displayName, pids);
                lastPage_ = Page::Network;
                break;
            }
        testCapture_.clear();
    }
    if (page_ != lastPage_) {
        if (lastPage_ == Page::Network && captureView_) {  // capture runs only while its view is open
            StopCapture();
            captureView_ = false;
        }
        lastPage_ = page_;
        settingsFresh_ = false;
    }
    if (!snap_) {
        ImGui::TextDisabled("Сбор данных…");
        ImGui::End();
        return;
    }
    const float em = ImGui::GetFontSize();

    theme::BeginCard("##side", ImVec2(15.5f * em, 0), false, theme::kPanel);
    DrawSidebar();
    theme::EndCard();
    ImGui::SameLine(0, gap);

    ImGui::BeginChild("##main", ImVec2(0, 0), ImGuiChildFlags_None,
                      ImGuiWindowFlags_NoBackground | ImGuiWindowFlags_NoScrollbar | ImGuiWindowFlags_NoScrollWithMouse);
    DrawMetrics();
    DrawHeavy();

    int apps = 0, background = 0;
    for (const auto& g : snap_->groups) (g.hasWindow ? apps : background)++;
    theme::BeginCard("##content", ImVec2(0, ImGui::GetContentRegionAvail().y - 8 * sc));
    char sub[96];
    switch (page_) {
        case Page::Apps:
            snprintf(sub, sizeof(sub), "%d программ с окнами", apps);
            DrawContentHeader("Приложения", sub);
            DrawGroupsTable(true);
            break;
        case Page::Background:
            snprintf(sub, sizeof(sub), "%d программ без окон, службы и системные", background);
            DrawContentHeader("Фоновые процессы", sub);
            DrawGroupsTable(false);
            break;
        case Page::All:
            snprintf(sub, sizeof(sub), "%zu процессов", snap_->procs.size());
            DrawContentHeader("Все процессы", sub);
            DrawProcessTable();
            break;
        case Page::Autoruns:
            DrawContentHeader("Автозагрузка", "что запускается само и откуда");
            DrawAutorunsTab();
            break;
        case Page::History:
            DrawContentHeader("История запусков", "кто что запустил с момента старта minitasks");
            DrawHistoryTab();
            break;
        case Page::Network:
            DrawContentHeader("Сеть", "трафик и соединения по процессам");
            DrawNetworkPage();
            break;
        case Page::Watch:
            DrawContentHeader("Отслеживание", "сколько тратит приложение и куда обращается");
            DrawWatchPage();
            break;
        case Page::Settings:
            DrawContentHeader("Настройки", "изменения применяются сразу");
            DrawSettingsPage();
            break;
        case Page::Security:
            DrawContentHeader("Безопасность", "майнеры, клипперы, маскировка, перехват Ctrl+C");
            DrawSecurityPage();
            break;
    }
    theme::EndCard();
    ImGui::EndChild();

    DrawPopups();
    ImGui::End();
}

// Our own title bar: name on the left (drag area), window buttons on the right.
void Ui::DrawTitleBar() {
    const ImGuiViewport* vp = ImGui::GetMainViewport();
    const float sc = dpiScale_;
    const float h = 40 * sc, bw = 46 * sc;
    const ImVec2 o = vp->Pos;
    titleBarH_ = h;
    ImDrawList* dl = ImGui::GetWindowDrawList();
    const float cy = o.y + h * 0.5f;
    static const bool elevated = IsElevated();

    const float logo = 22 * sc;
    DrawAvatar(dl, ImVec2(o.x + 14 * sc, cy - logo * 0.5f), logo);
    ImFont* bold = theme::Bold() ? theme::Bold() : ImGui::GetFont();
    const float fs = ImGui::GetFontSize();
    const ImVec2 ts = bold->CalcTextSizeA(fs, FLT_MAX, 0, "minitasks");
    dl->AddText(bold, fs, ImVec2(o.x + 40 * sc, cy - ts.y * 0.5f), ImGui::GetColorU32(theme::kText), "minitasks");
    if (elevated)
        dl->AddText(ImGui::GetFont(), fs * 0.85f, ImVec2(o.x + 40 * sc + ts.x + 10 * sc, cy - ts.y * 0.42f),
                    ImGui::GetColorU32(theme::kGreen), "администратор");

    const bool maximized = IsZoomed(hwnd_) != 0;
    const char* icons[3] = {"", maximized ? "" : "", ""};
    const char* tips[3] = {"Свернуть", maximized ? "Восстановить" : "Развернуть", "Свернуть в трей"};
    float x = o.x + vp->Size.x - bw * 3;
    captionRight_ = x - o.x;
    for (int i = 0; i < 3; ++i) {
        ImGui::SetCursorScreenPos(ImVec2(x, o.y));
        ImGui::PushID(i);
        const bool pressed = ImGui::InvisibleButton("##winbtn", ImVec2(bw, h));
        const bool hovered = ImGui::IsItemHovered(), held = ImGui::IsItemActive();
        ImGui::PopID();
        if (hovered) {
            const ImU32 bg = i == 2 ? IM_COL32(232, 17, 35, held ? 190 : 255) : ImGui::GetColorU32(theme::kHover);
            dl->AddRectFilled(ImVec2(x, o.y), ImVec2(x + bw, o.y + h), bg);
            ImGui::SetTooltip("%s", tips[i]);
        }
        const float ifs = fs * 0.72f;
        const ImVec2 is = ImGui::GetFont()->CalcTextSizeA(ifs, FLT_MAX, 0, icons[i]);
        dl->AddText(ImGui::GetFont(), ifs, ImVec2(x + (bw - is.x) * 0.5f, cy - is.y * 0.5f),
                    (hovered && i == 2) ? IM_COL32_WHITE : ImGui::GetColorU32(theme::kText), icons[i]);
        if (pressed) {
            if (i == 0) ShowWindow(hwnd_, SW_MINIMIZE);
            else if (i == 1) ShowWindow(hwnd_, maximized ? SW_RESTORE : SW_MAXIMIZE);
            else closeRequested_ = true;
        }
        x += bw;
    }
    ImGui::SetCursorScreenPos(ImVec2(o.x + 18 * sc, o.y + h));
}

void Ui::DrawSidebar() {
    const Snapshot& s = *snap_;
    const float sc = dpiScale_;
    const float em = ImGui::GetFontSize();
    static const bool elevated = IsElevated();

    // Brand: round avatar + name, like a chat header.
    {
        ImDrawList* dl = ImGui::GetWindowDrawList();
        const ImVec2 p = ImGui::GetCursorScreenPos();
        const float av = em * 3.0f;  // avatar size
        // Soft accent halo behind the avatar, then the picture.
        const ImVec2 c(p.x + av * 0.5f, p.y + av * 0.5f);
        for (int i = 1; i <= 5; ++i)
            dl->AddCircleFilled(c, av * 0.5f + i * 1.6f * sc, ImGui::GetColorU32(ImVec4(0.20f, 0.45f, 0.95f, 0.035f)), 48);
        DrawAvatar(dl, p, av);

        // Two lines (name, status) centered on the avatar's middle.
        const float fsTitle = ImGui::GetStyle().FontSizeBase * 1.15f, fsSub = ImGui::GetStyle().FontSizeBase * 0.88f;
        ImGui::PushFont(theme::Bold(), fsTitle);
        const float hTitle = ImGui::GetTextLineHeight();
        ImGui::PopFont();
        ImGui::PushFont(nullptr, fsSub);
        const float hSub = ImGui::GetTextLineHeight();
        ImGui::PopFont();
        const float gapLines = 2 * sc;
        const float x = p.x + av + 12 * sc;
        const float y0 = p.y + (av - (hTitle + gapLines + hSub)) * 0.5f;
        ImGui::SetCursorScreenPos(ImVec2(x, y0));
        theme::Title("minitasks", 1.15f);
        ImGui::SetCursorScreenPos(ImVec2(x, y0 + hTitle + gapLines));
        ImGui::PushFont(nullptr, fsSub);
        const ImVec4 stCol = elevated ? theme::kGreen : theme::kTextDim;
        const float dotR = 3.5f * sc;
        const ImVec2 dp = ImGui::GetCursorScreenPos();
        dl->AddCircleFilled(ImVec2(dp.x + dotR, dp.y + hSub * 0.5f), dotR, ImGui::GetColorU32(stCol), 16);
        ImGui::SetCursorScreenPos(ImVec2(dp.x + dotR * 2 + 6 * sc, dp.y));
        ImGui::TextColored(stCol, "%s", elevated ? "администратор" : "обычный режим");
        ImGui::PopFont();
        ImGui::SetCursorScreenPos(p);
        ImGui::Dummy(ImVec2(ImGui::GetContentRegionAvail().x, av));
    }
    ImGui::Dummy(ImVec2(0, 10 * sc));

    int apps = 0, background = 0, heavyApps = 0, heavyBg = 0;
    for (const auto& g : s.groups) {
        (g.hasWindow ? apps : background)++;
        if (g.heavy) (g.hasWindow ? heavyApps : heavyBg)++;
    }
    char b1[16], b2[16], b3[16], b4[16];
    snprintf(b1, sizeof(b1), "%d", heavyApps ? heavyApps : apps);
    snprintf(b2, sizeof(b2), "%d", heavyBg ? heavyBg : background);
    snprintf(b3, sizeof(b3), "%zu", s.procs.size());
    if (autoScan_) snprintf(b4, sizeof(b4), "%zu", autoScan_->entries.size());
    else b4[0] = 0;

    auto nav = [&](const char* icon, const char* label, const char* badge, Page page, bool alert = false) {
        if (theme::NavItem(icon, label, badge, page_ == page, alert)) page_ = page;
    };
    nav(theme::kIconApps, "Приложения", b1, Page::Apps, heavyApps > 0);
    nav(theme::kIconBackground, "Фоновые", b2, Page::Background, heavyBg > 0);
    nav(theme::kIconList, "Все процессы", b3, Page::All);
    nav(theme::kIconPower, "Автозагрузка", b4, Page::Autoruns);
    nav(theme::kIconHistory, "История запусков", "", Page::History);
    nav(theme::kIconNetwork, "Сеть", "", Page::Network);
    {
        char bw[16] = "";
        if (!cfg_.settings.watched.empty()) snprintf(bw, sizeof(bw), "%zu", cfg_.settings.watched.size());
        nav(theme::kIconWatch, "Отслеживание", bw, Page::Watch);
    }
    {
        int high = 0, warn = 0;
        for (const Finding& f : s.findings) {
            if (f.severity >= 3) ++high;
            else if (f.severity == 2) ++warn;
        }
        char b5[16] = "";
        if (high + warn) snprintf(b5, sizeof(b5), "%d", high + warn);
        nav(theme::kIconShield, "Безопасность", b5, Page::Security, high > 0);
    }

    // Bottom block.
    const float itemH = ImGui::GetFrameHeight() * 1.5f + ImGui::GetStyle().ItemSpacing.y;
    const int bottomItems = elevated ? 3 : 4;
    const float y = ImGui::GetWindowHeight() - ImGui::GetStyle().WindowPadding.y - itemH * bottomItems;
    if (y > ImGui::GetCursorPosY()) ImGui::SetCursorPosY(y);
    if (!elevated && theme::NavItem(theme::kIconAdmin, "Права администратора", "", false)) {
        std::string err;
        if (RelaunchElevated(true, err)) PostQuitMessage(0);
        else SetStatus(err, true);
    }
    if (ImGui::IsItemHovered() && !elevated)
        ImGui::SetTooltip("Перезапуск с правами администратора: полная история запусков (ETW),\nWMI-подписки, все задачи и службы");
    if (theme::NavItem(theme::kIconSettings, "Настройки", "", page_ == Page::Settings)) page_ = Page::Settings;
    if (theme::NavItem(theme::kIconMinimize, "Свернуть в трей", "", false)) closeRequested_ = true;
    if (theme::NavItem(theme::kIconClose, "Выход", "", false)) PostQuitMessage(0);
}

// Returns true when clicked (cards with a details view).
bool Ui::MetricCard(const char* id, const char* icon, const char* label, const std::string& value, const std::string& sub,
                    const std::deque<float>& hist, float maxValue, const ImVec4& color, float width, float height) {
    const float sc = dpiScale_;
    theme::BeginCard(id, ImVec2(width, height));
    ImGui::TextColored(color, "%s", icon);
    ImGui::SameLine();
    ImGui::TextDisabled("%s", label);
    ImGui::PushFont(theme::Bold(), ImGui::GetStyle().FontSizeBase * 1.85f);
    ImGui::TextUnformatted(value.c_str());
    ImGui::PopFont();
    ImGui::PushFont(nullptr, ImGui::GetStyle().FontSizeBase * 0.85f);
    ImGui::TextDisabled("%s", sub.c_str());
    if (ImGui::IsItemHovered() && !sub.empty()) ImGui::SetTooltip("%s", sub.c_str());
    ImGui::PopFont();
    theme::EndCard();
    // Chart along the bottom of the card, above its body, below its text.
    const ImVec2 a = ImGui::GetItemRectMin(), b = ImGui::GetItemRectMax();
    const float ch = ImGui::GetFontSize() * 1.7f;
    theme::Sparkline(ImGui::GetBackgroundDrawList(), ImVec2(a.x + 14 * sc, b.y - ch - 10 * sc), ImVec2(b.x - 14 * sc, b.y - 10 * sc),
                     hist, 90, maxValue, color);
    cardHovered_ = ImGui::IsMouseHoveringRect(a, b) && ImGui::IsWindowHovered(ImGuiHoveredFlags_ChildWindows);
    if (cardHovered_) {
        ImGui::SetMouseCursor(ImGuiMouseCursor_Hand);
        ImGui::GetForegroundDrawList()->AddRect(a, b, ImGui::GetColorU32(ImVec4(color.x, color.y, color.z, 0.45f)),
                                                ImGui::GetStyle().ChildRounding, 0, 1.5f * sc);
        ImGui::SetTooltip("Щелчок — подробности");
    }
    return cardHovered_ && ImGui::IsMouseClicked(ImGuiMouseButton_Left);
}

void Ui::DrawMetrics() {
    const Snapshot& s = *snap_;
    const float sc = dpiScale_;
    const float em = ImGui::GetFontSize();
    const float gap = 18 * sc;
    const int n = 6;
    const float w = (ImGui::GetContentRegionAvail().x - gap * (n - 1)) / n;
    const float h = 8.0f * em;
    char v[64], sub[160];

    snprintf(v, sizeof(v), "%.0f%%", s.cpuTotal);
    snprintf(sub, sizeof(sub), "%u логических ядер", s.cpuCount);
    if (s.cpuMhz > 0) snprintf(sub, sizeof(sub), "%u потоков · %.2f ГГц", s.cpuCount, s.cpuMhz / 1000);
    if (MetricCard("##m_cpu", theme::kIconCpu, "Процессор", v, sub, hCpu_, 100, theme::kAccent, w, h)) openDetails_ = DetCpu;
    ImGui::SameLine(0, gap);

    const double memFrac = s.memTotal ? (double)s.memUsed / s.memTotal : 0;
    snprintf(v, sizeof(v), "%.0f%%", memFrac * 100);
    snprintf(sub, sizeof(sub), "%s из %s", FormatBytes(s.memUsed).c_str(), FormatBytes(s.memTotal).c_str());
    if (MetricCard("##m_ram", theme::kIconMemory, "Память", v, sub, hMem_, 100, theme::kPurple, w, h)) openDetails_ = DetMem;
    ImGui::SameLine(0, gap);

    if (s.gpuAvailable) snprintf(v, sizeof(v), "%.0f%%", s.gpuTotal);
    else snprintf(v, sizeof(v), "—");
    if (MetricCard("##m_gpu", theme::kIconGpu, "Видеокарта", v,
               s.gpuAvailable ? (s.gpuName.empty() ? std::string("GPU") : s.gpuName) : "счётчики GPU недоступны", hGpu_, 100,
               theme::kGreen, w, h))
        openDetails_ = DetGpu;
    ImGui::SameLine(0, gap);

    snprintf(v, sizeof(v), "%s", s.gpuAvailable ? FormatBytes(s.gpuMemUsed).c_str() : "—");
    snprintf(sub, sizeof(sub), "%s", s.gpuMemTotal ? ("из " + FormatBytes(s.gpuMemTotal)).c_str() : "выделенная");
    if (MetricCard("##m_vram", theme::kIconGpu, "Видеопамять", v, sub, hVram_, 100, theme::kTeal, w, h)) openDetails_ = DetGpu;
    ImGui::SameLine(0, gap);

    double disk = 0;
    for (const auto& p : s.procs) disk += p.ioBps;
    float diskMax = 1;
    for (float x : hDisk_) diskMax = std::max(diskMax, x);
    if (MetricCard("##m_disk", theme::kIconDisk, "Диск", FormatRate(disk), "чтение + запись", hDisk_, diskMax * 1.15f, theme::kYellow,
                   w, h))
        openDetails_ = DetDisk;
    ImGui::SameLine(0, gap);

    float netMax = 0.1f;
    for (float x : hNet_) netMax = std::max(netMax, x);
    snprintf(sub, sizeof(sub), "Σ %s  (↓ %s  ↑ %s)", FormatBytes(s.netRecvTotal + s.netSendTotal).c_str(),
             FormatBytes(s.netRecvTotal).c_str(), FormatBytes(s.netSendTotal).c_str());
    if (MetricCard("##m_net", theme::kIconNetwork, "Сеть", FormatRate(s.netRecvBps + s.netSendBps), sub, hNet_, netMax * 1.15f,
               theme::kPink, w, h))
        openDetails_ = DetNet;
    ImGui::Dummy(ImVec2(0, gap * 0.4f));
}

void Ui::DrawContentHeader(const char* title, const std::string& subtitle) {
    const float sc = dpiScale_;
    const float em = ImGui::GetFontSize();
    ImGui::BeginGroup();
    theme::Title(title, 1.3f);
    ImGui::PushFont(nullptr, ImGui::GetStyle().FontSizeBase * 0.9f);
    ImGui::TextDisabled("%s", subtitle.c_str());
    ImGui::PopFont();
    ImGui::EndGroup();
    const float headTop = ImGui::GetItemRectMin().y, headMid = (ImGui::GetItemRectMin().y + ImGui::GetItemRectMax().y) * 0.5f;
    (void)headTop;

    // Search pill on the right, status message to its left.
    const float searchW = 21 * em;
    ImGui::SameLine();
    const float x0 = ImGui::GetCursorPosX();
    const float avail = ImGui::GetContentRegionAvail().x;
    if (!status_.empty() && NowSeconds() < statusUntil_) {
        const float tw = ImGui::CalcTextSize(status_.c_str()).x;
        ImGui::SetCursorPosX(std::max(x0, x0 + avail - searchW - tw - 16 * sc));
        ImGui::SetCursorScreenPos(ImVec2(ImGui::GetCursorScreenPos().x, headMid - ImGui::GetTextLineHeight() * 0.5f));
        ImGui::TextColored(statusError_ ? kColErr : kColOk, "%s", status_.c_str());
        ImGui::SameLine();
    }
    ImGui::SetCursorPosX(std::max(ImGui::GetCursorPosX(), x0 + avail - searchW));
    const float boxH = ImGui::GetFontSize() + 14 * sc;
    ImGui::SetCursorScreenPos(ImVec2(ImGui::GetCursorScreenPos().x, std::floor(headMid - boxH * 0.5f)));
    if (theme::SearchBox("##filter", filter_, sizeof(filter_), searchW, "Поиск: имя, путь, PID", "Ctrl+F",
                         ImGui::IsKeyChordPressed(ImGuiMod_Ctrl | ImGuiKey_F))) {
        std::string f = filter_;
        f.erase(0, f.find_first_not_of(' '));
        f.erase(f.find_last_not_of(' ') + 1);
        filterLower_ = LowerUtf8(f);
    }
    ImGui::Dummy(ImVec2(0, 4 * sc));
}

void Ui::DrawHeavy() {
    const Snapshot& s = *snap_;
    const Settings& st = cfg_.settings;
    const float sc = dpiScale_;
    const float em = ImGui::GetFontSize();

    std::vector<int> heavy;
    for (int i = 0; i < (int)s.groups.size(); ++i)
        if (s.groups[i].heavy) heavy.push_back(i);
    std::sort(heavy.begin(), heavy.end(), [&](int a, int b) {
        const AppGroup &ga = s.groups[a], &gb = s.groups[b];
        if (ga.cpuAvg + ga.gpuAvg != gb.cpuAvg + gb.gpuAvg) return ga.cpuAvg + ga.gpuAvg > gb.cpuAvg + gb.gpuAvg;
        return ga.mem > gb.mem;
    });
    int fresh = 0;
    for (const auto& e : s.events)
        if (e.id > openSeenEventId_) ++fresh;
    if (!journalInit_) {
        journalOpen_ = fresh > 0;
        journalInit_ = true;
    }
    if (heavy.empty() && s.events.empty()) return;

    theme::BeginCard("##heavy", ImVec2(0, 0), true);
    ImGui::TextColored(heavy.empty() ? theme::kGreen : theme::kYellow, "%s", theme::kIconWarning);
    ImGui::SameLine();
    theme::Title(heavy.empty() ? "Сейчас всё спокойно" : "Ресурсоёмкие приложения", 1.05f);
    const float titleMid = (ImGui::GetItemRectMin().y + ImGui::GetItemRectMax().y) * 0.5f;
    ImGui::SameLine(0, 10 * sc);
    char line[200];
    if (heavy.empty())
        snprintf(line, sizeof(line), "пороги: ЦП ≥ %.0f%%, GPU ≥ %.0f%% дольше %d с, память ≥ %s", st.cpuThreshold,
                 st.gpuThreshold, st.cpuSustainSec, FormatBytes((uint64_t)st.ramThresholdMb << 20).c_str());
    else
        snprintf(line, sizeof(line), "%zu", heavy.size());
    if (heavy.empty()) {
        ImGui::SetCursorScreenPos(ImVec2(ImGui::GetCursorScreenPos().x, titleMid - ImGui::GetTextLineHeight() * 0.5f));
        ImGui::TextDisabled("%s", line);
    } else {
        // Count in a small pill centred on the title.
        const float fs = ImGui::GetFontSize() * 0.85f;
        const ImVec2 ts = ImGui::GetFont()->CalcTextSizeA(fs, FLT_MAX, 0, line);
        const float bh = ts.y + 4 * sc, bw = std::max(ts.x + 12 * sc, bh);
        const ImVec2 b1(ImGui::GetCursorScreenPos().x, titleMid - bh * 0.5f);
        ImDrawList* dl = ImGui::GetWindowDrawList();
        dl->AddRectFilled(b1, ImVec2(b1.x + bw, b1.y + bh), ImGui::GetColorU32(ImVec4(theme::kYellow.x, theme::kYellow.y, theme::kYellow.z, 0.18f)), bh * 0.5f);
        dl->AddText(ImGui::GetFont(), fs, ImVec2(b1.x + (bw - ts.x) * 0.5f, b1.y + 2 * sc), ImGui::GetColorU32(theme::kYellow), line);
        ImGui::Dummy(ImVec2(bw, 1));
    }
    if (!s.events.empty()) {
        char jl[64];
        if (fresh) snprintf(jl, sizeof(jl), "Журнал · новых: %d", fresh);
        else snprintf(jl, sizeof(jl), "Журнал (%zu)", s.events.size());
        ImGui::SameLine();
        const float bw = ImGui::CalcTextSize(jl).x + 28 * sc;
        ImGui::SetCursorPosX(std::max(ImGui::GetCursorPosX(), ImGui::GetWindowContentRegionMax().x - bw));
        ImGui::SetCursorScreenPos(ImVec2(ImGui::GetCursorScreenPos().x, titleMid - ImGui::GetFrameHeight() * 0.5f));
        if (theme::PillButton(jl, fresh > 0)) journalOpen_ = !journalOpen_;
    }

    if (!heavy.empty()) {
        // Up to five rows fit as is; more scroll inside a fixed height.
        const bool scroll = heavy.size() > 5;
        const float rowH = ImGui::GetTextLineHeight() + ImGui::GetStyle().CellPadding.y * 2;
        const float h = scroll ? rowH * 6.2f : 0.0f;
        const ImGuiTableFlags flags =
            ImGuiTableFlags_RowBg | ImGuiTableFlags_SizingFixedFit | (scroll ? ImGuiTableFlags_ScrollY : ImGuiTableFlags_None);
        if (ImGui::BeginTable("heavy_tbl", 7, flags, ImVec2(0, h))) {
            if (scroll) ImGui::TableSetupScrollFreeze(0, 1);
            ImGui::TableSetupColumn("Приложение", ImGuiTableColumnFlags_WidthStretch);
            ImGui::TableSetupColumn("Причина", ImGuiTableColumnFlags_WidthFixed, 11 * em);
            ImGui::TableSetupColumn("ЦП (сред.)", ImGuiTableColumnFlags_WidthFixed, 6 * em);
            ImGui::TableSetupColumn("GPU (сред.)", ImGuiTableColumnFlags_WidthFixed, 6 * em);
            ImGui::TableSetupColumn("Память", ImGuiTableColumnFlags_WidthFixed, 6 * em);
            ImGui::TableSetupColumn("Рост памяти", ImGuiTableColumnFlags_WidthFixed, 7 * em);
            ImGui::TableSetupColumn("Длится", ImGuiTableColumnFlags_WidthFixed, 6 * em);
            theme::HeadersRow();
            for (int gi : heavy) {
                const AppGroup& g = s.groups[gi];
                ImGui::TableNextRow();
                ImGui::TableSetColumnIndex(0);
                ImGui::PushID(g.key.c_str());
                char name[300];
                snprintf(name, sizeof(name), "%s%s", IsPinned(g.key) ? "★ " : "", g.displayName.c_str());
                if (ImGui::Selectable(name, selKey_ == g.key && selPid_ == 0, ImGuiSelectableFlags_SpanAllColumns)) {
                    selKey_ = g.key;
                    selPid_ = 0;
                }
                if (ImGui::IsItemHovered() && ImGui::IsMouseReleased(ImGuiMouseButton_Right)) OpenContextMenu(MakeTarget(g));
                if (ImGui::IsItemHovered()) DrawProcTooltip(s.procs[GroupRoot(g)], g.displayName.c_str());
                ImGui::TableSetColumnIndex(1);
                ImGui::TextColored(theme::kYellow, "%s", ReasonText(g.heavy).c_str());
                ImGui::TableSetColumnIndex(2);
                TextRightF("%.1f%%", g.cpuAvg);
                ImGui::TableSetColumnIndex(3);
                if (s.gpuAvailable) TextRightF("%.1f%%", g.gpuAvg);
                else TextRight("—");
                ImGui::TableSetColumnIndex(4);
                TextRight(FormatBytes(g.mem).c_str());
                ImGui::TableSetColumnIndex(5);
                if (g.memGrowthMb >= 1) TextRightF("+%.0f МБ", g.memGrowthMb);
                else TextRight("—");
                ImGui::TableSetColumnIndex(6);
                TextRight(g.heavySince ? FormatDuration(s.time - g.heavySince).c_str() : "—");
                ImGui::PopID();
            }
            ImGui::EndTable();
        }
    }

    if (journalOpen_ && !s.events.empty()) {
        const float lineH = ImGui::GetTextLineHeightWithSpacing();
        const float h = lineH * std::min<size_t>(s.events.size(), 5) + 8 * sc;
        ImGui::Dummy(ImVec2(0, 2 * sc));
        ImGui::PushStyleColor(ImGuiCol_ChildBg, ImVec4(0, 0, 0, 0.12f));
        ImGui::PushStyleVar(ImGuiStyleVar_WindowPadding, ImVec2(4 * sc, 4 * sc));
        ImGui::PushStyleVar(ImGuiStyleVar_ChildRounding, 10 * sc);
        if (ImGui::BeginChild("journal", ImVec2(0, h), ImGuiChildFlags_AlwaysUseWindowPadding)) {
            for (auto it = s.events.rbegin(); it != s.events.rend(); ++it) {
                const bool isNew = it->id > openSeenEventId_;
                ImGui::TextDisabled("  %s", FormatClock(it->time).c_str());
                ImGui::SameLine();
                if (isNew) ImGui::TextColored(theme::kAccent, "%s", it->name.c_str());
                else ImGui::TextUnformatted(it->name.c_str());
                ImGui::SameLine();
                ImGui::TextDisabled("— %s", it->detail.c_str());
            }
        }
        ImGui::EndChild();
        ImGui::PopStyleVar(2);
        ImGui::PopStyleColor();
    }
    theme::EndCard();
    ImGui::Dummy(ImVec2(0, 18 * sc * 0.4f));
}

void Ui::DrawGroupsTable(bool apps) {
    const Snapshot& s = *snap_;
    const float em = ImGui::GetFontSize();
    std::vector<int> rows;
    for (int i = 0; i < (int)s.groups.size(); ++i)
        if (s.groups[i].hasWindow == apps && MatchGroup(s.groups[i])) rows.push_back(i);

    const ImGuiTableFlags flags = ImGuiTableFlags_Resizable | ImGuiTableFlags_Reorderable | ImGuiTableFlags_Hideable |
                                  ImGuiTableFlags_Sortable | ImGuiTableFlags_SortMulti | ImGuiTableFlags_RowBg |
                                  ImGuiTableFlags_BordersInnerV | ImGuiTableFlags_ScrollY | ImGuiTableFlags_SizingFixedFit;
    if (!ImGui::BeginTable(apps ? "apps_tbl" : "bg_tbl", 11, flags)) return;
    const ImGuiTableColumnFlags num = ImGuiTableColumnFlags_WidthFixed | ImGuiTableColumnFlags_PreferSortDescending;
    ImGui::TableSetupScrollFreeze(0, 1);
    ImGui::TableSetupColumn("Закреплено", ImGuiTableColumnFlags_WidthFixed | ImGuiTableColumnFlags_NoSort |
                                              ImGuiTableColumnFlags_NoResize | ImGuiTableColumnFlags_NoHide |
                                              ImGuiTableColumnFlags_NoReorder | ImGuiTableColumnFlags_NoHeaderLabel,
                            1.3f * em, ColPin);
    ImGui::TableSetupColumn("Имя", ImGuiTableColumnFlags_WidthStretch | ImGuiTableColumnFlags_NoHide, 0, ColName);
    ImGui::TableSetupColumn("Процессы", num, 5.0f * em, ColCount);
    ImGui::TableSetupColumn("ЦП", num | ImGuiTableColumnFlags_DefaultSort, 4.5f * em, ColCpu);
    ImGui::TableSetupColumn("Память", num, 6.0f * em, ColMem);
    ImGui::TableSetupColumn("GPU", num, 4.5f * em, ColGpu);
    ImGui::TableSetupColumn("Видеопамять", num, 6.5f * em, ColGpuMem);
    ImGui::TableSetupColumn("Диск", num, 5.5f * em, ColDisk);
    ImGui::TableSetupColumn("Сеть", num, 5.5f * em, ColNet);
    ImGui::TableSetupColumn("Потоки", num | ImGuiTableColumnFlags_DefaultHide, 4.5f * em, ColThreads);
    ImGui::TableSetupColumn("Дескрипторы", num | ImGuiTableColumnFlags_DefaultHide, 6.5f * em, ColHandles);
    theme::HeadersRow();

    ImGuiTableSortSpecs* specs = ImGui::TableGetSortSpecs();
    CalmSortState& calm = calm_[apps ? "apps" : "background"];
    CalmSortRows(calm, rows, s.groups, specs, GroupSortKey, GroupSortValue, CompareGroups,
                 [&](const AppGroup& g) { return IsPinned(g.key); });
    for (int gi : rows) {
        const AppGroup& g = s.groups[gi];
        DrawGroupRow(g);
        if (g.procs.size() > 1 && expanded_.count(g.key)) {
            std::vector<int> kids(g.procs);
            CalmSortRows(calm, kids, s.procs, specs, ProcSortKey, ProcSortValue, CompareProcs, [](const ProcInfo&) { return false; });
            for (int pi : kids) DrawProcRow(s.procs[pi], RowKind::GroupChild);
        }
    }
    CalmSortEndRows(calm);
#ifndef NDEBUG
    if (!apps && wcsstr(GetCommandLineW(), L"--test-sortlog")) {  // top 3 rows once per second
        static double last = 0;
        if (ImGui::GetTime() - last >= 1.0) {
            last = ImGui::GetTime();
            char line[256];
            int n = snprintf(line, sizeof(line), "t=%4.0f:", ImGui::GetTime());
            for (size_t i = 0; i < rows.size() && i < 3; ++i)
                n += snprintf(line + n, sizeof(line) - n, "  %s %.1f%%", s.groups[rows[i]].displayName.c_str(), s.groups[rows[i]].cpu);
            testTopRows_ += std::string(line) + "\n";
        }
    }
#endif
    if (rows.empty()) {
        ImGui::TableNextRow();
        ImGui::TableSetColumnIndex(1);
        ImGui::TextDisabled(filterLower_.empty() ? "Пусто" : "Ничего не найдено");
    }
    ImGui::EndTable();
}

void Ui::DrawProcessTable() {
    const Snapshot& s = *snap_;
    const float em = ImGui::GetFontSize();
    const auto cmp = ProcComparer(s);
    const auto pinFn = [&](const ProcInfo& p) { return p.group >= 0 && IsPinned(s.groups[p.group].key); };

    // View switch.
    ImGui::AlignTextToFramePadding();
    ImGui::TextDisabled("Вид:");
    ImGui::SameLine();
    if (theme::Radio("Список", !cfg_.treeView)) { cfg_.treeView = false; cfg_.Save(); }
    ImGui::SameLine();
    if (theme::Radio("Дерево", cfg_.treeView)) { cfg_.treeView = true; cfg_.Save(); }
    if (cfg_.treeView) {
        ImGui::SameLine();
        if (ImGui::SmallButton("Развернуть всё")) collapsed_.clear();
        ImGui::SameLine();
        if (ImGui::SmallButton("Свернуть всё"))
            for (const auto& p : s.procs)
                if (!p.children.empty()) collapsed_.insert(TreeKey(p));
    }

    const ImGuiTableFlags flags = ImGuiTableFlags_Resizable | ImGuiTableFlags_Reorderable | ImGuiTableFlags_Hideable |
                                  ImGuiTableFlags_Sortable | ImGuiTableFlags_SortMulti | ImGuiTableFlags_RowBg |
                                  ImGuiTableFlags_BordersInnerV | ImGuiTableFlags_ScrollY | ImGuiTableFlags_ScrollX |
                                  ImGuiTableFlags_SizingFixedFit;
    // Different IDs so list and tree keep their own column layout and sorting.
    // Wider than the window: scroll sideways (name stays put) instead of crushing the last columns.
    const float innerW = std::max(ImGui::GetContentRegionAvail().x, (cfg_.treeView ? 102.0f : 96.0f) * ImGui::GetFontSize());
    if (!ImGui::BeginTable(cfg_.treeView ? "tree_tbl" : "all_tbl", 14, flags, ImVec2(0, 0), innerW)) return;
    const ImGuiTableColumnFlags num = ImGuiTableColumnFlags_WidthFixed | ImGuiTableColumnFlags_PreferSortDescending;
    ImGui::TableSetupScrollFreeze(2, 1);
    ImGui::TableSetupColumn("Закреплено", ImGuiTableColumnFlags_WidthFixed | ImGuiTableColumnFlags_NoSort |
                                              ImGuiTableColumnFlags_NoResize | ImGuiTableColumnFlags_NoHide |
                                              ImGuiTableColumnFlags_NoReorder | ImGuiTableColumnFlags_NoHeaderLabel,
                            1.3f * em, ColPin);
    ImGui::TableSetupColumn("Имя", ImGuiTableColumnFlags_WidthFixed | ImGuiTableColumnFlags_NoHide,
                            (cfg_.treeView ? 20.0f : 14.0f) * em, ColName);
    ImGui::TableSetupColumn("PID", ImGuiTableColumnFlags_WidthFixed, 4.5f * em, ColCount);
    ImGui::TableSetupColumn("ЦП", num | ImGuiTableColumnFlags_DefaultSort, 4.5f * em, ColCpu);
    ImGui::TableSetupColumn("Память", num, 6.0f * em, ColMem);
    ImGui::TableSetupColumn("GPU", num, 4.5f * em, ColGpu);
    ImGui::TableSetupColumn("Видеопамять", num, 6.5f * em, ColGpuMem);
    ImGui::TableSetupColumn("Диск", num, 5.5f * em, ColDisk);
    ImGui::TableSetupColumn("Сеть", num, 5.5f * em, ColNet);
    ImGui::TableSetupColumn("Потоки", num | ImGuiTableColumnFlags_DefaultHide, 4.5f * em, ColThreads);
    ImGui::TableSetupColumn("Дескрипторы", num | ImGuiTableColumnFlags_DefaultHide, 6.5f * em, ColHandles);
    ImGui::TableSetupColumn("Родитель", ImGuiTableColumnFlags_WidthFixed, 12.0f * em, ColParent);
    ImGui::TableSetupColumn("Путь", ImGuiTableColumnFlags_WidthStretch, 0, ColPath);
    ImGui::TableSetupColumn("Подпись", ImGuiTableColumnFlags_WidthFixed, 11.0f * em, ColSigner);
    theme::HeadersRow();
    ImGuiTableSortSpecs* specs = ImGui::TableGetSortSpecs();
    CalmSortState& calm = calm_[cfg_.treeView ? "tree" : "all"];

    struct Row {
        int idx;
        int depth;
        bool hasKids;
        bool open;
    };
    std::vector<Row> rows;
    rows.reserve(s.procs.size());

    if (!cfg_.treeView) {
        std::vector<int> idx;
        for (int i = 0; i < (int)s.procs.size(); ++i)
            if (MatchProc(s.procs[i])) idx.push_back(i);
        CalmSortRows(calm, idx, s.procs, specs, ProcSortKey, ProcSortValue, cmp, pinFn);
        for (int i : idx) rows.push_back({i, 0, false, false});
    } else {
        // With a filter, keep a node if it or any descendant matches, and show it expanded.
        const bool filtering = !filterLower_.empty();
        std::vector<char> visible(s.procs.size(), 1);
        if (filtering) {
            auto calc = [&](auto& self, int i) -> bool {
                bool v = MatchProc(s.procs[i]);
                for (int c : s.procs[i].children) v = self(self, c) || v;
                visible[i] = v;
                return v;
            };
            for (int i = 0; i < (int)s.procs.size(); ++i)
                if (s.procs[i].parent < 0) calc(calc, i);
        }
        auto emit = [&](auto& self, std::vector<int> sibs, int depth) -> void {
            CalmSortRows(calm, sibs, s.procs, specs, ProcSortKey, ProcSortValue, cmp, pinFn);
            for (int i : sibs) {
                if (!visible[i]) continue;
                const ProcInfo& p = s.procs[i];
                bool kids = false;
                for (int c : p.children) kids |= visible[c] != 0;
                const bool open = kids && (filtering || !collapsed_.count(TreeKey(p)));
                rows.push_back({i, depth, kids, open});
                if (open) self(self, p.children, depth + 1);
            }
        };
        std::vector<int> roots;
        for (int i = 0; i < (int)s.procs.size(); ++i)
            if (s.procs[i].parent < 0) roots.push_back(i);
        emit(emit, roots, 0);
    }

    ImGuiListClipper clipper;
    clipper.Begin((int)rows.size());
    if (gotoPending_) {
        int target = -1;
        for (int r = 0; r < (int)rows.size(); ++r) {
            const ProcInfo& p = s.procs[rows[r].idx];
            if (p.pid == gotoPid_ && p.createTime == gotoCreate_) target = r;
        }
        if (target >= 0) clipper.IncludeItemByIndex(target);
        else gotoPending_ = false;
    }
    while (clipper.Step())
        for (int r = clipper.DisplayStart; r < clipper.DisplayEnd; ++r)
            DrawProcRow(s.procs[rows[r].idx], cfg_.treeView ? RowKind::Tree : RowKind::Flat, rows[r].depth,
                        rows[r].hasKids, rows[r].open);
    if (rows.empty()) {
        ImGui::TableNextRow();
        ImGui::TableSetColumnIndex(ColName);
        ImGui::TextDisabled("Ничего не найдено");
    }
    CalmSortEndRows(calm);
    ImGui::EndTable();
}

void Ui::DrawGroupRow(const AppGroup& g) {
    const Snapshot& s = *snap_;
    const float arrowW = ImGui::CalcTextSize("▶").x;
    ImGui::TableNextRow();
    ImGui::PushID(g.key.c_str());

    // Column 0: full-row selectable (selection + context menu) with the pin star on top.
    ImGui::TableSetColumnIndex(ColPin);
    const bool pinned = IsPinned(g.key);
    const ImVec2 cell = ImGui::GetCursorScreenPos();
    if (ImGui::Selectable("##row", selKey_ == g.key && selPid_ == 0,
                          ImGuiSelectableFlags_SpanAllColumns | ImGuiSelectableFlags_AllowOverlap |
                              ImGuiSelectableFlags_AllowDoubleClick)) {
        selKey_ = g.key;
        selPid_ = 0;
        if (ImGui::IsMouseDoubleClicked(ImGuiMouseButton_Left) && g.procs.size() > 1) ToggleExpanded(g.key);
    }
    if (ImGui::IsItemHovered() && ImGui::IsMouseReleased(ImGuiMouseButton_Right)) {
        selKey_ = g.key;
        selPid_ = 0;
        OpenContextMenu(MakeTarget(g));
    }
    ImGui::SetCursorScreenPos(cell);
    ImGui::TextColored(pinned ? kColPin : ImGui::GetStyleColorVec4(ImGuiCol_TextDisabled), pinned ? "★" : "☆");
    if (ItemClickedRaw()) TogglePin(g.key);
    if (ItemHoveredRaw()) ImGui::SetTooltip(pinned ? "Открепить" : "Закрепить сверху");

    // Column 1: expand arrow + name (+ warning sign).
    ImGui::TableSetColumnIndex(ColName);
    const float x0 = ImGui::GetCursorPosX();
    if (g.procs.size() > 1) {
        ImGui::TextDisabled(expanded_.count(g.key) ? "▼" : "▶");
        if (ItemClickedRaw()) ToggleExpanded(g.key);
        ImGui::SameLine();
    }
    ImGui::SetCursorPosX(x0 + arrowW + ImGui::GetStyle().ItemSpacing.x);
    ImGui::TextUnformatted(g.displayName.c_str());
    if (ItemHoveredRaw()) DrawProcTooltip(s.procs[GroupRoot(g)], g.displayName.c_str());
    {
        uint32_t bits = 0;
        for (int i : g.procs) bits |= s.procs[i].suspicion;
        SuspicionBadge(bits);
    }
    if (g.ignored) {
        ImGui::SameLine();
        ImGui::TextDisabled("%s", g.game ? "" : "");  // gamepad / mute
        if (ItemHoveredRaw())
            ImGui::SetTooltip(g.game ? "Игра: предупреждения о нагрузке отключены\n(проверки на майнеры и маскировку работают)"
                                     : "Предупреждения о нагрузке отключены вами\n(проверки на майнеры и маскировку работают)");
    }
    if (g.heavy) {
        ImGui::SameLine();
        ImGui::TextColored(kColWarn, "⚠");
        if (ItemHoveredRaw()) ImGui::SetTooltip("Ресурсоёмкое: %s", ReasonText(g.heavy).c_str());
    }

    ImGui::TableSetColumnIndex(ColCount);
    TextRightF("%.0f", (double)g.procs.size());
    ImGui::TableSetColumnIndex(ColCpu);
    HeatBg(g.cpu / 50.0);
    TextRightF("%.1f%%", g.cpu);
    ImGui::TableSetColumnIndex(ColMem);
    HeatBg(s.memTotal ? (double)g.mem / (s.memTotal * 0.15) : 0);
    TextRight(FormatBytes(g.mem).c_str());
    ImGui::TableSetColumnIndex(ColGpu);
    HeatBg(g.gpu / 50.0);
    if (s.gpuAvailable) TextRightF("%.1f%%", g.gpu);
    else TextRight("—");
    ImGui::TableSetColumnIndex(ColGpuMem);
    TextRight(g.gpuMem ? FormatBytes(g.gpuMem).c_str() : "—");
    ImGui::TableSetColumnIndex(ColDisk);
    HeatBg(g.ioBps / (50.0 * 1024 * 1024));
    TextRight(FormatRate(g.ioBps).c_str());
    ImGui::TableSetColumnIndex(ColNet);
    NetCell(g.netRecvBps, g.netSendBps, g.netRecvTotal, g.netSendTotal, s.netPerProcess);
    ImGui::TableSetColumnIndex(ColThreads);
    TextRightF("%.0f", (double)g.threads);
    ImGui::TableSetColumnIndex(ColHandles);
    TextRightF("%.0f", (double)g.handles);
    ImGui::PopID();
}

void Ui::DrawProcRow(const ProcInfo& p, RowKind kind, int depth, bool hasKids, bool open) {
    const Snapshot& s = *snap_;
    const std::string& groupKey = p.group >= 0 ? s.groups[p.group].key : p.nameLower;
    const float arrowW = ImGui::CalcTextSize("▶").x;
    const float spacing = ImGui::GetStyle().ItemSpacing.x;
    ImGui::TableNextRow();
    ImGui::PushID((int)p.pid);

    ImGui::TableSetColumnIndex(ColPin);
    const ImVec2 cell = ImGui::GetCursorScreenPos();
    const bool selected = selPid_ == p.pid && selKey_ == groupKey;
    if (ImGui::Selectable("##row", selected,
                          ImGuiSelectableFlags_SpanAllColumns | ImGuiSelectableFlags_AllowOverlap |
                              ImGuiSelectableFlags_AllowDoubleClick)) {
        selKey_ = groupKey;
        selPid_ = p.pid;
        if (kind == RowKind::Tree && hasKids && ImGui::IsMouseDoubleClicked(ImGuiMouseButton_Left)) {
            if (!collapsed_.erase(TreeKey(p))) collapsed_.insert(TreeKey(p));
        }
    }
    if (ImGui::IsItemHovered() && ImGui::IsMouseReleased(ImGuiMouseButton_Right)) {
        selKey_ = groupKey;
        selPid_ = p.pid;
        OpenContextMenu(MakeTarget(p));
    }
    if (gotoPending_ && p.pid == gotoPid_ && p.createTime == gotoCreate_) {
        ImGui::SetScrollHereY(0.5f);
        gotoPending_ = false;
    }
    if (kind != RowKind::GroupChild) {
        const bool pinned = IsPinned(groupKey);
        ImGui::SetCursorScreenPos(cell);
        ImGui::TextColored(pinned ? kColPin : ImGui::GetStyleColorVec4(ImGuiCol_TextDisabled), pinned ? "★" : "☆");
        if (ItemClickedRaw()) TogglePin(groupKey);
        if (ItemHoveredRaw()) ImGui::SetTooltip(pinned ? "Открепить (закрепляется вся программа)" : "Закрепить сверху");
    }

    ImGui::TableSetColumnIndex(ColName);
    if (kind == RowKind::GroupChild) {
        ImGui::SetCursorPosX(ImGui::GetCursorPosX() + arrowW + spacing + ImGui::GetFontSize());
        ImGui::TextDisabled("%s", p.name.c_str());
    } else if (kind == RowKind::Tree) {
        const float x0 = ImGui::GetCursorPosX() + depth * ImGui::GetFontSize() * 1.1f;
        ImGui::SetCursorPosX(x0);
        if (hasKids) {
            ImGui::TextDisabled(open ? "▼" : "▶");
            if (ItemClickedRaw()) {
                if (!collapsed_.erase(TreeKey(p))) collapsed_.insert(TreeKey(p));
            }
            ImGui::SameLine();
        }
        ImGui::SetCursorPosX(x0 + arrowW + spacing);
        ImGui::TextUnformatted(p.name.c_str());
    } else {
        ImGui::TextUnformatted(p.name.c_str());
    }
    if (ItemHoveredRaw()) DrawProcTooltip(p, nullptr);
    SuspicionBadge(p.suspicion);

    ImGui::TableSetColumnIndex(ColCount);
    TextRightF("%.0f", (double)p.pid);
    ImGui::TableSetColumnIndex(ColCpu);
    HeatBg(p.cpu / 50.0);
    TextRightF("%.1f%%", p.cpu);
    ImGui::TableSetColumnIndex(ColMem);
    HeatBg(s.memTotal ? (double)p.privateWs / (s.memTotal * 0.15) : 0);
    TextRight(FormatBytes(p.privateWs).c_str());
    ImGui::TableSetColumnIndex(ColGpu);
    HeatBg(p.gpu / 50.0);
    if (s.gpuAvailable) TextRightF("%.1f%%", p.gpu);
    else TextRight("—");
    ImGui::TableSetColumnIndex(ColGpuMem);
    TextRight(p.gpuMem ? FormatBytes(p.gpuMem).c_str() : "—");
    ImGui::TableSetColumnIndex(ColDisk);
    HeatBg(p.ioBps / (50.0 * 1024 * 1024));
    TextRight(FormatRate(p.ioBps).c_str());
    ImGui::TableSetColumnIndex(ColNet);
    NetCell(p.netRecvBps, p.netSendBps, p.netRecvTotal, p.netSendTotal, s.netPerProcess);
    ImGui::TableSetColumnIndex(ColThreads);
    TextRightF("%.0f", (double)p.threads);
    ImGui::TableSetColumnIndex(ColHandles);
    TextRightF("%.0f", (double)p.handles);
    if (kind != RowKind::GroupChild) {
        if (ImGui::TableSetColumnIndex(ColParent)) {
            const std::string label = ParentLabel(p);
            if (p.parent >= 0) ImGui::TextUnformatted(label.c_str());
            else ImGui::TextDisabled("%s", label.c_str());
            if (p.parent >= 0 && ItemHoveredRaw()) DrawProcTooltip(s.procs[p.parent], "Родитель (ПКМ → «Перейти к родителю»)");
        }
        if (ImGui::TableSetColumnIndex(ColPath))
            ImGui::TextDisabled("%s", p.path.empty() ? "—" : ToUtf8(p.path).c_str());
        if (ImGui::TableSetColumnIndex(ColSigner)) {
            const SigInfo sig{(SigState)p.sigState, p.signer};
            if (sig.Trusted()) ImGui::TextColored(theme::kGreen, " %s", sig.signer.c_str());
            else if (sig.Checked()) ImGui::TextColored(theme::kRed, "%s", signature::StateText(sig.state));
            else ImGui::TextDisabled("%s", p.path.empty() ? "нет доступа" : "…");
        }
    }
    ImGui::PopID();
}

void Ui::DrawPopups() {
    DrawDetails();
    if (openCtx_) {
        ImGui::OpenPopup("row_ctx");
        openCtx_ = false;
    }
    if (ImGui::BeginPopup("row_ctx")) {
        const Target& t = ctx_;
        ImGui::TextDisabled("%s", t.name.c_str());
        ImGui::Separator();
        if (!t.key.empty() && ImGui::MenuItem(IsPinned(t.key) ? "Открепить" : "Закрепить сверху")) TogglePin(t.key);
        if (t.isGroup && t.pids.size() > 1 &&
            ImGui::MenuItem(expanded_.count(t.key) ? "Свернуть процессы" : "Показать процессы"))
            ToggleExpanded(t.key);
        ImGui::Separator();
        if (!t.key.empty()) {
            auto& ign = cfg_.settings.ignored;
            const auto it = std::find(ign.begin(), ign.end(), t.key);
            const bool muted = it != ign.end();
            if (ImGui::MenuItem(muted ? "Снова предупреждать о нагрузке" : "Не предупреждать о нагрузке (игра и т. п.)")) {
                if (muted) ign.erase(it);
                else ign.push_back(t.key);
                cfg_.Save();
                mon_.SetSettings(cfg_.settings);
                SetStatus(muted ? "Предупреждения о нагрузке включены: " + t.name
                                : "Нагрузка от «" + t.name + "» больше не считается тревожной", false);
            }
            if (ImGui::IsItemHovered())
                ImGui::SetTooltip("Глушит только «ресурсоёмкое» и «долгую нагрузку».\nПризнаки майнера, пула, маскировки и клиппера проверяются всегда.");
        }
        if (!t.key.empty() && t.isGroup) {
            if (ImGui::MenuItem(IsWatched(t.key) ? "Перестать отслеживать" : "Отслеживать (расход, запросы)")) ToggleWatch(t.key, t.name);
            else if (IsWatched(t.key) && ImGui::MenuItem("Открыть отслеживание")) {
                watchSel_ = t.key;
                page_ = Page::Watch;
            }
        } else if (!t.isGroup && snap_ && ImGui::MenuItem("Отслеживать приложение (расход, запросы)")) {
            for (const auto& [pid, create] : t.pids)
                if (const ProcInfo* p = FindProc(pid, create); p && p->group >= 0) {
                    const AppGroup& g = snap_->groups[p->group];
                    if (IsWatched(g.key)) watchSel_ = g.key, page_ = Page::Watch;
                    else ToggleWatch(g.key, g.displayName);
                    break;
                }
        }
        if (ImGui::MenuItem("Отслеживать пакеты…")) {
            std::vector<uint32_t> pids;
            for (auto& p : t.pids) pids.push_back(p.first);
            StartCapture(t.isGroup ? t.key : std::string(), t.name, pids);
        }
        if (ImGui::MenuItem("Закрыть окна", nullptr, false, t.hasWindow)) CloseWindows(t);
        char label[96];
        if (t.pids.size() > 1) snprintf(label, sizeof(label), "Завершить все процессы (%zu)…", t.pids.size());
        else snprintf(label, sizeof(label), "Завершить процесс…");
        if (ImGui::MenuItem(label, nullptr, false, !t.critical)) {
            confirm_ = t;
            openConfirm_ = true;
        }
        if (!t.isGroup && t.treePids.size() > 1) {
            snprintf(label, sizeof(label), "Завершить дерево процессов (%zu)…", t.treePids.size());
            if (ImGui::MenuItem(label, nullptr, false, !t.treeCritical)) {
                confirm_ = t;
                confirm_.name += " и все дочерние";
                confirm_.pids = t.treePids;
                openConfirm_ = true;
            }
        }
        ImGui::Separator();
        if (t.parentPid != 0) {
            if (t.parentAlive) {
                snprintf(label, sizeof(label), "Перейти к родителю: %s (%u)", t.parentName.c_str(), t.parentPid);
                if (ImGui::MenuItem(label)) GoToProcess(t.parentPid, t.parentCreate);
            } else {
                snprintf(label, sizeof(label), "Родитель завершён (PID %u)", t.parentPid);
                ImGui::MenuItem(label, nullptr, false, false);
            }
        }
        if (ImGui::MenuItem("Открыть расположение файла", nullptr, false, !t.path.empty())) {
            const std::wstring args = L"/select,\"" + t.path + L"\"";
            ShellExecuteW(nullptr, L"open", L"explorer.exe", args.c_str(), nullptr, SW_SHOWNORMAL);
        }
        if (ImGui::MenuItem("Копировать путь", nullptr, false, !t.path.empty()))
            ImGui::SetClipboardText(ToUtf8(t.path).c_str());
        if (!t.isGroup && ImGui::MenuItem("Копировать PID"))
            ImGui::SetClipboardText(std::to_string(t.pids[0].first).c_str());
        ImGui::EndPopup();
    }

    if (openConfirm_) {
        ImGui::OpenPopup("Подтверждение###confirm");
        openConfirm_ = false;
    }
    if (ImGui::BeginPopupModal("Подтверждение###confirm", nullptr, ImGuiWindowFlags_AlwaysAutoResize)) {
        ImGui::Text("Завершить «%s»?", confirm_.name.c_str());
        if (confirm_.pids.size() > 1) ImGui::Text("Будет завершено процессов: %zu", confirm_.pids.size());
        ImGui::TextDisabled("Несохранённые данные в приложении будут потеряны.");
        ImGui::Spacing();
        ImGui::PushStyleColor(ImGuiCol_Button, ImVec4(0.60f, 0.20f, 0.20f, 1.0f));
        ImGui::PushStyleColor(ImGuiCol_ButtonHovered, ImVec4(0.75f, 0.25f, 0.25f, 1.0f));
        if (ImGui::Button("Завершить")) {
            Terminate(confirm_);
            ImGui::CloseCurrentPopup();
        }
        ImGui::PopStyleColor(2);
        ImGui::SameLine();
        if (ImGui::Button("Отмена") || ImGui::IsKeyPressed(ImGuiKey_Escape)) ImGui::CloseCurrentPopup();
        ImGui::EndPopup();
    }

}
