// minitasks — lightweight task manager.
// Lives in the tray, samples processes in the background and flags apps that
// eat CPU/RAM. The ImGui window is created only while it is open.

#include <windows.h>
#include <objbase.h>
#include <shellapi.h>

#include <cmath>
#include <cstdio>
#include <memory>
#include <string>

#include "autostart.h"
#include "config.h"
#include "elevation.h"
#include "imgui_impl_win32.h"
#include "instance.h"
#include "../assets/resource.h"
#include "monitor.h"
#include "signature.h"
#include "tray.h"
#include "ui.h"
#include "util.h"

namespace {

constexpr wchar_t kHostClass[] = L"MinitasksHost";
constexpr UINT WM_APP_TRAY = WM_APP + 1;
constexpr UINT WM_APP_SNAPSHOT = WM_APP + 2;
constexpr UINT WM_APP_SHOW = WM_APP + 3;
constexpr UINT WM_APP_REPLACE = WM_APP + 4;
enum MenuId : UINT { IdOpen = 1, IdAutostart, IdNotifications, IdElevate, IdExit };

struct App {
    Config cfg;
    Monitor monitor;
    Tray tray;
    std::unique_ptr<Ui> ui;
    HWND host = nullptr;
    UINT taskbarCreated = 0;
    int iconKey = -1;
    std::wstring replaceExe;  // newer build that asked to take over
    bool replaceWindow = false;
    uint64_t ticks = 0;
};
App* g_app = nullptr;

// Windows 11 "efficiency mode" (EcoQoS) while only the tray is running.
void SetEcoMode(bool on) {
    PROCESS_POWER_THROTTLING_STATE st{};
    st.Version = PROCESS_POWER_THROTTLING_CURRENT_VERSION;
    st.ControlMask = PROCESS_POWER_THROTTLING_EXECUTION_SPEED;
    st.StateMask = on ? PROCESS_POWER_THROTTLING_EXECUTION_SPEED : 0;
    SetProcessInformation(GetCurrentProcess(), ProcessPowerThrottling, &st, sizeof(st));
}

void TrimMemory() { SetProcessWorkingSetSize(GetCurrentProcess(), (SIZE_T)-1, (SIZE_T)-1); }

void OpenUi(App& app) {
    const bool wasOpen = app.ui->IsOpen();
    app.ui->Open();
    if (!wasOpen && app.ui->IsOpen()) {
        SetEcoMode(false);
        if (auto s = app.monitor.Latest()) app.ui->OnSnapshot(s);
    }
}

void CloseUi(App& app) {
    app.ui->Close();
    SetEcoMode(true);
    if (!app.cfg.closeHintShown) {
        app.cfg.closeHintShown = true;
        app.cfg.Save();
        app.tray.Balloon(L"minitasks работает в фоне",
                         L"Мониторинг продолжается. Окно открывается щелчком по значку в трее.");
    }
}

void UpdateTray(App& app, const Snapshot& s) {
    const int size = GetSystemMetrics(SM_CXSMICON);
    const float cpu = s.cpuTotal / 100.0f;
    const float mem = s.memTotal ? (float)((double)s.memUsed / s.memTotal) : 0.0f;
    // Redraw the icon only when a bar changes by at least one pixel or a color threshold is crossed.
    const int key = (int)std::lround(cpu * size) * 10000 + (int)std::lround(mem * size) * 10 +
                    (cpu >= 0.5f) + (cpu >= 0.8f) + (mem >= 0.85f) * 4;
    HICON icon = nullptr;
    if (key != app.iconKey) {
        app.iconKey = key;
        icon = CreateLoadIcon(size, cpu, mem);
    }
    int heavy = 0;
    for (const auto& g : s.groups) heavy += g.heavy != 0;
    wchar_t tip[128], gpu[32] = L"";
    if (s.gpuAvailable) swprintf_s(gpu, L"   GPU: %.0f%%", s.gpuTotal);
    if (heavy)
        swprintf_s(tip, L"minitasks\nЦП: %.0f%%   Память: %.0f%%%s\nРесурсоёмких: %d", s.cpuTotal, mem * 100, gpu, heavy);
    else
        swprintf_s(tip, L"minitasks\nЦП: %.0f%%   Память: %.0f%%%s", s.cpuTotal, mem * 100, gpu);
    app.tray.Update(icon, tip);
}

void NotifyEvents(App& app, const Snapshot& s) {
    if (!app.cfg.settings.notifications) return;
    // Security findings first: always shown, even with the window open.
    const Finding* worst = nullptr;
    for (const Finding& f : s.newFindings)
        if (f.severity >= 2 && (!worst || f.severity > worst->severity)) worst = &f;
    if (worst) {
        std::wstring title = (worst->severity >= 3 ? L"Угроза: " : L"Подозрительно: ") + FromUtf8(worst->title);
        std::wstring text = FromUtf8(worst->name + " — " + worst->detail);
        app.tray.Balloon(title.c_str(), text.c_str(), worst->severity >= 3 ? NIIF_ERROR : NIIF_WARNING);
        return;
    }
    if (s.newEvents.empty()) return;
    if (app.ui->IsOpen() && app.ui->IsForeground()) return;  // the user is already looking
    const HeavyEvent& e = s.newEvents.back();
    std::wstring title = L"Нагрузка: " + FromUtf8(e.name);
    std::wstring text = FromUtf8(e.detail);
    if (s.newEvents.size() > 1) text += L"  (и ещё " + std::to_wstring(s.newEvents.size() - 1) + L")";
    app.tray.Balloon(title.c_str(), text.c_str(), NIIF_WARNING);
}

void ShowTrayMenu(App& app) {
    HMENU m = CreatePopupMenu();
    AppendMenuW(m, MF_STRING, IdOpen, L"Открыть");
    SetMenuDefaultItem(m, IdOpen, FALSE);
    AppendMenuW(m, MF_SEPARATOR, 0, nullptr);
    AppendMenuW(m, MF_STRING | (IsAutostartEnabled() ? MF_CHECKED : 0), IdAutostart, L"Запускать вместе с Windows (с правами администратора)");
    AppendMenuW(m, MF_STRING | (app.cfg.settings.notifications ? MF_CHECKED : 0), IdNotifications,
                L"Уведомления о нагрузке");
    if (!IsElevated()) {
        AppendMenuW(m, MF_SEPARATOR, 0, nullptr);
        AppendMenuW(m, MF_STRING, IdElevate, L"Перезапустить с правами администратора (полная история запусков)");
    }
    AppendMenuW(m, MF_SEPARATOR, 0, nullptr);
    AppendMenuW(m, MF_STRING, IdExit, L"Выход");

    POINT pt;
    GetCursorPos(&pt);
    SetForegroundWindow(app.host);  // required so the menu closes when clicking elsewhere
    const UINT cmd = TrackPopupMenu(m, TPM_RETURNCMD | TPM_RIGHTBUTTON | TPM_NONOTIFY, pt.x, pt.y, 0, app.host, nullptr);
    PostMessageW(app.host, WM_NULL, 0, 0);
    DestroyMenu(m);

    switch (cmd) {
        case IdOpen: OpenUi(app); break;
        case IdAutostart: {
            std::string err;
            if (!SetAutostartAsAdmin(!IsAutostartEnabled(), err)) app.tray.Balloon(L"minitasks", FromUtf8(err).c_str());
            break;
        }
        case IdNotifications:
            app.cfg.settings.notifications = !app.cfg.settings.notifications;
            app.cfg.Save();
            app.monitor.SetSettings(app.cfg.settings);
            break;
        case IdElevate: {
            std::string err;
            if (RelaunchElevated(app.ui->IsOpen(), err)) PostQuitMessage(0);
            else app.tray.Balloon(L"minitasks", FromUtf8(err).c_str());
            break;
        }
        case IdExit: PostQuitMessage(0); break;
    }
}

LRESULT CALLBACK HostWndProc(HWND h, UINT msg, WPARAM wp, LPARAM lp) {
    App* app = g_app;
    if (app && msg == app->taskbarCreated && msg != 0) {  // Explorer restarted
        app->tray.Add();
        app->iconKey = -1;
        return 0;
    }
    switch (msg) {
        case WM_APP_TRAY:
            switch (LOWORD(lp)) {
                case NIN_SELECT:
                case NIN_KEYSELECT:
                case NIN_BALLOONUSERCLICK:
                    OpenUi(*app);
                    break;
                case WM_CONTEXTMENU:
                    ShowTrayMenu(*app);
                    break;
            }
            return 0;
        case WM_APP_SNAPSHOT:
            if (auto s = app->monitor.Latest()) {
                UpdateTray(*app, *s);
                NotifyEvents(*app, *s);
                if (app->ui->IsOpen()) app->ui->OnSnapshot(s);
            }
            // Startup touches a lot of pages once; give them back after a few ticks.
            if (++app->ticks == 5 && !app->ui->IsOpen()) TrimMemory();
            return 0;
        case WM_APP_SHOW:
            OpenUi(*app);
            return 0;
        case WM_COPYDATA: {
            // A second launch: a newer build takes over, otherwise just show the window.
            std::wstring exe;
            bool wantWindow = false;
            const LRESULT r = ParseReplaceRequest(lp, exe, wantWindow);
            if (r == 1) {
                app->replaceExe = exe;
                app->replaceWindow = wantWindow || app->ui->IsOpen();
                PostMessageW(h, WM_APP_REPLACE, 0, 0);
            } else if (r == 2 && wantWindow) {
                PostMessageW(h, WM_APP_SHOW, 0, 0);
            }
            return r;
        }
        case WM_APP_REPLACE:
            if (StartReplacement(app->replaceExe, app->replaceWindow)) PostQuitMessage(0);
            else app->tray.Balloon(L"minitasks", L"Не удалось запустить новую версию", NIIF_ERROR);
            return 0;
        case WM_ENDSESSION:
            if (wp) PostQuitMessage(0);
            return 0;
    }
    return DefWindowProcW(h, msg, wp, lp);
}

}  // namespace

int WINAPI wWinMain(HINSTANCE inst, HINSTANCE, PWSTR cmdLine, int) {
    const bool background = cmdLine && (wcsstr(cmdLine, L"--background") || wcsstr(cmdLine, L"/background"));

    // Elevated helper run for the autostart task (one UAC prompt), then exit.
    if (int code = 0; HandleAutostartCommand(cmdLine, code)) return code;

    CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);  // WIC (avatar), shell

    // After "restart as administrator" the old instance needs a moment to exit.
    WaitForPreviousInstance(cmdLine);
    TerminateOldInstance(cmdLine, kHostClass);  // "--replace-pid": replacing an old elevated version

    // Single instance: a second launch just opens the existing window.
    // A non-elevated launch gets ACCESS_DENIED on an elevated instance's mutex.
    HANDLE mutex = CreateMutexW(nullptr, TRUE, L"Local\\minitasks.single-instance");
    const DWORD mutexErr = GetLastError();
#ifndef NDEBUG
    // Test hook: run next to an already running (e.g. elevated) instance.
    const bool allowSecond = cmdLine && wcsstr(cmdLine, L"--test-allow-second");
#else
    const bool allowSecond = false;
#endif
    if (!allowSecond && (mutexErr == ERROR_ALREADY_EXISTS || (!mutex && mutexErr == ERROR_ACCESS_DENIED))) {
        // Hand over to the running instance; it may be an older build to replace.
        bool exitNow = true;
        if (HWND other = FindWindowW(kHostClass, nullptr)) exitNow = HandOverToRunning(other, background, WM_APP_SHOW);
        if (exitNow) {
            if (mutex) CloseHandle(mutex);
            return 0;
        }
    }

    ImGui_ImplWin32_EnableDpiAwareness();

    App app;
    g_app = &app;
    app.cfg.Load();

    WNDCLASSEXW wc{sizeof(wc)};
    wc.lpfnWndProc = HostWndProc;
    wc.hInstance = inst;
    wc.lpszClassName = kHostClass;
    wc.hIcon = LoadIconW(inst, MAKEINTRESOURCEW(IDI_APP));
    RegisterClassExW(&wc);
    // A hidden top-level window (not message-only: it must receive TaskbarCreated).
    app.host = CreateWindowExW(0, kHostClass, L"minitasks", WS_OVERLAPPED, 0, 0, 0, 0, nullptr, nullptr, inst, nullptr);
    if (!app.host) return 1;
    app.taskbarCreated = RegisterWindowMessageW(L"TaskbarCreated");
    if (IsElevated()) {
        EnableDebugPrivilege();
        // UIPI: let Explorer and non-elevated launches of minitasks reach this window.
        for (UINT msg : {app.taskbarCreated, WM_APP_TRAY, WM_APP_SHOW, (UINT)WM_COPYDATA})
            ChangeWindowMessageFilterEx(app.host, msg, MSGFLT_ALLOW, nullptr);
        UpgradeAutostartIfElevated();
    }

    app.tray.Init(app.host, WM_APP_TRAY);
    app.tray.Update(CreateLoadIcon(GetSystemMetrics(SM_CXSMICON), 0, 0), L"minitasks");
    app.tray.Add();

    app.ui = std::make_unique<Ui>(app.cfg, app.monitor);
    if (!app.monitor.Start(app.host, WM_APP_SNAPSHOT, app.cfg.settings)) {
        MessageBoxW(nullptr, L"Не удалось запустить мониторинг процессов.", L"minitasks", MB_ICONERROR);
        return 1;
    }
    if (background) SetEcoMode(true);
    else OpenUi(app);
#ifndef NDEBUG
    // Test hook: "--test-exit-after=N" quits after N seconds (an elevated test run
    // cannot be closed from a non-elevated shell).
    if (const wchar_t* t = wcsstr(cmdLine, L"--test-exit-after="))
        SetTimer(app.host, 1, wcstoul(t + 18, nullptr, 10) * 1000, [](HWND, UINT, UINT_PTR, DWORD) { PostQuitMessage(0); });
#endif

    // Message loop. With the window closed we block in GetMessage; with it open
    // we render only when Ui::WantsFrame() says so and otherwise sleep until a
    // message (input or a new snapshot) arrives.
    MSG msg;
    bool quit = false;
    while (!quit) {
        if (!app.ui->IsOpen()) {
            if (GetMessageW(&msg, nullptr, 0, 0) <= 0) break;
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
            continue;
        }
        while (PeekMessageW(&msg, nullptr, 0, 0, PM_REMOVE)) {
            if (msg.message == WM_QUIT) {
                quit = true;
                break;
            }
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
        if (quit) break;
        if (app.ui->CloseRequested()) {
            CloseUi(app);
            continue;
        }
        if (app.ui->WantsFrame()) {
            app.ui->Frame();
            if (app.ui->CloseRequested()) CloseUi(app);
        } else {
            MsgWaitForMultipleObjectsEx(0, nullptr, INFINITE, QS_ALLINPUT, MWMO_INPUTAVAILABLE);
        }
    }

    app.ui->Close();
    app.monitor.Stop();
    signature::Shutdown();
    app.tray.Remove();
    DestroyWindow(app.host);
    g_app = nullptr;
    if (mutex) CloseHandle(mutex);
    return 0;
}
