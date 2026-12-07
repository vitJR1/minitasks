#include "autostart.h"

#include <windows.h>
#include <shellapi.h>

#include <cwchar>

#include <cstdio>
#include <string>

#include "elevation.h"

namespace {

constexpr wchar_t kRunKey[] = L"Software\\Microsoft\\Windows\\CurrentVersion\\Run";
constexpr wchar_t kValue[] = L"minitasks";
constexpr wchar_t kTaskName[] = L"minitasks";

std::wstring ExePath() {
    wchar_t exe[MAX_PATH];
    DWORD n = GetModuleFileNameW(nullptr, exe, MAX_PATH);
    return std::wstring(exe, n);
}

std::wstring RunCommand() { return L"\"" + ExePath() + L"\" --background"; }

bool RunKeyEnabled() {
    wchar_t buf[1024];
    DWORD size = sizeof(buf);
    if (RegGetValueW(HKEY_CURRENT_USER, kRunKey, kValue, RRF_RT_REG_SZ, nullptr, buf, &size) != ERROR_SUCCESS)
        return false;
    return _wcsicmp(buf, RunCommand().c_str()) == 0;  // only if it points at this exe
}

bool SetRunKey(bool enable) {
    if (!enable) {
        LSTATUS st = RegDeleteKeyValueW(HKEY_CURRENT_USER, kRunKey, kValue);
        return st == ERROR_SUCCESS || st == ERROR_FILE_NOT_FOUND;
    }
    std::wstring cmd = RunCommand();
    return RegSetKeyValueW(HKEY_CURRENT_USER, kRunKey, kValue, REG_SZ, cmd.c_str(),
                           (DWORD)((cmd.size() + 1) * sizeof(wchar_t))) == ERROR_SUCCESS;
}

// Task Scheduler keeps a registry cache readable by users; cheaper than running schtasks.
bool TaskExists() {
    HKEY k;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE,
                      L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Schedule\\TaskCache\\Tree\\minitasks", 0,
                      KEY_READ, &k) != ERROR_SUCCESS)
        return false;
    RegCloseKey(k);
    return true;
}

int RunSchtasks(const std::wstring& args) {
    wchar_t sys[MAX_PATH];
    GetSystemDirectoryW(sys, MAX_PATH);
    std::wstring cmd = L"\"" + std::wstring(sys) + L"\\schtasks.exe\" " + args;
    STARTUPINFOW si{sizeof(si)};
    PROCESS_INFORMATION pi{};
    if (!CreateProcessW(nullptr, cmd.data(), nullptr, nullptr, FALSE, CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi))
        return -1;
    WaitForSingleObject(pi.hProcess, 15000);
    DWORD code = 1;
    GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return (int)code;
}

std::wstring XmlEscape(const std::wstring& s) {
    std::wstring o;
    for (wchar_t c : s) {
        switch (c) {
            case L'&': o += L"&amp;"; break;
            case L'<': o += L"&lt;"; break;
            case L'>': o += L"&gt;"; break;
            case L'"': o += L"&quot;"; break;
            default: o += c;
        }
    }
    return o;
}

// schtasks /Create without XML stops tasks after 72 h and skips them on battery,
// so the definition is written out in full.
bool CreateTask() {
    wchar_t domain[256] = {}, user[256] = {};
    GetEnvironmentVariableW(L"USERDOMAIN", domain, 256);
    GetEnvironmentVariableW(L"USERNAME", user, 256);
    const std::wstring account = XmlEscape(std::wstring(domain) + L"\\" + user);
    const std::wstring xml =
        L"<?xml version=\"1.0\" encoding=\"UTF-16\"?>\r\n"
        L"<Task version=\"1.2\" xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\">\r\n"
        L"  <RegistrationInfo><Description>minitasks: диспетчер задач, запуск при входе в систему</Description></RegistrationInfo>\r\n"
        L"  <Triggers><LogonTrigger><Enabled>true</Enabled><UserId>" + account + L"</UserId><Delay>PT3S</Delay></LogonTrigger></Triggers>\r\n"
        L"  <Principals><Principal id=\"Author\"><UserId>" + account +
        L"</UserId><LogonType>InteractiveToken</LogonType><RunLevel>HighestAvailable</RunLevel></Principal></Principals>\r\n"
        L"  <Settings>\r\n"
        L"    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>\r\n"
        L"    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>\r\n"
        L"    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>\r\n"
        L"    <AllowHardTerminate>true</AllowHardTerminate>\r\n"
        L"    <StartWhenAvailable>false</StartWhenAvailable>\r\n"
        L"    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>\r\n"
        L"    <IdleSettings><StopOnIdleEnd>false</StopOnIdleEnd><RestartOnIdle>false</RestartOnIdle></IdleSettings>\r\n"
        L"    <AllowStartOnDemand>true</AllowStartOnDemand>\r\n"
        L"    <Enabled>true</Enabled>\r\n"
        L"    <Hidden>false</Hidden>\r\n"
        L"    <RunOnlyIfIdle>false</RunOnlyIfIdle>\r\n"
        L"    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>\r\n"
        L"    <Priority>6</Priority>\r\n"
        L"  </Settings>\r\n"
        L"  <Actions Context=\"Author\"><Exec><Command>\"" + XmlEscape(ExePath()) +
        L"\"</Command><Arguments>--background</Arguments></Exec></Actions>\r\n"
        L"</Task>\r\n";

    wchar_t tmpDir[MAX_PATH], tmp[MAX_PATH];
    GetTempPathW(MAX_PATH, tmpDir);
    GetTempFileNameW(tmpDir, L"mtk", 0, tmp);
    FILE* f = _wfopen(tmp, L"wb");
    if (!f) return false;
    const wchar_t bom = 0xFEFF;
    fwrite(&bom, sizeof(bom), 1, f);
    fwrite(xml.data(), sizeof(wchar_t), xml.size(), f);
    fclose(f);
    const int code = RunSchtasks(L"/Create /F /TN \"" + std::wstring(kTaskName) + L"\" /XML \"" + tmp + L"\"");
    DeleteFileW(tmp);
    return code == 0;
}

bool DeleteTask() { return RunSchtasks(L"/Delete /F /TN \"" + std::wstring(kTaskName) + L"\"") == 0; }

}  // namespace

AutostartKind GetAutostart() {
    if (TaskExists()) return AutostartKind::Elevated;
    if (RunKeyEnabled()) return AutostartKind::Normal;
    return AutostartKind::None;
}

bool SetAutostart(bool enable) {
    if (enable) {
        if (IsElevated() && CreateTask()) {
            SetRunKey(false);
            return true;
        }
        return SetRunKey(true);
    }
    bool ok = SetRunKey(false);
    if (TaskExists()) ok = DeleteTask() && ok;  // needs admin if the task was created elevated
    return ok;
}

bool SetAutostartAsAdmin(bool enable, std::string& error) {
    if (!enable && GetAutostart() != AutostartKind::Elevated) {  // only the Run key: no rights needed
        if (SetAutostart(false)) return true;
        error = "Не удалось удалить автозапуск";
        return false;
    }
    if (IsElevated()) {
        if (SetAutostart(enable) && (GetAutostart() == AutostartKind::Elevated) == enable) return true;
        error = enable ? "Не удалось создать задачу в Планировщике" : "Не удалось удалить автозапуск";
        return false;
    }
    // One short elevated run of ourselves does the change (UAC prompt).
    const std::wstring exe = ExePath();
    SHELLEXECUTEINFOW sei{sizeof(sei)};
    sei.fMask = SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC;
    sei.lpVerb = L"runas";
    sei.lpFile = exe.c_str();
    sei.lpParameters = enable ? L"--autostart-on" : L"--autostart-off";
    sei.nShow = SW_HIDE;
    if (!ShellExecuteExW(&sei) || !sei.hProcess) {
        error = GetLastError() == ERROR_CANCELLED ? "Запрос прав администратора отменён" : "Не удалось запросить права администратора";
        return false;
    }
    WaitForSingleObject(sei.hProcess, 20000);
    DWORD code = 1;
    GetExitCodeProcess(sei.hProcess, &code);
    CloseHandle(sei.hProcess);
    if (code != 0) {
        error = enable ? "Не удалось создать задачу в Планировщике" : "Не удалось удалить автозапуск";
        return false;
    }
    return true;
}

bool HandleAutostartCommand(const wchar_t* cmdLine, int& exitCode) {
    if (!cmdLine) return false;
    const bool on = wcsstr(cmdLine, L"--autostart-on") != nullptr;
    const bool off = wcsstr(cmdLine, L"--autostart-off") != nullptr;
    if (!on && !off) return false;
    if (!IsElevated()) {
        exitCode = 2;
        return true;
    }
    if (on) exitCode = SetAutostart(true) && GetAutostart() == AutostartKind::Elevated ? 0 : 1;
    else exitCode = SetAutostart(false) && GetAutostart() == AutostartKind::None ? 0 : 1;
    return true;
}

void UpgradeAutostartIfElevated() {
    if (IsElevated() && !TaskExists() && RunKeyEnabled() && CreateTask()) SetRunKey(false);
}
