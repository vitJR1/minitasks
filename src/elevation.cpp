#include "elevation.h"

#include <windows.h>
#include <shellapi.h>

#include <cwchar>

bool IsElevated() {
    HANDLE token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) return false;
    TOKEN_ELEVATION e{};
    DWORD size = 0;
    const bool ok = GetTokenInformation(token, TokenElevation, &e, sizeof(e), &size) && e.TokenIsElevated;
    CloseHandle(token);
    return ok;
}

void EnableDebugPrivilege() {
    HANDLE token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &token)) return;
    TOKEN_PRIVILEGES tp{};
    tp.PrivilegeCount = 1;
    tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
    if (LookupPrivilegeValueW(nullptr, SE_DEBUG_NAME, &tp.Privileges[0].Luid))
        AdjustTokenPrivileges(token, FALSE, &tp, sizeof(tp), nullptr, nullptr);
    CloseHandle(token);
}

bool RelaunchElevated(bool openWindow, std::string& error) {
    wchar_t exe[MAX_PATH];
    GetModuleFileNameW(nullptr, exe, MAX_PATH);
    wchar_t params[64];
    swprintf_s(params, L"--wait-pid=%lu%s", GetCurrentProcessId(), openWindow ? L"" : L" --background");
    SHELLEXECUTEINFOW sei{sizeof(sei)};
    sei.lpVerb = L"runas";
    sei.lpFile = exe;
    sei.lpParameters = params;
    sei.nShow = SW_SHOWNORMAL;
    if (ShellExecuteExW(&sei)) return true;
    error = GetLastError() == ERROR_CANCELLED ? "Запуск с правами администратора отменён"
                                              : "Не удалось перезапуститься с правами администратора";
    return false;
}

void WaitForPreviousInstance(const wchar_t* cmdLine) {
    const wchar_t* p = cmdLine ? wcsstr(cmdLine, L"--wait-pid=") : nullptr;
    if (!p) return;
    const DWORD pid = wcstoul(p + 11, nullptr, 10);
    if (HANDLE h = OpenProcess(SYNCHRONIZE, FALSE, pid)) {
        WaitForSingleObject(h, 10000);
        CloseHandle(h);
    }
}
