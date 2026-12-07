#pragma once
#include <windows.h>

#include <cstdint>
#include <string>

// Single instance with automatic replacement of an older running version.
//
// A second launch sends its build stamp and exe path to the running instance
// (WM_COPYDATA). If the new build is newer, the running instance starts it
// (an elevated instance starts it elevated, no UAC prompt) and exits;
// otherwise it just shows its window. Older versions that predate this
// protocol are replaced after asking the user (UAC if the old one is elevated).

uint32_t OwnBuildStamp();                          // linker timestamp of this exe
uint32_t FileBuildStamp(const std::wstring& exe);  // of an exe on disk; 0 if unreadable
std::string FormatBuildStamp(uint32_t stamp);      // "07.12.2026 21:54"

constexpr ULONG_PTR kCopyDataReplace = 0x4D545250;  // 'MTRP'
struct ReplaceRequest {
    uint32_t magic;
    uint32_t version;
    uint32_t stamp;
    uint32_t wantWindow;
    wchar_t exe[MAX_PATH];
};

// Second launch: hand over to the running instance whose host window is `other`.
// Returns true when this process should exit; false when the old instance was
// closed and this process should continue starting up.
bool HandOverToRunning(HWND other, bool background, UINT showMsg);

// Running instance: parse a WM_COPYDATA request. Returns 1 if it should be
// replaced by `exe`, 2 if it should just show its window (wantWindow), 0 if not ours.
LRESULT ParseReplaceRequest(LPARAM lp, std::wstring& exe, bool& wantWindow);
// Start `exe` to take over from this process (it waits for us to exit).
bool StartReplacement(const std::wstring& exe, bool wantWindow);
// "--replace-pid=N" (after a UAC prompt): end the old instance N before starting.
void TerminateOldInstance(const wchar_t* cmdLine, const wchar_t* hostClass);
