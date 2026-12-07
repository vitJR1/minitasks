#pragma once
#include <string>

// Two ways to start with Windows:
//  - elevated: a Task Scheduler task "minitasks" (logon trigger, highest
//    privileges) — no UAC prompt at logon, ETW tracing works;
//  - normal: HKCU\Software\Microsoft\Windows\CurrentVersion\Run.
// Enabling while elevated creates the task and removes the Run value.
enum class AutostartKind { None, Normal, Elevated };

AutostartKind GetAutostart();
inline bool IsAutostartEnabled() { return GetAutostart() != AutostartKind::None; }
bool SetAutostart(bool enable);
// Like SetAutostart, but always uses the administrator task: when not elevated,
// runs this exe once elevated ("--autostart-on" / "--autostart-off", one UAC
// prompt) and waits for it. `error` gets a reason on failure.
bool SetAutostartAsAdmin(bool enable, std::string& error);
// Handles "--autostart-on/off" in the elevated helper; returns true if the
// command line was such a request (the process should then exit with `exitCode`).
bool HandleAutostartCommand(const wchar_t* cmdLine, int& exitCode);
// Called at startup when running elevated: turns a Run-key autostart into the task.
void UpgradeAutostartIfElevated();
