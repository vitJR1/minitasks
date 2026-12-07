#pragma once
#include <string>

bool IsElevated();
// SeDebugPrivilege lets an elevated process open (almost) any process for its path/command line.
void EnableDebugPrivilege();
// Starts this exe again with "runas" (UAC prompt). The new instance waits for
// this one to exit before taking the single-instance lock. Returns false if
// the user declined; `error` gets a short reason.
bool RelaunchElevated(bool openWindow, std::string& error);
// Handles "--wait-pid=N" from RelaunchElevated: waits up to 10 s for that process.
void WaitForPreviousInstance(const wchar_t* cmdLine);
