#pragma once
#include <windows.h>

#include <cstdint>
#include <string>
#include <vector>

// What starts automatically, and from where: registry Run keys, startup
// folders, Winlogon, logon/boot scheduled tasks and auto-start services.

enum class AutoKind { Registry, StartupFolder, Winlogon, Task, Service };

struct AutoCategory {
    std::string title;     // "Реестр: HKCU\…\Run — текущий пользователь"
    std::string location;  // full key or folder path
    AutoKind kind;
    std::string note;      // e.g. "no access" when the source could not be read
};

struct AutoEntry {
    AutoKind kind = AutoKind::Registry;
    int category = 0;          // index into AutoScan::categories
    std::string name;          // value name / shortcut / task / service display name
    std::string command;       // as written in the source
    std::string exePath;       // resolved executable ("" if unknown)
    std::string exeKey;        // lowercase exePath, same form as AppGroup::key
    std::string publisher;     // CompanyName of the file
    std::string description;   // FileDescription / service description
    std::string location;      // where exactly: key\value, .lnk path, task path, service name
    std::string host;          // "rundll32.exe" etc. when the command runs through a host program
    std::string search;        // lowercase text for the search box
    bool fileExists = true;
    bool microsoft = false;    // really signed by Microsoft (verified signature, not CompanyName)
    uint8_t sigState = 0;      // SigState of the file (or of the service DLL)
    std::string signer;
    std::string risk;          // why this entry looks dangerous ("" = nothing found)
    bool enabled = true;

    // Enable/disable the way Task Manager does it (Explorer\StartupApproved).
    bool canToggle = false;
    bool toggleNeedsAdmin = false;
    HKEY approvedRoot = nullptr;
    std::wstring approvedKey, approvedValue;

    std::wstring regKey;       // for "open in Registry Editor", e.g. HKEY_CURRENT_USER\Software\...\Run
    std::wstring file;         // shortcut file for startup-folder entries
    std::wstring sigPath;      // file whose signature is checked (exe or service DLL); scan-internal

    // Services
    std::string serviceName, startType, account, serviceDll;
    uint32_t servicePid = 0;
    bool serviceRunning = false;

    // Scheduled tasks
    std::string trigger, author, lastRun;
    int32_t lastResult = 0;
    bool hasLastRun = false;
};

struct AutoScan {
    std::vector<AutoCategory> categories;
    std::vector<AutoEntry> entries;
    double tookMs = 0;
    bool elevated = false;
};

// Takes a second or so (COM, registry, signature checks in parallel): call from a
// worker thread that has called CoInitializeEx (MTA).
AutoScan ScanAutostart();
bool SetStartupApproved(AutoEntry& e, bool enable, std::string& error);
void OpenInRegedit(const std::wstring& key);
