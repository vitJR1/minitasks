#include "autoruns.h"

#include <objbase.h>
#include <shellapi.h>
#include <shlobj.h>
#include <shobjidl.h>
#include <taskschd.h>
#include <wbemidl.h>
#include <wrl/client.h>

#include <algorithm>
#include <atomic>
#include <thread>
#include <unordered_map>
#include <unordered_set>
#include <mutex>

#include "elevation.h"
#include "security.h"
#include "signature.h"
#include "util.h"

using Microsoft::WRL::ComPtr;

namespace {

constexpr wchar_t kApproved[] = L"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\StartupApproved\\";

std::wstring Expand(const std::wstring& s) {
    if (s.find(L'%') == std::wstring::npos) return s;
    wchar_t buf[4096];
    DWORD n = ExpandEnvironmentStringsW(s.c_str(), buf, (DWORD)std::size(buf));
    return (n > 0 && n <= std::size(buf)) ? std::wstring(buf) : s;
}

std::wstring Trim(std::wstring s) {
    while (!s.empty() && iswspace(s.back())) s.pop_back();
    size_t i = 0;
    while (i < s.size() && iswspace(s[i])) ++i;
    return s.substr(i);
}

bool IsFile(const std::wstring& p) {
    const DWORD a = GetFileAttributesW(p.c_str());
    return a != INVALID_FILE_ATTRIBUTES && !(a & FILE_ATTRIBUTE_DIRECTORY);
}

std::wstring WindowsDir() {
    wchar_t buf[MAX_PATH];
    GetWindowsDirectoryW(buf, MAX_PATH);
    return buf;
}

// Executable of a command line: handles quotes, unquoted paths with spaces,
// environment variables, \SystemRoot\ and \??\ prefixes, bare names on PATH.
std::wstring ResolveExe(const std::wstring& raw) {
    std::wstring cmd = Trim(Expand(raw));
    if (cmd.empty()) return {};
    std::wstring path;
    if (cmd[0] == L'"') {
        size_t e = cmd.find(L'"', 1);
        path = cmd.substr(1, e == std::wstring::npos ? std::wstring::npos : e - 1);
    } else {
        // "C:\Program Files\App\app.exe -x": grow the candidate up to each space.
        for (size_t pos = 0;;) {
            size_t sp = cmd.find(L' ', pos);
            std::wstring cand = cmd.substr(0, sp);
            if (IsFile(cand)) { path = cand; break; }
            if (IsFile(cand + L".exe")) { path = cand + L".exe"; break; }
            if (sp == std::wstring::npos) break;
            pos = sp + 1;
        }
        if (path.empty()) path = cmd.substr(0, cmd.find(L' '));
    }
    if (path.rfind(L"\\??\\", 0) == 0) path = path.substr(4);
    if (_wcsnicmp(path.c_str(), L"\\SystemRoot\\", 12) == 0) path = WindowsDir() + path.substr(11);
    if (_wcsnicmp(path.c_str(), L"system32\\", 9) == 0) path = WindowsDir() + L"\\" + path;
    if (path.find(L'\\') == std::wstring::npos) {  // bare name: search PATH
        wchar_t found[MAX_PATH];
        if (SearchPathW(nullptr, path.c_str(), L".exe", MAX_PATH, found, nullptr)) path = found;
    }
    wchar_t lng[MAX_PATH * 2];
    if (GetLongPathNameW(path.c_str(), lng, (DWORD)std::size(lng))) path = lng;
    return path;
}

struct VersionInfo {
    std::string company, description;
};

VersionInfo ReadVersionInfo(const std::wstring& path) {
    static std::mutex m;
    static std::unordered_map<std::wstring, VersionInfo> cache;
    const std::wstring key = ToLowerW(path);
    {
        std::lock_guard lock(m);
        if (auto it = cache.find(key); it != cache.end()) return it->second;
    }
    VersionInfo vi;
    struct Store {
        const std::wstring& k;
        VersionInfo& v;
        ~Store() {
            std::lock_guard lock(m);
            cache[k] = v;
        }
    } store{key, vi};
    DWORD dummy = 0;
    const DWORD size = GetFileVersionInfoSizeW(path.c_str(), &dummy);
    if (!size) return vi;
    std::vector<BYTE> data(size);
    if (!GetFileVersionInfoW(path.c_str(), 0, size, data.data())) return vi;
    struct LangCp { WORD lang, cp; }* tr = nullptr;
    UINT len = 0;
    std::vector<std::wstring> prefixes;
    if (VerQueryValueW(data.data(), L"\\VarFileInfo\\Translation", (LPVOID*)&tr, &len) && tr)
        for (UINT i = 0; i < len / sizeof(LangCp); ++i) {
            wchar_t q[64];
            swprintf_s(q, L"\\StringFileInfo\\%04x%04x\\", tr[i].lang, tr[i].cp);
            prefixes.push_back(q);
        }
    prefixes.push_back(L"\\StringFileInfo\\040904b0\\");
    prefixes.push_back(L"\\StringFileInfo\\040904e4\\");
    auto query = [&](const wchar_t* field) -> std::string {
        for (const auto& p : prefixes) {
            wchar_t* val = nullptr;
            UINT vlen = 0;
            if (VerQueryValueW(data.data(), (p + field).c_str(), (LPVOID*)&val, &vlen) && val && vlen > 1) {
                std::wstring s = Trim(val);
                if (!s.empty()) return ToUtf8(s);
            }
        }
        return {};
    };
    vi.company = query(L"CompanyName");
    vi.description = query(L"FileDescription");
    return vi;
}


std::string HostName(const std::wstring& exe) {
    static const wchar_t* kHosts[] = {L"rundll32.exe", L"cmd.exe",     L"powershell.exe", L"pwsh.exe",
                                      L"wscript.exe",  L"cscript.exe", L"mshta.exe",      L"regsvr32.exe"};
    const size_t p = exe.find_last_of(L'\\');
    const std::wstring file = p == std::wstring::npos ? exe : exe.substr(p + 1);
    for (const wchar_t* h : kHosts)
        if (_wcsicmp(file.c_str(), h) == 0) return ToUtf8(h);
    return {};
}

// Fills exePath/exeKey/publisher/description/host/fileExists/microsoft from `command`.
void Describe(AutoEntry& e, const std::wstring& command) {
    const std::wstring exe = ResolveExe(command);
    e.exePath = ToUtf8(exe);
    e.exeKey = ToUtf8(ToLowerW(exe));
    e.fileExists = !exe.empty() && IsFile(exe);
    e.host = HostName(exe);
    if (e.fileExists) {
        const VersionInfo vi = ReadVersionInfo(exe);
        e.publisher = vi.company;
        if (e.description.empty()) e.description = vi.description;
        e.sigPath = exe;  // verified later, all files at once in parallel
    }
}

// StartupApproved: first byte even = enabled, odd = disabled (Task Manager's switch).
bool ReadApproved(HKEY root, const std::wstring& key, const std::wstring& value) {
    BYTE data[16] = {};
    DWORD size = sizeof(data);
    if (RegGetValueW(root, key.c_str(), value.c_str(), RRF_RT_REG_BINARY, nullptr, data, &size) != ERROR_SUCCESS ||
        size == 0)
        return true;
    return (data[0] & 1) == 0;
}

std::wstring RootName(HKEY root) { return root == HKEY_CURRENT_USER ? L"HKEY_CURRENT_USER" : L"HKEY_LOCAL_MACHINE"; }

// Patterns that malware uses to start itself.
std::string RiskOf(const AutoEntry& e) {
    std::vector<std::string> why;
    const std::string cmd = LowerUtf8(e.command);
    const std::string exe = LowerUtf8(e.exePath);
    auto has = [](const std::string& s, const char* k) { return s.find(k) != std::string::npos; };
    const bool userDir = has(exe, "\\appdata\\") || has(exe, "\\temp\\") || has(exe, "\\programdata\\") ||
                         has(exe, "\\users\\public\\");
    const SigState st = (SigState)e.sigState;
    if (const std::string m = MinerCommandLineReason(e.command); !m.empty()) why.push_back("похоже на майнер: " + m);
    if (st == SigState::Invalid) why.push_back("подпись файла недействительна");
    if (st == SigState::Unsigned && userDir) why.push_back("файл без подписи в пользовательской папке");
    if (e.host == "powershell.exe" || e.host == "pwsh.exe") {
        for (const char* k : {" -enc", " -e ", "-encodedcommand", "frombase64string", "downloadstring", "invoke-expression",
                              "iex(", "iex ", "-w hidden", "-windowstyle hidden"})
            if (has(cmd, k)) {
                why.push_back(std::string("скрытый/закодированный PowerShell («") + k + "»)");
                break;
            }
    }
    if (e.host == "mshta.exe" && has(cmd, "http")) why.push_back("mshta загружает код из интернета");
    if ((e.host == "rundll32.exe" || e.host == "regsvr32.exe") &&
        (has(cmd, "\\appdata\\") || has(cmd, "\\temp\\") || has(cmd, "\\programdata\\") || has(cmd, "http")))
        why.push_back(e.host + " запускает DLL из пользовательской папки или интернета");
    if ((e.host == "wscript.exe" || e.host == "cscript.exe") && has(cmd, "\\appdata\\")) why.push_back("скрипт из AppData");
    if (!e.microsoft && e.publisher.find("Microsoft") != std::string::npos && st != SigState::Unknown && e.fileExists)
        why.push_back("в свойствах файла написано «Microsoft», но Microsoft его не подписывала");
    std::string out;
    for (const auto& w : why) out += (out.empty() ? "" : "; ") + w;
    return out;
}

void FinishSearch(AutoEntry& e, const AutoScan& scan) {
    e.risk = RiskOf(e);
    if (!e.risk.empty()) e.microsoft = false;  // never hide a risky entry
    e.search = LowerUtf8(e.name + "\n" + e.command + "\n" + e.exePath + "\n" + e.publisher + "\n" + e.description + "\n" +
                         e.location + "\n" + e.serviceName + "\n" + e.serviceDll + "\n" + scan.categories[e.category].title);
}

// --- Registry Run keys -------------------------------------------------------

struct RunKey {
    HKEY root;
    const wchar_t* sub;
    REGSAM view;            // KEY_WOW64_64KEY / KEY_WOW64_32KEY / 0
    const char* title;
    const wchar_t* approved;  // StartupApproved subkey, nullptr = cannot toggle
};

void ScanRunKeys(AutoScan& scan) {
    static const RunKey kKeys[] = {
        {HKEY_CURRENT_USER, L"Software\\Microsoft\\Windows\\CurrentVersion\\Run", 0,
         "Реестр: HKCU\\…\\Run — текущий пользователь", L"Run"},
        {HKEY_CURRENT_USER, L"Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce", 0,
         "Реестр: HKCU\\…\\RunOnce — один раз при следующем входе", nullptr},
        {HKEY_LOCAL_MACHINE, L"Software\\Microsoft\\Windows\\CurrentVersion\\Run", KEY_WOW64_64KEY,
         "Реестр: HKLM\\…\\Run — все пользователи", L"Run"},
        {HKEY_LOCAL_MACHINE, L"Software\\Microsoft\\Windows\\CurrentVersion\\Run", KEY_WOW64_32KEY,
         "Реестр: HKLM\\WOW6432Node\\…\\Run — 32-битные программы", L"Run32"},
        {HKEY_LOCAL_MACHINE, L"Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce", KEY_WOW64_64KEY,
         "Реестр: HKLM\\…\\RunOnce", nullptr},
        {HKEY_LOCAL_MACHINE, L"Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce", KEY_WOW64_32KEY,
         "Реестр: HKLM\\WOW6432Node\\…\\RunOnce", nullptr},
        {HKEY_CURRENT_USER, L"Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer\\Run", 0,
         "Политики: HKCU\\…\\Policies\\Explorer\\Run", nullptr},
        {HKEY_LOCAL_MACHINE, L"Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer\\Run", KEY_WOW64_64KEY,
         "Политики: HKLM\\…\\Policies\\Explorer\\Run", nullptr},
    };
    for (const RunKey& k : kKeys) {
        std::wstring regPath = RootName(k.root) + L"\\" + k.sub;
        if (k.view == KEY_WOW64_32KEY) {
            regPath = RootName(k.root) + L"\\SOFTWARE\\WOW6432Node\\" + std::wstring(k.sub).substr(9);  // drop "Software\"
        }
        const int cat = (int)scan.categories.size();
        scan.categories.push_back({k.title, ToUtf8(regPath), AutoKind::Registry});

        HKEY h;
        if (RegOpenKeyExW(k.root, k.sub, 0, KEY_READ | k.view, &h) != ERROR_SUCCESS) continue;
        for (DWORD i = 0;; ++i) {
            wchar_t name[512];
            DWORD nameLen = (DWORD)std::size(name);
            BYTE data[8192];
            DWORD dataLen = sizeof(data) - sizeof(wchar_t);
            DWORD type = 0;
            const LSTATUS st = RegEnumValueW(h, i, name, &nameLen, nullptr, &type, data, &dataLen);
            if (st == ERROR_NO_MORE_ITEMS) break;
            if (st != ERROR_SUCCESS || (type != REG_SZ && type != REG_EXPAND_SZ)) continue;
            data[dataLen] = data[dataLen + 1] = 0;
            const std::wstring value(name, nameLen);
            const std::wstring command = reinterpret_cast<const wchar_t*>(data);

            AutoEntry e;
            e.kind = AutoKind::Registry;
            e.category = cat;
            e.name = ToUtf8(value.empty() ? L"(по умолчанию)" : value);
            e.command = ToUtf8(command);
            e.location = ToUtf8(regPath + L" → " + value);
            e.regKey = regPath;
            Describe(e, command);
            if (k.approved) {
                e.canToggle = true;
                e.toggleNeedsAdmin = k.root == HKEY_LOCAL_MACHINE;
                e.approvedRoot = k.root;
                e.approvedKey = std::wstring(kApproved) + k.approved;
                e.approvedValue = value;
                e.enabled = ReadApproved(k.root, e.approvedKey, value);
            }
            scan.entries.push_back(std::move(e));
        }
        RegCloseKey(h);
    }
}

// --- Startup folders ---------------------------------------------------------

bool ResolveShortcut(const std::wstring& lnk, std::wstring& target, std::wstring& args) {
    ComPtr<IShellLinkW> sl;
    if (FAILED(CoCreateInstance(CLSID_ShellLink, nullptr, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(&sl)))) return false;
    ComPtr<IPersistFile> pf;
    if (FAILED(sl.As(&pf)) || FAILED(pf->Load(lnk.c_str(), STGM_READ))) return false;
    wchar_t buf[MAX_PATH * 2] = {};
    WIN32_FIND_DATAW fd;
    if (SUCCEEDED(sl->GetPath(buf, (int)std::size(buf), &fd, SLGP_RAWPATH))) target = Expand(buf);
    wchar_t a[4096] = {};
    if (SUCCEEDED(sl->GetArguments(a, (int)std::size(a)))) args = a;
    return true;
}

void ScanStartupFolder(AutoScan& scan, REFKNOWNFOLDERID id, bool common) {
    PWSTR dir = nullptr;
    if (FAILED(SHGetKnownFolderPath(id, 0, nullptr, &dir))) return;
    const std::wstring folder = dir;
    CoTaskMemFree(dir);
    const int cat = (int)scan.categories.size();
    scan.categories.push_back({common ? "Папка автозагрузки — все пользователи" : "Папка автозагрузки — текущий пользователь",
                               ToUtf8(folder), AutoKind::StartupFolder});
    WIN32_FIND_DATAW fd;
    HANDLE h = FindFirstFileW((folder + L"\\*").c_str(), &fd);
    if (h == INVALID_HANDLE_VALUE) return;
    do {
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) continue;
        const std::wstring file = fd.cFileName;
        if (_wcsicmp(file.c_str(), L"desktop.ini") == 0) continue;
        const std::wstring full = folder + L"\\" + file;
        std::wstring target = full, args;
        const bool lnk = file.size() > 4 && _wcsicmp(file.c_str() + file.size() - 4, L".lnk") == 0;
        if (lnk) ResolveShortcut(full, target, args);

        AutoEntry e;
        e.kind = AutoKind::StartupFolder;
        e.category = cat;
        e.name = ToUtf8(lnk ? file.substr(0, file.size() - 4) : file);
        e.command = ToUtf8(target.empty() ? full : (L"\"" + target + L"\"" + (args.empty() ? L"" : L" " + args)));
        e.location = ToUtf8(full);
        e.file = full;
        Describe(e, target.empty() ? full : L"\"" + target + L"\"");
        e.canToggle = true;
        e.toggleNeedsAdmin = common;
        e.approvedRoot = common ? HKEY_LOCAL_MACHINE : HKEY_CURRENT_USER;
        e.approvedKey = std::wstring(kApproved) + L"StartupFolder";
        e.approvedValue = file;
        e.enabled = ReadApproved(e.approvedRoot, e.approvedKey, file);
        scan.entries.push_back(std::move(e));
    } while (FindNextFileW(h, &fd));
    FindClose(h);
}

// --- Winlogon ----------------------------------------------------------------

void ScanWinlogon(AutoScan& scan) {
    const wchar_t* key = L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon";
    const int cat = (int)scan.categories.size();
    scan.categories.push_back({"Winlogon — оболочка и программы входа в систему",
                               "HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon",
                               AutoKind::Winlogon});
    for (const wchar_t* value : {L"Shell", L"Userinit"}) {
        for (HKEY root : {HKEY_LOCAL_MACHINE, HKEY_CURRENT_USER}) {
            wchar_t buf[2048];
            DWORD size = sizeof(buf);
            if (RegGetValueW(root, key, value, RRF_RT_REG_SZ, nullptr, buf, &size) != ERROR_SUCCESS) continue;
            std::wstring list = buf;
            for (size_t pos = 0; pos <= list.size();) {  // comma-separated
                size_t comma = list.find(L',', pos);
                std::wstring part = Trim(list.substr(pos, comma == std::wstring::npos ? std::wstring::npos : comma - pos));
                pos = comma == std::wstring::npos ? list.size() + 1 : comma + 1;
                if (part.empty()) continue;
                AutoEntry e;
                e.kind = AutoKind::Winlogon;
                e.category = cat;
                e.name = ToUtf8(std::wstring(value));
                e.command = ToUtf8(part);
                e.regKey = RootName(root) + L"\\" + key;
                e.location = ToUtf8(e.regKey + L" → " + value);
                Describe(e, part);
                scan.entries.push_back(std::move(e));
            }
        }
    }
}

// --- Scheduled tasks ---------------------------------------------------------

std::string FormatDate(DATE d) {
    SYSTEMTIME st;
    if (d < 2 || !VariantTimeToSystemTime(d, &st) || st.wYear < 2000) return {};
    char buf[32];
    snprintf(buf, sizeof(buf), "%02u.%02u.%04u %02u:%02u", st.wDay, st.wMonth, st.wYear, st.wHour, st.wMinute);
    return buf;
}

std::string Bstr(BSTR b) {
    std::string s = b ? ToUtf8(std::wstring(b, SysStringLen(b))) : std::string();
    SysFreeString(b);
    return s;
}

const char* TriggerName(TASK_TRIGGER_TYPE2 t) {
    switch (t) {
        case TASK_TRIGGER_LOGON: return "при входе";
        case TASK_TRIGGER_BOOT: return "при загрузке";
        case TASK_TRIGGER_TIME: return "однократно по времени";
        case TASK_TRIGGER_DAILY: return "ежедневно";
        case TASK_TRIGGER_WEEKLY: return "еженедельно";
        case TASK_TRIGGER_MONTHLY:
        case TASK_TRIGGER_MONTHLYDOW: return "ежемесячно";
        case TASK_TRIGGER_IDLE: return "при простое";
        case TASK_TRIGGER_REGISTRATION: return "при создании задачи";
        case TASK_TRIGGER_EVENT: return "по событию журнала";
        case TASK_TRIGGER_SESSION_STATE_CHANGE: return "при смене сеанса (блокировка, подключение)";
        default: return "особый триггер";
    }
}

void ScanTaskFolder(AutoScan& scan, int cat, int catOther, ITaskFolder* folder, int depth) {
    ComPtr<IRegisteredTaskCollection> tasks;
    if (SUCCEEDED(folder->GetTasks(TASK_ENUM_HIDDEN, &tasks))) {
        LONG count = 0;
        tasks->get_Count(&count);
        for (LONG i = 1; i <= count; ++i) {
            VARIANT idx;
            VariantInit(&idx);
            idx.vt = VT_I4;
            idx.lVal = i;
            ComPtr<IRegisteredTask> task;
            if (FAILED(tasks->get_Item(idx, &task))) continue;
            ComPtr<ITaskDefinition> def;
            if (FAILED(task->get_Definition(&def))) continue;

            std::string trigger;
            bool atStartup = false;
            ComPtr<ITriggerCollection> triggers;
            if (SUCCEEDED(def->get_Triggers(&triggers))) {
                LONG tc = 0;
                triggers->get_Count(&tc);
                for (LONG t = 1; t <= tc; ++t) {
                    ComPtr<ITrigger> tr;
                    TASK_TRIGGER_TYPE2 type;
                    if (FAILED(triggers->get_Item(t, &tr)) || FAILED(tr->get_Type(&type))) continue;
                    if (type == TASK_TRIGGER_LOGON || type == TASK_TRIGGER_BOOT) atStartup = true;
                    const char* name = TriggerName(type);
                    if (trigger.find(name) == std::string::npos) trigger += (trigger.empty() ? "" : ", ") + std::string(name);
                }
            }
            if (trigger.empty()) trigger = "без триггера (запуск вручную или другой программой)";

            AutoEntry e;
            e.kind = AutoKind::Task;
            e.category = atStartup ? cat : catOther;
            BSTR b = nullptr;
            task->get_Name(&b);
            e.name = Bstr(b);
            b = nullptr;
            task->get_Path(&b);
            const std::string path = Bstr(b);
            e.location = "Планировщик заданий: " + path;
            e.trigger = trigger;
            VARIANT_BOOL en = VARIANT_TRUE;
            task->get_Enabled(&en);
            e.enabled = en != VARIANT_FALSE;
            DATE last = 0;
            if (SUCCEEDED(task->get_LastRunTime(&last))) e.lastRun = FormatDate(last);
            LONG result = 0;
            if (SUCCEEDED(task->get_LastTaskResult(&result))) {
                e.lastResult = result;
                e.hasLastRun = !e.lastRun.empty();
            }
            ComPtr<IRegistrationInfo> reg;
            if (SUCCEEDED(def->get_RegistrationInfo(&reg))) {
                b = nullptr;
                reg->get_Author(&b);
                e.author = Bstr(b);
            }

            std::wstring firstExe;
            ComPtr<IActionCollection> actions;
            if (SUCCEEDED(def->get_Actions(&actions))) {
                LONG ac = 0;
                actions->get_Count(&ac);
                for (LONG a = 1; a <= ac; ++a) {
                    ComPtr<IAction> action;
                    TASK_ACTION_TYPE type;
                    if (FAILED(actions->get_Item(a, &action)) || FAILED(action->get_Type(&type))) continue;
                    if (!e.command.empty()) e.command += "  ;  ";
                    if (type == TASK_ACTION_EXEC) {
                        ComPtr<IExecAction> exec;
                        if (FAILED(action.As(&exec))) continue;
                        BSTR p = nullptr, args = nullptr;
                        exec->get_Path(&p);
                        exec->get_Arguments(&args);
                        std::wstring wp = p ? std::wstring(p, SysStringLen(p)) : L"";
                        std::wstring wa = args ? std::wstring(args, SysStringLen(args)) : L"";
                        SysFreeString(p);
                        SysFreeString(args);
                        if (firstExe.empty()) firstExe = wp;
                        e.command += ToUtf8(wp + (wa.empty() ? L"" : L" " + wa));
                    } else if (type == TASK_ACTION_COM_HANDLER) {
                        e.command += "COM-обработчик";
                    } else {
                        e.command += "другое действие";
                    }
                }
            }
            if (!firstExe.empty()) {
                const std::wstring exe = Trim(firstExe);
                Describe(e, exe.size() && exe[0] == L'"' ? exe : L"\"" + exe + L"\"");
            } else {
                e.fileExists = true;
            }
            // COM-handler tasks of Windows have no file to verify; trust the folder only for them.
            if (firstExe.empty() && path.rfind("\\Microsoft\\", 0) == 0) e.microsoft = true;
            scan.entries.push_back(std::move(e));
        }
    }
    if (depth > 12) return;
    ComPtr<ITaskFolderCollection> subs;
    if (FAILED(folder->GetFolders(0, &subs))) return;
    LONG count = 0;
    subs->get_Count(&count);
    for (LONG i = 1; i <= count; ++i) {
        VARIANT idx;
        VariantInit(&idx);
        idx.vt = VT_I4;
        idx.lVal = i;
        ComPtr<ITaskFolder> sub;
        if (SUCCEEDED(subs->get_Item(idx, &sub))) ScanTaskFolder(scan, cat, catOther, sub.Get(), depth + 1);
    }
}

void ScanTasks(AutoScan& scan) {
    const int cat = (int)scan.categories.size();
    scan.categories.push_back({"Планировщик заданий — при входе и при загрузке", "taskschd.msc", AutoKind::Task});
    const int catOther = (int)scan.categories.size();
    scan.categories.push_back({"Планировщик заданий — по расписанию, событиям и прочие", "taskschd.msc", AutoKind::Task});
    ComPtr<ITaskService> svc;
    if (FAILED(CoCreateInstance(CLSID_TaskScheduler, nullptr, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(&svc)))) return;
    VARIANT empty;
    VariantInit(&empty);
    if (FAILED(svc->Connect(empty, empty, empty, empty))) return;
    ComPtr<ITaskFolder> root;
    BSTR rootPath = SysAllocString(L"\\");
    const HRESULT hr = svc->GetFolder(rootPath, &root);
    SysFreeString(rootPath);
    if (SUCCEEDED(hr)) ScanTaskFolder(scan, cat, catOther, root.Get(), 0);
}

// --- Services ----------------------------------------------------------------

std::wstring ServiceDll(const std::wstring& service) {
    for (const wchar_t* sub : {L"\\Parameters", L""}) {
        const std::wstring key = L"SYSTEM\\CurrentControlSet\\Services\\" + service + sub;
        wchar_t buf[MAX_PATH * 2];
        DWORD size = sizeof(buf);
        if (RegGetValueW(HKEY_LOCAL_MACHINE, key.c_str(), L"ServiceDll",
                         RRF_RT_REG_SZ | RRF_RT_REG_EXPAND_SZ | RRF_NOEXPAND, nullptr, buf, &size) == ERROR_SUCCESS)
            return Expand(buf);
    }
    return {};
}

const char* StartTypeName(DWORD t, bool delayed) {
    switch (t) {
        case SERVICE_BOOT_START: return "При загрузке ядра (boot)";
        case SERVICE_SYSTEM_START: return "При инициализации системы";
        case SERVICE_AUTO_START: return delayed ? "Автоматически (отложенный)" : "Автоматически";
        case SERVICE_DEMAND_START: return "Вручную";
        case SERVICE_DISABLED: return "Отключена";
        default: return "?";
    }
}

// Services (drivers=false) or kernel drivers (drivers=true): everything that
// starts automatically plus everything running right now.
void ScanServiceList(AutoScan& scan, bool drivers) {
    const int catAuto = (int)scan.categories.size();
    scan.categories.push_back({drivers ? "Драйверы — загружаются при старте системы" : "Службы — автоматический запуск",
                               drivers ? "HKLM\\SYSTEM\\CurrentControlSet\\Services" : "services.msc", AutoKind::Service});
    const int catOther = (int)scan.categories.size();
    scan.categories.push_back({drivers ? "Драйверы — загружены по требованию" : "Службы — работают, запущены вручную или по триггеру",
                               drivers ? "HKLM\\SYSTEM\\CurrentControlSet\\Services" : "services.msc", AutoKind::Service});
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_ENUMERATE_SERVICE | SC_MANAGER_CONNECT);
    if (!scm) return;
    HKEY services = nullptr;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Services", 0, KEY_READ, &services) != ERROR_SUCCESS) {
        CloseServiceHandle(scm);
        return;
    }
    // The buffer may not exceed 256 KB (RPC limit), so read in pages and
    // handle each page before asking for the next one.
    std::vector<BYTE> buf(64 * 1024);
    DWORD resume = 0;
    for (bool more = true; more;) {
    DWORD needed = 0, count = 0;
    const BOOL ok = EnumServicesStatusExW(scm, SC_ENUM_PROCESS_INFO, drivers ? SERVICE_DRIVER : SERVICE_WIN32,
                                          SERVICE_STATE_ALL, buf.data(), (DWORD)buf.size(), &needed, &count, &resume, nullptr);
    more = !ok && GetLastError() == ERROR_MORE_DATA;
    if (!ok && !more) break;
    auto* list = reinterpret_cast<ENUM_SERVICE_STATUS_PROCESSW*>(buf.data());
    for (DWORD i = 0; i < count; ++i) {
        const ENUM_SERVICE_STATUS_PROCESSW& s = list[i];
        const bool running = s.ServiceStatusProcess.dwCurrentState == SERVICE_RUNNING;
        // Configuration straight from the registry: much faster than asking the
        // service manager four times per service (and most drivers are skipped).
        HKEY key = nullptr;
        if (RegOpenKeyExW(services, s.lpServiceName, 0, KEY_READ, &key) != ERROR_SUCCESS) continue;
        auto dword = [&](const wchar_t* v, DWORD def) {
            DWORD d = def, sz = sizeof(d);
            RegGetValueW(key, nullptr, v, RRF_RT_REG_DWORD, nullptr, &d, &sz);
            return d;
        };
        auto str = [&](const wchar_t* v) {
            wchar_t b[2048];
            DWORD sz = sizeof(b);
            if (RegGetValueW(key, nullptr, v, RRF_RT_REG_SZ | RRF_RT_REG_EXPAND_SZ | RRF_NOEXPAND, nullptr, b, &sz) != ERROR_SUCCESS)
                return std::wstring();
            return std::wstring(b);
        };
        DWORD startType = dword(L"Start", SERVICE_DEMAND_START);
        // Boot/system drivers that are not loaded now: either loaded at boot and
        // unloaded since (early-launch antimalware) or meant for hardware that is not
        // there. Only the service manager tells them apart; ask it for these few.
        if (drivers && startType <= SERVICE_SYSTEM_START && !running) {
            if (SC_HANDLE h = OpenServiceW(scm, s.lpServiceName, SERVICE_QUERY_CONFIG)) {
                BYTE cb[8192];
                DWORD need = 0;
                if (QueryServiceConfigW(h, reinterpret_cast<QUERY_SERVICE_CONFIGW*>(cb), sizeof(cb), &need))
                    startType = reinterpret_cast<QUERY_SERVICE_CONFIGW*>(cb)->dwStartType;
                CloseServiceHandle(h);
            }
        }
        const bool autoStart = startType <= SERVICE_AUTO_START;
        if (!autoStart && !running) {
            RegCloseKey(key);
            continue;
        }
        const bool delayedStart = dword(L"DelayedAutostart", 0) != 0;
        HKEY trig = nullptr;
        const bool triggered = RegOpenKeyExW(key, L"TriggerInfo", 0, KEY_READ, &trig) == ERROR_SUCCESS;
        if (trig) RegCloseKey(trig);
        std::string desc;
        if (const std::wstring d = str(L"Description"); !d.empty() && d[0] != L'@') desc = ToUtf8(d);
        const std::wstring imagePath = str(L"ImagePath"), account = str(L"ObjectName");
        RegCloseKey(key);

        AutoEntry e;
        e.kind = AutoKind::Service;
        e.category = autoStart ? catAuto : catOther;
        e.name = ToUtf8(s.lpDisplayName);
        e.serviceName = ToUtf8(s.lpServiceName);
        std::wstring bin = imagePath;
        if (drivers && bin.empty()) bin = L"System32\\drivers\\" + std::wstring(s.lpServiceName) + L".sys";
        e.command = ToUtf8(bin);
        if (bin.size() > 1 && bin[0] != L'"' && bin[0] != L'\\' && bin[1] != L':' && bin.find(L'%') == std::wstring::npos &&
            _wcsnicmp(bin.c_str(), L"system32\\", 9) != 0)
            bin = L"\\SystemRoot\\" + bin;  // relative ImagePath of drivers ("System32\drivers\x.sys" form handled above)
        e.account = ToUtf8(account.empty() && !drivers ? L"LocalSystem" : account);
        e.startType = StartTypeName(startType, delayedStart);
        if (triggered) e.startType += ", по триггеру";
        e.serviceRunning = running;
        e.servicePid = drivers ? 0 : s.ServiceStatusProcess.dwProcessId;
        e.location = (drivers ? "Драйвер «" : "Служба «") + e.serviceName + "»";
        e.regKey = L"HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Services\\" + std::wstring(s.lpServiceName);
        e.description = desc;
        e.enabled = startType != SERVICE_DISABLED;
        Describe(e, bin);
        // svchost services: the code that actually runs is the ServiceDll.
        if (!drivers && e.exeKey.size() >= 11 && e.exeKey.compare(e.exeKey.size() - 11, 11, "svchost.exe") == 0) {
            const std::wstring dll = ServiceDll(s.lpServiceName);
            if (!dll.empty()) {
                e.serviceDll = ToUtf8(dll);
                const VersionInfo vi = ReadVersionInfo(dll);
                e.publisher = vi.company;
                if (e.description.empty()) e.description = vi.description;
                e.sigPath = dll;
            }
        }
        scan.entries.push_back(std::move(e));
    }
    }  // pages
    RegCloseKey(services);
    CloseServiceHandle(scm);
}

// --- Less obvious autostart points --------------------------------------------

std::vector<std::wstring> ReadMultiSz(HKEY root, const wchar_t* key, const wchar_t* value, REGSAM view = 0) {
    std::vector<std::wstring> out;
    HKEY h;
    if (RegOpenKeyExW(root, key, 0, KEY_READ | view, &h) != ERROR_SUCCESS) return out;
    DWORD type = 0, size = 0;
    if (RegQueryValueExW(h, value, nullptr, &type, nullptr, &size) == ERROR_SUCCESS && size) {
        std::vector<wchar_t> buf(size / sizeof(wchar_t) + 2, 0);
        if (RegQueryValueExW(h, value, nullptr, &type, (LPBYTE)buf.data(), &size) == ERROR_SUCCESS) {
            if (type == REG_MULTI_SZ) {
                for (const wchar_t* p = buf.data(); *p; p += wcslen(p) + 1) out.push_back(p);
            } else if (type == REG_SZ || type == REG_EXPAND_SZ) {
                out.push_back(buf.data());
            }
        }
    }
    RegCloseKey(h);
    return out;
}

void AddExtra(AutoScan& scan, int cat, std::string name, const std::wstring& command, const std::wstring& regKey,
              const std::wstring& resolveFrom) {
    AutoEntry e;
    e.kind = AutoKind::Registry;
    e.category = cat;
    e.name = std::move(name);
    e.command = ToUtf8(command);
    e.regKey = regKey;
    e.location = ToUtf8(regKey);
    Describe(e, resolveFrom);
    scan.entries.push_back(std::move(e));
}

void ScanExtras(AutoScan& scan) {
    const int cat = (int)scan.categories.size();
    scan.categories.push_back({"Прочие точки автозапуска — BootExecute, AppInit_DLLs, отладчики IFEO, Active Setup",
                               "HKLM\\SYSTEM\\…\\Session Manager, HKLM\\…\\Windows NT\\CurrentVersion", AutoKind::Registry});

    // Native programs run by smss before Windows starts (normally only autochk).
    const wchar_t* sm = L"SYSTEM\\CurrentControlSet\\Control\\Session Manager";
    for (const auto& v : ReadMultiSz(HKEY_LOCAL_MACHINE, sm, L"BootExecute")) {
        std::wstring prog = Trim(v);
        if (prog.rfind(L"autocheck ", 0) == 0) prog = prog.substr(10);
        AddExtra(scan, cat, "BootExecute: " + ToUtf8(v), v, L"HKEY_LOCAL_MACHINE\\" + std::wstring(sm),
                 WindowsDir() + L"\\System32\\" + prog.substr(0, prog.find(L' ')) + L".exe");
    }

    // AppInit_DLLs: loaded into every process that uses user32 (if enabled).
    for (REGSAM view : {KEY_WOW64_64KEY, KEY_WOW64_32KEY}) {
        const wchar_t* k = L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Windows";
        for (const auto& v : ReadMultiSz(HKEY_LOCAL_MACHINE, k, L"AppInit_DLLs", view)) {
            std::wstring list = Trim(v);
            for (size_t pos = 0; pos < list.size();) {
                size_t sep = list.find_first_of(L" ,", pos);
                std::wstring dll = list.substr(pos, sep == std::wstring::npos ? std::wstring::npos : sep - pos);
                pos = sep == std::wstring::npos ? list.size() : sep + 1;
                if (dll.empty()) continue;
                AddExtra(scan, cat, std::string("AppInit_DLLs") + (view == KEY_WOW64_32KEY ? " (32-бит)" : ""), dll,
                         L"HKEY_LOCAL_MACHINE\\" + std::wstring(k), L"\"" + Expand(dll) + L"\"");
            }
        }
    }

    // Image File Execution Options: a "Debugger" replaces the program when it starts.
    const wchar_t* ifeo = L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options";
    HKEY h;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, ifeo, 0, KEY_READ | KEY_WOW64_64KEY, &h) == ERROR_SUCCESS) {
        for (DWORD i = 0;; ++i) {
            wchar_t sub[256];
            DWORD len = (DWORD)std::size(sub);
            if (RegEnumKeyExW(h, i, sub, &len, nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS) break;
            wchar_t dbg[2048];
            DWORD size = sizeof(dbg);
            if (RegGetValueW(h, sub, L"Debugger", RRF_RT_REG_SZ, nullptr, dbg, &size) == ERROR_SUCCESS && dbg[0])
                AddExtra(scan, cat, "Отладчик IFEO для " + ToUtf8(sub), dbg,
                         L"HKEY_LOCAL_MACHINE\\" + std::wstring(ifeo) + L"\\" + sub, dbg);
        }
        RegCloseKey(h);
    }

    // Active Setup: runs once per user at logon (StubPath).
    for (REGSAM view : {KEY_WOW64_64KEY, KEY_WOW64_32KEY}) {
        const wchar_t* as = L"SOFTWARE\\Microsoft\\Active Setup\\Installed Components";
        if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, as, 0, KEY_READ | view, &h) != ERROR_SUCCESS) continue;
        for (DWORD i = 0;; ++i) {
            wchar_t sub[256];
            DWORD len = (DWORD)std::size(sub);
            if (RegEnumKeyExW(h, i, sub, &len, nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS) break;
            wchar_t stub[2048], name[512] = {};
            DWORD size = sizeof(stub);
            if (RegGetValueW(h, sub, L"StubPath", RRF_RT_REG_SZ | RRF_RT_REG_EXPAND_SZ | RRF_NOEXPAND, nullptr, stub, &size) !=
                    ERROR_SUCCESS || !stub[0])
                continue;
            DWORD nsize = sizeof(name);
            RegGetValueW(h, sub, nullptr, RRF_RT_REG_SZ, nullptr, name, &nsize);
            const std::wstring base = view == KEY_WOW64_32KEY ? L"HKEY_LOCAL_MACHINE\\SOFTWARE\\WOW6432Node\\Microsoft\\Active Setup\\Installed Components\\"
                                                               : L"HKEY_LOCAL_MACHINE\\" + std::wstring(as) + L"\\";
            AddExtra(scan, cat, "Active Setup: " + ToUtf8(name[0] ? name : sub), stub, base + sub, stub);
        }
        RegCloseKey(h);
    }
}

// --- WMI event subscriptions (a classic hidden persistence spot) -------------

void ScanWmi(AutoScan& scan) {
    const int cat = (int)scan.categories.size();
    scan.categories.push_back({"WMI-подписки — команды и скрипты по событиям", "root\\subscription", AutoKind::Registry});
    ComPtr<IWbemLocator> loc;
    if (FAILED(CoCreateInstance(CLSID_WbemLocator, nullptr, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(&loc)))) return;
    ComPtr<IWbemServices> svc;
    BSTR ns = SysAllocString(L"ROOT\\subscription");
    const HRESULT hr = loc->ConnectServer(ns, nullptr, nullptr, nullptr, 0, nullptr, nullptr, &svc);
    SysFreeString(ns);
    if (FAILED(hr)) {
        scan.categories[cat].note = "нет доступа (нужны права администратора)";
        return;
    }
    CoSetProxyBlanket(svc.Get(), RPC_C_AUTHN_WINNT, RPC_C_AUTHZ_NONE, nullptr, RPC_C_AUTHN_LEVEL_CALL,
                      RPC_C_IMP_LEVEL_IMPERSONATE, nullptr, EOAC_NONE);
    struct Q {
        const wchar_t* cls;
        const wchar_t* field1;
        const wchar_t* field2;
    };
    for (const Q& q : {Q{L"CommandLineEventConsumer", L"CommandLineTemplate", L"ExecutablePath"},
                       Q{L"ActiveScriptEventConsumer", L"ScriptFileName", L"ScriptText"}}) {
        ComPtr<IEnumWbemClassObject> en;
        BSTR lang = SysAllocString(L"WQL");
        BSTR query = SysAllocString((std::wstring(L"SELECT * FROM ") + q.cls).c_str());
        const HRESULT qr = svc->ExecQuery(lang, query, WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_RETURN_IMMEDIATELY, nullptr, &en);
        SysFreeString(lang);
        SysFreeString(query);
        if (FAILED(qr)) continue;
        for (;;) {
            ComPtr<IWbemClassObject> obj;
            ULONG got = 0;
            if (en->Next(5000, 1, &obj, &got) != S_OK || !got) break;
            auto get = [&](const wchar_t* f) {
                VARIANT v;
                VariantInit(&v);
                std::wstring out;
                if (SUCCEEDED(obj->Get(f, 0, &v, nullptr, nullptr)) && v.vt == VT_BSTR && v.bstrVal) out = v.bstrVal;
                VariantClear(&v);
                return out;
            };
            std::wstring a = get(q.field1), b = get(q.field2);
            std::wstring command = !a.empty() ? a : b;
            if (command.size() > 2000) command.resize(2000);
            AutoEntry e;
            e.kind = AutoKind::Registry;
            e.category = cat;
            e.name = ToUtf8(get(L"Name")) + " (" + ToUtf8(q.cls) + ")";
            e.command = ToUtf8(command);
            e.location = "WMI root\\subscription: " + ToUtf8(q.cls);
            Describe(e, !b.empty() && q.field2 == std::wstring(L"ExecutablePath") ? L"\"" + b + L"\"" : command);
            scan.entries.push_back(std::move(e));
        }
    }
}

}  // namespace

namespace {

// Appends a section scanned separately, shifting its category indices.
void Merge(AutoScan& dst, AutoScan&& part) {
    const int off = (int)dst.categories.size();
    for (auto& c : part.categories) dst.categories.push_back(std::move(c));
    for (auto& e : part.entries) {
        e.category += off;
        dst.entries.push_back(std::move(e));
    }
}

// Runs `fn` on its own thread with COM initialized.
template <class Fn>
std::thread Section(AutoScan& out, Fn fn) {
    return std::thread([&out, fn] {
        CoInitializeEx(nullptr, COINIT_MULTITHREADED);
        fn(out);
        CoUninitialize();
    });
}

// Signature checks dominate the scan: verify every distinct file once, in parallel.
void VerifySignatures(AutoScan& scan) {
    std::vector<std::wstring> files;
    {
        std::unordered_set<std::wstring> seen;
        for (const AutoEntry& e : scan.entries)
            if (!e.sigPath.empty() && seen.insert(ToLowerW(e.sigPath)).second) files.push_back(e.sigPath);
    }
    std::vector<SigInfo> results(files.size());
    std::atomic<size_t> next{0};
    const unsigned n = std::clamp(std::thread::hardware_concurrency(), 2u, 8u);
    std::vector<std::thread> pool;
    for (unsigned i = 0; i < n; ++i)
        pool.emplace_back([&] {
            for (size_t k; (k = next++) < files.size();) results[k] = signature::Verify(files[k]);
        });
    for (auto& t : pool) t.join();
    std::unordered_map<std::wstring, size_t> index;
    for (size_t i = 0; i < files.size(); ++i) index[ToLowerW(files[i])] = i;
    for (AutoEntry& e : scan.entries) {
        if (e.sigPath.empty()) continue;
        const SigInfo& sig = results[index[ToLowerW(e.sigPath)]];
        e.sigState = (uint8_t)sig.state;
        e.signer = sig.signer;
        e.microsoft = signature::IsMicrosoft(sig);
        e.sigPath.clear();
    }
}

}  // namespace

AutoScan ScanAutostart() {
    const double start = NowSeconds();
    AutoScan scan;
    scan.elevated = IsElevated();
    // Independent sources in parallel; merged back in a fixed order.
    AutoScan tasks, services, drivers;
    std::thread tTasks = Section(tasks, [](AutoScan& s) { ScanTasks(s); });
    std::thread tServices = Section(services, [](AutoScan& s) { ScanServiceList(s, false); });
    std::thread tDrivers = Section(drivers, [](AutoScan& s) { ScanServiceList(s, true); });
    ScanRunKeys(scan);
    ScanStartupFolder(scan, FOLDERID_Startup, false);
    ScanStartupFolder(scan, FOLDERID_CommonStartup, true);
    ScanWinlogon(scan);
    ScanExtras(scan);
    AutoScan wmi;
    ScanWmi(wmi);
    const double tCollectMain = NowSeconds();
    tTasks.join();
    tServices.join();
    tDrivers.join();
    const double tCollect = NowSeconds();
    Merge(scan, std::move(tasks));
    Merge(scan, std::move(services));
    Merge(scan, std::move(drivers));
    Merge(scan, std::move(wmi));
    VerifySignatures(scan);
    const double tSig = NowSeconds();
    for (AutoEntry& e : scan.entries) FinishSearch(e, scan);
    scan.tookMs = (NowSeconds() - start) * 1000.0;
    if (wcsstr(GetCommandLineW(), L"--test-autoscan")) {
        wchar_t path[MAX_PATH];
        GetTempPathW(MAX_PATH, path);
        if (FILE* f = _wfopen((std::wstring(path) + L"minitasks-autoscan.txt").c_str(), L"a")) {
            fprintf(f, "total %.0f ms, entries %zu | main sources %.0f, all collected %.0f, signatures %.0f\n", scan.tookMs,
                    scan.entries.size(), (tCollectMain - start) * 1000, (tCollect - start) * 1000, (tSig - tCollect) * 1000);
            fclose(f);
        }
    }
    return scan;
}

bool SetStartupApproved(AutoEntry& e, bool enable, std::string& error) {
    if (!e.canToggle) return false;
    BYTE data[12] = {};
    data[0] = enable ? 0x02 : 0x03;
    if (!enable) {
        FILETIME ft;
        GetSystemTimeAsFileTime(&ft);
        memcpy(data + 4, &ft, sizeof(ft));
    }
    const LSTATUS st = RegSetKeyValueW(e.approvedRoot, e.approvedKey.c_str(), e.approvedValue.c_str(), REG_BINARY, data,
                                       sizeof(data));
    if (st != ERROR_SUCCESS) {
        error = st == ERROR_ACCESS_DENIED ? "Нужны права администратора" : "Не удалось изменить запись (" + std::to_string(st) + ")";
        return false;
    }
    e.enabled = enable;
    return true;
}

// Registry Editor opens at its LastKey; it is prefixed with the localized
// "Computer" node, so reuse whatever prefix the current value has.
void OpenInRegedit(const std::wstring& key) {
    const wchar_t* applet = L"Software\\Microsoft\\Windows\\CurrentVersion\\Applets\\Regedit";
    wchar_t buf[1024] = {};
    DWORD size = sizeof(buf);
    std::wstring prefix;
    if (RegGetValueW(HKEY_CURRENT_USER, applet, L"LastKey", RRF_RT_REG_SZ, nullptr, buf, &size) == ERROR_SUCCESS) {
        std::wstring last = buf;
        size_t p = last.find(L"\\HKEY_");
        if (p != std::wstring::npos) prefix = last.substr(0, p + 1);
        else if (last.rfind(L"HKEY_", 0) != 0 && last.find(L'\\') == std::wstring::npos) prefix = last + L"\\";
    }
    const std::wstring value = prefix + key;
    RegSetKeyValueW(HKEY_CURRENT_USER, applet, L"LastKey", REG_SZ, value.c_str(), (DWORD)((value.size() + 1) * sizeof(wchar_t)));
    ShellExecuteW(nullptr, L"open", L"regedit.exe", L"-m", nullptr, SW_SHOWNORMAL);
}
