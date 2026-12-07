#include "security.h"

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <iphlpapi.h>
#include <psapi.h>

#include <algorithm>
#include <cmath>
#include <ctime>

#include "launch_log.h"
#include "launch_tracker.h"
#include "signature.h"
#include "util.h"

namespace {

constexpr double kSlowTauSec = 300;          // "long load" average
constexpr float kLongCpu = 8.0f;             // % of the machine, background process
constexpr float kLongGpu = 20.0f;            // % of the GPU
constexpr double kLongForSec = 600;          // must hold for 10 min
constexpr double kHiddenTauSec = 30;
constexpr float kHiddenCpu = 15.0f;          // CPU % nobody visible accounts for
constexpr double kHiddenForSec = 120;
constexpr double kAwayAfterSec = 120;        // no input this long = user is away
constexpr int kLogDays = 7;
constexpr size_t kLogMax = 2000;

const uint16_t kPoolPorts[] = {3333, 3334, 3335, 3336, 3357, 4444, 5555, 5556, 5588, 6666, 7777, 10128,
                               10343, 13333, 14433, 14444, 17777, 20580, 45560, 45700};

const char* kMinerArgs[] = {"stratum+tcp://", "stratum+ssl://", "stratum2+tcp://", "stratum1+tcp://", "--donate-level",
                            "--cpu-max-threads-hint", "--max-cpu-usage", "--randomx", "-a rx/0", "--algo=rx", "--algo rx",
                            "--coin=monero", "--coin monero", "--nicehash", "-o pool.", "--url=pool.", "--url pool."};
const char* kMinerNames[] = {"xmrig", "xmr-stak", "nbminer", "t-rex.exe", "lolminer", "gminer.exe", "phoenixminer",
                             "teamredminer", "nanominer", "srbminer", "ethminer", "cpuminer", "minerd.exe", "ccminer",
                             "bminer", "wildrig", "excavator.exe"};
const char* kPools[] = {"nanopool.org", "supportxmr.com", "minexmr.com", "moneroocean.stream", "hashvault.pro",
                        "2miners.com", "f2pool.com", "unmineable.com", "herominers.com", "nicehash.com", "ethermine.org",
                        "c3pool.com", "xmrpool.eu", "kryptex", "viabtc", "antpool", "poolin", "flexpool", "woolypooly",
                        "zergpool", "zpool.ca", "miningpoolhub", "rplant.xyz", "mining-dutch", "gulf.moneroocean"};

// System executables that must live in a fixed place.
struct SysExe {
    const char* name;
    const wchar_t* dirs[3];  // relative to the Windows directory
    const char* parent;      // expected parent (nullptr = any)
};
const SysExe kSystem[] = {
    {"svchost.exe", {L"System32", L"SysWOW64"}, "services.exe"},
    {"csrss.exe", {L"System32"}, nullptr},
    {"smss.exe", {L"System32"}, nullptr},
    {"wininit.exe", {L"System32"}, nullptr},
    {"winlogon.exe", {L"System32"}, nullptr},
    {"services.exe", {L"System32"}, "wininit.exe"},
    {"lsass.exe", {L"System32"}, "wininit.exe"},
    {"lsaiso.exe", {L"System32"}, nullptr},
    {"explorer.exe", {L"", L"SysWOW64"}, nullptr},
    {"conhost.exe", {L"System32"}, nullptr},
    {"dllhost.exe", {L"System32", L"SysWOW64"}, nullptr},
    {"taskhostw.exe", {L"System32"}, nullptr},
    {"runtimebroker.exe", {L"System32"}, nullptr},
    {"sihost.exe", {L"System32"}, nullptr},
    {"ctfmon.exe", {L"System32", L"SysWOW64"}, nullptr},
    {"spoolsv.exe", {L"System32"}, nullptr},
    {"searchindexer.exe", {L"System32"}, nullptr},
    {"wmiprvse.exe", {L"System32\\wbem", L"SysWOW64\\wbem"}, nullptr},
    {"rundll32.exe", {L"System32", L"SysWOW64"}, nullptr},
    {"regsvr32.exe", {L"System32", L"SysWOW64"}, nullptr},
    {"fontdrvhost.exe", {L"System32"}, nullptr},
    {"dwm.exe", {L"System32"}, nullptr},
    {"taskmgr.exe", {L"System32", L"SysWOW64"}, nullptr},
    {"audiodg.exe", {L"System32"}, nullptr},
    {"smartscreen.exe", {L"System32"}, nullptr},
    {"userinit.exe", {L"System32"}, nullptr},
};

std::wstring WindowsDirLower() {
    static const std::wstring dir = [] {
        wchar_t buf[MAX_PATH];
        GetWindowsDirectoryW(buf, MAX_PATH);
        return ToLowerW(buf);
    }();
    return dir;
}

bool InUserWritableDir(const std::wstring& pathLower) {
    for (const wchar_t* d : {L"\\appdata\\", L"\\temp\\", L"\\programdata\\", L"\\users\\public\\", L"\\windows\\tasks\\"})
        if (pathLower.find(d) != std::wstring::npos) return true;
    return false;
}

int EditDistance(const std::string& a, const std::string& b) {
    if (std::abs((int)a.size() - (int)b.size()) > 1) return 2;
    std::vector<int> prev(b.size() + 1), cur(b.size() + 1);
    for (size_t j = 0; j <= b.size(); ++j) prev[j] = (int)j;
    for (size_t i = 1; i <= a.size(); ++i) {
        cur[0] = (int)i;
        for (size_t j = 1; j <= b.size(); ++j)
            cur[j] = std::min({prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (a[i - 1] == b[j - 1] ? 0 : 1)});
        prev.swap(cur);
    }
    return prev[b.size()];
}

bool PrivateOrLocal(const std::string& ip) {
    return ip.rfind("127.", 0) == 0 || ip.rfind("10.", 0) == 0 || ip.rfind("192.168.", 0) == 0 || ip == "::1" ||
           ip.rfind("169.254.", 0) == 0 || ip.rfind("fe80:", 0) == 0 || ip.rfind("fd", 0) == 0 ||
           (ip.rfind("172.", 0) == 0 && [&] {
               const int second = atoi(ip.c_str() + 4);
               return second >= 16 && second <= 31;
           }());
}

bool HotkeyTaken(UINT vk) {
    constexpr int kId = 0xB0C1;
    if (RegisterHotKey(nullptr, kId, MOD_CONTROL | MOD_NOREPEAT, vk)) {
        UnregisterHotKey(nullptr, kId);
        return false;
    }
    return GetLastError() == ERROR_HOTKEY_ALREADY_REGISTERED;
}

std::wstring FindingsPath(const std::string& date) {
    return LaunchLogDir() + L"\\findings-" + FromUtf8(date) + L".jsonl";
}

std::string Today() {
    SYSTEMTIME st;
    GetLocalTime(&st);
    char b[16];
    snprintf(b, sizeof(b), "%04u-%02u-%02u", st.wYear, st.wMonth, st.wDay);
    return b;
}

}  // namespace

std::string MinerCommandLineReason(const std::string& cmdLine) {
    if (cmdLine.empty()) return {};
    const std::string c = LowerUtf8(cmdLine);
    for (const char* a : kMinerArgs)
        if (c.find(a) != std::string::npos) return std::string("аргумент майнера «") + a + "»";
    for (const char* n : kMinerNames)
        if (c.find(n) != std::string::npos) return std::string("известный майнер «") + n + "»";
    for (const char* p : kPools)
        if (c.find(p) != std::string::npos) return std::string("адрес майнинг-пула «") + p + "»";
    // A Monero wallet as an argument is a strong sign on its own.
    std::wstring w = FromUtf8(cmdLine);
    for (size_t pos = 0; pos < w.size();) {
        size_t end = w.find_first_of(L" \t\"'=,:;", pos);
        if (end == std::wstring::npos) end = w.size();
        if (end - pos >= 90) {
            const std::string kind = CryptoAddressKind(w.substr(pos, end - pos));
            if (kind == "XMR") return "кошелёк Monero в аргументах";
        }
        pos = end + 1;
    }
    return {};
}

bool IsGameExecutable(const std::string& p) {
    static const char* kFolders[] = {"\\steamapps\\common\\", "\\epic games\\", "\\riot games\\", "\\gog galaxy\\games\\",
                                     "\\gog games\\", "\\battle.net\\", "\\blizzard\\", "\\ea games\\", "\\origin games\\",
                                     "\\ubisoft game launcher\\games\\", "\\xboxgames\\", "\\wargaming.net\\",
                                     "\\lesta\\", "\\games\\", "\\steamlibrary\\"};
    static const char* kExes[] = {"dota2.exe", "cs2.exe", "csgo.exe", "valorant.exe", "league of legends.exe",
                                  "gta5.exe", "gta5_enhanced.exe", "rdr2.exe", "eldenring.exe", "cyberpunk2077.exe",
                                  "r5apex.exe", "tslgame.exe", "overwatch.exe", "wow.exe", "rocketleague.exe",
                                  "destiny2.exe", "witcher3.exe", "bg3.exe", "bg3_dx11.exe", "starfield.exe",
                                  "worldoftanks.exe", "deadlock.exe", "project8.exe", "minecraft.windows.exe",
                                  "eurotrucks2.exe", "factorio.exe", "rust.exe", "hl2.exe", "javaw.exe"};
    for (const char* f : kFolders)
        if (p.find(f) != std::string::npos) return true;
    const std::string file = p.substr(p.find_last_of('\\') + 1);
    for (const char* e : kExes)
        if (file == e && std::string(e) != "javaw.exe") return true;
    // Unreal Engine games: <Game>-Win64-Shipping.exe
    return file.size() > 19 && file.compare(file.size() - 19, 19, "-win64-shipping.exe") == 0;
}

std::string SuspicionText(uint32_t bits, int* severity) {
    struct Item {
        uint32_t bit;
        int sev;
        const char* text;
    };
    static const Item kItems[] = {
        {SUS_MinerCmd, 3, "признаки майнера в командной строке"},
        {SUS_PoolPort, 3, "соединение с портом майнинг-пула"},
        {SUS_Clipper, 3, "подменял адрес в буфере обмена"},
        {SUS_Masquerade, 3, "маскируется под системный процесс"},
        {SUS_Lookalike, 2, "имя похоже на системное"},
        {SUS_GpuCompute, 2, "вычисления на GPU без окна"},
        {SUS_IdleLoad, 2, "нагрузка растёт, когда вас нет"},
        {SUS_LongLoad, 2, "долгая фоновая нагрузка"},
        {SUS_Unsigned, 0, "без цифровой подписи"},
        {SUS_UserDir, 0, "запущен из пользовательской папки"},
    };
    std::string s;
    int sev = 0;
    for (const Item& i : kItems) {
        if (!(bits & i.bit)) continue;
        if (!s.empty()) s += ", ";
        s += i.text;
        sev = std::max(sev, i.sev);
    }
    if (severity) *severity = sev;
    return s;
}

void SecurityMonitor::Start() {
    LoadLog();
    clip_.Start();
}

void SecurityMonitor::Stop() { clip_.Stop(); }

void SecurityMonitor::AppendLog(const Finding& f) {
    auto next = std::make_shared<std::vector<Finding>>(*log_);
    next->push_back(f);
    if (next->size() > kLogMax) next->erase(next->begin(), next->begin() + (next->size() - kLogMax));
    log_ = next;

    std::string line = "{\"t\":" + std::to_string(f.time) + ",\"sev\":" + std::to_string(f.severity) +
                       ",\"pid\":" + std::to_string(f.pid) + ",\"kind\":";
    AppendJsonString(line, f.kind);
    line += ",\"title\":";
    AppendJsonString(line, f.title);
    line += ",\"detail\":";
    AppendJsonString(line, f.detail);
    line += ",\"name\":";
    AppendJsonString(line, f.name);
    line += ",\"exe\":";
    AppendJsonString(line, f.exe);
    line += "}\n";
    CreateDirectoryW(LaunchLogDir().substr(0, LaunchLogDir().rfind(L'\\')).c_str(), nullptr);
    CreateDirectoryW(LaunchLogDir().c_str(), nullptr);
    if (FILE* file = _wfopen(FindingsPath(Today()).c_str(), L"ab")) {
        fwrite(line.data(), 1, line.size(), file);
        fclose(file);
    }
}

void SecurityMonitor::LoadLog() {
    auto log = std::make_shared<std::vector<Finding>>();
    const time_t now = time(nullptr);
    for (int d = kLogDays - 1; d >= 0; --d) {
        const time_t t = now - (time_t)d * 86400;
        tm lt{};
        localtime_s(&lt, &t);
        char date[16];
        strftime(date, sizeof(date), "%Y-%m-%d", &lt);
        FILE* f = _wfopen(FindingsPath(date).c_str(), L"rb");
        if (!f) continue;
        char buf[8192];
        while (fgets(buf, sizeof(buf), f)) {
            std::map<std::string, std::string> o;
            if (!ParseFlatJson(buf, o)) continue;
            Finding x;
            x.time = _atoi64(o["t"].c_str());
            x.severity = atoi(o["sev"].c_str());
            x.pid = (uint32_t)strtoul(o["pid"].c_str(), nullptr, 10);
            x.kind = o["kind"];
            x.title = o["title"];
            x.detail = o["detail"];
            x.name = o["name"];
            x.exe = o["exe"];
            log->push_back(std::move(x));
        }
        fclose(f);
    }
    if (log->size() > kLogMax) log->erase(log->begin(), log->begin() + (log->size() - kLogMax));
    log_ = log;
}

void SecurityMonitor::Raise(Snapshot& snap, const std::string& key, int severity, const char* kind, std::string title,
                            std::string detail, const ProcInfo* p, const std::string& name, const std::string& exe) {
    seen_.insert(key);
    auto [it, isNew] = active_.try_emplace(key);
    Finding& f = it->second;
    if (isNew) {
        f.time = (int64_t)std::time(nullptr);
        f.severity = severity;
        f.kind = kind;
        f.title = std::move(title);
        f.detail = std::move(detail);
        f.active = true;
        if (p) {
            f.pid = p->pid;
            f.create = p->createTime;
            f.name = p->name;
            f.exe = ToUtf8(p->path);
        } else {
            f.name = name;
            f.exe = exe;
        }
        AppendLog(f);
        snap.newFindings.push_back(f);
    } else {
        f.detail = std::move(detail);  // keep numbers fresh
    }
}

void SecurityMonitor::SampleNetwork() {
    conns_.clear();
    auto add = [&](DWORD pid, const std::string& ip, uint16_t port) {
        if (!PrivateOrLocal(ip)) conns_[pid].push_back({ip, port});
    };
    ULONG size = 0;
    GetExtendedTcpTable(nullptr, &size, FALSE, AF_INET, TCP_TABLE_OWNER_PID_CONNECTIONS, 0);
    std::vector<BYTE> buf(size + 4096);
    size = (ULONG)buf.size();
    if (GetExtendedTcpTable(buf.data(), &size, FALSE, AF_INET, TCP_TABLE_OWNER_PID_CONNECTIONS, 0) == NO_ERROR) {
        auto* t = reinterpret_cast<MIB_TCPTABLE_OWNER_PID*>(buf.data());
        for (DWORD i = 0; i < t->dwNumEntries; ++i) {
            const auto& r = t->table[i];
            if (r.dwState != MIB_TCP_STATE_ESTAB && r.dwState != MIB_TCP_STATE_SYN_SENT) continue;
            char ip[64];
            in_addr a;
            a.S_un.S_addr = r.dwRemoteAddr;
            inet_ntop(AF_INET, &a, ip, sizeof(ip));
            add(r.dwOwningPid, ip, ntohs((u_short)r.dwRemotePort));
        }
    }
    size = 0;
    GetExtendedTcpTable(nullptr, &size, FALSE, AF_INET6, TCP_TABLE_OWNER_PID_CONNECTIONS, 0);
    buf.assign(size + 4096, 0);
    size = (ULONG)buf.size();
    if (GetExtendedTcpTable(buf.data(), &size, FALSE, AF_INET6, TCP_TABLE_OWNER_PID_CONNECTIONS, 0) == NO_ERROR) {
        auto* t = reinterpret_cast<MIB_TCP6TABLE_OWNER_PID*>(buf.data());
        for (DWORD i = 0; i < t->dwNumEntries; ++i) {
            const auto& r = t->table[i];
            if (r.dwState != MIB_TCP_STATE_ESTAB && r.dwState != MIB_TCP_STATE_SYN_SENT) continue;
            char ip[64];
            inet_ntop(AF_INET6, r.ucRemoteAddr, ip, sizeof(ip));
            add(r.dwOwningPid, ip, ntohs((u_short)r.dwRemotePort));
        }
    }
}

void SecurityMonitor::Update(Snapshot& snap, LaunchTracker& tracker, double now, double dt) {
    ++seq_;
    seen_.clear();
    const std::wstring win = WindowsDirLower();
    char buf[512];

    if (now - lastNet_ >= 2.0) {
        SampleNetwork();
        lastNet_ = now;
    }

    // --- Per process -----------------------------------------------------------
    for (ProcInfo& p : snap.procs) {
        const uint64_t key = p.createTime * 31 + p.pid;
        ProcState& ps = procs_[key];
        ps.seenSeq = seq_;
        const std::wstring pathLower = ToLowerW(p.path);

        if (!p.path.empty()) {
            const SigInfo sig = signature::Lookup(p.path);
            p.sigState = (uint8_t)sig.state;
            p.signer = sig.signer;
            if (sig.state == SigState::Unsigned || sig.state == SigState::Invalid) p.suspicion |= SUS_Unsigned;
            if (InUserWritableDir(pathLower)) p.suspicion |= SUS_UserDir;
        }

        // 1. Command line: miner arguments, pools, wallets.
        if (!ps.cmdChecked) {
            const std::string cmd = tracker.CmdLine(p.pid, p.createTime);
            if (!cmd.empty() || ++ps.cmdTries > 5) {
                ps.cmdChecked = true;
                ps.minerWhy = MinerCommandLineReason(cmd);
                // svchost always runs with "-k <group>".
                if (p.nameLower == "svchost.exe" && !cmd.empty() && LowerUtf8(cmd).find(" -k") == std::string::npos) {
                    ps.masqBits |= SUS_Masquerade;
                    ps.masqWhy = "svchost.exe запущен без ключа -k (настоящие службы всегда с ним)";
                }
            }
        }
        if (!ps.minerWhy.empty()) {
            p.suspicion |= SUS_MinerCmd;
            Raise(snap, "miner-cmd:" + std::to_string(key), 3, "miner-cmd", "Майнер: признаки в командной строке",
                  ps.minerWhy, &p);
        }

        // 4. Masquerade: system name in the wrong folder / with the wrong parent; lookalike names.
        if (!ps.masqChecked && !p.path.empty()) {
            ps.masqChecked = true;
            const std::wstring dir = pathLower.substr(0, pathLower.find_last_of(L'\\'));
            bool known = false;
            for (const SysExe& s : kSystem) {
                if (p.nameLower != s.name) continue;
                known = true;
                bool ok = false;
                for (const wchar_t* d : s.dirs)
                    if (d && dir == (*d ? win + L"\\" + ToLowerW(d) : win)) ok = true;
                if (!ok) {
                    ps.masqBits |= SUS_Masquerade;
                    ps.masqWhy = "Системное имя " + p.name + ", но файл лежит в " + ToUtf8(p.path);
                } else if (s.parent && p.parent >= 0 && snap.procs[p.parent].nameLower != s.parent) {
                    ps.masqBits |= SUS_Masquerade;
                    ps.masqWhy = p.name + " запущен процессом " + snap.procs[p.parent].name + ", а должен — " + s.parent;
                }
            }
            if (!known && p.nameLower.size() >= 8) {
                for (const SysExe& s : kSystem)
                    if (EditDistance(p.nameLower, s.name) == 1) {
                        ps.masqBits |= SUS_Lookalike;
                        ps.masqWhy = "Имя «" + p.name + "» похоже на системное «" + s.name + "», файл: " + ToUtf8(p.path);
                        break;
                    }
            }
        }
        if (ps.masqBits) {
            p.suspicion |= ps.masqBits;
            const bool hard = (ps.masqBits & SUS_Masquerade) != 0;
            Raise(snap, "masq:" + std::to_string(key), hard ? 3 : 2, "masquerade",
                  hard ? "Маскировка под системный процесс" : "Имя похоже на системное", ps.masqWhy, &p);
        }

        // 2. Connections to typical mining-pool ports.
        if (auto c = conns_.find(p.pid); c != conns_.end()) {
            p.tcpCount = (uint16_t)std::min<size_t>(c->second.size(), 65535);
            for (const auto& [ip, port] : c->second) {
                if (std::find(std::begin(kPoolPorts), std::end(kPoolPorts), port) == std::end(kPoolPorts)) continue;
                p.suspicion |= SUS_PoolPort;
                snprintf(buf, sizeof(buf), "Соединение с %s:%u — типичный порт майнинг-пула", ip.c_str(), port);
                Raise(snap, "pool:" + std::to_string(key), 3, "pool-port", "Соединение с майнинг-пулом", buf, &p);
                break;
            }
        }
        if (clipperPids_.count(p.pid)) p.suspicion |= SUS_Clipper;

        // Unsigned code running from user-writable folders: worth a look, not an alarm.
        if ((p.suspicion & SUS_Unsigned) && (p.suspicion & SUS_UserDir) && p.sigState != 0)
            Raise(snap, "unsigned:" + std::to_string(key), 1, "unsigned", "Без подписи, запущен из пользовательской папки",
                  ToUtf8(p.path), &p);
    }
    for (auto it = procs_.begin(); it != procs_.end();) {
        if (it->second.seenSeq != seq_) it = procs_.erase(it);
        else ++it;
    }

    // --- New launches (incl. ones that lived milliseconds, seen by ETW) -------
    for (const LaunchRecord& r : tracker.TakeNewLaunches()) {
        const std::string key = std::to_string(r.pid) + ":" + std::to_string(r.createFt);
        const std::string nameLower = LowerUtf8(r.name);
        const std::string cmdLower = LowerUtf8(r.cmdLine);
        const std::string pathLower = LowerUtf8(r.path);
        // Miner arguments in a short-lived process that never made it into a snapshot.
        if (const std::string why = MinerCommandLineReason(r.cmdLine); !why.empty()) {
            activeUntil_["miner-launch:" + key] = now + 3600;
            Raise(snap, "miner-launch:" + key, 3, "miner-cmd", "Майнер: признаки в командной строке", why, nullptr, r.name, r.path);
        }
        // Self-copy: a process starts a copy of itself from a user-writable folder.
        if (!r.parentName.empty() && _stricmp(r.name.c_str(), r.parentName.c_str()) == 0 && !r.parentPath.empty() &&
            _stricmp(r.path.c_str(), r.parentPath.c_str()) != 0 && InUserWritableDir(FromUtf8(pathLower))) {
            const std::string k = "selfcopy:" + pathLower;
            activeUntil_[k] = now + 3600;
            Raise(snap, k, 3, "self-copy", "Копирует себя в пользовательскую папку и запускается оттуда",
                  r.parentPath + "  →  " + r.path, nullptr, r.name, r.path);
        }
        // Process-list probing: tasklist / wmic process / Get-Process, again and again.
        const bool probe = nameLower == "tasklist.exe" || (nameLower == "wmic.exe" && cmdLower.find("process") != std::string::npos) ||
                           ((nameLower == "powershell.exe" || nameLower == "pwsh.exe") && cmdLower.find("get-process") != std::string::npos);
        if (probe && !r.parentName.empty()) {
            const std::string who = r.parentName + " (PID " + std::to_string(r.ppid) + ")";
            auto& times = probes_[who];
            times.push_back(now);
            times.erase(std::remove_if(times.begin(), times.end(), [&](double t) { return now - t > 600; }), times.end());
            if (times.size() >= 20) {
                const std::string k = "probe:" + who;
                activeUntil_[k] = now + 3600;
                snprintf(buf, sizeof(buf), "%zu раз за 10 мин запускал %s — так вредоносы следят, не открыт ли диспетчер задач, "
                         "и перезапускают себя", times.size(), r.name.c_str());
                Raise(snap, k, 3, "process-probe", "Постоянно проверяет список процессов", buf, nullptr, who, r.parentPath);
            }
        }
    }
    for (auto it = probes_.begin(); it != probes_.end();) {
        if (!it->second.empty() && now - it->second.back() > 600) it = probes_.erase(it);
        else ++it;
    }

    // --- Per app: long load, GPU compute, load while the user is away ---------
    LASTINPUTINFO li{sizeof(li)};
    const double idleSec = GetLastInputInfo(&li) ? (GetTickCount() - li.dwTime) / 1000.0 : 0;
    const bool away = idleSec >= kAwayAfterSec;
    const float a = dt > 0 ? (float)(1.0 - std::exp(-dt / kSlowTauSec)) : 0.0f;
    const double decay = dt > 0 ? std::exp(-dt / 1800.0) : 1.0;
    for (AppGroup& g : snap.groups) {
        GroupState& gs = groups_[g.key];
        gs.lastSeen = now;
        gs.slowCpu += a * (g.cpu - gs.slowCpu);
        gs.slowGpu += a * (g.gpu - gs.slowGpu);
        const ProcInfo& root = snap.procs[g.procs.front()];
        const bool msSigned = root.sigState != 0 && signature::IsMicrosoft({(SigState)root.sigState, root.signer});
        auto mark = [&](uint32_t bit) {
            for (int i : g.procs) snap.procs[i].suspicion |= bit;
        };
        // Games / muted apps: skip load-based checks only. Hard indicators
        // (command line, pool, masquerade, clipper, self-copy) above and below still apply.
        if (g.ignored) {
            gs.longSince = gs.computeSince = -1;
            continue;
        }

        // 5a. Sustained load in the background.
        if (!g.hasWindow && (gs.slowCpu >= kLongCpu || gs.slowGpu >= kLongGpu)) {
            if (gs.longSince < 0) gs.longSince = now;
            if (now - gs.longSince >= kLongForSec) {
                mark(SUS_LongLoad);
                snprintf(buf, sizeof(buf), "Без окна, в среднем ЦП %.0f%%, GPU %.0f%% уже %d мин", gs.slowCpu, gs.slowGpu,
                         (int)((now - gs.longSince) / 60));
                Raise(snap, "long:" + g.key, msSigned ? 1 : 2, "long-load", "Долгая фоновая нагрузка", buf, &root);
            }
        } else if (gs.slowCpu < kLongCpu * 0.7f && gs.slowGpu < kLongGpu * 0.7f) {
            gs.longSince = -1;
        }

        // 5b. GPU compute by a process without a window (mining uses compute, games use 3D).
        bool compute = false;
        for (int i : g.procs) {
            const ProcInfo& p = snap.procs[i];
            if (p.gpu >= 10 && (p.gpuEngine.find("Compute") != std::string::npos || p.gpuEngine.find("Cuda") != std::string::npos))
                compute = true;
        }
        if (compute && !g.hasWindow) {
            if (gs.computeSince < 0) gs.computeSince = now;
            if (now - gs.computeSince >= 60) {
                mark(SUS_GpuCompute);
                snprintf(buf, sizeof(buf), "Вычисления на видеокарте без окна: GPU %.0f%% (движок Compute)", g.gpu);
                Raise(snap, "gpu-compute:" + g.key, msSigned ? 1 : 2, "gpu-compute", "Вычисления на GPU в фоне", buf, &root);
            }
        } else {
            gs.computeSince = -1;
        }

        // 5c. Load that rises while the user is away.
        const double load = g.cpu + g.gpu;
        if (away) {
            gs.idleSum = gs.idleSum * decay + load;
            gs.idleN = gs.idleN * decay + 1;
        } else {
            gs.actSum = gs.actSum * decay + load;
            gs.actN = gs.actN * decay + 1;
        }
        if (gs.idleN >= 300 && gs.actN >= 300) {
            const double idleAvg = gs.idleSum / gs.idleN, actAvg = gs.actSum / gs.actN;
            if (idleAvg >= 5 && idleAvg > actAvg * 3 + 1) {
                mark(SUS_IdleLoad);
                snprintf(buf, sizeof(buf), "Пока вы за компьютером ~%.0f%%, когда отходите — ~%.0f%% (ЦП+GPU)", actAvg, idleAvg);
                Raise(snap, "idle:" + g.key, msSigned ? 1 : 2, "idle-load", "Нагрузка растёт, когда вас нет", buf, &root);
            }
        }
    }
    for (auto it = groups_.begin(); it != groups_.end();) {
        if (now - it->second.lastSeen > 600) it = groups_.erase(it);
        else ++it;
    }

    // --- 6. CPU nobody visible accounts for ----------------------------------
    float sum = 0;
    for (const auto& p : snap.procs) sum += p.cpu;
    const float gap = std::max(0.0f, snap.cpuTotal - sum);
    hiddenEma_ += (dt > 0 ? (float)(1.0 - std::exp(-dt / kHiddenTauSec)) : 1.0f) * (gap - hiddenEma_);
    snap.hiddenCpu = hiddenEma_;
    if (hiddenEma_ >= kHiddenCpu) {
        if (hiddenSince_ < 0) hiddenSince_ = now;
        if (now - hiddenSince_ >= kHiddenForSec) {
            snprintf(buf, sizeof(buf), "Общая загрузка ЦП %.0f%%, а сумма видимых процессов — %.0f%%: ~%.0f%% никто не объясняет",
                     snap.cpuTotal, sum, hiddenEma_);
            Raise(snap, "hidden-cpu", 3, "hidden-cpu", "Скрытая нагрузка ЦП", buf, nullptr, "система");
        }
    } else if (hiddenEma_ < kHiddenCpu * 0.6f) {
        hiddenSince_ = -1;
    }

    // --- Clipboard (Ctrl+C) -------------------------------------------------
    for (Finding& f : clip_.TakeAlerts()) {
        if (f.pid) clipperPids_.insert(f.pid);
        const std::string key = "clipper:" + std::to_string(f.pid) + ":" + std::to_string(f.time);
        activeUntil_[key] = now + 3600;
        Raise(snap, key, 3, "clipper", f.title, f.detail, nullptr, f.name, f.exe);
    }
    snap.clipActors = clip_.Actors();
    snap.clipChanges = clip_.Changes();

    // --- Hotkeys and foreign DLLs inside minitasks (global hooks) -----------
    if (now - lastHotkeys_ >= 300) {
        lastHotkeys_ = now;
        ctrlC_ = HotkeyTaken('C');
        ctrlV_ = HotkeyTaken('V');
    }
    snap.ctrlCTaken = ctrlC_;
    snap.ctrlVTaken = ctrlV_;
    if (ctrlC_ || ctrlV_)
        Raise(snap, "hotkey", 2, "hotkey", "Ctrl+C / Ctrl+V заняты глобальной горячей клавишей",
              std::string("Какая-то программа перехватывает ") + (ctrlC_ ? "Ctrl+C " : "") + (ctrlV_ ? "Ctrl+V" : "") +
                  " во всей системе (бывает у менеджеров буфера обмена и переключателей раскладки)",
              nullptr, "неизвестно");
    if (now - lastModules_ >= 60) {
        lastModules_ = now;
        modules_.clear();
        HMODULE mods[1024];
        DWORD needed = 0;
        wchar_t exeDir[MAX_PATH];
        GetModuleFileNameW(nullptr, exeDir, MAX_PATH);
        const std::wstring ownDir = ToLowerW(std::wstring(exeDir).substr(0, std::wstring(exeDir).find_last_of(L'\\')));
        if (EnumProcessModules(GetCurrentProcess(), mods, sizeof(mods), &needed)) {
            for (DWORD i = 0; i < needed / sizeof(HMODULE); ++i) {
                wchar_t path[MAX_PATH];
                if (!GetModuleFileNameW(mods[i], path, MAX_PATH)) continue;
                const std::wstring lower = ToLowerW(path);
                if (lower.rfind(win + L"\\", 0) == 0 || lower.rfind(ownDir + L"\\", 0) == 0) continue;
                const SigInfo sig = signature::Lookup(path);
                modules_.push_back(ToUtf8(path) + "  —  " + (sig.Checked() ? (sig.Trusted() ? sig.signer : signature::StateText(sig.state)) : "проверяется"));
            }
        }
    }
    snap.injectedModules = modules_;
    for (const std::string& m : modules_)
        if (m.find("без подписи") != std::string::npos || m.find("недействительна") != std::string::npos)
            Raise(snap, "module:" + m, 2, "foreign-dll", "Чужая DLL без подписи внутри minitasks",
                  m + " — так выглядят глобальные хуки клавиатуры и мыши", nullptr, "minitasks");

    // --- Heavy-load events go to the same persistent log ---------------------
    for (const HeavyEvent& e : snap.newEvents) {
        Finding f;
        f.time = e.time;
        f.severity = 1;
        f.kind = "heavy";
        f.title = "Ресурсоёмкое приложение";
        f.detail = e.detail;
        f.name = e.name;
        AppendLog(f);
    }

    // --- Publish -------------------------------------------------------------
    for (auto it = active_.begin(); it != active_.end();) {
        auto until = activeUntil_.find(it->first);
        const bool keep = seen_.count(it->first) || (until != activeUntil_.end() && now < until->second);
        if (!keep) {
            if (until != activeUntil_.end()) activeUntil_.erase(until);
            it = active_.erase(it);
        } else {
            ++it;
        }
    }
    snap.findings.clear();
    for (const auto& [k, f] : active_) snap.findings.push_back(f);
    std::sort(snap.findings.begin(), snap.findings.end(), [](const Finding& x, const Finding& y) {
        return x.severity != y.severity ? x.severity > y.severity : x.time > y.time;
    });
    snap.findingLog = log_;
}
