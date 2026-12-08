#pragma once
#include <cstdint>
#include <memory>
#include <string>
#include <vector>

enum HeavyReason : uint32_t {
    HR_None = 0,
    HR_Cpu = 1 << 0,   // averaged CPU above threshold for N seconds
    HR_Ram = 1 << 1,   // memory above threshold
    HR_Leak = 1 << 2,  // memory keeps growing over the window
    HR_Gpu = 1 << 3,   // averaged GPU above threshold for N seconds
};

struct ProcInfo {
    uint32_t pid = 0;
    uint32_t ppid = 0;        // parent PID as recorded at creation (the parent may be gone)
    uint64_t createTime = 0;  // FILETIME units, used with pid to detect PID reuse
    int parent = -1;          // index into Snapshot::procs; -1 if the parent exited or the PID was reused
    std::vector<int> children;  // indices into Snapshot::procs
    std::string name;         // exe file name, UTF-8
    std::string nameLower;
    std::wstring path;        // full image path; empty if access denied
    int group = -1;           // index into Snapshot::groups
    float cpu = 0;            // % of the whole machine
    uint64_t privateWs = 0;   // private working set ("Memory" in Task Manager)
    uint64_t workingSet = 0;
    uint64_t commit = 0;      // private bytes
    double ioBps = 0;         // read + write bytes/sec
    double ioReadBps = 0, ioWriteBps = 0;
    float gpu = 0;            // % of the GPU (busiest engine type)
    uint64_t gpuMem = 0;      // dedicated video memory
    std::string gpuEngine;    // "3D", "VideoDecode", ...
    double netRecvBps = 0;    // network, bytes/sec (needs ETW: elevated)
    double netSendBps = 0;
    uint64_t netRecvTotal = 0;  // since minitasks started
    uint64_t netSendTotal = 0;
    uint32_t threads = 0;
    uint32_t handles = 0;
    uint32_t session = 0;
    bool hasWindow = false;
    // Filled by SecurityMonitor
    uint8_t sigState = 0;     // SigState
    std::string signer;
    uint32_t suspicion = 0;   // Suspicion bits
    uint16_t tcpCount = 0;    // open TCP connections
};

// All processes that share one executable. Groups with a visible top-level
// window are "applications", the rest are "background".
struct AppGroup {
    std::string key;           // lowercase exe path or "name:<exe>", UTF-8
    std::string displayName;   // FileDescription or exe name
    std::string displayLower;
    std::wstring path;
    bool hasWindow = false;
    bool game = false;         // recognized as a game (library folder / known exe)
    bool ignored = false;      // load warnings muted (game or user's choice); security checks still run
    std::vector<int> procs;    // indices into Snapshot::procs
    float cpu = 0;
    uint64_t mem = 0;          // sum of private working sets
    double ioBps = 0;
    float gpu = 0;
    uint64_t gpuMem = 0;
    double netRecvBps = 0, netSendBps = 0;
    uint64_t netRecvTotal = 0, netSendTotal = 0;
    uint32_t threads = 0;
    uint32_t handles = 0;
    // Filled by Analyzer
    float cpuAvg = 0;          // EMA of cpu
    float gpuAvg = 0;          // EMA of gpu
    uint32_t heavy = HR_None;  // HeavyReason mask
    int64_t heavySince = 0;    // unix time
    float memGrowthMb = 0;     // projected growth over the configured window
};

// Reasons a process looks like a miner / malware (ProcInfo::suspicion bits).
enum Suspicion : uint32_t {
    SUS_MinerCmd = 1 << 0,      // miner arguments / pool / wallet in the command line
    SUS_PoolPort = 1 << 1,      // connected to a typical mining-pool port
    SUS_Masquerade = 1 << 2,    // system process name in the wrong place / with the wrong parent
    SUS_Lookalike = 1 << 3,     // name one letter away from a system process
    SUS_LongLoad = 1 << 4,      // background process with sustained load for 10+ min
    SUS_IdleLoad = 1 << 5,      // load goes up when the user is away
    SUS_GpuCompute = 1 << 6,    // GPU compute engine used by a process without a window
    SUS_Unsigned = 1 << 7,      // unsigned / invalid signature
    SUS_UserDir = 1 << 8,       // runs from AppData / Temp / ProgramData / Public
    SUS_Clipper = 1 << 9,       // replaced a crypto address in the clipboard
};

struct Finding {
    int64_t time = 0;           // unix time first seen
    int severity = 1;           // 1 info, 2 warning, 3 high
    std::string kind;           // detector id, e.g. "miner-cmd"
    std::string title;          // short Russian description
    std::string detail;
    std::string name;           // process name
    std::string exe;            // full path (UTF-8)
    uint32_t pid = 0;
    uint64_t create = 0;
    bool active = false;
};

// Process that wrote to or read the clipboard.
struct ClipActor {
    uint32_t pid = 0;
    std::string name, exe;
    int writes = 0, reads = 0;
    int64_t lastWrite = 0, lastRead = 0;
};

// One TCP connection with its owning process.
struct NetConn {
    uint32_t pid = 0;
    bool v6 = false;
    std::string remote, local;  // addresses
    uint16_t remotePort = 0, localPort = 0;
    uint32_t state = 0;         // MIB_TCP_STATE_*
};

// --- App tracking ("Отслеживание" page) -------------------------------------
// One point of a tracked app's history: averages over a tick or a minute.
struct WatchPoint {
    int64_t time = 0;            // unix time
    float cpu = 0, gpu = 0;      // %
    float memMb = 0;
    float diskRead = 0, diskWrite = 0, netRecv = 0, netSend = 0;  // bytes/sec
};

// A DNS name the app asked for (ETW Microsoft-Windows-DNS-Client).
struct WatchDns {
    std::string name;
    std::string types;           // record types asked for: "A AAAA HTTPS"
    uint32_t status = 0;         // latest meaningful result: 0 ok, 9003 no such name, 1460 timeout...
    std::string results;         // "1.2.3.4, 5.6.7.8"
    int64_t first = 0, last = 0;
    uint32_t count = 0;
};

// A remote address the app talked to.
struct WatchEndpoint {
    std::string addr;
    uint16_t port = 0;
    uint8_t proto = 6;           // 6 TCP, 17 UDP
    std::string host;            // from DNS answers, if seen
    uint64_t sent = 0, recv = 0;
    int64_t first = 0, last = 0;
    uint32_t conns = 0;          // distinct TCP connections seen
    bool active = false;         // open TCP connection right now
};

struct WatchChild {
    int64_t time = 0;
    uint32_t pid = 0;
    uint64_t createFt = 0;
    std::string name, path, cmd;
    bool running = false;
};

struct WatchStats {
    std::string key;             // group key
    std::string name;
    std::wstring path;
    bool withChildren = false;   // processes started by the app are counted too
    int64_t since = 0;           // unix time tracking started (or was reset)
    uint32_t procsNow = 0, procsSeen = 0;
    double runSeconds = 0;       // time with at least one process running
    double cpuSeconds = 0;       // CPU time used (one core = 1 s per second)
    float cpuNow = 0, cpuPeak = 0, cpuAvg = 0;  // % of the machine; avg over running time
    uint64_t memNow = 0, memPeak = 0;
    float gpuNow = 0, gpuPeak = 0;
    uint64_t vramPeak = 0;
    double diskRead = 0, diskWrite = 0;         // bytes since `since`
    double netRecv = 0, netSend = 0;
    double readBps = 0, writeBps = 0, recvBps = 0, sendBps = 0;
    uint64_t dnsQueries = 0;
    std::vector<WatchPoint> recent;   // per tick, oldest first (last ~10 min)
    std::vector<WatchPoint> minutes;  // per minute, oldest first (last 24 h)
    std::vector<WatchDns> dns;
    std::vector<WatchEndpoint> endpoints;
    std::vector<WatchChild> children;
};

struct HeavyEvent {
    uint64_t id = 0;
    int64_t time = 0;  // unix time
    std::string key;
    std::string name;
    uint32_t reason = HR_None;
    std::string detail;
};

// Memory beyond "used of total" (GetPerformanceInfo).
struct MemDetails {
    uint64_t commitTotal = 0, commitLimit = 0, commitPeak = 0;  // committed memory and its limit (RAM + page file)
    uint64_t cache = 0;                                         // system file cache
    uint64_t paged = 0, nonpaged = 0;                           // kernel pools
    uint64_t pageFileTotal = 0, pageFileUsed = 0;
};
struct MemModule {
    std::string locator, maker, part;
    uint64_t size = 0;
    uint32_t speed = 0;  // MT/s, configured if known
};
// Installed RAM from SMBIOS (static).
struct MemHardware {
    std::string type;    // "DDR4"
    uint32_t speed = 0;  // MT/s
    int slotsUsed = 0, slotsTotal = 0;
    std::vector<MemModule> modules;
};

struct DiskInfo {
    int index = -1;              // PhysicalDriveN
    std::string model, bus;      // "Samsung SSD 980", "NVMe"
    bool ssd = false, ssdKnown = false;
    uint64_t size = 0;
    std::string letters;         // "C: D:"
    float active = 0;            // % of time busy
    float latencyMs = 0;         // average response time
    float queue = 0;
    double readBps = 0, writeBps = 0;
    double readTotal = 0, writeTotal = 0;  // since minitasks started
};
struct VolumeInfo {
    std::string root, label, fs; // "C:\\", "Windows", "NTFS"
    uint64_t total = 0, free = 0;
    int disk = -1;
    bool removable = false;
};

struct NetAdapterInfo {
    std::string name, desc, type, mac;
    std::vector<std::string> ipv4, ipv6, gateways, dns;
    uint64_t linkBps = 0;        // link speed, bits/s
    double recvBps = 0, sendBps = 0;
    uint64_t recvTotal = 0, sendTotal = 0;  // since minitasks started
    bool up = false;
};

// One logical processor.
struct CpuCore {
    float load = 0;     // % busy
    float kernel = 0;   // % of time in kernel mode (part of load)
    float mhz = 0;      // actual clock speed; 0 = unknown
    int core = -1;      // physical core index
    int thread = 0;     // SMT thread within the core
    uint8_t eff = 0;    // efficiency class: higher = faster (hybrid CPUs)
};

// Static processor description.
struct CpuInfo {
    std::string name;
    float baseMhz = 0;
    int sockets = 0, cores = 0, logical = 0;
    uint64_t l1 = 0, l2 = 0, l3 = 0;  // bytes, summed over the chip
    bool hybrid = false;              // P-cores and E-cores
    uint8_t maxEff = 0;
};

struct Snapshot {
    uint64_t seq = 0;
    int64_t time = 0;
    float cpuTotal = 0;
    uint64_t memUsed = 0;
    uint64_t memTotal = 0;
    uint32_t cpuCount = 1;
    std::vector<CpuCore> cores;                 // per logical processor
    float cpuKernel = 0;                        // % of the machine in kernel mode
    float cpuDpc = 0;                           // % in interrupts and DPCs
    float cpuMhz = 0;                           // average actual clock speed
    std::shared_ptr<const CpuInfo> cpuInfo;
    MemDetails mem;
    std::shared_ptr<const MemHardware> memHw;
    std::vector<DiskInfo> disks;
    std::shared_ptr<const std::vector<VolumeInfo>> volumes;  // refreshed every 10 s
    std::vector<NetAdapterInfo> adapters;
    std::vector<std::pair<std::string, float>> gpuEngines;   // engine type -> % (main adapter)
    uint64_t gpuSharedUsed = 0, gpuSharedTotal = 0;
    int64_t uptime = 0;                         // seconds since boot
    bool gpuAvailable = false;
    float gpuTotal = 0;
    uint64_t gpuMemUsed = 0;
    uint64_t gpuMemTotal = 0;
    std::string gpuName;
    // Network
    double netRecvBps = 0, netSendBps = 0;                  // whole machine (adapters)
    uint64_t netRecvTotal = 0, netSendTotal = 0;            // whole machine since minitasks started
    bool netPerProcess = false;                             // per-process rates available (ETW)
    std::shared_ptr<const std::vector<NetConn>> conns;      // TCP connections, refreshed every 2 s
    std::vector<ProcInfo> procs;
    std::vector<AppGroup> groups;
    std::vector<HeavyEvent> events;     // recent history, oldest first
    std::vector<HeavyEvent> newEvents;  // raised during this tick

    // Security
    std::vector<Finding> findings;                             // currently active
    std::shared_ptr<const std::vector<Finding>> findingLog;    // recent days incl. inactive, oldest first
    std::vector<Finding> newFindings;                          // raised during this tick
    float hiddenCpu = 0;                                       // total CPU not explained by visible processes
    std::vector<ClipActor> clipActors;
    int clipChanges = 0;
    bool ctrlCTaken = false, ctrlVTaken = false;               // registered as global hotkeys by someone
    std::vector<std::string> injectedModules;                  // foreign DLLs inside minitasks (hooks)

    // Tracked apps
    std::shared_ptr<const std::vector<WatchStats>> watch;
    bool watchDns = false;                                     // DNS trace running
    std::string watchDnsError;
};
