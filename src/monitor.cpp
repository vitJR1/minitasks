#include "monitor.h"

#include <dwmapi.h>
#include <winternl.h>

#include <algorithm>
#include <ctime>
#include <mutex>
#include <thread>
#include <unordered_map>
#include <unordered_set>
#include <vector>

#include "analyzer.h"
#include "app_watch.h"
#include "cpu.h"
#include "gpu.h"
#include "network.h"
#include "launch_tracker.h"
#include "security.h"
#include "sysinfo.h"
#include "util.h"

namespace {

// Full layout of SYSTEM_PROCESS_INFORMATION (winternl.h only exposes part of it).
struct SysProcInfo {
    ULONG NextEntryOffset;
    ULONG NumberOfThreads;
    LARGE_INTEGER WorkingSetPrivateSize;
    ULONG HardFaultCount;
    ULONG NumberOfThreadsHighWatermark;
    ULONGLONG CycleTime;
    LARGE_INTEGER CreateTime;
    LARGE_INTEGER UserTime;
    LARGE_INTEGER KernelTime;
    UNICODE_STRING ImageName;
    LONG BasePriority;
    HANDLE UniqueProcessId;
    HANDLE InheritedFromUniqueProcessId;
    ULONG HandleCount;
    ULONG SessionId;
    ULONG_PTR UniqueProcessKey;
    SIZE_T PeakVirtualSize;
    SIZE_T VirtualSize;
    ULONG PageFaultCount;
    SIZE_T PeakWorkingSetSize;
    SIZE_T WorkingSetSize;
    SIZE_T QuotaPeakPagedPoolUsage;
    SIZE_T QuotaPagedPoolUsage;
    SIZE_T QuotaPeakNonPagedPoolUsage;
    SIZE_T QuotaNonPagedPoolUsage;
    SIZE_T PagefileUsage;
    SIZE_T PeakPagefileUsage;
    SIZE_T PrivatePageCount;
    LARGE_INTEGER ReadOperationCount;
    LARGE_INTEGER WriteOperationCount;
    LARGE_INTEGER OtherOperationCount;
    LARGE_INTEGER ReadTransferCount;
    LARGE_INTEGER WriteTransferCount;
    LARGE_INTEGER OtherTransferCount;
};

using NtQuerySystemInformationFn = LONG(NTAPI*)(ULONG, PVOID, ULONG, PULONG);
constexpr ULONG kSystemProcessInformation = 5;
constexpr LONG kStatusInfoLengthMismatch = (LONG)0xC0000004;

struct ProcKey {
    uint32_t pid;
    uint64_t create;
    bool operator==(const ProcKey& o) const { return pid == o.pid && create == o.create; }
};
struct ProcKeyHash {
    size_t operator()(const ProcKey& k) const { return std::hash<uint64_t>()(k.create * 31 + k.pid); }
};

// Per-process state carried between ticks.
struct ProcCache {
    uint64_t cpuTime = 0;
    uint64_t ioBytes = 0;
    uint64_t ioRead = 0, ioWrite = 0;
    uint64_t seenSeq = 0;
    std::string name, nameLower;
    std::wstring path;
};

uint64_t FileTimeToU64(const FILETIME& f) { return ((uint64_t)f.dwHighDateTime << 32) | f.dwLowDateTime; }

std::wstring QueryImagePath(uint32_t pid) {
    HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!h) return {};
    wchar_t buf[MAX_PATH * 2];
    DWORD size = (DWORD)std::size(buf);
    std::wstring out;
    if (QueryFullProcessImageNameW(h, 0, buf, &size)) out.assign(buf, size);
    CloseHandle(h);
    return out;
}

std::string QueryFileDescription(const std::wstring& path) {
    DWORD dummy = 0;
    DWORD size = GetFileVersionInfoSizeW(path.c_str(), &dummy);
    if (!size) return {};
    std::vector<BYTE> data(size);
    if (!GetFileVersionInfoW(path.c_str(), 0, size, data.data())) return {};

    std::vector<std::wstring> queries;
    struct LangCp { WORD lang, cp; }* tr = nullptr;
    UINT len = 0;
    if (VerQueryValueW(data.data(), L"\\VarFileInfo\\Translation", (LPVOID*)&tr, &len) && tr) {
        for (UINT i = 0; i < len / sizeof(LangCp); ++i) {
            wchar_t q[64];
            swprintf_s(q, L"\\StringFileInfo\\%04x%04x\\FileDescription", tr[i].lang, tr[i].cp);
            queries.push_back(q);
        }
    }
    queries.push_back(L"\\StringFileInfo\\040904b0\\FileDescription");
    queries.push_back(L"\\StringFileInfo\\040904e4\\FileDescription");
    for (const auto& q : queries) {
        wchar_t* val = nullptr;
        UINT vlen = 0;
        if (VerQueryValueW(data.data(), q.c_str(), (LPVOID*)&val, &vlen) && val && vlen > 1) {
            std::wstring s(val);
            while (!s.empty() && iswspace(s.back())) s.pop_back();
            while (!s.empty() && iswspace(s.front())) s.erase(s.begin());
            if (!s.empty()) return ToUtf8(s);
        }
    }
    return {};
}

// Processes owning a visible, unowned, non-tool, non-cloaked top-level window.
BOOL CALLBACK CollectWindowPid(HWND h, LPARAM lp) {
    if (!IsWindowVisible(h) || GetWindow(h, GW_OWNER) != nullptr) return TRUE;
    if (GetWindowLongPtrW(h, GWL_EXSTYLE) & WS_EX_TOOLWINDOW) return TRUE;
    if (GetWindowTextLengthW(h) == 0) return TRUE;
    DWORD cloaked = 0;
    if (SUCCEEDED(DwmGetWindowAttribute(h, DWMWA_CLOAKED, &cloaked, sizeof(cloaked))) && cloaked) return TRUE;
    DWORD pid = 0;
    GetWindowThreadProcessId(h, &pid);
    reinterpret_cast<std::unordered_set<uint32_t>*>(lp)->insert(pid);
    return TRUE;
}

}  // namespace

struct Monitor::Impl {
    HWND notifyWnd = nullptr;
    UINT notifyMsg = 0;
    HANDLE stopEvent = nullptr;
    std::thread thread;

    mutable std::mutex mutex;  // guards settings and latest
    Settings settings;
    std::shared_ptr<const Snapshot> latest;

    // Monitor-thread state
    NtQuerySystemInformationFn ntQuery = nullptr;
    std::vector<uint8_t> buffer;
    std::unordered_map<ProcKey, ProcCache, ProcKeyHash> cache;
    std::unordered_map<std::wstring, std::string> descCache;  // exe path -> FileDescription
    Analyzer analyzer;
    LaunchTracker tracker;
    GpuSampler gpu;
    CpuSampler cpu;
    SysInfoSampler sys;
    SecurityMonitor security;
    AppWatch watch;
    NetworkSampler net;
    std::shared_ptr<const std::vector<NetConn>> conns;
    double lastConns = -1e9;
    std::unordered_map<uint64_t, std::pair<uint64_t, uint64_t>> netTotals;  // pid+create -> recv/send since start
    bool gpuOk = false;
    uint64_t seq = 0;
    double prevTime = 0;
    uint64_t prevSysIdle = 0, prevSysTotal = 0;
    uint32_t cpuCount = 1;

    void Run();
    std::shared_ptr<Snapshot> Collect(const Settings& s);
};

Monitor::Monitor() : impl_(std::make_unique<Impl>()) {}
Monitor::~Monitor() { Stop(); }

bool Monitor::Start(HWND notifyWnd, UINT msg, const Settings& s) {
    Impl& m = *impl_;
    m.ntQuery = (NtQuerySystemInformationFn)GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtQuerySystemInformation");
    if (!m.ntQuery) return false;
    m.notifyWnd = notifyWnd;
    m.notifyMsg = msg;
    m.settings = s;
    m.cpuCount = std::max<DWORD>(1, GetActiveProcessorCount(ALL_PROCESSOR_GROUPS));
    m.buffer.resize(512 * 1024);
    m.tracker.Start();
    m.gpuOk = m.gpu.Init();
    m.cpu.Init();
    m.sys.Init();
    m.security.Start();
    m.stopEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    m.thread = std::thread([&m] { m.Run(); });
    return true;
}

void Monitor::Stop() {
    Impl& m = *impl_;
    if (!m.thread.joinable()) return;
    SetEvent(m.stopEvent);
    m.thread.join();
    CloseHandle(m.stopEvent);
    m.stopEvent = nullptr;
    m.watch.Stop();
    m.tracker.Stop();
    m.security.Stop();
}

LaunchTracker& Monitor::Tracker() { return impl_->tracker; }
AppWatch& Monitor::Watch() { return impl_->watch; }

void Monitor::SetSettings(const Settings& s) {
    std::lock_guard lock(impl_->mutex);
    impl_->settings = s;
}

std::shared_ptr<const Snapshot> Monitor::Latest() const {
    std::lock_guard lock(impl_->mutex);
    return impl_->latest;
}

void Monitor::Impl::Run() {
    for (;;) {
        const double start = NowSeconds();
        Settings s;
        {
            std::lock_guard lock(mutex);
            s = settings;
        }
        if (auto snap = Collect(s)) {
            {
                std::lock_guard lock(mutex);
                latest = std::move(snap);
            }
            PostMessageW(notifyWnd, notifyMsg, 0, 0);
        }
        const double spentMs = (NowSeconds() - start) * 1000.0;
        const DWORD wait = (DWORD)std::max(50.0, s.intervalMs - spentMs);
        if (WaitForSingleObject(stopEvent, wait) == WAIT_OBJECT_0) break;
    }
}

std::shared_ptr<Snapshot> Monitor::Impl::Collect(const Settings& s) {
    ULONG needed = 0;
    for (;;) {
        LONG st = ntQuery(kSystemProcessInformation, buffer.data(), (ULONG)buffer.size(), &needed);
        if (st == kStatusInfoLengthMismatch) {
            buffer.resize(std::max<size_t>(needed + 64 * 1024, buffer.size() * 2));
            continue;
        }
        if (st < 0) return nullptr;
        break;
    }

    const double now = NowSeconds();
    const double dt = prevTime > 0 ? now - prevTime : 0;
    prevTime = now;
    ++seq;

    auto snap = std::make_shared<Snapshot>();
    snap->seq = seq;
    snap->time = (int64_t)std::time(nullptr);
    snap->cpuCount = cpuCount;

    // Whole-machine CPU and memory.
    FILETIME idleFt, kernelFt, userFt;
    if (GetSystemTimes(&idleFt, &kernelFt, &userFt)) {
        uint64_t idle = FileTimeToU64(idleFt);
        uint64_t total = FileTimeToU64(kernelFt) + FileTimeToU64(userFt);  // kernel includes idle
        if (prevSysTotal && total > prevSysTotal) {
            double busy = 1.0 - double(idle - prevSysIdle) / double(total - prevSysTotal);
            snap->cpuTotal = (float)std::clamp(busy * 100.0, 0.0, 100.0);
        }
        prevSysIdle = idle;
        prevSysTotal = total;
    }
    cpu.Sample(*snap);
    sys.Sample(*snap, dt, now);
    MEMORYSTATUSEX ms{sizeof(ms)};
    if (GlobalMemoryStatusEx(&ms)) {
        snap->memTotal = ms.ullTotalPhys;
        snap->memUsed = ms.ullTotalPhys - ms.ullAvailPhys;
    }

    std::unordered_set<uint32_t> windowPids;
    EnumWindows(CollectWindowPid, (LPARAM)&windowPids);

    const double cpuScale = dt > 0 ? 100.0 / (dt * 1e7 * cpuCount) : 0;
    snap->procs.reserve(cache.size() + 16);

    for (auto* p = (const SysProcInfo*)buffer.data();;
         p = (const SysProcInfo*)((const uint8_t*)p + p->NextEntryOffset)) {
        const uint32_t pid = (uint32_t)(uintptr_t)p->UniqueProcessId;
        if (pid != 0) {  // skip "System Idle Process"
            ProcKey key{pid, (uint64_t)p->CreateTime.QuadPart};
            auto [it, isNew] = cache.try_emplace(key);
            ProcCache& c = it->second;
            const uint64_t cpuTime = (uint64_t)p->UserTime.QuadPart + (uint64_t)p->KernelTime.QuadPart;
            const uint64_t ioRead = (uint64_t)p->ReadTransferCount.QuadPart, ioWrite = (uint64_t)p->WriteTransferCount.QuadPart;
            const uint64_t ioBytes = ioRead + ioWrite;
            if (isNew) {
                std::wstring name(p->ImageName.Buffer ? p->ImageName.Buffer : L"", p->ImageName.Length / sizeof(wchar_t));
                if (name.empty()) name = pid == 4 ? L"System" : L"pid " + std::to_wstring(pid);
                c.name = ToUtf8(name);
                c.nameLower = ToUtf8(ToLowerW(name));
                c.path = QueryImagePath(pid);
            }

            ProcInfo pi;
            pi.pid = pid;
            pi.ppid = (uint32_t)(uintptr_t)p->InheritedFromUniqueProcessId;
            pi.createTime = key.create;
            pi.name = c.name;
            pi.nameLower = c.nameLower;
            pi.path = c.path;
            if (!isNew && dt > 0) {
                pi.cpu = (float)std::clamp((cpuTime - std::min(cpuTime, c.cpuTime)) * cpuScale, 0.0, 100.0);
                pi.ioBps = (ioBytes - std::min(ioBytes, c.ioBytes)) / dt;
                pi.ioReadBps = (ioRead - std::min(ioRead, c.ioRead)) / dt;
                pi.ioWriteBps = (ioWrite - std::min(ioWrite, c.ioWrite)) / dt;
            }
            pi.privateWs = (uint64_t)p->WorkingSetPrivateSize.QuadPart;
            pi.workingSet = p->WorkingSetSize;
            pi.commit = p->PagefileUsage;
            pi.threads = p->NumberOfThreads;
            pi.handles = p->HandleCount;
            pi.session = p->SessionId;
            pi.hasWindow = windowPids.count(pid) != 0;
            c.cpuTime = cpuTime;
            c.ioBytes = ioBytes;
            c.ioRead = ioRead;
            c.ioWrite = ioWrite;
            c.seenSeq = seq;
            snap->procs.push_back(std::move(pi));
        }
        if (p->NextEntryOffset == 0) break;
    }

    for (auto it = cache.begin(); it != cache.end();) {
        if (it->second.seenSeq != seq) it = cache.erase(it);
        else ++it;
    }

    // Parent links. Windows keeps only the parent's PID, which may have been
    // reused since: a real parent is always created before its child.
    {
        std::unordered_map<uint32_t, int> byPid;
        byPid.reserve(snap->procs.size());
        for (int i = 0; i < (int)snap->procs.size(); ++i) byPid[snap->procs[i].pid] = i;
        for (int i = 0; i < (int)snap->procs.size(); ++i) {
            ProcInfo& pi = snap->procs[i];
            auto it = byPid.find(pi.ppid);
            if (it == byPid.end() || it->second == i) continue;
            // PID 4 is always System and is never reused; kernel-made processes
            // (Registry, Secure System) report creation times before System's.
            if (pi.ppid != 4 && snap->procs[it->second].createTime >= pi.createTime) continue;
            pi.parent = it->second;
            snap->procs[it->second].children.push_back(i);
        }
    }

    // GPU load and video memory per process.
    if (gpuOk) {
        GpuSample gs;
        if (gpu.Sample(gs)) {
            snap->gpuAvailable = true;
            snap->gpuTotal = gs.total;
            snap->gpuMemUsed = gs.dedicatedUsed;
            snap->gpuMemTotal = gpu.DedicatedTotal();
            snap->gpuName = gpu.Name();
            snap->gpuEngines = std::move(gs.engines);
            snap->gpuSharedUsed = gs.sharedUsed;
            snap->gpuSharedTotal = gpu.SharedTotal();
            for (ProcInfo& pi : snap->procs) {
                auto it = gs.procs.find(pi.pid);
                if (it == gs.procs.end()) continue;
                pi.gpu = it->second.util;
                pi.gpuMem = it->second.dedicated;
                pi.gpuEngine = it->second.engine;
            }
        }
    }

    // Network: adapters (always), connections every 2 s, per-process bytes from ETW.
    net.SampleAdapters(dt, snap->netRecvBps, snap->netSendBps);
    snap->netRecvTotal = net.RecvTotal();
    snap->netSendTotal = net.SendTotal();
    snap->adapters = net.Adapters();
    if (now - lastConns >= 2.0) {
        conns = net.SampleConnections();
        lastConns = now;
    }
    snap->conns = conns;
    snap->netPerProcess = tracker.EtwActive();
    if (snap->netPerProcess) {
        std::unordered_map<uint32_t, LaunchTracker::NetBytes> bytes;
        tracker.TakeNetBytes(bytes);
        std::unordered_map<uint64_t, std::pair<uint64_t, uint64_t>> totals;
        totals.reserve(snap->procs.size());
        for (ProcInfo& pi : snap->procs) {
            const uint64_t key = pi.createTime * 31 + pi.pid;
            auto& t = totals[key];
            if (auto old = netTotals.find(key); old != netTotals.end()) t = old->second;
            if (auto b = bytes.find(pi.pid); b != bytes.end()) {
                if (dt > 0) {
                    pi.netRecvBps = b->second.recv / dt;
                    pi.netSendBps = b->second.send / dt;
                }
                t.first += b->second.recv;
                t.second += b->second.send;
            }
            pi.netRecvTotal = t.first;
            pi.netSendTotal = t.second;
        }
        netTotals.swap(totals);
    }

    // Group processes by executable.
    std::unordered_map<std::string, int> groupIndex;
    for (int i = 0; i < (int)snap->procs.size(); ++i) {
        ProcInfo& pi = snap->procs[i];
        std::string key = pi.path.empty() ? "name:" + pi.nameLower : ToUtf8(ToLowerW(pi.path));
        auto [it, isNew] = groupIndex.try_emplace(key, (int)snap->groups.size());
        if (isNew) {
            AppGroup g;
            g.key = std::move(key);
            g.path = pi.path;
            if (!pi.path.empty()) {
                auto [d, dNew] = descCache.try_emplace(pi.path);
                if (dNew) d->second = QueryFileDescription(pi.path);
                g.displayName = d->second;
            }
            if (g.displayName.empty()) {
                g.displayName = pi.name;
                if (g.displayName.size() > 4 && _stricmp(g.displayName.c_str() + g.displayName.size() - 4, ".exe") == 0)
                    g.displayName.resize(g.displayName.size() - 4);
            }
            g.displayLower = LowerUtf8(g.displayName);
            g.game = IsGameExecutable(g.key);
            g.ignored = (s.ignoreGames && g.game) ||
                        std::find(s.ignored.begin(), s.ignored.end(), g.key) != s.ignored.end();
            snap->groups.push_back(std::move(g));
        }
        AppGroup& g = snap->groups[it->second];
        pi.group = it->second;
        g.procs.push_back(i);
        g.hasWindow |= pi.hasWindow;
        g.cpu += pi.cpu;
        g.mem += pi.privateWs;
        g.ioBps += pi.ioBps;
        g.gpu = std::min(100.0f, g.gpu + pi.gpu);
        g.gpuMem += pi.gpuMem;
        g.netRecvBps += pi.netRecvBps;
        g.netSendBps += pi.netSendBps;
        g.netRecvTotal += pi.netRecvTotal;
        g.netSendTotal += pi.netSendTotal;
        g.threads += pi.threads;
        g.handles += pi.handles;
    }

    analyzer.Update(*snap, s, now, dt);
    tracker.OnSnapshot(*snap);
    const std::vector<LaunchRecord> launches = tracker.TakeNewLaunches();
    security.Update(*snap, tracker, launches, now, dt);
    watch.Update(*snap, tracker, launches, s, dt);
    return snap;
}
