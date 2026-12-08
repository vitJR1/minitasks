#pragma once
#include <windows.h>

#include <atomic>
#include <deque>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <unordered_map>
#include <unordered_set>
#include <vector>

#include "launch_log.h"
#include "model.h"

// Records who launched what since minitasks started.
//
// Two sources feed it:
//  - ETW kernel process events (needs admin): every start/stop, including
//    processes that live a few milliseconds, with command line and exit code;
//  - the monitor's 1 s snapshots: always on; the only source without admin,
//    and in ETW mode it adds exact create times, full paths and peak CPU/RAM.
// Both are merged by pid + create time. Finished launches go to a daily log.
class LaunchTracker {
public:
    struct NetBytes {
        uint64_t recv = 0, send = 0;
    };
    // Network bytes per PID since the previous call (ETW TcpIp/UdpIp; empty without ETW).
    void TakeNetBytes(std::unordered_map<uint32_t, NetBytes>& out);

    // Per remote address traffic, only for the PIDs given to SetFlowPids (tracked apps).
    struct NetFlow {
        uint32_t pid = 0;
        uint8_t proto = 6;   // 6 TCP, 17 UDP
        bool v6 = false;
        uint8_t addr[16] = {};
        uint16_t port = 0;   // remote port, host byte order
        uint64_t recv = 0, send = 0;
    };
    void SetFlowPids(std::unordered_set<uint32_t> pids);
    void TakeFlows(std::vector<NetFlow>& out);
    // Image path of a running (or the latest) process with this PID ("" if unknown).
    std::string ImagePath(uint32_t pid);

    LaunchTracker();
    ~LaunchTracker();
    LaunchTracker(const LaunchTracker&) = delete;
    LaunchTracker& operator=(const LaunchTracker&) = delete;

    void Start();  // tries ETW, falls back to polling
    void Stop();
    void OnSnapshot(const Snapshot& s);  // monitor thread

    bool EtwActive() const { return etwActive_; }
    std::string EtwError() const;
    uint64_t ObservedSince() const { return observedSince_; }
    uint64_t Version() const { return version_.load(); }
    // Copies all records (oldest first). Cheap enough to call when the history tab is visible.
    void Copy(std::vector<LaunchRecord>& out, uint64_t& version) const;
    // Command line of a running or recent process ("" if unknown yet).
    std::string CmdLine(uint32_t pid, uint64_t createFt);
    // Launches recorded since the previous call (for the security detectors).
    std::vector<LaunchRecord> TakeNewLaunches();

private:
    struct Etw;
    friend struct Etw;

    LaunchRecord* Find(uint32_t pid, uint64_t createFt, bool runningOnly);
    LaunchRecord* FindParent(uint32_t ppid, uint64_t childCreateFt);
    LaunchRecord& Insert(LaunchRecord r);
    void End(LaunchRecord& r, uint64_t endFt, bool hasExit, uint32_t exitCode);
    void Evict();
    void QueueLog(uint64_t id);
    // ETW callbacks (ETW thread)
    void OnEtwStart(uint32_t pid, uint32_t ppid, uint64_t ts, bool rundown, std::string image, std::string cmd);
    void OnNet(uint32_t pid, uint32_t bytes, bool send, bool tcp, bool v6, const uint8_t* data, size_t len);
    void OnEtwStop(uint32_t pid, uint32_t ppid, uint64_t ts, uint32_t exitCode, std::string image, std::string cmd);

    mutable std::mutex mutex_;
    std::unordered_map<uint64_t, LaunchRecord> records_;
    std::deque<uint64_t> order_;                              // ids, oldest first
    std::unordered_map<uint32_t, std::vector<uint64_t>> byPid_;
    std::unordered_map<uint64_t, HANDLE> handles_;            // polling mode: to get exit code/time
    std::unordered_map<uint64_t, uint64_t> lastSeen_;         // id -> FILETIME last seen in a snapshot
    std::unordered_map<uint64_t, uint8_t> logState_;          // 0 nothing, 1 start written, 2 stop written
    std::vector<uint64_t> pendingLog_;
    std::vector<LaunchRecord> fresh_;                         // new launches for TakeNewLaunches                        // ids that may need a log line
    LaunchLogWriter log_;
    uint64_t nextId_ = 1;
    bool firstSnapshot_ = true;
    uint64_t observedSince_ = 0;
    std::atomic<uint64_t> version_{0};
    std::atomic<bool> etwActive_{false};
    std::string etwError_;
    std::unique_ptr<Etw> etw_;
    std::mutex netMutex_;
    std::unordered_map<uint32_t, NetBytes> net_;
    std::unordered_set<uint32_t> flowPids_;
    std::unordered_map<std::string, NetFlow> flows_;  // key: pid, proto, addr, port as raw bytes
};
