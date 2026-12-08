#pragma once
#include <memory>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

#include "clipboard_watch.h"
#include "launch_log.h"
#include "model.h"

class LaunchTracker;

// Miner / malware detectors over the monitor's snapshots. Runs on the monitor
// thread; results go into Snapshot (findings, suspicion bits, signatures).
class SecurityMonitor {
public:
    void Start();
    void Stop();
    void Update(Snapshot& snap, LaunchTracker& tracker, const std::vector<LaunchRecord>& launches, double now, double dt);

private:
    struct ProcState {
        bool cmdChecked = false;
        int cmdTries = 0;
        std::string minerWhy;
        bool masqChecked = false;
        uint32_t masqBits = 0;
        std::string masqWhy;
        uint64_t seenSeq = 0;
    };
    struct GroupState {
        float slowCpu = 0, slowGpu = 0;
        double longSince = -1;
        double computeSince = -1;
        double idleSum = 0, idleN = 0, actSum = 0, actN = 0;
        double lastSeen = 0;
    };

    void Raise(Snapshot& snap, const std::string& key, int severity, const char* kind, std::string title, std::string detail,
               const ProcInfo* p, const std::string& name = {}, const std::string& exe = {});
    void AppendLog(const Finding& f);
    void LoadLog();
    void SampleNetwork(const Snapshot& snap);

    std::unordered_map<uint64_t, ProcState> procs_;
    std::unordered_map<std::string, GroupState> groups_;
    std::unordered_map<uint32_t, std::vector<std::pair<std::string, uint16_t>>> conns_;  // pid -> remote endpoints
    double lastNet_ = -1e9;
    float hiddenEma_ = 0;
    double hiddenSince_ = -1;
    std::unordered_map<std::string, Finding> active_;
    std::unordered_map<std::string, double> activeUntil_;  // one-shot findings stay visible for a while
    std::unordered_set<std::string> seen_;
    std::shared_ptr<const std::vector<Finding>> log_ = std::make_shared<std::vector<Finding>>();
    std::unordered_set<uint32_t> clipperPids_;
    ClipboardWatch clip_;
    double lastHotkeys_ = -1e9, lastModules_ = -1e9;
    bool ctrlC_ = false, ctrlV_ = false;
    std::vector<std::string> modules_;
    uint64_t seq_ = 0;
    // Process-list probing (tasklist / wmic) per launching process: launch times.
    std::unordered_map<std::string, std::vector<double>> probes_;
};

// Shared with the UI (history tab): miner arguments, pool or wallet in a command line.
// Returns the reason or "".
std::string MinerCommandLineReason(const std::string& cmdLine);
// Typical mining-pool port (3333, 4444, 14444, ...).
bool IsMiningPoolPort(uint16_t port);
// Game by install location (Steam, Epic, Riot, GOG, ...) or known executable name.
bool IsGameExecutable(const std::string& pathLower);
// Human-readable list of Suspicion bits; `severity` gets 0 (none), 2 or 3.
std::string SuspicionText(uint32_t bits, int* severity = nullptr);
