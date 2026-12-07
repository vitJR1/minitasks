#pragma once
#include <deque>
#include <string>
#include <unordered_map>

#include "config.h"
#include "model.h"

// Tracks every app group over time and flags the ones that eat resources.
// Runs on the monitor thread only.
class Analyzer {
public:
    void Update(Snapshot& snap, const Settings& s, double now, double dt);

private:
    struct MemSample {
        double t;
        double mb;
    };
    struct State {
        bool emaInit = false;
        float cpuEma = 0;
        double cpuAboveSince = -1;
        float gpuEma = 0;
        double gpuAboveSince = -1;
        uint32_t heavy = HR_None;
        int64_t heavySince = 0;
        std::deque<MemSample> mem;
        double lastMemSample = -1e18;
        float growthMb = 0;
        double lastSeen = 0;
        double lastEvent[4] = {-1e18, -1e18, -1e18, -1e18};
    };

    std::unordered_map<std::string, State> states_;
    std::deque<HeavyEvent> events_;
    uint64_t nextEventId_ = 1;
};
