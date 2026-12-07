#include "analyzer.h"

#include <algorithm>
#include <cmath>
#include <cstdio>
#include <ctime>

#include "util.h"

namespace {

constexpr double kEmaTauSec = 10.0;          // CPU smoothing time constant
constexpr double kEventCooldownSec = 300.0;  // same app + same reason at most every 5 min
constexpr double kForgetAfterSec = 120.0;    // drop state of apps gone for this long
constexpr size_t kMaxEvents = 200;
constexpr size_t kSnapshotEvents = 100;

// Least-squares slope in MB per second.
template <class Samples>
double Slope(const Samples& s) {
    double tm = 0, mm = 0;
    for (const auto& x : s) { tm += x.t; mm += x.mb; }
    tm /= s.size();
    mm /= s.size();
    double num = 0, den = 0;
    for (const auto& x : s) {
        num += (x.t - tm) * (x.mb - mm);
        den += (x.t - tm) * (x.t - tm);
    }
    return den > 0 ? num / den : 0;
}

}  // namespace

void Analyzer::Update(Snapshot& snap, const Settings& s, double now, double dt) {
    const double windowSec = s.ramGrowthWindowMin * 60.0;
    const double sampleEvery = std::max(5.0, windowSec / 60.0);
    const float alpha = dt > 0 ? (float)(1.0 - std::exp(-dt / kEmaTauSec)) : 1.0f;
    const int64_t unixNow = (int64_t)std::time(nullptr);

    for (auto& g : snap.groups) {
        State& st = states_[g.key];
        st.lastSeen = now;

        // CPU: exponential moving average, must stay above the threshold for N seconds.
        if (!st.emaInit) {
            st.cpuEma = g.cpu;
            st.gpuEma = g.gpu;
            st.emaInit = true;
        } else {
            st.cpuEma += alpha * (g.cpu - st.cpuEma);
            st.gpuEma += alpha * (g.gpu - st.gpuEma);
        }
        uint32_t h = st.heavy;
        if (st.cpuEma >= s.cpuThreshold) {
            if (st.cpuAboveSince < 0) st.cpuAboveSince = now;
            if (now - st.cpuAboveSince >= s.cpuSustainSec) h |= HR_Cpu;
        } else {
            st.cpuAboveSince = -1;
            if (st.cpuEma < s.cpuThreshold * 0.8f) h &= ~HR_Cpu;  // hysteresis
        }

        // GPU: same rule as CPU.
        if (st.gpuEma >= s.gpuThreshold) {
            if (st.gpuAboveSince < 0) st.gpuAboveSince = now;
            if (now - st.gpuAboveSince >= s.cpuSustainSec) h |= HR_Gpu;
        } else {
            st.gpuAboveSince = -1;
            if (st.gpuEma < s.gpuThreshold * 0.8f) h &= ~HR_Gpu;
        }

        // RAM: absolute threshold.
        const double memMb = g.mem / (1024.0 * 1024.0);
        if (memMb >= s.ramThresholdMb) h |= HR_Ram;
        else if (memMb < s.ramThresholdMb * 0.9) h &= ~HR_Ram;

        // Leak: linear trend of memory over the window.
        if (now - st.lastMemSample >= sampleEvery) {
            st.lastMemSample = now;
            st.mem.push_back({now, memMb});
            while (!st.mem.empty() && now - st.mem.front().t > windowSec) st.mem.pop_front();
            st.growthMb = 0;
            if (st.mem.size() >= 8 && st.mem.back().t - st.mem.front().t >= windowSec * 0.5)
                st.growthMb = (float)(Slope(st.mem) * windowSec);
        }
        if (st.growthMb >= s.ramGrowthMb) h |= HR_Leak;
        else if (st.growthMb < s.ramGrowthMb * 0.5f) h &= ~HR_Leak;

        if (g.ignored) h = HR_None;  // a game or muted by the user: no load warnings
        const uint32_t rising = h & ~st.heavy;
        if (h && !st.heavy) st.heavySince = unixNow;
        if (!h) st.heavySince = 0;
        st.heavy = h;

        for (int bit = 0; bit < 4; ++bit) {
            const uint32_t r = 1u << bit;
            if (!(rising & r) || now - st.lastEvent[bit] < kEventCooldownSec) continue;
            st.lastEvent[bit] = now;
            HeavyEvent ev;
            ev.id = nextEventId_++;
            ev.time = unixNow;
            ev.key = g.key;
            ev.name = g.displayName;
            ev.reason = r;
            char buf[128];
            if (r == HR_Cpu)
                snprintf(buf, sizeof(buf), "ЦП ≈ %.0f%% дольше %d с", st.cpuEma, s.cpuSustainSec);
            else if (r == HR_Ram)
                snprintf(buf, sizeof(buf), "Память %s", FormatBytes(g.mem).c_str());
            else if (r == HR_Leak)
                snprintf(buf, sizeof(buf), "Рост памяти +%.0f МБ за %d мин", st.growthMb, s.ramGrowthWindowMin);
            else
                snprintf(buf, sizeof(buf), "GPU ≈ %.0f%% дольше %d с", st.gpuEma, s.cpuSustainSec);
            ev.detail = buf;
            events_.push_back(ev);
            snap.newEvents.push_back(std::move(ev));
        }

        g.cpuAvg = st.cpuEma;
        g.gpuAvg = st.gpuEma;
        g.heavy = st.heavy;
        g.heavySince = st.heavySince;
        g.memGrowthMb = st.growthMb;
    }

    for (auto it = states_.begin(); it != states_.end();) {
        if (now - it->second.lastSeen > kForgetAfterSec) it = states_.erase(it);
        else ++it;
    }
    while (events_.size() > kMaxEvents) events_.pop_front();
    const size_t n = std::min(events_.size(), kSnapshotEvents);
    snap.events.assign(events_.end() - n, events_.end());
}
