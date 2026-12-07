#pragma once
#include <windows.h>

#include <memory>

#include "config.h"
#include "model.h"

class LaunchTracker;

// Background sampler: one thread that snapshots all processes every
// Settings::intervalMs, groups them into apps, runs the Analyzer and posts
// `msg` to `notifyWnd` after each tick.
class Monitor {
public:
    Monitor();
    ~Monitor();
    Monitor(const Monitor&) = delete;
    Monitor& operator=(const Monitor&) = delete;

    bool Start(HWND notifyWnd, UINT msg, const Settings& s);
    void Stop();
    void SetSettings(const Settings& s);
    std::shared_ptr<const Snapshot> Latest() const;
    LaunchTracker& Tracker();

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};
