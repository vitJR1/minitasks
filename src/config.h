#pragma once
#include <string>
#include <vector>

struct Settings {
    int intervalMs = 1000;        // sampling period
    float cpuThreshold = 25.0f;   // % of the whole machine (Task Manager convention)
    int cpuSustainSec = 30;       // how long the averaged CPU must stay above the threshold
    int ramThresholdMb = 1536;    // private working set of the app group
    int ramGrowthMb = 200;        // memory growth that counts as a possible leak...
    int ramGrowthWindowMin = 10;  // ...over this window
    float gpuThreshold = 50.0f;   // % of the GPU, same sustain time as CPU
    bool notifications = true;    // tray notifications when an app becomes heavy
    bool ignoreGames = true;      // no load warnings for games (security checks still apply)
    std::vector<std::string> ignored;  // group keys (lowercase exe path) with load warnings muted
    std::vector<std::string> watched;     // group keys tracked on the "Отслеживание" page
    std::vector<std::string> watchTree;   // tracked keys that also count the processes they start

    void Clamp();
};

// Stored as UTF-8 key=value lines in %APPDATA%\minitasks\config.ini
struct Config {
    Settings settings;
    std::vector<std::string> pins;  // group keys (lowercase exe path, UTF-8)
    bool closeHintShown = false;
    bool treeView = false;  // "All processes" tab shows the parent/child tree

    void Load();
    bool Save() const;
};
