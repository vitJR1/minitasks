#include "config.h"

#include <windows.h>

#include <algorithm>
#include <fstream>

namespace {

std::wstring ConfigDir() {
    wchar_t buf[MAX_PATH];
    DWORD n = GetEnvironmentVariableW(L"APPDATA", buf, MAX_PATH);
    std::wstring dir = (n > 0 && n < MAX_PATH) ? std::wstring(buf, n) : L".";
    return dir + L"\\minitasks";
}

std::wstring ConfigPath() { return ConfigDir() + L"\\config.ini"; }

}  // namespace

void Settings::Clamp() {
    intervalMs = std::clamp(intervalMs, 250, 10000);
    cpuThreshold = std::clamp(cpuThreshold, 1.0f, 100.0f);
    gpuThreshold = std::clamp(gpuThreshold, 1.0f, 100.0f);
    cpuSustainSec = std::clamp(cpuSustainSec, 1, 3600);
    ramThresholdMb = std::clamp(ramThresholdMb, 64, 1024 * 1024);
    ramGrowthMb = std::clamp(ramGrowthMb, 10, 1024 * 1024);
    ramGrowthWindowMin = std::clamp(ramGrowthWindowMin, 1, 240);
}

void Config::Load() {
    std::ifstream f(ConfigPath());
    if (!f) return;
    pins.clear();
    settings.ignored.clear();
    settings.watched.clear();
    settings.watchTree.clear();
    std::string line;
    while (std::getline(f, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        size_t eq = line.find('=');
        if (eq == std::string::npos) continue;
        std::string k = line.substr(0, eq), v = line.substr(eq + 1);
        auto toInt = [&](int& out) { try { out = std::stoi(v); } catch (...) {} };
        auto toFloat = [&](float& out) { try { out = std::stof(v); } catch (...) {} };
        if (k == "interval_ms") toInt(settings.intervalMs);
        else if (k == "cpu_threshold") toFloat(settings.cpuThreshold);
        else if (k == "cpu_sustain_sec") toInt(settings.cpuSustainSec);
        else if (k == "gpu_threshold") toFloat(settings.gpuThreshold);
        else if (k == "ram_threshold_mb") toInt(settings.ramThresholdMb);
        else if (k == "ram_growth_mb") toInt(settings.ramGrowthMb);
        else if (k == "ram_growth_window_min") toInt(settings.ramGrowthWindowMin);
        else if (k == "notifications") settings.notifications = (v == "1");
        else if (k == "ignore_games") settings.ignoreGames = (v == "1");
        else if (k == "ignore" && !v.empty()) settings.ignored.push_back(v);
        else if (k == "watch" && !v.empty()) settings.watched.push_back(v);
        else if (k == "watch_tree" && !v.empty()) settings.watchTree.push_back(v);
        else if (k == "close_hint_shown") closeHintShown = (v == "1");
        else if (k == "tree_view") treeView = (v == "1");
        else if (k == "pin" && !v.empty()) pins.push_back(v);
    }
    settings.Clamp();
}

bool Config::Save() const {
    std::wstring dir = ConfigDir();
    CreateDirectoryW(dir.c_str(), nullptr);
    std::wstring tmp = ConfigPath() + L".tmp";
    {
        std::ofstream f(tmp, std::ios::binary | std::ios::trunc);
        if (!f) return false;
        f << "interval_ms=" << settings.intervalMs << "\n"
          << "cpu_threshold=" << settings.cpuThreshold << "\n"
          << "cpu_sustain_sec=" << settings.cpuSustainSec << "\n"
          << "gpu_threshold=" << settings.gpuThreshold << "\n"
          << "ram_threshold_mb=" << settings.ramThresholdMb << "\n"
          << "ram_growth_mb=" << settings.ramGrowthMb << "\n"
          << "ram_growth_window_min=" << settings.ramGrowthWindowMin << "\n"
          << "notifications=" << (settings.notifications ? 1 : 0) << "\n"
          << "close_hint_shown=" << (closeHintShown ? 1 : 0) << "\n"
          << "tree_view=" << (treeView ? 1 : 0) << "\n";
        f << "ignore_games=" << (settings.ignoreGames ? 1 : 0) << "\n";
        for (const auto& p : pins) f << "pin=" << p << "\n";
        for (const auto& p : settings.ignored) f << "ignore=" << p << "\n";
        for (const auto& p : settings.watched) f << "watch=" << p << "\n";
        for (const auto& p : settings.watchTree) f << "watch_tree=" << p << "\n";
        if (!f) return false;
    }
    return MoveFileExW(tmp.c_str(), ConfigPath().c_str(), MOVEFILE_REPLACE_EXISTING) != 0;
}
