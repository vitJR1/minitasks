#pragma once
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

#include "config.h"
#include "launch_log.h"
#include "model.h"

class LaunchTracker;

// "Отслеживание": detailed accounting for the apps the user picked.
//
// Runs on the monitor thread, also while the window is closed. For every
// tracked executable (optionally with the processes it starts) it sums CPU
// time, disk reads/writes and network traffic, keeps peaks and history, and
// records what the app asked for: DNS names (ETW Microsoft-Windows-DNS-Client),
// remote addresses with bytes (kernel TcpIp/UdpIp events, see LaunchTracker)
// and processes it launched. State is saved to %APPDATA%\minitasks\watch so
// the totals survive restarts.
class AppWatch {
public:
    AppWatch();
    ~AppWatch();
    AppWatch(const AppWatch&) = delete;
    AppWatch& operator=(const AppWatch&) = delete;

    // Monitor thread, once per tick. Fills snap.watch.
    void Update(Snapshot& snap, LaunchTracker& tracker, const std::vector<LaunchRecord>& launches, const Settings& s,
                double dt);
    void Stop();  // saves state, stops the DNS trace
    // UI thread: start counting from zero.
    void Reset(const std::string& key);

    struct DnsEvent {
        uint32_t pid = 0;
        int64_t time = 0;
        std::string name, results;
        uint16_t type = 0;
        uint32_t status = 0;
    };
    void OnDns(DnsEvent e);  // ETW thread

private:
    struct App;
    struct DnsTrace;

    App& Get(const std::string& key);
    void Load(App& a);
    void Save(const App& a) const;
    void Publish(Snapshot& snap);
    void LearnHosts(const std::string& name, const std::string& results);
    std::string HostOf(const std::string& addr) const;

    std::map<std::string, std::unique_ptr<App>> apps_;
    std::unordered_map<uint32_t, App*> pidOwner_;      // this and the previous tick
    std::unordered_map<std::string, std::string> ipHost_;  // DNS answers of all processes
    std::unique_ptr<DnsTrace> dns_;
    std::string dnsError_;
    double dnsRetryAt_ = 0;
    double lastSave_ = 0;

    std::mutex mutex_;  // guards the fields below
    std::vector<DnsEvent> dnsQueue_;
    std::unordered_set<std::string> resets_;
};

// Human-readable DNS record type and status.
const char* DnsTypeName(uint16_t type);
std::string DnsStatusText(uint32_t status);
