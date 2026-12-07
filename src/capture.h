#pragma once
#include <atomic>
#include <cstdint>
#include <deque>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <unordered_set>
#include <vector>

// Packet capture for one application, Wireshark-style, without a driver:
// Windows' own NDIS packet capture filter (the one behind
// "netsh trace capture=yes") through the ETW provider
// Microsoft-Windows-NDIS-PacketCapture. Packets carry no PID, so they are
// attributed by the local TCP/UDP ports owned by the app's processes.
// Needs administrator rights.
struct CapturedPacket {
    uint64_t no = 0;
    uint64_t ft = 0;            // FILETIME (UTC)
    bool out = false;           // sent by this machine
    uint8_t proto = 0;          // 6 TCP, 17 UDP, 1/58 ICMP, 0 other
    bool v6 = false;
    std::string src, dst;
    uint16_t sport = 0, dport = 0;
    uint32_t len = 0;           // frame length on the wire
    uint8_t tcpFlags = 0;
    std::string info;           // DNS name, TLS SNI, HTTP line, flags...
    std::vector<uint8_t> frame; // Ethernet frame (raw IP is wrapped in a dummy Ethernet header)
};

class PacketCapture {
public:
    PacketCapture();
    ~PacketCapture();
    bool Start(const std::vector<uint32_t>& pids, std::string& error);
    void Stop();
    bool Running() const { return running_; }
    void SetPaused(bool paused) { paused_ = paused; }
    bool Paused() const { return paused_; }
    void SetTargets(const std::vector<uint32_t>& pids);  // the app may start more processes
    // Packets captured since the previous call.
    void TakeNew(std::vector<CapturedPacket>& out);
    uint64_t Seen() const { return seen_; }       // all frames on the adapters
    uint64_t Matched() const { return matched_; } // frames of the target app

    void OnFrame(const uint8_t* data, uint32_t size, uint64_t keywords, uint64_t ft);  // ETW thread

private:
    void RefreshPorts();

    struct Etw;
    std::unique_ptr<Etw> etw_;
    std::atomic<bool> running_{false}, paused_{false};
    std::atomic<uint64_t> seen_{0}, matched_{0};
    std::mutex mutex_;
    std::vector<uint32_t> pids_;
    std::unordered_set<uint32_t> ports_;  // (proto << 16) | local port of target sockets
    double portsAt_ = -1e9;
    std::vector<CapturedPacket> fresh_;
    uint64_t nextNo_ = 1;
};

// Writes packets as a classic .pcap file (Ethernet link type), readable by Wireshark.
bool SavePcap(const std::wstring& path, const std::vector<CapturedPacket>& packets);
const char* ProtoName(uint8_t proto);
std::string TcpFlagsText(uint8_t flags);
