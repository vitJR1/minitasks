#pragma once
#include <cstdint>
#include <memory>
#include <unordered_map>
#include <vector>

#include "model.h"

// Machine-wide traffic from the network adapters and the TCP connection table
// with owning PIDs. Neither needs administrator rights.
class NetworkSampler {
public:
    // Bytes/sec received and sent by physical adapters since the previous call.
    void SampleAdapters(double dt, double& recvBps, double& sendBps);
    // Bytes received / sent by the adapters since the sampler started.
    uint64_t RecvTotal() const { return recvTotal_; }
    uint64_t SendTotal() const { return sendTotal_; }
    // All TCP connections (IPv4 + IPv6) except listeners.
    std::shared_ptr<const std::vector<NetConn>> SampleConnections();
    // Per adapter, from the last SampleAdapters call (addresses refreshed every 10 s).
    const std::vector<NetAdapterInfo>& Adapters() const { return adapters_; }

private:
    uint64_t lastIn_ = 0, lastOut_ = 0;
    bool primed_ = false;
    uint64_t recvTotal_ = 0, sendTotal_ = 0;
    struct AdapterState { uint64_t in = 0, out = 0, recvTotal = 0, sendTotal = 0; };
    std::unordered_map<uint64_t, AdapterState> adapterState_;  // by interface LUID
    struct Addresses { std::vector<std::string> ipv4, ipv6, gateways, dns; };
    std::unordered_map<uint64_t, Addresses> addresses_;
    double addressesAt_ = -1e9;
    std::vector<NetAdapterInfo> adapters_;
    void RefreshAddresses();
};

const char* TcpStateName(uint32_t state);
bool IsPrivateAddress(const std::string& ip);
