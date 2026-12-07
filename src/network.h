#pragma once
#include <cstdint>
#include <memory>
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

private:
    uint64_t lastIn_ = 0, lastOut_ = 0;
    bool primed_ = false;
    uint64_t recvTotal_ = 0, sendTotal_ = 0;
};

const char* TcpStateName(uint32_t state);
bool IsPrivateAddress(const std::string& ip);
