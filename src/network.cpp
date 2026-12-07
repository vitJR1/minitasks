#include "network.h"

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <iphlpapi.h>
#include <netioapi.h>

#include <cstdlib>

void NetworkSampler::SampleAdapters(double dt, double& recvBps, double& sendBps) {
    recvBps = sendBps = 0;
    MIB_IF_TABLE2* table = nullptr;
    if (GetIfTable2(&table) != NO_ERROR || !table) return;
    uint64_t in = 0, out = 0;
    for (ULONG i = 0; i < table->NumEntries; ++i) {
        const MIB_IF_ROW2& r = table->Table[i];
        // Real adapters only: no loopback, no filter/virtual duplicates of the same traffic.
        if (r.Type == IF_TYPE_SOFTWARE_LOOPBACK || !r.InterfaceAndOperStatusFlags.HardwareInterface ||
            r.InterfaceAndOperStatusFlags.FilterInterface || r.OperStatus != IfOperStatusUp)
            continue;
        in += r.InOctets;
        out += r.OutOctets;
    }
    FreeMibTable(table);
    if (primed_ && dt > 0) {
        // Counters drop when an adapter goes away: count only growth.
        const uint64_t dIn = in >= lastIn_ ? in - lastIn_ : 0, dOut = out >= lastOut_ ? out - lastOut_ : 0;
        recvBps = dIn / dt;
        sendBps = dOut / dt;
        recvTotal_ += dIn;
        sendTotal_ += dOut;
    }
    lastIn_ = in;
    lastOut_ = out;
    primed_ = true;
}

std::shared_ptr<const std::vector<NetConn>> NetworkSampler::SampleConnections() {
    auto out = std::make_shared<std::vector<NetConn>>();
    std::vector<BYTE> buf;
    for (ULONG family : {(ULONG)AF_INET, (ULONG)AF_INET6}) {
        ULONG size = 0;
        GetExtendedTcpTable(nullptr, &size, FALSE, family, TCP_TABLE_OWNER_PID_CONNECTIONS, 0);
        buf.assign(size + 8192, 0);
        size = (ULONG)buf.size();
        if (GetExtendedTcpTable(buf.data(), &size, FALSE, family, TCP_TABLE_OWNER_PID_CONNECTIONS, 0) != NO_ERROR) continue;
        char ip[64];
        if (family == AF_INET) {
            auto* t = reinterpret_cast<MIB_TCPTABLE_OWNER_PID*>(buf.data());
            for (DWORD i = 0; i < t->dwNumEntries; ++i) {
                const auto& r = t->table[i];
                NetConn c;
                c.pid = r.dwOwningPid;
                c.state = r.dwState;
                in_addr a;
                a.S_un.S_addr = r.dwRemoteAddr;
                inet_ntop(AF_INET, &a, ip, sizeof(ip));
                c.remote = ip;
                a.S_un.S_addr = r.dwLocalAddr;
                inet_ntop(AF_INET, &a, ip, sizeof(ip));
                c.local = ip;
                c.remotePort = ntohs((u_short)r.dwRemotePort);
                c.localPort = ntohs((u_short)r.dwLocalPort);
                out->push_back(std::move(c));
            }
        } else {
            auto* t = reinterpret_cast<MIB_TCP6TABLE_OWNER_PID*>(buf.data());
            for (DWORD i = 0; i < t->dwNumEntries; ++i) {
                const auto& r = t->table[i];
                NetConn c;
                c.pid = r.dwOwningPid;
                c.state = r.dwState;
                c.v6 = true;
                inet_ntop(AF_INET6, r.ucRemoteAddr, ip, sizeof(ip));
                c.remote = ip;
                inet_ntop(AF_INET6, r.ucLocalAddr, ip, sizeof(ip));
                c.local = ip;
                c.remotePort = ntohs((u_short)r.dwRemotePort);
                c.localPort = ntohs((u_short)r.dwLocalPort);
                out->push_back(std::move(c));
            }
        }
    }
    return out;
}

const char* TcpStateName(uint32_t s) {
    switch (s) {
        case MIB_TCP_STATE_ESTAB: return "установлено";
        case MIB_TCP_STATE_SYN_SENT: return "подключается";
        case MIB_TCP_STATE_SYN_RCVD: return "входящее подключение";
        case MIB_TCP_STATE_FIN_WAIT1:
        case MIB_TCP_STATE_FIN_WAIT2: return "закрывается";
        case MIB_TCP_STATE_CLOSE_WAIT: return "закрыто удалённой стороной";
        case MIB_TCP_STATE_CLOSING:
        case MIB_TCP_STATE_LAST_ACK: return "закрывается";
        case MIB_TCP_STATE_TIME_WAIT: return "завершено (TIME_WAIT)";
        case MIB_TCP_STATE_LISTEN: return "ожидает";
        default: return "—";
    }
}

bool IsPrivateAddress(const std::string& ip) {
    if (ip.rfind("127.", 0) == 0 || ip.rfind("10.", 0) == 0 || ip.rfind("192.168.", 0) == 0 || ip == "::1" ||
        ip.rfind("169.254.", 0) == 0 || ip.rfind("fe80:", 0) == 0 || ip.rfind("fd", 0) == 0 || ip == "0.0.0.0" || ip == "::")
        return true;
    if (ip.rfind("172.", 0) == 0) {
        const int second = atoi(ip.c_str() + 4);
        return second >= 16 && second <= 31;
    }
    return false;
}
