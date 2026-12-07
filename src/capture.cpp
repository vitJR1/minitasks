#include "capture.h"

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <evntcons.h>
#include <evntrace.h>
#include <iphlpapi.h>

#include <algorithm>
#include <cstdio>
#include <cstring>

#include "util.h"

namespace {

const GUID kNdisCaptureGuid = {0x2ed6006e, 0x4729, 0x4609, {0xb4, 0x23, 0x3e, 0xe7, 0xbc, 0xd6, 0x78, 0xef}};
#ifdef NDEBUG
constexpr wchar_t kSession[] = L"minitasks-packets";
#else
constexpr wchar_t kSession[] = L"minitasks-packets-debug";
#endif
// Keywords of Microsoft-Windows-NDIS-PacketCapture events.
constexpr uint64_t kKwEthernet = 0x1, kKwWwan = 0x200, kKwTunnel = 0x8000, kKwNative80211 = 0x10000,
                   kKwVmSwitch = 0x1000000, kKwSend = 0x100000000ull, kKwRecv = 0x200000000ull;
constexpr size_t kMaxFrame = 4096;
constexpr size_t kMaxPending = 50000;

uint16_t Be16(const uint8_t* p) { return (uint16_t)(p[0] << 8 | p[1]); }
uint32_t Be32(const uint8_t* p) { return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3]; }

std::string Ip4(const uint8_t* p) {
    char b[16];
    snprintf(b, sizeof(b), "%u.%u.%u.%u", p[0], p[1], p[2], p[3]);
    return b;
}
std::string Ip6(const uint8_t* p) {
    char b[64];
    inet_ntop(AF_INET6, p, b, sizeof(b));
    return b;
}

// DNS name with compression pointers; `next` gets the offset after the name.
std::string DnsName(const uint8_t* m, size_t n, size_t off, size_t* next) {
    std::string name;
    bool jumped = false;
    for (int guard = 0; guard < 64 && off < n; ++guard) {
        const uint8_t l = m[off];
        if (l == 0) {
            if (!jumped && next) *next = off + 1;
            return name;
        }
        if ((l & 0xC0) == 0xC0) {
            if (off + 1 >= n) break;
            if (!jumped && next) *next = off + 2;
            jumped = true;
            off = ((l & 0x3F) << 8) | m[off + 1];
            continue;
        }
        if (off + 1 + l > n) break;
        if (!name.empty()) name += '.';
        name.append(reinterpret_cast<const char*>(m + off + 1), l);
        off += 1 + l;
    }
    return name;
}

const char* DnsType(uint16_t t) {
    switch (t) {
        case 1: return "A";
        case 28: return "AAAA";
        case 5: return "CNAME";
        case 65: return "HTTPS";
        case 12: return "PTR";
        case 16: return "TXT";
        default: return "?";
    }
}

std::string DnsInfo(const uint8_t* p, size_t n) {
    if (n < 12) return {};
    const bool response = (p[2] & 0x80) != 0;
    const uint16_t qd = Be16(p + 4), an = Be16(p + 6);
    if (!qd) return {};
    size_t off = 12;
    const std::string name = DnsName(p, n, off, &off);
    if (off + 4 > n) return "DNS " + name;
    const uint16_t qtype = Be16(p + off);
    off += 4;
    std::string s = std::string(response ? "DNS ответ " : "DNS запрос ") + DnsType(qtype) + " " + name;
    // First A/AAAA answer.
    for (uint16_t i = 0; response && i < an && off < n; ++i) {
        DnsName(p, n, off, &off);
        if (off + 10 > n) break;
        const uint16_t type = Be16(p + off), rdlen = Be16(p + off + 8);
        off += 10;
        if (off + rdlen > n) break;
        if (type == 1 && rdlen == 4) return s + "  →  " + Ip4(p + off);
        if (type == 28 && rdlen == 16) return s + "  →  " + Ip6(p + off);
        off += rdlen;
    }
    return s;
}

// Server name from a TLS ClientHello (visible even though the traffic is encrypted).
std::string TlsSni(const uint8_t* p, size_t n) {
    if (n < 44 || p[0] != 0x16 || p[1] != 0x03 || p[5] != 0x01) return {};
    size_t off = 43;
    if (off >= n) return {};
    off += 1 + p[off];  // session id
    if (off + 2 > n) return {};
    off += 2 + Be16(p + off);  // cipher suites
    if (off + 1 > n) return {};
    off += 1 + p[off];  // compression
    if (off + 2 > n) return {};
    const size_t end = std::min(n, off + 2 + Be16(p + off));
    off += 2;
    while (off + 4 <= end) {
        const uint16_t type = Be16(p + off), len = Be16(p + off + 2);
        off += 4;
        if (type == 0 && off + 5 <= end) {  // server_name
            const uint16_t nameLen = Be16(p + off + 3);
            if (p[off + 2] == 0 && off + 5 + nameLen <= end) return std::string(reinterpret_cast<const char*>(p + off + 5), nameLen);
            return {};
        }
        off += len;
    }
    return {};
}

std::string PayloadInfo(uint8_t proto, uint16_t sport, uint16_t dport, const uint8_t* p, size_t n) {
    if (!n) return {};
    if (proto == 17 && (sport == 53 || dport == 53)) return DnsInfo(p, n);
    if (proto == 17 && (sport == 443 || dport == 443)) return "QUIC";
    if (proto == 6) {
        if (const std::string sni = TlsSni(p, n); !sni.empty()) return "TLS ClientHello  →  " + sni;
        if (n >= 6 && p[0] == 0x16 && p[1] == 0x03 && p[5] == 0x02) return "TLS ServerHello";
        if (n >= 3 && p[0] == 0x17 && p[1] == 0x03) return "TLS данные";
        // Stratum: the JSON-RPC protocol of mining pools.
        const std::string text(reinterpret_cast<const char*>(p), std::min<size_t>(n, 600));
        if (text[0] == '{' && (text.find("mining.") != std::string::npos || text.find("\"login\"") != std::string::npos ||
                               text.find("\"submit\"") != std::string::npos || text.find("\"job\"") != std::string::npos))
            return "⚠ STRATUM — протокол майнинг-пула";
        for (const char* m : {"GET ", "POST ", "PUT ", "HEAD ", "DELETE ", "HTTP/1."})
            if (text.rfind(m, 0) == 0) return text.substr(0, std::min(text.find("\r\n"), (size_t)120));
    }
    return {};
}

}  // namespace

const char* ProtoName(uint8_t proto) {
    switch (proto) {
        case 6: return "TCP";
        case 17: return "UDP";
        case 1: return "ICMP";
        case 58: return "ICMPv6";
        default: return "IP";
    }
}

std::string TcpFlagsText(uint8_t f) {
    std::string s;
    auto add = [&](uint8_t bit, const char* t) {
        if (f & bit) s += (s.empty() ? "" : ", ") + std::string(t);
    };
    add(0x02, "SYN");
    add(0x10, "ACK");
    add(0x08, "PSH");
    add(0x01, "FIN");
    add(0x04, "RST");
    add(0x20, "URG");
    return s;
}

// ---------------------------------------------------------------------------

struct PacketCapture::Etw {
    PacketCapture* owner = nullptr;
    TRACEHANDLE session = 0;
    TRACEHANDLE trace = INVALID_PROCESSTRACE_HANDLE;
    std::vector<BYTE> props;
    std::thread thread;

    EVENT_TRACE_PROPERTIES* Props() {
        props.assign(sizeof(EVENT_TRACE_PROPERTIES) + sizeof(kSession) + 16, 0);
        auto* p = reinterpret_cast<EVENT_TRACE_PROPERTIES*>(props.data());
        p->Wnode.BufferSize = (ULONG)props.size();
        p->Wnode.Flags = WNODE_FLAG_TRACED_GUID;
        p->Wnode.ClientContext = 2;  // system time
        p->LogFileMode = EVENT_TRACE_REAL_TIME_MODE;
        p->BufferSize = 256;  // KB: packets are big
        p->MinimumBuffers = 32;
        p->MaximumBuffers = 128;
        p->FlushTimer = 1;
        p->LoggerNameOffset = sizeof(EVENT_TRACE_PROPERTIES);
        return p;
    }

    static void WINAPI OnEvent(PEVENT_RECORD r) {
        if (!IsEqualGUID(r->EventHeader.ProviderId, kNdisCaptureGuid) || r->EventHeader.EventDescriptor.Id != 1001) return;
        // Payload: MiniportIfIndex (u32), LowerIfIndex (u32), FragmentSize (u32), Fragment[FragmentSize].
        if (r->UserDataLength < 12 || !r->UserData) return;
        const auto* u = static_cast<const uint8_t*>(r->UserData);
        uint32_t size = 0;
        memcpy(&size, u + 8, 4);
        size = std::min<uint32_t>(size, r->UserDataLength - 12);
        static_cast<PacketCapture*>(r->UserContext)
            ->OnFrame(u + 12, size, r->EventHeader.EventDescriptor.Keyword, (uint64_t)r->EventHeader.TimeStamp.QuadPart);
    }
};

PacketCapture::PacketCapture() = default;
PacketCapture::~PacketCapture() { Stop(); }

bool PacketCapture::Start(const std::vector<uint32_t>& pids, std::string& error) {
    Stop();
    SetTargets(pids);
    auto etw = std::make_unique<Etw>();
    etw->owner = this;
    ULONG st = StartTraceW(&etw->session, kSession, etw->Props());
    if (st == ERROR_ALREADY_EXISTS) {
        ControlTraceW(0, kSession, etw->Props(), EVENT_TRACE_CONTROL_STOP);
        st = StartTraceW(&etw->session, kSession, etw->Props());
    }
    if (st != ERROR_SUCCESS) {
        error = st == ERROR_ACCESS_DENIED ? "нужны права администратора" : "StartTrace: ошибка " + std::to_string(st);
        return false;
    }
    st = EnableTraceEx2(etw->session, &kNdisCaptureGuid, EVENT_CONTROL_CODE_ENABLE_PROVIDER, TRACE_LEVEL_VERBOSE,
                        0xFFFFFFFFFFFFFFFFull, 0, 0, nullptr);
    if (st != ERROR_SUCCESS) {
        error = "не удалось включить захват пакетов (" + std::to_string(st) + ")";
        ControlTraceW(etw->session, nullptr, etw->Props(), EVENT_TRACE_CONTROL_STOP);
        return false;
    }
    EVENT_TRACE_LOGFILEW lf{};
    lf.LoggerName = const_cast<LPWSTR>(kSession);
    lf.ProcessTraceMode = PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD;
    lf.EventRecordCallback = &Etw::OnEvent;
    lf.Context = this;
    etw->trace = OpenTraceW(&lf);
    if (etw->trace == INVALID_PROCESSTRACE_HANDLE) {
        error = "OpenTrace: ошибка " + std::to_string(GetLastError());
        ControlTraceW(etw->session, nullptr, etw->Props(), EVENT_TRACE_CONTROL_STOP);
        return false;
    }
    Etw* e = etw.get();
    etw->thread = std::thread([e] { ProcessTrace(&e->trace, 1, nullptr, nullptr); });
    etw_ = std::move(etw);
    seen_ = matched_ = 0;
    paused_ = false;
    running_ = true;
    return true;
}

void PacketCapture::Stop() {
    if (!etw_) return;
    EnableTraceEx2(etw_->session, &kNdisCaptureGuid, EVENT_CONTROL_CODE_DISABLE_PROVIDER, 0, 0, 0, 0, nullptr);
    ControlTraceW(etw_->session, nullptr, etw_->Props(), EVENT_TRACE_CONTROL_STOP);
    if (etw_->trace != INVALID_PROCESSTRACE_HANDLE) CloseTrace(etw_->trace);
    if (etw_->thread.joinable()) etw_->thread.join();
    etw_.reset();
    running_ = false;
}

void PacketCapture::SetTargets(const std::vector<uint32_t>& pids) {
    std::lock_guard lock(mutex_);
    if (pids != pids_) {
        pids_ = pids;
        portsAt_ = -1e9;  // refresh ports on the next packet
    }
}

void PacketCapture::TakeNew(std::vector<CapturedPacket>& out) {
    std::lock_guard lock(mutex_);
    for (auto& p : fresh_) out.push_back(std::move(p));
    fresh_.clear();
}

// Local TCP/UDP ports (IPv4 + IPv6) owned by the target processes. Caller holds mutex_.
void PacketCapture::RefreshPorts() {
    ports_.clear();
    std::vector<BYTE> buf;
    auto wanted = [&](DWORD pid) { return std::find(pids_.begin(), pids_.end(), pid) != pids_.end(); };
    for (ULONG family : {(ULONG)AF_INET, (ULONG)AF_INET6}) {
        ULONG size = 0;
        GetExtendedTcpTable(nullptr, &size, FALSE, family, TCP_TABLE_OWNER_PID_ALL, 0);
        buf.assign(size + 8192, 0);
        size = (ULONG)buf.size();
        if (GetExtendedTcpTable(buf.data(), &size, FALSE, family, TCP_TABLE_OWNER_PID_ALL, 0) == NO_ERROR) {
            if (family == AF_INET) {
                auto* t = reinterpret_cast<MIB_TCPTABLE_OWNER_PID*>(buf.data());
                for (DWORD i = 0; i < t->dwNumEntries; ++i)
                    if (wanted(t->table[i].dwOwningPid)) ports_.insert(6u << 16 | ntohs((u_short)t->table[i].dwLocalPort));
            } else {
                auto* t = reinterpret_cast<MIB_TCP6TABLE_OWNER_PID*>(buf.data());
                for (DWORD i = 0; i < t->dwNumEntries; ++i)
                    if (wanted(t->table[i].dwOwningPid)) ports_.insert(6u << 16 | ntohs((u_short)t->table[i].dwLocalPort));
            }
        }
        size = 0;
        GetExtendedUdpTable(nullptr, &size, FALSE, family, UDP_TABLE_OWNER_PID, 0);
        buf.assign(size + 8192, 0);
        size = (ULONG)buf.size();
        if (GetExtendedUdpTable(buf.data(), &size, FALSE, family, UDP_TABLE_OWNER_PID, 0) == NO_ERROR) {
            if (family == AF_INET) {
                auto* t = reinterpret_cast<MIB_UDPTABLE_OWNER_PID*>(buf.data());
                for (DWORD i = 0; i < t->dwNumEntries; ++i)
                    if (wanted(t->table[i].dwOwningPid)) ports_.insert(17u << 16 | ntohs((u_short)t->table[i].dwLocalPort));
            } else {
                auto* t = reinterpret_cast<MIB_UDP6TABLE_OWNER_PID*>(buf.data());
                for (DWORD i = 0; i < t->dwNumEntries; ++i)
                    if (wanted(t->table[i].dwOwningPid)) ports_.insert(17u << 16 | ntohs((u_short)t->table[i].dwLocalPort));
            }
        }
    }
    portsAt_ = NowSeconds();
}

void PacketCapture::OnFrame(const uint8_t* d, uint32_t n, uint64_t kw, uint64_t ft) {
    ++seen_;
    if (paused_ || (kw & kKwVmSwitch) || ((kw & kKwNative80211) && !(kw & kKwEthernet))) return;

    // Link layer: Ethernet, or bare IP on mobile/tunnel adapters.
    size_t l3 = 0;
    uint16_t ethertype = 0;
    const bool rawIp = (kw & (kKwWwan | kKwTunnel)) && !(kw & kKwEthernet);
    if (rawIp) {
        if (n < 1) return;
        ethertype = (d[0] >> 4) == 6 ? 0x86DD : 0x0800;
    } else {
        if (n < 14) return;
        ethertype = Be16(d + 12);
        l3 = 14;
        if (ethertype == 0x8100 && n >= 18) {
            ethertype = Be16(d + 16);
            l3 = 18;
        }
    }

    CapturedPacket pk;
    size_t l4 = 0;
    if (ethertype == 0x0800) {
        if (n < l3 + 20) return;
        const size_t ihl = (size_t)(d[l3] & 0x0F) * 4;
        pk.proto = d[l3 + 9];
        pk.src = Ip4(d + l3 + 12);
        pk.dst = Ip4(d + l3 + 16);
        l4 = l3 + ihl;
    } else if (ethertype == 0x86DD) {
        if (n < l3 + 40) return;
        pk.v6 = true;
        pk.proto = d[l3 + 6];
        pk.src = Ip6(d + l3 + 8);
        pk.dst = Ip6(d + l3 + 24);
        l4 = l3 + 40;
    } else {
        return;  // ARP and other non-IP frames cannot be tied to a process
    }

    size_t payload = l4;
    if ((pk.proto == 6 && n >= l4 + 20) || (pk.proto == 17 && n >= l4 + 8)) {
        pk.sport = Be16(d + l4);
        pk.dport = Be16(d + l4 + 2);
        if (pk.proto == 6) {
            pk.tcpFlags = d[l4 + 13];
            payload = l4 + (size_t)(d[l4 + 12] >> 4) * 4;
        } else {
            payload = l4 + 8;
        }
    } else {
        return;  // only TCP/UDP can be matched to a socket
    }

    {
        std::lock_guard lock(mutex_);
        if (NowSeconds() - portsAt_ > 0.5) RefreshPorts();
        const uint32_t kSrc = (uint32_t)pk.proto << 16 | pk.sport, kDst = (uint32_t)pk.proto << 16 | pk.dport;
        if (kw & kKwSend) pk.out = true;
        else if (kw & kKwRecv) pk.out = false;
        else pk.out = ports_.count(kSrc) != 0;
        if (!ports_.count(pk.out ? kSrc : kDst)) return;
        ++matched_;
        pk.no = nextNo_++;
        pk.ft = ft;
        pk.len = n;
        pk.info = PayloadInfo(pk.proto, pk.sport, pk.dport, d + std::min<size_t>(payload, n), payload < n ? n - payload : 0);
        if (pk.info.empty() && pk.proto == 6) {
            pk.info = "[" + TcpFlagsText(pk.tcpFlags) + "]";
            if (payload < n) pk.info += "  данные " + std::to_string(n - payload) + " Б";
        } else if (pk.info.empty()) {
            pk.info = "данные " + std::to_string(payload < n ? n - payload : 0) + " Б";
        }
        // Keep an Ethernet frame for the hex view and .pcap (wrap bare IP).
        if (rawIp) {
            pk.frame.assign(14, 0);
            pk.frame[12] = (uint8_t)(ethertype >> 8);
            pk.frame[13] = (uint8_t)ethertype;
            pk.frame.insert(pk.frame.end(), d, d + std::min<size_t>(n, kMaxFrame));
        } else {
            pk.frame.assign(d, d + std::min<size_t>(n, kMaxFrame));
        }
        if (fresh_.size() >= kMaxPending) fresh_.erase(fresh_.begin(), fresh_.begin() + kMaxPending / 5);
        fresh_.push_back(std::move(pk));
    }
}

bool SavePcap(const std::wstring& path, const std::vector<CapturedPacket>& packets) {
    FILE* f = _wfopen(path.c_str(), L"wb");
    if (!f) return false;
    struct {
        uint32_t magic = 0xa1b2c3d4;
        uint16_t major = 2, minor = 4;
        int32_t zone = 0;
        uint32_t sigfigs = 0, snaplen = 65535, linktype = 1;  // Ethernet
    } header;
    fwrite(&header, sizeof(header), 1, f);
    for (const CapturedPacket& p : packets) {
        const uint64_t unix100ns = p.ft - 116444736000000000ull;
        const uint32_t rec[4] = {(uint32_t)(unix100ns / 10000000), (uint32_t)(unix100ns % 10000000 / 10),
                                 (uint32_t)p.frame.size(), std::max<uint32_t>(p.len, (uint32_t)p.frame.size())};
        fwrite(rec, sizeof(rec), 1, f);
        fwrite(p.frame.data(), 1, p.frame.size(), f);
    }
    const bool ok = ferror(f) == 0;
    fclose(f);
    return ok;
}
