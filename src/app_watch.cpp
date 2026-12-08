#include "app_watch.h"

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <evntcons.h>
#include <evntrace.h>
#include <tdh.h>

#include <algorithm>
#include <cstdio>
#include <deque>
#include <thread>

#include "launch_tracker.h"
#include "util.h"

namespace {

// Microsoft-Windows-DNS-Client. Event 3008: a query completed (name, type,
// status, results). It is logged inside the process that asked, so the
// event header carries the app's PID.
const GUID kDnsClientGuid = {0x1c95126e, 0x7eea, 0x49a9, {0xa3, 0xfe, 0xa3, 0x78, 0xb0, 0x3d, 0xdb, 0x4d}};
#ifdef NDEBUG
constexpr wchar_t kSession[] = L"minitasks-dns";
#else
constexpr wchar_t kSession[] = L"minitasks-dns-debug";
#endif

constexpr size_t kRecent = 600;       // ticks (10 min at 1 s)
constexpr size_t kMinutes = 24 * 60;  // 24 h
constexpr size_t kMaxDns = 5000;
constexpr size_t kMaxEndpoints = 5000;
constexpr size_t kMaxChildren = 2000;
constexpr size_t kMaxConnKeys = 50000;
constexpr size_t kMaxHosts = 100000;
constexpr double kSaveEvery = 60;

bool GetProp(PEVENT_RECORD r, const wchar_t* name, std::vector<BYTE>& out) {
    PROPERTY_DATA_DESCRIPTOR d{};
    d.PropertyName = (ULONGLONG)name;
    d.ArrayIndex = ULONG_MAX;
    ULONG size = 0;
    if (TdhGetPropertySize(r, 0, nullptr, 1, &d, &size) != ERROR_SUCCESS || size == 0) return false;
    out.resize(size);
    return TdhGetProperty(r, 0, nullptr, 1, &d, size, out.data()) == ERROR_SUCCESS;
}

uint32_t GetU32(PEVENT_RECORD r, const wchar_t* name) {
    std::vector<BYTE> b;
    uint32_t v = 0;
    if (GetProp(r, name, b) && b.size() >= 4) memcpy(&v, b.data(), 4);
    return v;
}

std::string GetWide(PEVENT_RECORD r, const wchar_t* name) {
    std::vector<BYTE> b;
    if (!GetProp(r, name, b)) return {};
    return ToUtf8(std::wstring_view((const wchar_t*)b.data(), wcsnlen((const wchar_t*)b.data(), b.size() / 2)));
}

std::string AddrText(bool v6, const uint8_t* a) {
    char buf[64] = "";
    static const uint8_t kMapped[12] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff};
    if (v6 && memcmp(a, kMapped, 12) == 0) return AddrText(false, a + 12);
    inet_ntop(v6 ? AF_INET6 : AF_INET, a, buf, sizeof(buf));
    return buf;
}

std::string EndpointKey(uint8_t proto, const std::string& addr, uint16_t port) {
    return std::to_string(proto) + "|" + addr + "|" + std::to_string(port);
}

// "1.2.3.4;::ffff:1.2.3.4;type:  5 alias.example.com;" -> addresses only.
std::vector<std::string> ParseResults(const std::string& results) {
    std::vector<std::string> out;
    size_t pos = 0;
    while (pos < results.size()) {
        size_t end = results.find(';', pos);
        if (end == std::string::npos) end = results.size();
        std::string t = results.substr(pos, end - pos);
        pos = end + 1;
        while (!t.empty() && t.front() == ' ') t.erase(t.begin());
        while (!t.empty() && t.back() == ' ') t.pop_back();
        if (t.empty() || t.rfind("type:", 0) == 0) continue;
        if (t.rfind("::ffff:", 0) == 0) t = t.substr(7);
        if (std::find(out.begin(), out.end(), t) == out.end()) out.push_back(t);
    }
    return out;
}

std::wstring WatchDir() { return LaunchLogDir().substr(0, LaunchLogDir().rfind(L'\\')) + L"\\watch"; }

std::wstring StatePath(const std::string& key) {
    uint64_t h = 1469598103934665603ull;  // FNV-1a
    for (unsigned char c : key) h = (h ^ c) * 1099511628211ull;
    wchar_t name[32];
    swprintf_s(name, L"\\%016llx.jsonl", (unsigned long long)h);
    return WatchDir() + name;
}

std::string FileName(const std::string& path) {
    size_t p = path.find_last_of("\\/:");
    return p == std::string::npos ? path : path.substr(p + 1);
}

}  // namespace

const char* DnsTypeName(uint16_t type) {
    switch (type) {
        case 1: return "A";
        case 2: return "NS";
        case 5: return "CNAME";
        case 6: return "SOA";
        case 12: return "PTR";
        case 15: return "MX";
        case 16: return "TXT";
        case 28: return "AAAA";
        case 33: return "SRV";
        case 64: return "SVCB";
        case 65: return "HTTPS";
        case 255: return "ANY";
        default: return "?";
    }
}

std::string DnsStatusText(uint32_t status) {
    switch (status) {
        case 0: return "ok";
        case 9003: return "нет такого имени";
        case 9002: return "сбой сервера";
        case 9501: return "нет записей";
        case 9701: return "нет записей этого типа";
        case 1460: return "таймаут";
        case 1214: return "неверное имя";
        case 87: return "неверный запрос";
        case 11001: case 11004: return "не найдено";
        default: return "код " + std::to_string(status);
    }
}

// ---------------------------------------------------------------------------

struct AppWatch::App {
    WatchStats st;
    bool loaded = false;
    bool dirty = false;
    std::deque<WatchPoint> recent, minutes;
    WatchPoint minuteSum;
    int minuteCount = 0;
    int64_t minuteNo = 0;
    std::unordered_map<std::string, WatchDns> dns;           // by name
    std::unordered_map<std::string, WatchEndpoint> endpoints; // proto|addr|port
    std::unordered_set<std::string> connKeys;                 // endpoint + local port
    std::unordered_set<uint64_t> procKeys;                    // pid+create seen
    std::deque<WatchChild> children;
    bool seenThisTick = false;
};

struct AppWatch::DnsTrace {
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
        p->BufferSize = 32;
        p->FlushTimer = 1;
        p->LoggerNameOffset = sizeof(EVENT_TRACE_PROPERTIES);
        return p;
    }

    bool Start(AppWatch* owner, std::string& err) {
        ULONG st = StartTraceW(&session, kSession, Props());
        if (st == ERROR_ALREADY_EXISTS) {
            ControlTraceW(0, kSession, Props(), EVENT_TRACE_CONTROL_STOP);
            st = StartTraceW(&session, kSession, Props());
        }
        if (st != ERROR_SUCCESS) {
            err = st == ERROR_ACCESS_DENIED ? "журнал DNS недоступен: нужны права администратора"
                                            : "StartTrace: ошибка " + std::to_string(st);
            session = 0;
            return false;
        }
        st = EnableTraceEx2(session, &kDnsClientGuid, EVENT_CONTROL_CODE_ENABLE_PROVIDER, TRACE_LEVEL_INFORMATION, 0, 0, 0,
                            nullptr);
        if (st != ERROR_SUCCESS) {
            err = "не удалось включить журнал DNS (" + std::to_string(st) + ")";
            ControlTraceW(session, nullptr, Props(), EVENT_TRACE_CONTROL_STOP);
            session = 0;
            return false;
        }
        EVENT_TRACE_LOGFILEW lf{};
        lf.LoggerName = const_cast<LPWSTR>(kSession);
        lf.ProcessTraceMode = PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD;
        lf.EventRecordCallback = &DnsTrace::OnEvent;
        lf.Context = owner;
        trace = OpenTraceW(&lf);
        if (trace == INVALID_PROCESSTRACE_HANDLE) {
            err = "OpenTrace: ошибка " + std::to_string(GetLastError());
            ControlTraceW(session, nullptr, Props(), EVENT_TRACE_CONTROL_STOP);
            session = 0;
            return false;
        }
        thread = std::thread([this] { ProcessTrace(&trace, 1, nullptr, nullptr); });
        return true;
    }

    void Stop() {
        if (session) {
            EnableTraceEx2(session, &kDnsClientGuid, EVENT_CONTROL_CODE_DISABLE_PROVIDER, 0, 0, 0, 0, nullptr);
            ControlTraceW(session, nullptr, Props(), EVENT_TRACE_CONTROL_STOP);
        }
        if (trace != INVALID_PROCESSTRACE_HANDLE) CloseTrace(trace);
        if (thread.joinable()) thread.join();
        session = 0;
        trace = INVALID_PROCESSTRACE_HANDLE;
    }

    static void WINAPI OnEvent(PEVENT_RECORD r) {
        if (!IsEqualGUID(r->EventHeader.ProviderId, kDnsClientGuid) || r->EventHeader.EventDescriptor.Id != 3008) return;
        DnsEvent e;
        e.pid = r->EventHeader.ProcessId;
        const uint64_t ft = (uint64_t)r->EventHeader.TimeStamp.QuadPart;
        e.time = ft > 116444736000000000ull ? (int64_t)((ft - 116444736000000000ull) / 10000000) : 0;
        e.name = GetWide(r, L"QueryName");
        if (e.name.empty()) return;
        e.type = (uint16_t)GetU32(r, L"QueryType");
        e.status = GetU32(r, L"QueryStatus");
        e.results = GetWide(r, L"QueryResults");
        static_cast<AppWatch*>(r->UserContext)->OnDns(std::move(e));
    }
};

AppWatch::AppWatch() = default;
AppWatch::~AppWatch() { Stop(); }

void AppWatch::Stop() {
    if (dns_) dns_->Stop();
    dns_.reset();
    for (auto& [k, a] : apps_)
        if (a->dirty) Save(*a);
}

void AppWatch::Reset(const std::string& key) {
    std::lock_guard lock(mutex_);
    resets_.insert(key);
}

void AppWatch::OnDns(DnsEvent e) {
    std::lock_guard lock(mutex_);
    if (dnsQueue_.size() < 20000) dnsQueue_.push_back(std::move(e));
}

AppWatch::App& AppWatch::Get(const std::string& key) {
    auto& p = apps_[key];
    if (!p) {
        p = std::make_unique<App>();
        p->st.key = key;
        p->st.since = (int64_t)time(nullptr);
        Load(*p);
        if (p->st.name.empty()) p->st.name = FileName(key);
    }
    return *p;
}

void AppWatch::LearnHosts(const std::string& name, const std::string& results) {
    if (ipHost_.size() > kMaxHosts) ipHost_.clear();
    for (const std::string& ip : ParseResults(results)) ipHost_[ip] = name;
}

std::string AppWatch::HostOf(const std::string& addr) const {
    auto it = ipHost_.find(addr);
    return it != ipHost_.end() ? it->second : std::string();
}

void AppWatch::Update(Snapshot& snap, LaunchTracker& tracker, const std::vector<LaunchRecord>& launches,
                      const Settings& s, double dt) {
    const int64_t now = snap.time;
    const double nowS = NowSeconds();

    // Tracked set: drop removed apps (and their saved state), add new ones.
    for (auto it = apps_.begin(); it != apps_.end();) {
        if (std::find(s.watched.begin(), s.watched.end(), it->first) == s.watched.end()) {
            DeleteFileW(StatePath(it->first).c_str());
            it = apps_.erase(it);
        } else {
            ++it;
        }
    }
    {
        std::unordered_set<std::string> resets;
        {
            std::lock_guard lock(mutex_);
            resets.swap(resets_);
        }
        for (const std::string& key : s.watched) {
            if (resets.count(key) && apps_.count(key)) {
                apps_.erase(key);
                DeleteFileW(StatePath(key).c_str());
            }
            App& a = Get(key);
            a.st.withChildren = std::find(s.watchTree.begin(), s.watchTree.end(), key) != s.watchTree.end();
        }
    }

    // DNS trace: runs while something is tracked; retried if it failed.
    if (apps_.empty()) {
        if (dns_) dns_->Stop(), dns_.reset();
        dnsError_.clear();
    } else if (!dns_ && nowS >= dnsRetryAt_) {
        auto d = std::make_unique<DnsTrace>();
        std::string err;
        if (d->Start(this, err)) {
            dns_ = std::move(d);
            dnsError_.clear();
        } else {
            dnsError_ = err;
            dnsRetryAt_ = nowS + 60;
        }
    }
    std::vector<DnsEvent> dnsEvents;
    {
        std::lock_guard lock(mutex_);
        dnsEvents.swap(dnsQueue_);
    }

    if (apps_.empty()) {
        pidOwner_.clear();
        tracker.SetFlowPids({});
        for (const DnsEvent& e : dnsEvents) LearnHosts(e.name, e.results);
        snap.watch.reset();
        return;
    }

    // Which processes belong to which tracked app.
    std::unordered_map<std::string, int> groupByKey;
    for (int i = 0; i < (int)snap.groups.size(); ++i) groupByKey[snap.groups[i].key] = i;
    std::unordered_map<uint32_t, App*> owner;
    std::unordered_map<App*, std::vector<int>> members;
    for (auto& [key, ap] : apps_) {
        App& a = *ap;
        auto g = groupByKey.find(key);
        if (g == groupByKey.end()) continue;
        const AppGroup& grp = snap.groups[g->second];
        if (a.st.name != grp.displayName) a.st.name = grp.displayName, a.dirty = true;
        if (a.st.path != grp.path && !grp.path.empty()) a.st.path = grp.path;
        std::vector<int> stack(grp.procs.begin(), grp.procs.end());
        std::unordered_set<int> seen;
        while (!stack.empty()) {
            const int i = stack.back();
            stack.pop_back();
            if (!seen.insert(i).second) continue;
            if (owner.try_emplace(snap.procs[i].pid, &a).second) members[&a].push_back(i);
            if (a.st.withChildren)
                for (int c : snap.procs[i].children) stack.push_back(c);
        }
    }
    {
        std::unordered_set<uint32_t> pids;
        for (auto& [pid, a] : owner) pids.insert(pid);
        tracker.SetFlowPids(std::move(pids));
    }
    // Flows / DNS of the last tick may come from processes that just exited.
    for (auto& [pid, a] : owner) pidOwner_[pid] = a;
    auto ownerOf = [&](uint32_t pid) -> App* {
        auto it = pidOwner_.find(pid);
        return it != pidOwner_.end() ? it->second : nullptr;
    };

    // Resources.
    const float cpuCount = (float)std::max<uint32_t>(1, snap.cpuCount);
    for (auto& [key, ap] : apps_) {
        App& a = *ap;
        WatchStats& st = a.st;
        WatchPoint pt;
        pt.time = now;
        uint64_t mem = 0, vram = 0;
        uint32_t n = 0;
        auto mi = members.find(&a);
        if (mi != members.end()) {
            for (int i : mi->second) {
                const ProcInfo& p = snap.procs[i];
                ++n;
                pt.cpu += p.cpu;
                pt.gpu = std::min(100.0f, pt.gpu + p.gpu);
                mem += p.privateWs;
                vram += p.gpuMem;
                pt.diskRead += (float)p.ioReadBps;
                pt.diskWrite += (float)p.ioWriteBps;
                pt.netRecv += (float)p.netRecvBps;
                pt.netSend += (float)p.netSendBps;
                if (a.procKeys.size() < 100000 && a.procKeys.insert(p.createTime * 31 + p.pid).second) ++st.procsSeen;
            }
        }
        pt.memMb = mem / 1048576.0f;
        st.procsNow = n;
        st.cpuNow = pt.cpu;
        st.memNow = mem;
        st.gpuNow = pt.gpu;
        st.readBps = pt.diskRead;
        st.writeBps = pt.diskWrite;
        st.recvBps = pt.netRecv;
        st.sendBps = pt.netSend;
        if (n > 0 && dt > 0) {
            st.runSeconds += dt;
            st.cpuSeconds += pt.cpu / 100.0 * cpuCount * dt;
            st.diskRead += pt.diskRead * dt;
            st.diskWrite += pt.diskWrite * dt;
            st.netRecv += pt.netRecv * dt;
            st.netSend += pt.netSend * dt;
            st.cpuPeak = std::max(st.cpuPeak, pt.cpu);
            st.memPeak = std::max(st.memPeak, mem);
            st.gpuPeak = std::max(st.gpuPeak, pt.gpu);
            st.vramPeak = std::max(st.vramPeak, vram);
            a.dirty = true;
        }
        st.cpuAvg = st.runSeconds > 0 ? (float)(st.cpuSeconds / st.runSeconds / cpuCount * 100.0) : 0;

        a.recent.push_back(pt);
        while (a.recent.size() > kRecent) a.recent.pop_front();
        const int64_t minute = now / 60;
        if (a.minuteNo != minute) {
            if (a.minuteCount > 0) {
                WatchPoint m = a.minuteSum;
                const float k = 1.0f / a.minuteCount;
                m.time = a.minuteNo * 60;
                m.cpu *= k, m.gpu *= k, m.memMb *= k;
                m.diskRead *= k, m.diskWrite *= k, m.netRecv *= k, m.netSend *= k;
                a.minutes.push_back(m);
                while (a.minutes.size() > kMinutes) a.minutes.pop_front();
            }
            a.minuteNo = minute;
            a.minuteSum = WatchPoint{};
            a.minuteCount = 0;
        }
        a.minuteSum.cpu += pt.cpu, a.minuteSum.gpu += pt.gpu, a.minuteSum.memMb += pt.memMb;
        a.minuteSum.diskRead += pt.diskRead, a.minuteSum.diskWrite += pt.diskWrite;
        a.minuteSum.netRecv += pt.netRecv, a.minuteSum.netSend += pt.netSend;
        ++a.minuteCount;
    }

    // DNS: every answer names addresses (for all endpoints); queries of tracked apps are listed.
    for (const DnsEvent& e : dnsEvents) {
        LearnHosts(e.name, e.results);
        App* a = ownerOf(e.pid);
        if (!a) {  // a process that lived less than a tick
            const std::string path = LowerUtf8(tracker.ImagePath(e.pid));
            auto it = apps_.find(path);
            if (path.empty() || it == apps_.end()) continue;
            a = it->second.get();
        }
        const std::string& k = e.name;
        auto it = a->dns.find(k);
        if (it == a->dns.end()) {
            if (a->dns.size() >= kMaxDns) continue;
            WatchDns d;
            d.name = e.name;
            d.status = e.status;
            d.first = e.time ? e.time : now;
            it = a->dns.emplace(k, std::move(d)).first;
        }
        WatchDns& d = it->second;
        d.last = e.time ? e.time : now;
        const std::string type = DnsTypeName(e.type) == std::string("?") ? std::to_string(e.type) : DnsTypeName(e.type);
        if ((" " + d.types + " ").find(" " + type + " ") == std::string::npos) d.types += (d.types.empty() ? "" : " ") + type;
        // Windows logs A and AAAA separately; one of them often ends with 87
        // (invalid parameter) while the other brings all addresses: that is no failure.
        std::string list;
        for (const std::string& ip : ParseResults(e.results)) list += (list.empty() ? "" : ", ") + ip;
        if (!list.empty()) {
            d.results = list;
            d.status = 0;
        } else if (e.status != 87 && (e.status != 0 || d.results.empty())) {
            d.status = e.status;
        }
        ++d.count;
        ++a->st.dnsQueries;
        a->dirty = true;
    }

    // Remote addresses: bytes from ETW, connections from the TCP table.
    auto endpoint = [&](App& a, uint8_t proto, const std::string& addr, uint16_t port) -> WatchEndpoint* {
        const std::string k = EndpointKey(proto, addr, port);
        auto it = a.endpoints.find(k);
        if (it == a.endpoints.end()) {
            if (a.endpoints.size() >= kMaxEndpoints) return nullptr;
            WatchEndpoint e;
            e.addr = addr;
            e.port = port;
            e.proto = proto;
            e.first = now;
            it = a.endpoints.emplace(k, std::move(e)).first;
        }
        WatchEndpoint& e = it->second;
        e.last = now;
        if (e.host.empty()) e.host = HostOf(addr);
        a.dirty = true;
        return &e;
    };
    {
        std::vector<LaunchTracker::NetFlow> flows;
        tracker.TakeFlows(flows);
        for (const auto& f : flows) {
            App* a = ownerOf(f.pid);
            if (!a) continue;
            if (WatchEndpoint* e = endpoint(*a, f.proto, AddrText(f.v6, f.addr), f.port)) {
                e->sent += f.send;
                e->recv += f.recv;
            }
        }
    }
    for (auto& [key, ap] : apps_)
        for (auto& [k, e] : ap->endpoints) e.active = false;
    if (snap.conns) {
        for (const NetConn& c : *snap.conns) {
            auto it = owner.find(c.pid);
            if (it == owner.end() || c.remote.empty()) continue;
            App& a = *it->second;
            std::string addr = c.remote;
            if (addr.rfind("::ffff:", 0) == 0) addr = addr.substr(7);
            WatchEndpoint* e = endpoint(a, 6, addr, c.remotePort);
            if (!e) continue;
            e->active = c.state == 5;  // MIB_TCP_STATE_ESTAB
            if (a.connKeys.size() < kMaxConnKeys &&
                a.connKeys.insert(EndpointKey(6, addr, c.remotePort) + "|" + std::to_string(c.localPort)).second)
                ++e->conns;
        }
    }

    // Processes the tracked apps started.
    for (const LaunchRecord& r : launches) {
        App* a = ownerOf(r.ppid);
        if (!a) {
            auto it = apps_.find(LowerUtf8(r.parentPath));
            if (r.parentPath.empty() || it == apps_.end()) continue;
            a = it->second.get();
        }
        WatchChild c;
        c.time = r.createFt > 116444736000000000ull ? (int64_t)((r.createFt - 116444736000000000ull) / 10000000) : now;
        c.pid = r.pid;
        c.createFt = r.createFt;
        c.name = r.name;
        c.path = r.path;
        c.cmd = r.cmdLine;
        c.running = r.Running();
        a->children.push_back(std::move(c));
        while (a->children.size() > kMaxChildren) a->children.pop_front();
        a->dirty = true;
    }
    {
        std::unordered_set<uint64_t> alive;
        for (const ProcInfo& p : snap.procs) alive.insert(p.createTime * 31 + p.pid);
        for (auto& [key, ap] : apps_)
            for (WatchChild& c : ap->children)
                if (c.running && !alive.count(c.createFt * 31 + c.pid)) c.running = false;
    }

    // Forget PIDs that are gone for more than a tick.
    for (auto it = pidOwner_.begin(); it != pidOwner_.end();) {
        if (!owner.count(it->first)) it = pidOwner_.erase(it);
        else ++it;
    }
    if (nowS - lastSave_ >= kSaveEvery) {
        lastSave_ = nowS;
        for (auto& [k, a] : apps_)
            if (a->dirty) Save(*a), a->dirty = false;
    }
    Publish(snap);
}

void AppWatch::Publish(Snapshot& snap) {
    auto out = std::make_shared<std::vector<WatchStats>>();
    out->reserve(apps_.size());
    for (auto& [key, ap] : apps_) {
        App& a = *ap;
        WatchStats st = a.st;
        st.recent.assign(a.recent.begin(), a.recent.end());
        st.minutes.assign(a.minutes.begin(), a.minutes.end());
        st.dns.reserve(a.dns.size());
        for (auto& [k, d] : a.dns) st.dns.push_back(d);
        st.endpoints.reserve(a.endpoints.size());
        for (auto& [k, e] : a.endpoints) {
            if (e.host.empty()) e.host = HostOf(e.addr);
            st.endpoints.push_back(e);
        }
        st.children.assign(a.children.begin(), a.children.end());
        out->push_back(std::move(st));
    }
    snap.watch = std::move(out);
    snap.watchDns = dns_ != nullptr;
    snap.watchDnsError = dnsError_;
}

// --- Persistence: one JSON object per line ----------------------------------

namespace {
void Num(std::string& o, const char* k, double v) {
    char b[64];
    if (v == (double)(uint64_t)v && v >= 0) snprintf(b, sizeof(b), ",\"%s\":%llu", k, (unsigned long long)v);
    else snprintf(b, sizeof(b), ",\"%s\":%.3f", k, v);
    o += b;
}
void Str(std::string& o, const char* k, const std::string& v) {
    o += ",\"";
    o += k;
    o += "\":";
    AppendJsonString(o, v);
}
double ToNum(const std::map<std::string, std::string>& m, const char* k) {
    auto it = m.find(k);
    if (it == m.end()) return 0;
    try { return std::stod(it->second); } catch (...) { return 0; }
}
std::string ToStr(const std::map<std::string, std::string>& m, const char* k) {
    auto it = m.find(k);
    return it == m.end() ? std::string() : it->second;
}
}  // namespace

void AppWatch::Save(const App& a) const {
    const WatchStats& s = a.st;
    std::string o = "{\"t\":\"app\"";
    Str(o, "key", s.key);
    Str(o, "name", s.name);
    Str(o, "path", ToUtf8(s.path));
    Num(o, "since", (double)s.since);
    Num(o, "run", s.runSeconds);
    Num(o, "cpu", s.cpuSeconds);
    Num(o, "cpuPeak", s.cpuPeak);
    Num(o, "memPeak", (double)s.memPeak);
    Num(o, "gpuPeak", s.gpuPeak);
    Num(o, "vramPeak", (double)s.vramPeak);
    Num(o, "dr", s.diskRead);
    Num(o, "dw", s.diskWrite);
    Num(o, "nr", s.netRecv);
    Num(o, "ns", s.netSend);
    Num(o, "dnsQ", (double)s.dnsQueries);
    Num(o, "seen", s.procsSeen);
    o += "}\n";
    for (const WatchPoint& m : a.minutes) {
        o += "{\"t\":\"m\"";
        Num(o, "time", (double)m.time);
        Num(o, "cpu", m.cpu);
        Num(o, "gpu", m.gpu);
        Num(o, "mem", m.memMb);
        Num(o, "dr", m.diskRead);
        Num(o, "dw", m.diskWrite);
        Num(o, "nr", m.netRecv);
        Num(o, "ns", m.netSend);
        o += "}\n";
    }
    for (const auto& [k, d] : a.dns) {
        o += "{\"t\":\"d\"";
        Str(o, "name", d.name);
        Str(o, "types", d.types);
        Num(o, "status", d.status);
        Str(o, "res", d.results);
        Num(o, "first", (double)d.first);
        Num(o, "last", (double)d.last);
        Num(o, "n", d.count);
        o += "}\n";
    }
    for (const auto& [k, e] : a.endpoints) {
        o += "{\"t\":\"e\"";
        Str(o, "addr", e.addr);
        Num(o, "port", e.port);
        Num(o, "proto", e.proto);
        Str(o, "host", e.host);
        Num(o, "sent", (double)e.sent);
        Num(o, "recv", (double)e.recv);
        Num(o, "first", (double)e.first);
        Num(o, "last", (double)e.last);
        Num(o, "conns", e.conns);
        o += "}\n";
    }
    size_t skip = a.children.size() > 500 ? a.children.size() - 500 : 0;
    for (const WatchChild& c : a.children) {
        if (skip) { --skip; continue; }
        o += "{\"t\":\"c\"";
        Num(o, "time", (double)c.time);
        Num(o, "pid", c.pid);
        Num(o, "create", (double)c.createFt);
        Str(o, "name", c.name);
        Str(o, "path", c.path);
        Str(o, "cmd", c.cmd.size() > 1024 ? c.cmd.substr(0, 1024) : c.cmd);
        o += "}\n";
    }
    const std::wstring dir = WatchDir();
    CreateDirectoryW(dir.substr(0, dir.rfind(L'\\')).c_str(), nullptr);
    CreateDirectoryW(dir.c_str(), nullptr);
    const std::wstring path = StatePath(s.key), tmp = path + L".tmp";
    FILE* f = _wfopen(tmp.c_str(), L"wb");
    if (!f) return;
    const bool ok = fwrite(o.data(), 1, o.size(), f) == o.size();
    fclose(f);
    if (ok) MoveFileExW(tmp.c_str(), path.c_str(), MOVEFILE_REPLACE_EXISTING);
    else DeleteFileW(tmp.c_str());
}

void AppWatch::Load(App& a) {
    FILE* f = _wfopen(StatePath(a.st.key).c_str(), L"rb");
    if (!f) return;
    std::string data;
    char buf[16384];
    for (size_t n; (n = fread(buf, 1, sizeof(buf), f)) > 0;) data.append(buf, n);
    fclose(f);
    size_t pos = 0;
    while (pos < data.size()) {
        size_t end = data.find('\n', pos);
        if (end == std::string::npos) end = data.size();
        const std::string line = data.substr(pos, end - pos);
        pos = end + 1;
        std::map<std::string, std::string> m;
        if (!ParseFlatJson(line, m)) continue;
        const std::string t = ToStr(m, "t");
        if (t == "app") {
            if (ToStr(m, "key") != a.st.key) return;  // hash collision: start fresh
            WatchStats& s = a.st;
            s.name = ToStr(m, "name");
            s.path = FromUtf8(ToStr(m, "path"));
            s.since = (int64_t)ToNum(m, "since");
            s.runSeconds = ToNum(m, "run");
            s.cpuSeconds = ToNum(m, "cpu");
            s.cpuPeak = (float)ToNum(m, "cpuPeak");
            s.memPeak = (uint64_t)ToNum(m, "memPeak");
            s.gpuPeak = (float)ToNum(m, "gpuPeak");
            s.vramPeak = (uint64_t)ToNum(m, "vramPeak");
            s.diskRead = ToNum(m, "dr");
            s.diskWrite = ToNum(m, "dw");
            s.netRecv = ToNum(m, "nr");
            s.netSend = ToNum(m, "ns");
            s.dnsQueries = (uint64_t)ToNum(m, "dnsQ");
            s.procsSeen = (uint32_t)ToNum(m, "seen");
            a.loaded = true;
        } else if (!a.loaded) {
            return;
        } else if (t == "m") {
            WatchPoint p;
            p.time = (int64_t)ToNum(m, "time");
            p.cpu = (float)ToNum(m, "cpu");
            p.gpu = (float)ToNum(m, "gpu");
            p.memMb = (float)ToNum(m, "mem");
            p.diskRead = (float)ToNum(m, "dr");
            p.diskWrite = (float)ToNum(m, "dw");
            p.netRecv = (float)ToNum(m, "nr");
            p.netSend = (float)ToNum(m, "ns");
            if (p.time > (int64_t)time(nullptr) - 86400) a.minutes.push_back(p);
        } else if (t == "d") {
            WatchDns d;
            d.name = ToStr(m, "name");
            d.types = ToStr(m, "types");
            d.status = (uint32_t)ToNum(m, "status");
            d.results = ToStr(m, "res");
            d.first = (int64_t)ToNum(m, "first");
            d.last = (int64_t)ToNum(m, "last");
            d.count = (uint32_t)ToNum(m, "n");
            a.dns[d.name] = std::move(d);
        } else if (t == "e") {
            WatchEndpoint e;
            e.addr = ToStr(m, "addr");
            e.port = (uint16_t)ToNum(m, "port");
            e.proto = (uint8_t)ToNum(m, "proto");
            e.host = ToStr(m, "host");
            e.sent = (uint64_t)ToNum(m, "sent");
            e.recv = (uint64_t)ToNum(m, "recv");
            e.first = (int64_t)ToNum(m, "first");
            e.last = (int64_t)ToNum(m, "last");
            e.conns = (uint32_t)ToNum(m, "conns");
            a.endpoints[EndpointKey(e.proto, e.addr, e.port)] = std::move(e);
        } else if (t == "c") {
            WatchChild c;
            c.time = (int64_t)ToNum(m, "time");
            c.pid = (uint32_t)ToNum(m, "pid");
            c.createFt = (uint64_t)ToNum(m, "create");
            c.name = ToStr(m, "name");
            c.path = ToStr(m, "path");
            c.cmd = ToStr(m, "cmd");
            a.children.push_back(std::move(c));
        }
    }
}
