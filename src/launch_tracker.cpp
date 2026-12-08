#include "launch_tracker.h"

#include <evntcons.h>
#include <evntrace.h>
#include <tdh.h>
#include <winternl.h>

#include <algorithm>
#include <cstddef>

#include "util.h"

namespace {

constexpr size_t kMaxRecords = 50000;  // memory is not the constraint here
constexpr uint64_t kMatchWindow = 20'000'000;   // 2 s (FILETIME units): same process if create times this close
constexpr uint64_t kGoneGraceEtw = 50'000'000;  // 5 s: ETW stop event should have arrived by then
constexpr uint64_t kGoneGracePoll = 10'000'000; // 1 s
constexpr uint64_t kLogDelay = 20'000'000;      // write the "start" line after 2 s, once path/cmd are known
constexpr size_t kMaxCmd = 2048;
constexpr int kKeepDays = 30;

// Classic kernel "Process" event class (Process_TypeGroup1): opcodes 1 start, 2 end, 3 rundown.
const GUID kProcessEventGuid = {0x3d6fa8d0, 0xfe05, 0x11d0, {0x9d, 0xda, 0x00, 0xc0, 0x4f, 0xd7, 0xba, 0x7c}};
#ifdef NDEBUG
constexpr wchar_t kSessionName[] = L"minitasks-process-trace";
#else
constexpr wchar_t kSessionName[] = L"minitasks-process-trace-debug";  // tests must not take over the real session
#endif
const GUID kTcpIpGuid = {0x9a280ac0, 0xc8e0, 0x11d1, {0x84, 0xe2, 0x00, 0xc0, 0x4f, 0xb9, 0x98, 0xa2}};
const GUID kUdpIpGuid = {0xbf3a50c5, 0xa9c9, 0x4988, {0xa0, 0x05, 0x2d, 0xf0, 0xb7, 0xc8, 0x0f, 0x80}};

uint64_t AbsDiff(uint64_t a, uint64_t b) { return a > b ? a - b : b - a; }
uint64_t FtToU64(const FILETIME& f) { return ((uint64_t)f.dwHighDateTime << 32) | f.dwLowDateTime; }

std::string QueryCommandLine(HANDLE h) {
    using Fn = LONG(NTAPI*)(HANDLE, ULONG, PVOID, ULONG, PULONG);
    static const Fn fn = (Fn)GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtQueryInformationProcess");
    constexpr ULONG kProcessCommandLineInformation = 60;
    if (!fn) return {};
    ULONG len = 0;
    fn(h, kProcessCommandLineInformation, nullptr, 0, &len);
    if (len < sizeof(UNICODE_STRING) || len > (1u << 20)) return {};
    std::vector<BYTE> buf(len);
    if (fn(h, kProcessCommandLineInformation, buf.data(), len, &len) < 0) return {};
    const auto* us = reinterpret_cast<const UNICODE_STRING*>(buf.data());
    if (!us->Buffer) return {};
    std::wstring w(us->Buffer, us->Length / sizeof(wchar_t));
    if (w.size() > kMaxCmd) w.resize(kMaxCmd);
    return ToUtf8(w);
}

struct ProcQuery {
    uint64_t createFt = 0;
    std::string path;
};

ProcQuery QueryProcess(uint32_t pid) {
    ProcQuery q;
    HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!h) return q;
    FILETIME c, e, k, u;
    if (GetProcessTimes(h, &c, &e, &k, &u)) q.createFt = FtToU64(c);
    wchar_t buf[MAX_PATH * 2];
    DWORD n = (DWORD)std::size(buf);
    if (QueryFullProcessImageNameW(h, 0, buf, &n)) q.path = ToUtf8(std::wstring_view(buf, n));
    CloseHandle(h);
    return q;
}

// First token of a command line if it looks like a path to an exe.
std::string PathFromCmd(const std::string& cmd) {
    std::string t;
    if (!cmd.empty() && cmd[0] == '"') {
        size_t e = cmd.find('"', 1);
        t = cmd.substr(1, e == std::string::npos ? std::string::npos : e - 1);
    } else {
        t = cmd.substr(0, cmd.find(' '));
    }
    if (t.size() > 4 && t.find('\\') != std::string::npos && _stricmp(t.c_str() + t.size() - 4, ".exe") == 0) return t;
    return {};
}

std::string FileName(const std::string& path) {
    size_t p = path.find_last_of("\\/");
    return p == std::string::npos ? path : path.substr(p + 1);
}

// --- TDH property access by name (works for the classic MOF kernel events) ---

bool GetProp(PEVENT_RECORD r, const wchar_t* name, std::vector<BYTE>& out) {
    PROPERTY_DATA_DESCRIPTOR d{};
    d.PropertyName = (ULONGLONG)name;
    d.ArrayIndex = ULONG_MAX;
    ULONG size = 0;
    if (TdhGetPropertySize(r, 0, nullptr, 1, &d, &size) != ERROR_SUCCESS || size == 0) return false;
    out.resize(size);
    return TdhGetProperty(r, 0, nullptr, 1, &d, size, out.data()) == ERROR_SUCCESS;
}

bool GetU32(PEVENT_RECORD r, const wchar_t* name, uint32_t& v) {
    std::vector<BYTE> b;
    if (!GetProp(r, name, b) || b.size() < 4) return false;
    memcpy(&v, b.data(), 4);
    return true;
}

std::string GetAnsi(PEVENT_RECORD r, const wchar_t* name) {
    std::vector<BYTE> b;
    if (!GetProp(r, name, b)) return {};
    std::string s((const char*)b.data(), strnlen((const char*)b.data(), b.size()));
    int n = MultiByteToWideChar(CP_ACP, 0, s.data(), (int)s.size(), nullptr, 0);
    std::wstring w(n, L'\0');
    MultiByteToWideChar(CP_ACP, 0, s.data(), (int)s.size(), w.data(), n);
    return ToUtf8(w);
}

std::string GetWide(PEVENT_RECORD r, const wchar_t* name) {
    std::vector<BYTE> b;
    if (!GetProp(r, name, b)) return {};
    std::wstring w((const wchar_t*)b.data(), wcsnlen((const wchar_t*)b.data(), b.size() / sizeof(wchar_t)));
    if (w.size() > kMaxCmd) w.resize(kMaxCmd);
    return ToUtf8(w);
}

}  // namespace

// ---------------------------------------------------------------------------
// ETW: a private SystemTraceProvider session (Windows 8+) with the PROCESS flag.

struct LaunchTracker::Etw {
    LaunchTracker* owner = nullptr;
    TRACEHANDLE session = 0;
    TRACEHANDLE trace = INVALID_PROCESSTRACE_HANDLE;
    std::vector<BYTE> props;
    std::thread thread;

    EVENT_TRACE_PROPERTIES* Props() {
        props.assign(sizeof(EVENT_TRACE_PROPERTIES) + sizeof(kSessionName) + 16, 0);
        auto* p = reinterpret_cast<EVENT_TRACE_PROPERTIES*>(props.data());
        p->Wnode.BufferSize = (ULONG)props.size();
        p->Wnode.Flags = WNODE_FLAG_TRACED_GUID;
        p->Wnode.ClientContext = 2;  // timestamps as system time (FILETIME)
        p->LogFileMode = EVENT_TRACE_REAL_TIME_MODE | EVENT_TRACE_SYSTEM_LOGGER_MODE;
        p->EnableFlags = EVENT_TRACE_FLAG_PROCESS | EVENT_TRACE_FLAG_NETWORK_TCPIP;
        p->FlushTimer = 1;  // deliver buffered events at least every second
        p->BufferSize = 64; // KB
        p->LoggerNameOffset = sizeof(EVENT_TRACE_PROPERTIES);
        return p;
    }

    bool Start(std::string& err) {
        ULONG st = StartTraceW(&session, kSessionName, Props());
        if (st == ERROR_ALREADY_EXISTS) {  // left over from a crashed instance
            ControlTraceW(0, kSessionName, Props(), EVENT_TRACE_CONTROL_STOP);
            st = StartTraceW(&session, kSessionName, Props());
        }
        if (st != ERROR_SUCCESS) {
            err = st == ERROR_ACCESS_DENIED ? "нужны права администратора"
                                            : "StartTrace вернул ошибку " + std::to_string(st);
            session = 0;
            return false;
        }
        EVENT_TRACE_LOGFILEW lf{};
        lf.LoggerName = const_cast<LPWSTR>(kSessionName);
        lf.ProcessTraceMode = PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD;
        lf.EventRecordCallback = &Etw::OnEvent;
        lf.Context = owner;
        trace = OpenTraceW(&lf);
        if (trace == INVALID_PROCESSTRACE_HANDLE) {
            err = "OpenTrace вернул ошибку " + std::to_string(GetLastError());
            ControlTraceW(session, nullptr, Props(), EVENT_TRACE_CONTROL_STOP);
            session = 0;
            return false;
        }
        thread = std::thread([this] { ProcessTrace(&trace, 1, nullptr, nullptr); });
        return true;
    }

    void Stop() {
        if (session) ControlTraceW(session, nullptr, Props(), EVENT_TRACE_CONTROL_STOP);
        if (trace != INVALID_PROCESSTRACE_HANDLE) CloseTrace(trace);
        if (thread.joinable()) thread.join();
        session = 0;
        trace = INVALID_PROCESSTRACE_HANDLE;
    }

    static void WINAPI OnEvent(PEVENT_RECORD r) {
        // Network: classic TcpIp / UdpIp events. Opcodes 10/26 = send, 11/27 = receive
        // (IPv4/IPv6). The payload starts with PID and size (uint32 each), so it is
        // read directly: TDH would be too slow for thousands of events per second.
        const bool tcp = IsEqualGUID(r->EventHeader.ProviderId, kTcpIpGuid);
        if (tcp || IsEqualGUID(r->EventHeader.ProviderId, kUdpIpGuid)) {
            const UCHAR op = r->EventHeader.EventDescriptor.Opcode;
            const bool send = op == 10 || op == 26, recv = op == 11 || op == 27;
            if ((send || recv) && r->UserDataLength >= 8 && r->UserData) {
                uint32_t pid = 0, size = 0;
                memcpy(&pid, r->UserData, 4);
                memcpy(&size, static_cast<const BYTE*>(r->UserData) + 4, 4);
                static_cast<LaunchTracker*>(r->UserContext)->OnNet(pid, size, send, tcp, op >= 26,
                                                                   static_cast<const uint8_t*>(r->UserData), r->UserDataLength);
            }
            return;
        }
        if (!IsEqualGUID(r->EventHeader.ProviderId, kProcessEventGuid)) return;
        const UCHAR op = r->EventHeader.EventDescriptor.Opcode;
        if (op != 1 && op != 2 && op != 3) return;
        auto* self = static_cast<LaunchTracker*>(r->UserContext);
        uint32_t pid = 0, ppid = 0, exitCode = 0;
        if (!GetU32(r, L"ProcessId", pid) || pid == 0) return;
        GetU32(r, L"ParentId", ppid);
        std::string image = GetAnsi(r, L"ImageFileName");
        std::string cmd = GetWide(r, L"CommandLine");
        const uint64_t ts = (uint64_t)r->EventHeader.TimeStamp.QuadPart;
        if (op == 2) {
            GetU32(r, L"ExitStatus", exitCode);
            self->OnEtwStop(pid, ppid, ts, exitCode, std::move(image), std::move(cmd));
        } else {
            self->OnEtwStart(pid, ppid, ts, op == 3, std::move(image), std::move(cmd));
        }
    }
};

// ---------------------------------------------------------------------------

LaunchTracker::LaunchTracker() = default;
LaunchTracker::~LaunchTracker() { Stop(); }

void LaunchTracker::Start() {
    observedSince_ = NowFileTime();
    PruneLogs(kKeepDays);
    auto etw = std::make_unique<Etw>();
    etw->owner = this;
    std::string err;
    if (etw->Start(err)) {
        etw_ = std::move(etw);
        etwActive_ = true;
    } else {
        etwError_ = err;
    }
}

void LaunchTracker::Stop() {
    if (etw_) etw_->Stop();
    etw_.reset();
    etwActive_ = false;
    std::lock_guard lock(mutex_);
    for (auto& [id, h] : handles_) CloseHandle(h);
    handles_.clear();
    log_.Flush();
    log_.Close();
}

std::string LaunchTracker::EtwError() const {
    std::lock_guard lock(mutex_);
    return etwError_;
}

void LaunchTracker::Copy(std::vector<LaunchRecord>& out, uint64_t& version) const {
    std::lock_guard lock(mutex_);
    version = version_;
    out.clear();
    out.reserve(order_.size());
    for (uint64_t id : order_) out.push_back(records_.at(id));
}

void LaunchTracker::OnNet(uint32_t pid, uint32_t bytes, bool send, bool tcp, bool v6, const uint8_t* data, size_t len) {
    std::lock_guard lock(netMutex_);
    NetBytes& n = net_[pid];
    (send ? n.send : n.recv) += bytes;
    if (flowPids_.empty() || !flowPids_.count(pid)) return;
    // Payload after PID and size: daddr, saddr, dport, sport. "d" is the remote
    // side for both directions (the kernel reports from the connection's view).
    const size_t alen = v6 ? 16 : 4;
    if (len < 8 + alen * 2 + 4) return;
    NetFlow f;
    memset(&f, 0, sizeof(f));  // the raw bytes are the map key
    f.pid = pid;
    f.proto = tcp ? 6 : 17;
    f.v6 = v6;
    memcpy(f.addr, data + 8, alen);
    f.port = (uint16_t)((data[8 + alen * 2] << 8) | data[8 + alen * 2 + 1]);
    std::string key(reinterpret_cast<const char*>(&f), offsetof(NetFlow, recv));
    NetFlow& acc = flows_.try_emplace(std::move(key), f).first->second;
    (send ? acc.send : acc.recv) += bytes;
}

void LaunchTracker::SetFlowPids(std::unordered_set<uint32_t> pids) {
    std::lock_guard lock(netMutex_);
    flowPids_.swap(pids);
}

void LaunchTracker::TakeFlows(std::vector<NetFlow>& out) {
    std::lock_guard lock(netMutex_);
    out.clear();
    out.reserve(flows_.size());
    for (auto& [k, f] : flows_) out.push_back(f);
    flows_.clear();
}

std::string LaunchTracker::ImagePath(uint32_t pid) {
    std::lock_guard lock(mutex_);
    const LaunchRecord* r = Find(pid, 0, true);
    if (!r) r = Find(pid, 0, false);
    return r ? r->path : std::string();
}

void LaunchTracker::TakeNetBytes(std::unordered_map<uint32_t, NetBytes>& out) {
    std::lock_guard lock(netMutex_);
    out.swap(net_);
    net_.clear();
}

std::vector<LaunchRecord> LaunchTracker::TakeNewLaunches() {
    std::lock_guard lock(mutex_);
    std::vector<LaunchRecord> out;
    out.swap(fresh_);
    return out;
}

std::string LaunchTracker::CmdLine(uint32_t pid, uint64_t createFt) {
    std::lock_guard lock(mutex_);
    const LaunchRecord* r = Find(pid, createFt, false);
    return r ? r->cmdLine : std::string();
}

LaunchRecord* LaunchTracker::Find(uint32_t pid, uint64_t createFt, bool runningOnly) {
    auto it = byPid_.find(pid);
    if (it == byPid_.end()) return nullptr;
    for (auto id = it->second.rbegin(); id != it->second.rend(); ++id) {
        LaunchRecord& r = records_.at(*id);
        if (runningOnly && !r.Running()) continue;
        if (!r.Running() && createFt && r.endFt && r.endFt < createFt) continue;  // PID reused after it ended
        if (createFt == 0 || r.createFt == 0 || AbsDiff(r.createFt, createFt) <= kMatchWindow) return &r;
    }
    return nullptr;
}

LaunchRecord* LaunchTracker::FindParent(uint32_t ppid, uint64_t childCreateFt) {
    auto it = byPid_.find(ppid);
    if (it == byPid_.end()) return nullptr;
    for (auto id = it->second.rbegin(); id != it->second.rend(); ++id) {
        LaunchRecord& r = records_.at(*id);
        if (childCreateFt && r.endFt && r.endFt < childCreateFt) continue;
        // PID 4 is always System; kernel-made processes report create times before it.
        if (ppid == 4 || r.createFt == 0 || childCreateFt == 0 || r.createFt <= childCreateFt) return &r;
    }
    return nullptr;
}

LaunchRecord& LaunchTracker::Insert(LaunchRecord r) {
    r.id = nextId_++;
    if (LaunchRecord* p = FindParent(r.ppid, r.createFt)) {
        r.parentId = p->id;
        r.parentCreateFt = p->createFt;
        if (r.parentName.empty()) r.parentName = p->name;
        r.parentPath = p->path;
    }
    const uint64_t id = r.id;
    byPid_[r.pid].push_back(id);
    order_.push_back(id);
    lastSeen_[id] = NowFileTime();
    QueueLog(id);
    LaunchRecord& ref = records_.emplace(id, std::move(r)).first->second;
    if (!ref.preexisting && fresh_.size() < 5000) fresh_.push_back(ref);
    Evict();
    ++version_;
    return ref;
}

void LaunchTracker::End(LaunchRecord& r, uint64_t endFt, bool hasExit, uint32_t exitCode) {
    r.endFt = endFt ? endFt : NowFileTime();
    if (r.createFt && r.endFt < r.createFt) r.endFt = r.createFt;
    r.hasExitCode = hasExit;
    r.exitCode = exitCode;
    lastSeen_.erase(r.id);
    QueueLog(r.id);
    ++version_;
}

void LaunchTracker::QueueLog(uint64_t id) {
    if (std::find(pendingLog_.begin(), pendingLog_.end(), id) == pendingLog_.end()) pendingLog_.push_back(id);
}

// Drops the oldest finished (and already logged) records above the limit.
void LaunchTracker::Evict() {
    while (records_.size() > kMaxRecords) {
        auto pos = std::find_if(order_.begin(), order_.end(), [&](uint64_t id) {
            const LaunchRecord& r = records_.at(id);
            auto st = logState_.find(id);
            return !r.Running() && (r.preexisting || (st != logState_.end() && st->second == 2));
        });
        if (pos == order_.end() || *pos == order_.back()) return;
        const uint64_t id = *pos;
        auto& ids = byPid_[records_.at(id).pid];
        ids.erase(std::remove(ids.begin(), ids.end(), id), ids.end());
        if (ids.empty()) byPid_.erase(records_.at(id).pid);
        records_.erase(id);
        logState_.erase(id);
        lastSeen_.erase(id);
        order_.erase(pos);
    }
}

void LaunchTracker::OnEtwStart(uint32_t pid, uint32_t ppid, uint64_t ts, bool rundown, std::string image, std::string cmd) {
    const ProcQuery q = QueryProcess(pid);  // outside the lock: may take a moment
    const uint64_t create = q.createFt ? q.createFt : (rundown ? 0 : ts);
    std::lock_guard lock(mutex_);
    if (LaunchRecord* r = Find(pid, create, create == 0)) {
        if (r->cmdLine.empty()) r->cmdLine = std::move(cmd);
        if (r->path.empty()) r->path = q.path;
        if (!r->createFt) r->createFt = create;
        r->fromEtw = true;
        ++version_;
        return;
    }
    LaunchRecord n;
    n.pid = pid;
    n.ppid = ppid;
    n.createFt = create;
    n.preexisting = rundown;
    n.fromEtw = true;
    n.cmdLine = std::move(cmd);
    n.path = !q.path.empty() ? q.path : PathFromCmd(n.cmdLine);
    n.name = !n.path.empty() ? FileName(n.path) : image;
    Insert(std::move(n));
}

void LaunchTracker::OnEtwStop(uint32_t pid, uint32_t ppid, uint64_t ts, uint32_t exitCode, std::string image, std::string cmd) {
    std::lock_guard lock(mutex_);
    if (LaunchRecord* r = Find(pid, 0, true)) {
        if (r->cmdLine.empty()) r->cmdLine = std::move(cmd);
        r->fromEtw = true;
        End(*r, ts, true, exitCode);
        return;
    }
    // Already closed by the "gone from snapshots" rule: just add the exact exit data.
    if (auto it = byPid_.find(pid); it != byPid_.end()) {
        for (auto id = it->second.rbegin(); id != it->second.rend(); ++id) {
            LaunchRecord& r = records_.at(*id);
            if (!r.Running() && !r.hasExitCode && AbsDiff(r.endFt, ts) < 100'000'000) {
                r.fromEtw = true;
                End(r, ts, true, exitCode);
                return;
            }
        }
    }
    // A start we never saw (e.g. right before the trace started).
    LaunchRecord n;
    n.pid = pid;
    n.ppid = ppid;
    n.fromEtw = true;
    n.cmdLine = std::move(cmd);
    n.path = PathFromCmd(n.cmdLine);
    n.name = !n.path.empty() ? FileName(n.path) : image;
    LaunchRecord& r = Insert(std::move(n));
    End(r, ts, true, exitCode);
}

void LaunchTracker::OnSnapshot(const Snapshot& s) {
    const uint64_t now = NowFileTime();
    std::lock_guard lock(mutex_);
    const bool first = firstSnapshot_;
    firstSnapshot_ = false;
    const bool etw = etwActive_;

    for (const ProcInfo& p : s.procs) {
        LaunchRecord* r = Find(p.pid, p.createTime, false);
        if (!r) {
            LaunchRecord n;
            n.pid = p.pid;
            n.ppid = p.ppid;
            n.createFt = p.createTime;
            n.name = p.name;
            n.path = ToUtf8(p.path);
            n.preexisting = first;
            HANDLE h = OpenProcess(SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION, FALSE, p.pid);
            if (h) n.cmdLine = QueryCommandLine(h);
            r = &Insert(std::move(n));
            // Without ETW keep a handle: it gives the exact exit time and exit code.
            if (h && !etw) handles_[r->id] = h;
            else if (h) CloseHandle(h);
        } else {
            if (r->createFt != p.createTime) r->createFt = p.createTime;  // exact value from the kernel
            if (r->name != p.name) r->name = p.name;                     // ETW names are cut to 15 chars
            if (r->path.empty() && !p.path.empty()) r->path = ToUtf8(p.path);
        }
        if (r->Running()) {
            if (p.cpu > r->peakCpu) { r->peakCpu = p.cpu; ++version_; }
            if (p.privateWs > r->peakMem) { r->peakMem = p.privateWs; ++version_; }
            lastSeen_[r->id] = now;
        }
    }

    // Polling mode: exact exits from the held handles.
    for (auto it = handles_.begin(); it != handles_.end();) {
        if (WaitForSingleObject(it->second, 0) != WAIT_OBJECT_0) {
            ++it;
            continue;
        }
        auto rec = records_.find(it->first);
        if (rec != records_.end() && rec->second.Running()) {
            FILETIME c, e, k, u;
            DWORD code = 0;
            const uint64_t end = GetProcessTimes(it->second, &c, &e, &k, &u) ? FtToU64(e) : now;
            const bool hasCode = GetExitCodeProcess(it->second, &code) != 0;
            End(rec->second, end, hasCode, code);
        }
        CloseHandle(it->second);
        it = handles_.erase(it);
    }

    // Anything else that disappeared from snapshots (and got no ETW stop event in time).
    const uint64_t grace = etw ? kGoneGraceEtw : kGoneGracePoll;
    for (auto& [id, r] : records_) {
        if (!r.Running() || handles_.count(id)) continue;
        auto ls = lastSeen_.find(id);
        const uint64_t seen = ls != lastSeen_.end() ? ls->second : now;
        if (seen != now && now - seen > grace) End(r, seen, false, 0);
    }

    // Daily log: a "start" line once path/command line are known, a "stop" line at the end.
    for (size_t i = 0; i < pendingLog_.size();) {
        const uint64_t id = pendingLog_[i];
        auto it = records_.find(id);
        bool done = true;
        if (it != records_.end()) {
            const LaunchRecord& r = it->second;
            uint8_t& st = logState_[id];
            if (!r.Running()) {
                log_.Write(r, "stop");
                st = 2;
            } else if (!r.preexisting && st == 0) {
                if (r.createFt && now - r.createFt < kLogDelay) done = false;
                else { log_.Write(r, "start"); st = 1; }
            }
        }
        if (done) {
            pendingLog_[i] = pendingLog_.back();
            pendingLog_.pop_back();
        } else {
            ++i;
        }
    }
    log_.Flush();
}
