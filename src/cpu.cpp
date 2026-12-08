#include "cpu.h"

#include <windows.h>
#include <pdh.h>
#include <pdhmsg.h>

#include <algorithm>
#include <set>

#include "util.h"

namespace {

struct ProcPerfInfo {  // SYSTEM_PROCESSOR_PERFORMANCE_INFORMATION
    LARGE_INTEGER IdleTime;
    LARGE_INTEGER KernelTime;  // includes idle
    LARGE_INTEGER UserTime;
    LARGE_INTEGER DpcTime;
    LARGE_INTEGER InterruptTime;
    ULONG InterruptCount;
};
constexpr ULONG kSystemProcessorPerformanceInformation = 8;
using NtQuerySystemInformationFn = LONG(NTAPI*)(ULONG, PVOID, ULONG, PULONG);

std::string RegString(const wchar_t* key, const wchar_t* value) {
    wchar_t buf[256];
    DWORD size = sizeof(buf);
    if (RegGetValueW(HKEY_LOCAL_MACHINE, key, value, RRF_RT_REG_SZ, nullptr, buf, &size) != ERROR_SUCCESS) return {};
    std::wstring s(buf);
    while (!s.empty() && s.back() == L' ') s.pop_back();
    while (!s.empty() && s.front() == L' ') s.erase(s.begin());
    return ToUtf8(s);
}

DWORD RegDword(const wchar_t* key, const wchar_t* value) {
    DWORD v = 0, size = sizeof(v);
    RegGetValueW(HKEY_LOCAL_MACHINE, key, value, RRF_RT_REG_DWORD, nullptr, &v, &size);
    return v;
}

}  // namespace

CpuSampler::CpuSampler() = default;
CpuSampler::~CpuSampler() {
    if (query_) PdhCloseQuery((PDH_HQUERY)query_);
}

void CpuSampler::Init() {
    auto info = std::make_shared<CpuInfo>();
    const wchar_t* key = L"HARDWARE\\DESCRIPTION\\System\\CentralProcessor\\0";
    info->name = RegString(key, L"ProcessorNameString");
    info->baseMhz = (float)RegDword(key, L"~MHz");
    info->logical = (int)GetActiveProcessorCount(ALL_PROCESSOR_GROUPS);

    // Topology: cores (with their logical processors and efficiency class), packages, caches.
    DWORD len = 0;
    GetLogicalProcessorInformationEx(RelationAll, nullptr, &len);
    std::vector<uint8_t> buf(len);
    coreOf_.assign(std::max(info->logical, 1), -1);
    threadOf_.assign(coreOf_.size(), 0);
    effOf_.assign(coreOf_.size(), 0);
    if (len && GetLogicalProcessorInformationEx(RelationAll, (PSYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX)buf.data(), &len)) {
        std::set<uint8_t> classes;
        for (DWORD off = 0; off < len;) {
            auto* e = (PSYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX)(buf.data() + off);
            if (e->Relationship == RelationProcessorCore) {
                const int core = info->cores++;
                classes.insert(e->Processor.EfficiencyClass);
                int thread = 0;
                for (WORD g = 0; g < e->Processor.GroupCount; ++g) {
                    const GROUP_AFFINITY& ga = e->Processor.GroupMask[g];
                    for (int bit = 0; bit < 64; ++bit) {
                        if (!(ga.Mask & (1ull << bit))) continue;
                        const size_t idx = (size_t)ga.Group * 64 + bit;
                        if (idx >= coreOf_.size()) continue;
                        coreOf_[idx] = core;
                        threadOf_[idx] = thread++;
                        effOf_[idx] = e->Processor.EfficiencyClass;
                    }
                }
            } else if (e->Relationship == RelationProcessorPackage) {
                ++info->sockets;
            } else if (e->Relationship == RelationCache) {
                const CACHE_RELATIONSHIP& c = e->Cache;
                if (c.Level == 1) info->l1 += c.CacheSize;
                else if (c.Level == 2) info->l2 += c.CacheSize;
                else if (c.Level == 3) info->l3 += c.CacheSize;
            }
            off += e->Size;
        }
        info->hybrid = classes.size() > 1;
        info->maxEff = classes.empty() ? 0 : *classes.rbegin();
    }
    info_ = info;

    // Clock speed: "% Processor Performance" per logical processor (can exceed 100 with turbo).
    PDH_HQUERY q = nullptr;
    if (PdhOpenQueryW(nullptr, 0, &q) == ERROR_SUCCESS) {
        PDH_HCOUNTER c = nullptr;
        if (PdhAddEnglishCounterW(q, L"\\Processor Information(*)\\% Processor Performance", 0, &c) == ERROR_SUCCESS) {
            PdhCollectQueryData(q);
            query_ = q;
            perf_ = c;
        } else {
            PdhCloseQuery(q);
        }
    }
}

void CpuSampler::Sample(Snapshot& snap) {
    snap.cpuInfo = info_;
    snap.uptime = (int64_t)(GetTickCount64() / 1000);
    static const auto ntQuery =
        (NtQuerySystemInformationFn)GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtQuerySystemInformation");
    if (!ntQuery) return;
    // Only the calling thread's processor group (up to 64 logical processors).
    const size_t n = std::min<size_t>(GetActiveProcessorCount(0), 64);
    buf_.resize(n * sizeof(ProcPerfInfo));
    ULONG got = 0;
    if (ntQuery(kSystemProcessorPerformanceInformation, buf_.data(), (ULONG)buf_.size(), &got) < 0) return;
    const size_t count = got / sizeof(ProcPerfInfo);
    const auto* pi = (const ProcPerfInfo*)buf_.data();

    // Clock speed per processor "group,number".
    std::vector<float> perf(count, 0);
    float perfTotal = 0;
    if (query_ && PdhCollectQueryData((PDH_HQUERY)query_) == ERROR_SUCCESS) {
        DWORD size = 0, items = 0;
        if (PdhGetFormattedCounterArrayW((PDH_HCOUNTER)perf_, PDH_FMT_DOUBLE | PDH_FMT_NOCAP100, &size, &items, nullptr) == PDH_MORE_DATA) {
            std::vector<uint8_t> raw(size);
            auto* arr = (PPDH_FMT_COUNTERVALUE_ITEM_W)raw.data();
            if (PdhGetFormattedCounterArrayW((PDH_HCOUNTER)perf_, PDH_FMT_DOUBLE | PDH_FMT_NOCAP100, &size, &items, arr) == ERROR_SUCCESS) {
                for (DWORD i = 0; i < items; ++i) {
                    if (arr[i].FmtValue.CStatus != PDH_CSTATUS_VALID_DATA && arr[i].FmtValue.CStatus != PDH_CSTATUS_NEW_DATA) continue;
                    const wchar_t* name = arr[i].szName;
                    const float v = (float)arr[i].FmtValue.doubleValue;
                    if (wcscmp(name, L"_Total") == 0) { perfTotal = v; continue; }
                    int g = 0, num = 0;
                    if (swscanf_s(name, L"%d,%d", &g, &num) == 2 && g == 0 && num >= 0 && (size_t)num < count) perf[num] = v;
                }
            }
        }
    }

    const bool primed = prev_.size() == count;
    prev_.resize(count);
    snap.cores.resize(count);
    uint64_t sumTotal = 0, sumKernel = 0, sumDpc = 0;
    float mhzSum = 0;
    int mhzN = 0;
    for (size_t i = 0; i < count; ++i) {
        Times t{(uint64_t)pi[i].IdleTime.QuadPart, (uint64_t)pi[i].KernelTime.QuadPart, (uint64_t)pi[i].UserTime.QuadPart,
                (uint64_t)pi[i].DpcTime.QuadPart, (uint64_t)pi[i].InterruptTime.QuadPart};
        CpuCore& c = snap.cores[i];
        if (i < coreOf_.size()) {
            c.core = coreOf_[i];
            c.thread = threadOf_[i];
            c.eff = effOf_[i];
        }
        if (primed) {
            const Times& p = prev_[i];
            const uint64_t total = (t.kernel - p.kernel) + (t.user - p.user);
            const uint64_t idle = t.idle - p.idle;
            const uint64_t kern = (t.kernel - p.kernel) > idle ? (t.kernel - p.kernel) - idle : 0;
            if (total > 0) {
                c.load = std::clamp(100.0f * (1.0f - (float)idle / total), 0.0f, 100.0f);
                c.kernel = std::clamp(100.0f * kern / total, 0.0f, c.load);
            }
            sumTotal += total;
            sumKernel += kern;
            sumDpc += (t.dpc - p.dpc) + (t.intr - p.intr);
        }
        if (info_ && info_->baseMhz > 0 && perf[i] > 0) {
            c.mhz = info_->baseMhz * perf[i] / 100.0f;
            mhzSum += c.mhz;
            ++mhzN;
        }
        prev_[i] = t;
    }
    if (sumTotal) {
        snap.cpuKernel = std::clamp(100.0f * sumKernel / sumTotal, 0.0f, 100.0f);
        snap.cpuDpc = std::clamp(100.0f * sumDpc / sumTotal, 0.0f, 100.0f);
    }
    if (info_ && info_->baseMhz > 0 && perfTotal > 0) snap.cpuMhz = info_->baseMhz * perfTotal / 100.0f;
    else if (mhzN) snap.cpuMhz = mhzSum / mhzN;
}
