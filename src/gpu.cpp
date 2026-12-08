#include "gpu.h"

#include <windows.h>
#include <dxgi.h>
#include <pdh.h>
#include <pdhmsg.h>

#include <algorithm>
#include <cwchar>

#include "util.h"

namespace {

// "pid_1234_luid_0x0_0x0000D1A5_phys_0_eng_0_engtype_3D" -> 1234 / "3D"
uint32_t PidOf(const wchar_t* name) {
    const wchar_t* p = wcsstr(name, L"pid_");
    return p ? (uint32_t)wcstoul(p + 4, nullptr, 10) : 0;
}

const wchar_t* EngTypeOf(const wchar_t* name) {
    const wchar_t* p = wcsstr(name, L"engtype_");
    return p ? p + 8 : L"?";
}

template <class Fn>
void ForEachItem(PDH_HCOUNTER counter, DWORD format, std::vector<unsigned char>& buf, Fn fn) {
    if (!counter) return;
    DWORD size = 0, count = 0;
    if (PdhGetFormattedCounterArrayW(counter, format, &size, &count, nullptr) != PDH_MORE_DATA || !size) return;
    buf.resize(size);
    auto* items = reinterpret_cast<PDH_FMT_COUNTERVALUE_ITEM_W*>(buf.data());
    if (PdhGetFormattedCounterArrayW(counter, format, &size, &count, items) != ERROR_SUCCESS) return;
    for (DWORD i = 0; i < count; ++i)
        if (items[i].FmtValue.CStatus == PDH_CSTATUS_VALID_DATA || items[i].FmtValue.CStatus == PDH_CSTATUS_NEW_DATA)
            fn(items[i].szName, items[i].FmtValue);
}

}  // namespace

GpuSampler::~GpuSampler() {
    if (query_) PdhCloseQuery((PDH_HQUERY)query_);
}

bool GpuSampler::Init() {
    PDH_HQUERY q = nullptr;
    if (PdhOpenQueryW(nullptr, 0, &q) != ERROR_SUCCESS) return false;
    PDH_HCOUNTER engine = nullptr, procMem = nullptr, adapterMem = nullptr;
    if (PdhAddEnglishCounterW(q, L"\\GPU Engine(*)\\Utilization Percentage", 0, &engine) != ERROR_SUCCESS) {
        PdhCloseQuery(q);
        return false;
    }
    PdhAddEnglishCounterW(q, L"\\GPU Process Memory(*)\\Dedicated Usage", 0, &procMem);
    PdhAddEnglishCounterW(q, L"\\GPU Adapter Memory(*)\\Dedicated Usage", 0, &adapterMem);
    PDH_HCOUNTER shared = nullptr;
    PdhAddEnglishCounterW(q, L"\\GPU Adapter Memory(*)\\Shared Usage", 0, &shared);
    adapterShared_ = shared;
    PdhCollectQueryData(q);  // utilization is a rate: needs a first sample
    query_ = q;
    engine_ = engine;
    procMem_ = procMem;
    adapterMem_ = adapterMem;

    // Capacity and name of the real (non-software) adapters.
    IDXGIFactory1* factory = nullptr;
    if (SUCCEEDED(CreateDXGIFactory1(IID_PPV_ARGS(&factory)))) {
        IDXGIAdapter1* a = nullptr;
        SIZE_T biggest = 0;
        for (UINT i = 0; factory->EnumAdapters1(i, &a) != DXGI_ERROR_NOT_FOUND; ++i) {
            DXGI_ADAPTER_DESC1 d;
            if (SUCCEEDED(a->GetDesc1(&d)) && !(d.Flags & DXGI_ADAPTER_FLAG_SOFTWARE) && d.VendorId != 0x1414 &&
                d.DedicatedVideoMemory > biggest) {
                biggest = d.DedicatedVideoMemory;
                dedicatedTotal_ = d.DedicatedVideoMemory;
                sharedTotal_ = d.SharedSystemMemory;
                name_ = ToUtf8(d.Description);
                wchar_t luid[64];
                swprintf_s(luid, L"luid_0x%08X_0x%08X", (unsigned)d.AdapterLuid.HighPart, (unsigned)d.AdapterLuid.LowPart);
                mainLuid_ = luid;
            }
            a->Release();
        }
        factory->Release();
    }
    return true;
}

bool GpuSampler::Sample(GpuSample& out) {
    if (!query_ || PdhCollectQueryData((PDH_HQUERY)query_) != ERROR_SUCCESS) return false;
    out = GpuSample();

    // Sum engines of the same type per process; the process value is its busiest type.
    std::unordered_map<uint32_t, std::unordered_map<std::wstring, double>> perPid;
    std::unordered_map<std::wstring, double> perType, mainType;
    ForEachItem((PDH_HCOUNTER)engine_, PDH_FMT_DOUBLE | PDH_FMT_NOCAP100, buf_,
                [&](const wchar_t* name, const PDH_FMT_COUNTERVALUE& v) {
                    const std::wstring type = EngTypeOf(name);
                    perType[type] += v.doubleValue;
                    if (mainLuid_.empty() || wcsstr(name, mainLuid_.c_str())) mainType[type] += v.doubleValue;
                    if (const uint32_t pid = PidOf(name)) perPid[pid][type] += v.doubleValue;
                });
    for (auto& [type, v] : perType) out.total = std::max(out.total, (float)std::min(v, 100.0));
    for (auto& [type, v] : mainType) out.engines.emplace_back(ToUtf8(type), (float)std::min(v, 100.0));
    std::sort(out.engines.begin(), out.engines.end(), [](const auto& a, const auto& b) {
        return a.second != b.second ? a.second > b.second : a.first < b.first;
    });
    for (auto& [pid, types] : perPid) {
        GpuSample::Proc& p = out.procs[pid];
        for (auto& [type, v] : types)
            if (v > p.util) {
                p.util = (float)std::min(v, 100.0);
                p.engine = ToUtf8(type);
            }
    }
    ForEachItem((PDH_HCOUNTER)procMem_, PDH_FMT_LARGE, buf_, [&](const wchar_t* name, const PDH_FMT_COUNTERVALUE& v) {
        if (const uint32_t pid = PidOf(name)) out.procs[pid].dedicated += (uint64_t)v.largeValue;
    });
    ForEachItem((PDH_HCOUNTER)adapterMem_, PDH_FMT_LARGE, buf_, [&](const wchar_t* name, const PDH_FMT_COUNTERVALUE& v) {
        if (mainLuid_.empty() || _wcsnicmp(name, mainLuid_.c_str(), mainLuid_.size()) == 0)
            out.dedicatedUsed += (uint64_t)v.largeValue;
    });
    ForEachItem((PDH_HCOUNTER)adapterShared_, PDH_FMT_LARGE, buf_, [&](const wchar_t* name, const PDH_FMT_COUNTERVALUE& v) {
        if (mainLuid_.empty() || _wcsnicmp(name, mainLuid_.c_str(), mainLuid_.size()) == 0)
            out.sharedUsed += (uint64_t)v.largeValue;
    });
    return true;
}
