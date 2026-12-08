#pragma once
#include <cstdint>
#include <memory>
#include <string>
#include <vector>

#include "model.h"

// Per logical processor load (NtQuerySystemInformation, like Task Manager's
// "logical processors" view), actual clock speed ("% Processor Performance"
// counter x base speed) and the static topology: physical cores, SMT threads,
// performance / efficiency cores on hybrid CPUs, caches.
class CpuSampler {
public:
    CpuSampler();
    ~CpuSampler();
    CpuSampler(const CpuSampler&) = delete;
    CpuSampler& operator=(const CpuSampler&) = delete;

    void Init();
    // Fills snap.cores, cpuKernel, cpuDpc, cpuMhz; snap.cpuInfo is shared.
    void Sample(Snapshot& snap);

private:
    struct Times { uint64_t idle = 0, kernel = 0, user = 0, dpc = 0, intr = 0; };
    std::vector<Times> prev_;
    std::vector<uint8_t> buf_;
    std::vector<int> coreOf_, threadOf_;  // per logical processor
    std::vector<uint8_t> effOf_;
    std::shared_ptr<const CpuInfo> info_;
    void* query_ = nullptr;
    void* perf_ = nullptr;
};
