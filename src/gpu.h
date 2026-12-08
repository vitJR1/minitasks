#pragma once
#include <cstdint>
#include <string>
#include <unordered_map>
#include <vector>

// Per-process GPU load and video memory from the "GPU Engine" / "GPU Process
// Memory" performance counters (the same source Task Manager uses).
struct GpuSample {
    struct Proc {
        float util = 0;        // % — busiest engine type of the process
        std::string engine;    // that engine type: "3D", "VideoDecode", "Copy", ...
        uint64_t dedicated = 0;
    };
    std::unordered_map<uint32_t, Proc> procs;
    float total = 0;           // % — busiest engine type of the whole GPU
    uint64_t dedicatedUsed = 0;
    uint64_t sharedUsed = 0;
    std::vector<std::pair<std::string, float>> engines;  // engine type -> % (main adapter), busiest first
};

class GpuSampler {
public:
    ~GpuSampler();
    bool Init();  // false: no WDDM 2.x counters on this machine
    bool Sample(GpuSample& out);
    uint64_t DedicatedTotal() const { return dedicatedTotal_; }
    uint64_t SharedTotal() const { return sharedTotal_; }
    const std::string& Name() const { return name_; }

private:
    void* query_ = nullptr;
    void* engine_ = nullptr;
    void* procMem_ = nullptr;
    void* adapterMem_ = nullptr;
    void* adapterShared_ = nullptr;
    std::vector<unsigned char> buf_;
    uint64_t dedicatedTotal_ = 0, sharedTotal_ = 0;
    std::wstring mainLuid_;  // "luid_0x00000000_0x0000D1A5" of the biggest adapter
    std::string name_;
};
