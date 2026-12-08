#pragma once
#include <memory>
#include <string>
#include <unordered_map>
#include <vector>

#include "model.h"

// Details for the "Память" and "Диск" windows:
//  - memory: commit, cache, kernel pools, page file (GetPerformanceInfo) and
//    the installed modules from SMBIOS (type, speed, slots, maker);
//  - physical disks: model, bus, SSD/HDD (storage IOCTLs, no admin needed),
//    activity, latency, queue and throughput (PhysicalDisk counters);
//  - volumes: letter, label, file system, free space (every 10 s).
class SysInfoSampler {
public:
    SysInfoSampler();
    ~SysInfoSampler();
    SysInfoSampler(const SysInfoSampler&) = delete;
    SysInfoSampler& operator=(const SysInfoSampler&) = delete;

    void Init();
    void Sample(Snapshot& snap, double dt, double now);

private:
    void SampleMemory(Snapshot& snap);
    void SampleDisks(Snapshot& snap, double dt);

    std::shared_ptr<const MemHardware> memHw_;
    std::unordered_map<int, DiskInfo> diskStatic_;   // by PhysicalDrive index
    std::unordered_map<int, double> readTotal_, writeTotal_;
    std::shared_ptr<const std::vector<VolumeInfo>> volumes_;
    double volumesAt_ = -1e9;
    void* query_ = nullptr;
    void* idle_ = nullptr;
    void* read_ = nullptr;
    void* write_ = nullptr;
    void* latency_ = nullptr;
    void* queue_ = nullptr;
    std::vector<unsigned char> buf_;
};
