#include "sysinfo.h"

#include <windows.h>
#include <pdh.h>
#include <pdhmsg.h>
#include <psapi.h>
#include <winioctl.h>

#include <algorithm>
#include <cwchar>
#include <map>

#include "util.h"

namespace {

// --- SMBIOS (type 17: memory device) ----------------------------------------

struct RawSmbios {
    BYTE calling, major, minor, dmiRevision;
    DWORD length;
    BYTE data[1];
};

const char* MemTypeName(BYTE t) {
    switch (t) {
        case 0x12: return "DDR";
        case 0x13: return "DDR2";
        case 0x18: return "DDR3";
        case 0x1A: return "DDR4";
        case 0x1B: return "LPDDR";
        case 0x1C: return "LPDDR2";
        case 0x1D: return "LPDDR3";
        case 0x1E: return "LPDDR4";
        case 0x22: return "DDR5";
        case 0x23: return "LPDDR5";
        default: return "";
    }
}

std::string Trim(std::string s) {
    while (!s.empty() && (s.back() == ' ' || s.back() == '\0')) s.pop_back();
    while (!s.empty() && s.front() == ' ') s.erase(s.begin());
    return s;
}

std::shared_ptr<MemHardware> ReadMemHardware() {
    auto hw = std::make_shared<MemHardware>();
    const DWORD size = GetSystemFirmwareTable('RSMB', 0, nullptr, 0);
    if (!size) return hw;
    std::vector<BYTE> buf(size);
    if (GetSystemFirmwareTable('RSMB', 0, buf.data(), size) != size) return hw;
    const auto* raw = reinterpret_cast<const RawSmbios*>(buf.data());
    const BYTE* p = raw->data;
    const BYTE* end = raw->data + std::min<DWORD>(raw->length, size - 8);
    std::map<std::string, int> types;
    while (p + 4 <= end) {
        const BYTE type = p[0], len = p[1];
        if (len < 4 || p + len > end) break;
        // Strings follow the formatted area, each NUL-terminated, the set ends with an extra NUL.
        std::vector<std::string> strings;
        const BYTE* s = p + len;
        while (s < end && *s) {
            const char* str = (const char*)s;
            const size_t n = strnlen(str, end - s);
            strings.emplace_back(str, n);
            s += n + 1;
        }
        const BYTE* next = s + 1;
        if (*s == 0 && s == p + len) next = s + 2;  // no strings: two NULs
        auto str = [&](size_t off) -> std::string {
            if (off >= len || p[off] == 0 || p[off] > strings.size()) return {};
            return Trim(strings[p[off] - 1]);
        };
        auto word = [&](size_t off) -> uint32_t { return off + 1 < len ? (uint32_t)(p[off] | (p[off + 1] << 8)) : 0; };
        if (type == 17 && len >= 0x15) {
            ++hw->slotsTotal;
            uint32_t sz = word(0x0C);
            uint64_t bytes = 0;
            if (sz == 0x7FFF && len >= 0x20) bytes = (uint64_t)(p[0x1C] | (p[0x1D] << 8) | (p[0x1E] << 16) | ((uint32_t)p[0x1F] << 24)) << 20;
            else if (sz != 0 && sz != 0xFFFF) bytes = (sz & 0x8000) ? (uint64_t)(sz & 0x7FFF) << 10 : (uint64_t)sz << 20;
            if (bytes) {
                ++hw->slotsUsed;
                MemModule m;
                m.size = bytes;
                m.locator = str(0x10);
                m.maker = str(0x17);
                m.part = str(0x1A);
                const uint32_t speed = word(0x15), configured = len >= 0x22 ? word(0x20) : 0;
                m.speed = configured && configured != 0xFFFF ? configured : speed;
                if (const char* t = MemTypeName(p[0x12]); *t) ++types[t];
                hw->speed = std::max(hw->speed, m.speed);
                hw->modules.push_back(std::move(m));
            }
        }
        if (type == 127) break;
        p = next;
    }
    int best = 0;
    for (auto& [t, n] : types)
        if (n > best) best = n, hw->type = t;
    return hw;
}

// --- Physical disks -----------------------------------------------------------

const char* BusName(STORAGE_BUS_TYPE b) {
    switch (b) {
        case BusTypeNvme: return "NVMe";
        case BusTypeSata: return "SATA";
        case BusTypeAta: return "ATA";
        case BusTypeUsb: return "USB";
        case BusTypeSas: return "SAS";
        case BusTypeScsi: return "SCSI";
        case BusTypeRAID: return "RAID";
        case BusTypeSd: return "SD";
        case BusTypeMmc: return "MMC";
        case BusTypeVirtual: return "виртуальный";
        case BusTypeFileBackedVirtual: return "VHD";
        case BusTypeSpaces: return "Storage Spaces";
        default: return "";
    }
}

bool ReadDisk(int index, DiskInfo& d) {
    wchar_t path[64];
    swprintf_s(path, L"\\\\.\\PhysicalDrive%d", index);
    HANDLE h = CreateFileW(path, 0, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    d.index = index;
    DWORD got = 0;
    STORAGE_PROPERTY_QUERY q{};
    q.PropertyId = StorageDeviceProperty;
    q.QueryType = PropertyStandardQuery;
    std::vector<BYTE> buf(4096);
    if (DeviceIoControl(h, IOCTL_STORAGE_QUERY_PROPERTY, &q, sizeof(q), buf.data(), (DWORD)buf.size(), &got, nullptr) &&
        got >= sizeof(STORAGE_DEVICE_DESCRIPTOR)) {
        const auto* dd = reinterpret_cast<const STORAGE_DEVICE_DESCRIPTOR*>(buf.data());
        auto field = [&](DWORD off) { return off && off < got ? Trim((const char*)buf.data() + off) : std::string(); };
        const std::string vendor = field(dd->VendorIdOffset), product = field(dd->ProductIdOffset);
        d.model = vendor.empty() || product.rfind(vendor, 0) == 0 ? product : vendor + " " + product;
        d.bus = BusName(dd->BusType);
    }
    q.PropertyId = StorageDeviceSeekPenaltyProperty;
    DEVICE_SEEK_PENALTY_DESCRIPTOR sp{};
    if (DeviceIoControl(h, IOCTL_STORAGE_QUERY_PROPERTY, &q, sizeof(q), &sp, sizeof(sp), &got, nullptr) && got >= sizeof(sp)) {
        d.ssd = !sp.IncursSeekPenalty;
        d.ssdKnown = true;
    }
    DISK_GEOMETRY_EX geo{};
    if (DeviceIoControl(h, IOCTL_DISK_GET_DRIVE_GEOMETRY_EX, nullptr, 0, &geo, sizeof(geo), &got, nullptr))
        d.size = (uint64_t)geo.DiskSize.QuadPart;
    CloseHandle(h);
    return true;
}

int DiskOfVolume(wchar_t letter) {
    wchar_t path[16];
    swprintf_s(path, L"\\\\.\\%c:", letter);
    HANDLE h = CreateFileW(path, 0, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0, nullptr);
    if (h == INVALID_HANDLE_VALUE) return -1;
    VOLUME_DISK_EXTENTS ext{};
    DWORD got = 0;
    int disk = -1;
    if (DeviceIoControl(h, IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS, nullptr, 0, &ext, sizeof(ext), &got, nullptr) &&
        ext.NumberOfDiskExtents > 0)
        disk = (int)ext.Extents[0].DiskNumber;
    CloseHandle(h);
    return disk;
}

std::shared_ptr<std::vector<VolumeInfo>> ReadVolumes() {
    auto out = std::make_shared<std::vector<VolumeInfo>>();
    const DWORD mask = GetLogicalDrives();
    for (int i = 0; i < 26; ++i) {
        if (!(mask & (1u << i))) continue;
        wchar_t root[4] = {wchar_t(L'A' + i), L':', L'\\', 0};
        const UINT type = GetDriveTypeW(root);
        if (type != DRIVE_FIXED && type != DRIVE_REMOVABLE) continue;
        VolumeInfo v;
        v.root = ToUtf8(root);
        v.removable = type == DRIVE_REMOVABLE;
        wchar_t label[MAX_PATH + 1] = L"", fs[MAX_PATH + 1] = L"";
        const UINT oldMode = SetErrorMode(SEM_FAILCRITICALERRORS);  // no "insert a disk" dialogs
        if (GetVolumeInformationW(root, label, MAX_PATH, nullptr, nullptr, nullptr, fs, MAX_PATH)) {
            v.label = ToUtf8(label);
            v.fs = ToUtf8(fs);
            ULARGE_INTEGER freeToCaller, total, freeAll;
            if (GetDiskFreeSpaceExW(root, &freeToCaller, &total, &freeAll)) {
                v.total = total.QuadPart;
                v.free = freeAll.QuadPart;
            }
            v.disk = DiskOfVolume(root[0]);
        }
        SetErrorMode(oldMode);
        if (v.total) out->push_back(std::move(v));
    }
    return out;
}

template <class Fn>
void ForEachItem(void* counter, std::vector<unsigned char>& buf, Fn fn) {
    if (!counter) return;
    DWORD size = 0, count = 0;
    const DWORD fmt = PDH_FMT_DOUBLE | PDH_FMT_NOCAP100;
    if (PdhGetFormattedCounterArrayW((PDH_HCOUNTER)counter, fmt, &size, &count, nullptr) != PDH_MORE_DATA || !size) return;
    buf.resize(size);
    auto* items = reinterpret_cast<PDH_FMT_COUNTERVALUE_ITEM_W*>(buf.data());
    if (PdhGetFormattedCounterArrayW((PDH_HCOUNTER)counter, fmt, &size, &count, items) != ERROR_SUCCESS) return;
    for (DWORD i = 0; i < count; ++i) {
        if (items[i].FmtValue.CStatus != PDH_CSTATUS_VALID_DATA && items[i].FmtValue.CStatus != PDH_CSTATUS_NEW_DATA) continue;
        const wchar_t* name = items[i].szName;
        if (!iswdigit(name[0])) continue;  // "_Total"
        fn(_wtoi(name), name, items[i].FmtValue.doubleValue);
    }
}

}  // namespace

SysInfoSampler::SysInfoSampler() = default;
SysInfoSampler::~SysInfoSampler() {
    if (query_) PdhCloseQuery((PDH_HQUERY)query_);
}

void SysInfoSampler::Init() {
    memHw_ = ReadMemHardware();
    for (int i = 0; i < 32; ++i) {
        DiskInfo d;
        if (ReadDisk(i, d)) diskStatic_[i] = std::move(d);
    }
    PDH_HQUERY q = nullptr;
    if (PdhOpenQueryW(nullptr, 0, &q) != ERROR_SUCCESS) return;
    auto add = [&](const wchar_t* path, void*& out) {
        PDH_HCOUNTER c = nullptr;
        if (PdhAddEnglishCounterW(q, path, 0, &c) == ERROR_SUCCESS) out = c;
    };
    add(L"\\PhysicalDisk(*)\\% Idle Time", idle_);
    add(L"\\PhysicalDisk(*)\\Disk Read Bytes/sec", read_);
    add(L"\\PhysicalDisk(*)\\Disk Write Bytes/sec", write_);
    add(L"\\PhysicalDisk(*)\\Avg. Disk sec/Transfer", latency_);
    add(L"\\PhysicalDisk(*)\\Current Disk Queue Length", queue_);
    PdhCollectQueryData(q);
    query_ = q;
}

void SysInfoSampler::Sample(Snapshot& snap, double dt, double now) {
    SampleMemory(snap);
    if (now - volumesAt_ >= 10) {
        volumes_ = ReadVolumes();
        volumesAt_ = now;
    }
    snap.volumes = volumes_;
    SampleDisks(snap, dt);
}

void SysInfoSampler::SampleMemory(Snapshot& snap) {
    snap.memHw = memHw_;
    PERFORMANCE_INFORMATION pi{sizeof(pi)};
    if (GetPerformanceInfo(&pi, sizeof(pi))) {
        const uint64_t page = pi.PageSize;
        MemDetails& m = snap.mem;
        m.commitTotal = pi.CommitTotal * page;
        m.commitLimit = pi.CommitLimit * page;
        m.commitPeak = pi.CommitPeak * page;
        m.cache = pi.SystemCache * page;
        m.paged = pi.KernelPaged * page;
        m.nonpaged = pi.KernelNonpaged * page;
        const uint64_t phys = pi.PhysicalTotal * page;
        m.pageFileTotal = m.commitLimit > phys ? m.commitLimit - phys : 0;
        m.pageFileUsed = m.commitTotal > phys ? std::min(m.commitTotal - phys, m.pageFileTotal) : 0;
    }
}

void SysInfoSampler::SampleDisks(Snapshot& snap, double dt) {
    std::map<int, DiskInfo> disks;
    if (query_ && PdhCollectQueryData((PDH_HQUERY)query_) == ERROR_SUCCESS) {
        auto get = [&](int idx, const wchar_t* name) -> DiskInfo& {
            auto [it, isNew] = disks.try_emplace(idx);
            if (isNew) {
                if (auto st = diskStatic_.find(idx); st != diskStatic_.end()) it->second = st->second;
                it->second.index = idx;
                // "0 C: D:" -> "C: D:"
                const wchar_t* sp = wcschr(name, L' ');
                if (sp) it->second.letters = ToUtf8(sp + 1);
            }
            return it->second;
        };
        ForEachItem(idle_, buf_, [&](int i, const wchar_t* n, double v) { get(i, n).active = (float)std::clamp(100.0 - v, 0.0, 100.0); });
        ForEachItem(read_, buf_, [&](int i, const wchar_t* n, double v) { get(i, n).readBps = v; });
        ForEachItem(write_, buf_, [&](int i, const wchar_t* n, double v) { get(i, n).writeBps = v; });
        ForEachItem(latency_, buf_, [&](int i, const wchar_t* n, double v) { get(i, n).latencyMs = (float)(v * 1000); });
        ForEachItem(queue_, buf_, [&](int i, const wchar_t* n, double v) { get(i, n).queue = (float)v; });
    }
    for (auto& [i, d] : disks) {
        if (dt > 0) {
            readTotal_[i] += d.readBps * dt;
            writeTotal_[i] += d.writeBps * dt;
        }
        d.readTotal = readTotal_[i];
        d.writeTotal = writeTotal_[i];
        snap.disks.push_back(std::move(d));
    }
}
