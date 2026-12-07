#pragma once
#include <cstdint>
#include <cstdio>
#include <map>
#include <string>
#include <vector>

// One observed process launch (or a process that was already running when
// observation started).
struct LaunchRecord {
    uint64_t id = 0;            // unique within one tracker / one loaded file
    uint32_t pid = 0;
    uint32_t ppid = 0;
    uint64_t createFt = 0;      // FILETIME (UTC); 0 = unknown
    uint64_t endFt = 0;         // 0 = still running
    uint64_t parentId = 0;      // id of the parent's record, 0 = unknown
    uint64_t parentCreateFt = 0;
    uint32_t exitCode = 0;
    bool hasExitCode = false;
    bool preexisting = false;   // was running before observation started
    bool fromEtw = false;       // seen by the ETW trace (otherwise by polling)
    float peakCpu = -1;         // % of the machine; <0 = never sampled
    uint64_t peakMem = 0;       // private working set, bytes
    std::string name;           // exe file name
    std::string path;           // full image path (may be empty)
    std::string cmdLine;
    std::string parentName;     // as known at launch time
    std::string parentPath;     // not stored in the log

    bool Running() const { return endFt == 0; }
};

// %APPDATA%\minitasks\history\launches-YYYY-MM-DD.jsonl
// Every line is a full record ("ev":"start" or "stop"); the last line for a
// pid+create pair wins when reading.
std::wstring LaunchLogDir();
std::vector<std::string> ListLogDates();  // "YYYY-MM-DD", newest first
bool ReadLog(const std::string& date, std::vector<LaunchRecord>& out);
void PruneLogs(int keepDays);

class LaunchLogWriter {
public:
    ~LaunchLogWriter() { Close(); }
    void Write(const LaunchRecord& r, const char* ev);
    void Flush();
    void Close();

private:
    FILE* f_ = nullptr;
    std::string date_;
    bool dirty_ = false;
};

// Flat JSON objects (strings and numbers) as used by the log files.
void AppendJsonString(std::string& out, const std::string& s);
bool ParseFlatJson(const std::string& line, std::map<std::string, std::string>& out);

// FILETIME helpers
uint64_t NowFileTime();
std::string FormatFileTimeClock(uint64_t ft, bool millis);  // local "HH:MM:SS[.mmm]"
std::string FormatSpan(uint64_t ft100ns);                    // "0.35 с", "12 с", "5 мин", "2 ч 5 мин"
