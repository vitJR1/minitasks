#include "launch_log.h"

#include <windows.h>

#include <algorithm>
#include <cstring>
#include <ctime>
#include <map>
#include <unordered_map>

#include "util.h"

namespace {

std::string TodayLocal() {
    SYSTEMTIME st;
    GetLocalTime(&st);
    char buf[16];
    snprintf(buf, sizeof(buf), "%04u-%02u-%02u", st.wYear, st.wMonth, st.wDay);
    return buf;
}

std::wstring PathForDate(const std::string& date) {
    return LaunchLogDir() + L"\\launches-" + FromUtf8(date) + L".jsonl";
}

void AppendEscaped(std::string& out, const std::string& s) {
    out += '"';
    for (unsigned char c : s) {
        switch (c) {
            case '"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c < 0x20) {
                    char b[8];
                    snprintf(b, sizeof(b), "\\u%04x", c);
                    out += b;
                } else {
                    out += (char)c;
                }
        }
    }
    out += '"';
}

std::string ToJson(const LaunchRecord& r, const char* ev) {
    std::string s = "{\"ev\":\"";
    s += ev;
    s += "\"";
    auto num = [&](const char* k, unsigned long long v) {
        s += ",\"";
        s += k;
        s += "\":";
        s += std::to_string(v);
    };
    auto str = [&](const char* k, const std::string& v) {
        s += ",\"";
        s += k;
        s += "\":";
        AppendEscaped(s, v);
    };
    num("pid", r.pid);
    num("ppid", r.ppid);
    num("create", r.createFt);
    num("pcreate", r.parentCreateFt);
    if (r.endFt) num("end", r.endFt);
    if (r.hasExitCode) num("exit", r.exitCode);
    if (r.fromEtw) num("etw", 1);
    if (r.preexisting) num("pre", 1);
    if (r.peakCpu >= 0) {
        char b[32];
        snprintf(b, sizeof(b), ",\"peakCpu\":%.1f", r.peakCpu);
        s += b;
    }
    if (r.peakMem) num("peakMem", r.peakMem);
    str("name", r.name);
    str("path", r.path);
    str("cmd", r.cmdLine);
    str("parent", r.parentName);
    s += "}\n";
    return s;
}

// Minimal parser for the flat objects written above: string and number values only.
struct JsonValue {
    bool isString = false;
    std::string str;
    double num = 0;
    unsigned long long u = 0;
};

void AppendUtf8(std::string& out, uint32_t cp) {
    if (cp < 0x80) out += (char)cp;
    else if (cp < 0x800) { out += (char)(0xC0 | (cp >> 6)); out += (char)(0x80 | (cp & 0x3F)); }
    else if (cp < 0x10000) { out += (char)(0xE0 | (cp >> 12)); out += (char)(0x80 | ((cp >> 6) & 0x3F)); out += (char)(0x80 | (cp & 0x3F)); }
    else { out += (char)(0xF0 | (cp >> 18)); out += (char)(0x80 | ((cp >> 12) & 0x3F)); out += (char)(0x80 | ((cp >> 6) & 0x3F)); out += (char)(0x80 | (cp & 0x3F)); }
}

bool ParseString(const char*& p, const char* end, std::string& out) {
    if (p >= end || *p != '"') return false;
    ++p;
    while (p < end && *p != '"') {
        if (*p == '\\' && p + 1 < end) {
            ++p;
            switch (*p) {
                case 'n': out += '\n'; break;
                case 'r': out += '\r'; break;
                case 't': out += '\t'; break;
                case 'b': out += '\b'; break;
                case 'f': out += '\f'; break;
                case 'u': {
                    if (end - p < 5) return false;
                    uint32_t cp = strtoul(std::string(p + 1, 4).c_str(), nullptr, 16);
                    p += 4;
                    if (cp >= 0xD800 && cp < 0xDC00 && end - p >= 7 && p[1] == '\\' && p[2] == 'u') {
                        uint32_t lo = strtoul(std::string(p + 3, 4).c_str(), nullptr, 16);
                        cp = 0x10000 + ((cp - 0xD800) << 10) + (lo - 0xDC00);
                        p += 6;
                    }
                    AppendUtf8(out, cp);
                    break;
                }
                default: out += *p;  // \" \\ \/
            }
            ++p;
        } else {
            out += *p++;
        }
    }
    if (p >= end) return false;
    ++p;
    return true;
}

bool ParseLine(const std::string& line, std::map<std::string, JsonValue>& obj) {
    const char* p = line.data();
    const char* end = p + line.size();
    auto ws = [&] { while (p < end && (*p == ' ' || *p == '\t' || *p == '\r')) ++p; };
    ws();
    if (p >= end || *p != '{') return false;
    ++p;
    for (;;) {
        ws();
        if (p < end && *p == '}') return true;
        std::string key;
        if (!ParseString(p, end, key)) return false;
        ws();
        if (p >= end || *p != ':') return false;
        ++p;
        ws();
        JsonValue v;
        if (p < end && *p == '"') {
            v.isString = true;
            if (!ParseString(p, end, v.str)) return false;
        } else {
            char* e = nullptr;
            v.num = strtod(p, &e);
            v.u = strtoull(p, nullptr, 10);
            if (e == p) return false;
            p = e;
        }
        obj[key] = std::move(v);
        ws();
        if (p < end && *p == ',') { ++p; continue; }
        if (p < end && *p == '}') return true;
        return false;
    }
}

}  // namespace

void AppendJsonString(std::string& out, const std::string& s) { AppendEscaped(out, s); }

bool ParseFlatJson(const std::string& line, std::map<std::string, std::string>& out) {
    std::map<std::string, JsonValue> o;
    if (!ParseLine(line, o)) return false;
    for (auto& [k, v] : o) {
        if (v.isString) out[k] = v.str;
        else if ((double)v.u == v.num) out[k] = std::to_string(v.u);
        else out[k] = std::to_string(v.num);
    }
    return true;
}

std::wstring LaunchLogDir() {
    wchar_t buf[MAX_PATH];
    DWORD n = GetEnvironmentVariableW(L"APPDATA", buf, MAX_PATH);
    std::wstring dir = (n > 0 && n < MAX_PATH) ? std::wstring(buf, n) : L".";
    return dir + L"\\minitasks\\history";
}

std::vector<std::string> ListLogDates() {
    std::vector<std::string> dates;
    WIN32_FIND_DATAW fd;
    HANDLE h = FindFirstFileW((LaunchLogDir() + L"\\launches-*.jsonl").c_str(), &fd);
    if (h == INVALID_HANDLE_VALUE) return dates;
    do {
        std::wstring n = fd.cFileName;  // launches-YYYY-MM-DD.jsonl
        if (n.size() == 9 + 10 + 6) dates.push_back(ToUtf8(n.substr(9, 10)));
    } while (FindNextFileW(h, &fd));
    FindClose(h);
    std::sort(dates.rbegin(), dates.rend());
    return dates;
}

bool ReadLog(const std::string& date, std::vector<LaunchRecord>& out) {
    out.clear();
    FILE* f = _wfopen(PathForDate(date).c_str(), L"rb");
    if (!f) return false;
    std::unordered_map<std::string, size_t> index;  // "pid:create" -> position in out
    std::string line;
    char buf[8192];
    auto handle = [&](const std::string& l) {
        std::map<std::string, JsonValue> o;
        if (!ParseLine(l, o)) return;
        LaunchRecord r;
        auto u = [&](const char* k) { auto it = o.find(k); return it == o.end() ? 0ull : it->second.u; };
        auto s = [&](const char* k) { auto it = o.find(k); return it == o.end() ? std::string() : it->second.str; };
        r.pid = (uint32_t)u("pid");
        r.ppid = (uint32_t)u("ppid");
        r.createFt = u("create");
        r.parentCreateFt = u("pcreate");
        r.endFt = u("end");
        r.hasExitCode = o.count("exit") != 0;
        r.exitCode = (uint32_t)u("exit");
        r.fromEtw = u("etw") != 0;
        r.preexisting = u("pre") != 0;
        if (auto it = o.find("peakCpu"); it != o.end()) r.peakCpu = (float)it->second.num;
        r.peakMem = u("peakMem");
        r.name = s("name");
        r.path = s("path");
        r.cmdLine = s("cmd");
        r.parentName = s("parent");
        const std::string key = std::to_string(r.pid) + ":" + std::to_string(r.createFt);
        auto [it, isNew] = index.try_emplace(key, out.size());
        if (isNew) out.push_back(std::move(r));
        else out[it->second] = std::move(r);  // later line (stop) wins
    };
    while (fgets(buf, sizeof(buf), f)) {
        line += buf;
        if (!line.empty() && line.back() == '\n') {
            handle(line);
            line.clear();
        }
    }
    if (!line.empty()) handle(line);
    fclose(f);

    // Ids and parent links inside the file.
    std::unordered_map<std::string, uint64_t> byKey;
    for (size_t i = 0; i < out.size(); ++i) {
        out[i].id = i + 1;
        byKey[std::to_string(out[i].pid) + ":" + std::to_string(out[i].createFt)] = i + 1;
    }
    for (auto& r : out) {
        auto it = byKey.find(std::to_string(r.ppid) + ":" + std::to_string(r.parentCreateFt));
        if (r.parentCreateFt && it != byKey.end() && it->second != r.id) r.parentId = it->second;
    }
    std::sort(out.begin(), out.end(), [](const LaunchRecord& a, const LaunchRecord& b) { return a.createFt < b.createFt; });
    return true;
}

void PruneLogs(int keepDays) {
    const time_t cutoff = time(nullptr) - (time_t)keepDays * 86400;
    tm lt{};
    localtime_s(&lt, &cutoff);
    char limit[16];
    strftime(limit, sizeof(limit), "%Y-%m-%d", &lt);
    for (const auto& d : ListLogDates())
        if (d < limit) DeleteFileW(PathForDate(d).c_str());
}

void LaunchLogWriter::Write(const LaunchRecord& r, const char* ev) {
    const std::string today = TodayLocal();
    if (!f_ || today != date_) {
        Close();
        CreateDirectoryW((LaunchLogDir().substr(0, LaunchLogDir().rfind(L'\\'))).c_str(), nullptr);
        CreateDirectoryW(LaunchLogDir().c_str(), nullptr);
        f_ = _wfopen(PathForDate(today).c_str(), L"ab");
        date_ = today;
        if (!f_) return;
    }
    const std::string line = ToJson(r, ev);
    fwrite(line.data(), 1, line.size(), f_);
    dirty_ = true;
}

void LaunchLogWriter::Flush() {
    if (f_ && dirty_) fflush(f_);
    dirty_ = false;
}

void LaunchLogWriter::Close() {
    if (f_) fclose(f_);
    f_ = nullptr;
}

uint64_t NowFileTime() {
    FILETIME ft;
    GetSystemTimeAsFileTime(&ft);
    return ((uint64_t)ft.dwHighDateTime << 32) | ft.dwLowDateTime;
}

std::string FormatFileTimeClock(uint64_t ft, bool millis) {
    if (!ft) return "—";
    FILETIME utc{(DWORD)ft, (DWORD)(ft >> 32)}, local;
    SYSTEMTIME st;
    FileTimeToLocalFileTime(&utc, &local);
    FileTimeToSystemTime(&local, &st);
    char buf[32];
    if (millis) snprintf(buf, sizeof(buf), "%02u:%02u:%02u.%03u", st.wHour, st.wMinute, st.wSecond, st.wMilliseconds);
    else snprintf(buf, sizeof(buf), "%02u:%02u:%02u", st.wHour, st.wMinute, st.wSecond);
    return buf;
}

std::string FormatSpan(uint64_t t) {
    const double sec = t / 1e7;
    char buf[32];
    if (sec < 10) {
        snprintf(buf, sizeof(buf), "%.2f с", sec);
        return buf;
    }
    return FormatDuration((int64_t)sec);
}
