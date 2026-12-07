#include "util.h"

#include <windows.h>

#include <cstdio>
#include <ctime>

std::string ToUtf8(std::wstring_view w) {
    if (w.empty()) return {};
    int n = WideCharToMultiByte(CP_UTF8, 0, w.data(), (int)w.size(), nullptr, 0, nullptr, nullptr);
    std::string s(n, '\0');
    WideCharToMultiByte(CP_UTF8, 0, w.data(), (int)w.size(), s.data(), n, nullptr, nullptr);
    return s;
}

std::wstring FromUtf8(std::string_view s) {
    if (s.empty()) return {};
    int n = MultiByteToWideChar(CP_UTF8, 0, s.data(), (int)s.size(), nullptr, 0);
    std::wstring w(n, L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.data(), (int)s.size(), w.data(), n);
    return w;
}

std::wstring ToLowerW(std::wstring s) {
    if (!s.empty()) CharLowerBuffW(s.data(), (DWORD)s.size());
    return s;
}

std::string LowerUtf8(std::string_view s) { return ToUtf8(ToLowerW(FromUtf8(s))); }

std::string FormatBytes(uint64_t bytes) {
    char buf[32];
    double mb = bytes / (1024.0 * 1024.0);
    if (bytes < 1024 * 1024 && bytes > 0) {  // small amounts (network) read better in KB
        snprintf(buf, sizeof(buf), bytes < 1024 ? "%.0f Б" : "%.0f КБ", bytes < 1024 ? (double)bytes : bytes / 1024.0);
        return buf;
    }
    if (mb < 1024.0)
        snprintf(buf, sizeof(buf), "%.1f МБ", mb);
    else
        snprintf(buf, sizeof(buf), "%.2f ГБ", mb / 1024.0);
    return buf;
}

std::string FormatRate(double bytesPerSec) {
    char buf[32];
    const double kb = bytesPerSec / 1024.0;
    if (kb < 0.5)
        snprintf(buf, sizeof(buf), bytesPerSec >= 1 ? "<1 КБ/с" : "0 КБ/с");
    else if (kb < 1000)
        snprintf(buf, sizeof(buf), "%.0f КБ/с", kb);
    else
        snprintf(buf, sizeof(buf), "%.1f МБ/с", kb / 1024.0);
    return buf;
}

std::string FormatClock(int64_t unixTime) {
    time_t t = (time_t)unixTime;
    tm lt{};
    localtime_s(&lt, &t);
    char buf[16];
    strftime(buf, sizeof(buf), "%H:%M:%S", &lt);
    return buf;
}

std::string FormatDuration(int64_t s) {
    char buf[32];
    if (s < 0) s = 0;
    if (s < 60)
        snprintf(buf, sizeof(buf), "%lld с", (long long)s);
    else if (s < 3600)
        snprintf(buf, sizeof(buf), "%lld мин", (long long)(s / 60));
    else
        snprintf(buf, sizeof(buf), "%lld ч %lld мин", (long long)(s / 3600), (long long)(s % 3600 / 60));
    return buf;
}

double NowSeconds() {
    static const double freq = [] {
        LARGE_INTEGER f;
        QueryPerformanceFrequency(&f);
        return (double)f.QuadPart;
    }();
    LARGE_INTEGER c;
    QueryPerformanceCounter(&c);
    return (double)c.QuadPart / freq;
}
