#pragma once
#include <cstdint>
#include <string>
#include <string_view>

std::string ToUtf8(std::wstring_view w);
std::wstring FromUtf8(std::string_view s);
std::wstring ToLowerW(std::wstring s);
std::string LowerUtf8(std::string_view s);

// "512.3 МБ" / "1.25 ГБ"
std::string FormatBytes(uint64_t bytes);
// "3.4 МБ/с", "120 КБ/с", "0 КБ/с"
std::string FormatRate(double bytesPerSec);
// "HH:MM:SS" in local time
std::string FormatClock(int64_t unixTime);
// "45 с", "12 мин", "2 ч 5 мин"
std::string FormatDuration(int64_t seconds);

// Monotonic seconds (QueryPerformanceCounter).
double NowSeconds();
