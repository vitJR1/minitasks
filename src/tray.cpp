#include "tray.h"

#include <algorithm>
#include <cmath>
#include <vector>

HICON CreateLoadIcon(int size, float cpu01, float mem01) {
    BITMAPV5HEADER bi{};
    bi.bV5Size = sizeof(bi);
    bi.bV5Width = size;
    bi.bV5Height = -size;  // top-down
    bi.bV5Planes = 1;
    bi.bV5BitCount = 32;
    bi.bV5Compression = BI_BITFIELDS;
    bi.bV5RedMask = 0x00FF0000;
    bi.bV5GreenMask = 0x0000FF00;
    bi.bV5BlueMask = 0x000000FF;
    bi.bV5AlphaMask = 0xFF000000;
    void* bits = nullptr;
    HDC dc = GetDC(nullptr);
    HBITMAP color = CreateDIBSection(dc, (BITMAPINFO*)&bi, DIB_RGB_COLORS, &bits, nullptr, 0);
    ReleaseDC(nullptr, dc);
    if (!color) return nullptr;

    auto* px = static_cast<uint32_t*>(bits);
    auto fill = [&](int x0, int y0, int x1, int y1, uint32_t argb) {
        for (int y = std::max(0, y0); y < std::min(size, y1); ++y)
            for (int x = std::max(0, x0); x < std::min(size, x1); ++x) px[y * size + x] = argb;
    };

    // Rounded dark background.
    const int r = std::max(2, size / 5);
    for (int y = 0; y < size; ++y)
        for (int x = 0; x < size; ++x) {
            int dx = x < r ? r - x : (x >= size - r ? x - (size - r - 1) : 0);
            int dy = y < r ? r - y : (y >= size - r ? y - (size - r - 1) : 0);
            px[y * size + x] = (dx * dx + dy * dy <= r * r) ? 0xFF1F2328 : 0x00000000;
        }

    const int m = std::max(2, size / 6);  // margin
    const int gap = std::max(1, size / 10);
    const int barW = (size - 2 * m - gap) / 2;
    const int top = m, bottom = size - m, h = bottom - top;
    auto bar = [&](int x, float v, uint32_t c) {
        fill(x, top, x + barW, bottom, 0xFF3A414A);
        int fh = (int)std::lround(std::clamp(v, 0.0f, 1.0f) * h);
        if (v > 0.01f) fh = std::max(fh, 1);
        fill(x, bottom - fh, x + barW, bottom, c);
    };
    const uint32_t cpuColor = cpu01 < 0.5f ? 0xFF3DDC84 : (cpu01 < 0.8f ? 0xFFF5C542 : 0xFFF0524F);
    bar(m, cpu01, cpuColor);
    bar(m + barW + gap, mem01, mem01 < 0.85f ? 0xFF4FA3F0 : 0xFFF0524F);

    std::vector<uint8_t> maskBits(((size + 15) / 16) * 2 * size, 0);
    HBITMAP mask = CreateBitmap(size, size, 1, 1, maskBits.data());
    ICONINFO ii{TRUE, 0, 0, mask, color};
    HICON icon = CreateIconIndirect(&ii);
    DeleteObject(mask);
    DeleteObject(color);
    return icon;
}

void Tray::Init(HWND hwnd, UINT callbackMsg) {
    nid_.cbSize = sizeof(nid_);
    nid_.hWnd = hwnd;
    nid_.uID = 1;
    nid_.uCallbackMessage = callbackMsg;
    wcscpy_s(nid_.szTip, L"minitasks");
}

bool Tray::Add() {
    nid_.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP | NIF_SHOWTIP;
    if (!Shell_NotifyIconW(NIM_ADD, &nid_)) return false;
    nid_.uVersion = NOTIFYICON_VERSION_4;
    Shell_NotifyIconW(NIM_SETVERSION, &nid_);
    added_ = true;
    return true;
}

void Tray::Remove() {
    if (added_) {
        nid_.uFlags = 0;
        Shell_NotifyIconW(NIM_DELETE, &nid_);
        added_ = false;
    }
    if (nid_.hIcon) {
        DestroyIcon(nid_.hIcon);
        nid_.hIcon = nullptr;
    }
}

void Tray::Update(HICON icon, const wchar_t* tip) {
    HICON old = nid_.hIcon;
    nid_.uFlags = NIF_TIP | NIF_SHOWTIP;
    if (icon) {
        nid_.hIcon = icon;
        nid_.uFlags |= NIF_ICON;
    }
    wcsncpy_s(nid_.szTip, tip, _TRUNCATE);
    if (added_) Shell_NotifyIconW(NIM_MODIFY, &nid_);
    if (icon && old) DestroyIcon(old);
}

void Tray::Balloon(const wchar_t* title, const wchar_t* text, DWORD flags) {
    if (!added_) return;
    nid_.uFlags = NIF_INFO;
    wcsncpy_s(nid_.szInfoTitle, title, _TRUNCATE);
    wcsncpy_s(nid_.szInfo, text, _TRUNCATE);
    nid_.dwInfoFlags = flags | NIIF_RESPECT_QUIET_TIME;
    Shell_NotifyIconW(NIM_MODIFY, &nid_);
    nid_.szInfo[0] = 0;
}
