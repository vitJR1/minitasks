#pragma once
#include <windows.h>
#include <shellapi.h>

// Draws a small "two bars" icon: CPU (green/yellow/red) and RAM (blue).
HICON CreateLoadIcon(int size, float cpu01, float mem01);

class Tray {
public:
    ~Tray() { Remove(); }
    void Init(HWND hwnd, UINT callbackMsg);
    bool Add();  // also used to re-add after Explorer restarts
    void Remove();
    // Takes ownership of `icon`.
    void Update(HICON icon, const wchar_t* tip);
    void Balloon(const wchar_t* title, const wchar_t* text, DWORD flags = NIIF_INFO);

private:
    NOTIFYICONDATAW nid_{};
    bool added_ = false;
};
