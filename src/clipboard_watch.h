#pragma once
#include <windows.h>

#include <mutex>
#include <string>
#include <thread>
#include <unordered_map>
#include <vector>

#include "model.h"

// Watches the clipboard (what happens after Ctrl+C):
//  - who writes each change (clipboard owner window -> process);
//  - who opens the clipboard right after a change (readers), by polling the
//    "open clipboard" window for a short time;
//  - clippers: a crypto address replaced by another process right after copy.
// Clipboard text is classified only ("ETH address"), never stored.
class ClipboardWatch {
public:
    ~ClipboardWatch() { Stop(); }
    void Start();
    void Stop();
    std::vector<ClipActor> Actors() const;
    int Changes() const;
    std::vector<Finding> TakeAlerts();

private:
    static LRESULT CALLBACK WndProc(HWND, UINT, WPARAM, LPARAM);
    void Run();
    void OnUpdate();
    ClipActor& Actor(uint32_t pid);

    std::thread thread_;
    DWORD threadId_ = 0;
    HWND hwnd_ = nullptr;
    mutable std::mutex mutex_;
    std::unordered_map<uint32_t, ClipActor> actors_;
    std::vector<Finding> alerts_;
    int changes_ = 0;
    // Last change, to spot replacements.
    double lastTime_ = 0;
    uint32_t lastOwner_ = 0;
    std::string lastKind_;
    size_t lastHash_ = 0;
    std::vector<uint32_t> lastReaders_;  // who opened the clipboard right after the last change
};

// "BTC", "ETH", "TRX", "XMR", "SOL", "LTC", "DOGE", "TON" or "" for plain text.
std::string CryptoAddressKind(const std::wstring& text);
