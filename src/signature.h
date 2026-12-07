#pragma once
#include <cstdint>
#include <string>

// Authenticode check of executables: signature embedded in the file, Windows
// catalog signature (most system files), or a Microsoft Store package (files
// under WindowsApps are signed per package). No online revocation checks.
enum class SigState : uint8_t {
    Unknown = 0,  // not checked yet
    Signed,       // valid embedded signature
    Catalog,      // valid catalog signature
    Package,      // Store package (WindowsApps)
    Unsigned,
    Invalid,      // signature present but broken / untrusted / revoked
};

struct SigInfo {
    SigState state = SigState::Unknown;
    std::string signer;  // subject of the signing certificate, e.g. "Microsoft Windows"
    bool Trusted() const { return state == SigState::Signed || state == SigState::Catalog || state == SigState::Package; }
    bool Checked() const { return state != SigState::Unknown; }
};

// Thread-safe cache, one verification per file.
namespace signature {
// Non-blocking: returns the cached result or Unknown and queues the file for a
// low-priority background check.
SigInfo Lookup(const std::wstring& path);
// Blocking (for worker threads such as the autostart scan); uses the cache.
SigInfo Verify(const std::wstring& path);
// Microsoft-signed for real (not just "Microsoft" written in the file's properties).
bool IsMicrosoft(const SigInfo& s);
const char* StateText(SigState s);
void Shutdown();
}  // namespace signature
