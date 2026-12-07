// Packet capture view (Wireshark-style) for one application, opened from the
// "Network" page or a process' context menu.
#include "ui.h"

#include <commdlg.h>
#include <shellapi.h>

#include <algorithm>
#include <cstdio>
#include <ctime>

#include "capture.h"
#include "elevation.h"
#include "ui_helpers.h"
#include "ui_theme.h"
#include "util.h"

using namespace uih;

namespace {

constexpr size_t kMaxPackets = 50000;

std::string Endpoint(const std::string& ip, uint16_t port, bool v6) {
    return (v6 ? "[" + ip + "]" : ip) + ":" + std::to_string(port);
}

// Header breakdown for the details pane.
std::vector<std::string> Describe(const CapturedPacket& p) {
    std::vector<std::string> out;
    const auto& f = p.frame;
    char b[256];
    snprintf(b, sizeof(b), "Кадр %llu: %u байт на линии, сохранено %zu, %s", (unsigned long long)p.no, p.len, f.size(),
             p.out ? "отправлен этим компьютером" : "получен этим компьютером");
    out.push_back(b);
    if (f.size() >= 14) {
        snprintf(b, sizeof(b), "Ethernet II: %02x:%02x:%02x:%02x:%02x:%02x → %02x:%02x:%02x:%02x:%02x:%02x, тип 0x%02x%02x", f[6], f[7],
                 f[8], f[9], f[10], f[11], f[0], f[1], f[2], f[3], f[4], f[5], f[12], f[13]);
        out.push_back(b);
    }
    size_t l3 = 14;
    if (f.size() >= 18 && f[12] == 0x81 && f[13] == 0x00) l3 = 18;
    if (!p.v6 && f.size() >= l3 + 20) {
        snprintf(b, sizeof(b), "IPv4: %s → %s, TTL %u, длина %u, ID 0x%04x", p.src.c_str(), p.dst.c_str(), f[l3 + 8],
                 (unsigned)(f[l3 + 2] << 8 | f[l3 + 3]), (unsigned)(f[l3 + 4] << 8 | f[l3 + 5]));
        out.push_back(b);
    } else if (p.v6 && f.size() >= l3 + 40) {
        snprintf(b, sizeof(b), "IPv6: %s → %s, hop limit %u", p.src.c_str(), p.dst.c_str(), f[l3 + 7]);
        out.push_back(b);
    }
    const size_t l4 = l3 + (p.v6 ? 40 : (f.size() > l3 ? (size_t)(f[l3] & 0x0F) * 4 : 20));
    if (p.proto == 6 && f.size() >= l4 + 20) {
        auto be32 = [&](size_t o) { return (uint32_t)f[o] << 24 | (uint32_t)f[o + 1] << 16 | (uint32_t)f[o + 2] << 8 | f[o + 3]; };
        snprintf(b, sizeof(b), "TCP: порт %u → %u, флаги [%s], seq %u, ack %u, окно %u", p.sport, p.dport,
                 TcpFlagsText(p.tcpFlags).c_str(), be32(l4 + 4), be32(l4 + 8), (unsigned)(f[l4 + 14] << 8 | f[l4 + 15]));
        out.push_back(b);
    } else if (p.proto == 17) {
        snprintf(b, sizeof(b), "UDP: порт %u → %u", p.sport, p.dport);
        out.push_back(b);
    }
    if (!p.info.empty()) out.push_back("Инфо: " + p.info);
    return out;
}

}  // namespace

void Ui::StartCapture(const std::string& groupKey, const std::string& name, const std::vector<uint32_t>& pids) {
    StopCapture();
    capture_ = std::make_unique<PacketCapture>();
    packets_.clear();
    capSel_ = -1;
    captureKey_ = groupKey;
    captureName_ = name;
    captureError_.clear();
    captureStartFt_ = NowFileTime();
    if (!capture_->Start(pids, captureError_)) capture_.reset();
    captureView_ = true;
    page_ = Page::Network;
}

void Ui::StopCapture() {
    if (capture_) capture_->Stop();
    capture_.reset();
}

void Ui::DrawCaptureView() {
    const float em = ImGui::GetFontSize();
    const float sc = dpiScale_;
    static const bool elevated = IsElevated();

    // Keep following the app's processes (it may start new ones).
    if (capture_ && snap_) {
        std::vector<uint32_t> pids;
        for (const AppGroup& g : snap_->groups)
            if (g.key == captureKey_)
                for (int i : g.procs) pids.push_back(snap_->procs[i].pid);
        std::sort(pids.begin(), pids.end());
        if (!pids.empty()) capture_->SetTargets(pids);
    }

    // Pull new packets.
    bool added = false;
    if (capture_) {
        std::vector<CapturedPacket> fresh;
        capture_->TakeNew(fresh);
        added = !fresh.empty();
        for (auto& p : fresh) packets_.push_back(std::move(p));
        if (packets_.size() > kMaxPackets) {
            const size_t drop = packets_.size() - kMaxPackets + kMaxPackets / 10;
            packets_.erase(packets_.begin(), packets_.begin() + drop);
            capSel_ = capSel_ >= (int)drop ? capSel_ - (int)drop : -1;
        }
    }

    // --- Toolbar
    if (theme::PillButton("← К списку")) {
        StopCapture();
        captureView_ = false;
        return;
    }
    ImGui::SameLine();
    ImGui::AlignTextToFramePadding();
    theme::Title(("Пакеты: " + captureName_).c_str(), 1.08f);
    ImGui::SameLine(0, em);
    ImGui::AlignTextToFramePadding();
    if (!capture_) {
        ImGui::TextColored(theme::kRed, "● захват не запущен: %s", captureError_.c_str());
    } else if (capture_->Paused()) {
        ImGui::TextColored(theme::kYellow, "● пауза");
    } else {
        ImGui::TextColored(theme::kRed, "● идёт захват");
    }

    const char* bPause = capture_ && capture_->Paused() ? "Продолжить" : "Пауза";
    const float bw = ImGui::CalcTextSize(bPause).x + ImGui::CalcTextSize("Очистить").x +
                     ImGui::CalcTextSize("Сохранить .pcap…").x + 3 * 28 * sc + 2 * ImGui::GetStyle().ItemSpacing.x;
    ImGui::SameLine();
    ImGui::SetCursorPosX(std::max(ImGui::GetCursorPosX(), ImGui::GetWindowContentRegionMax().x - bw));
    ImGui::BeginDisabled(!capture_);
    if (theme::PillButton(bPause)) capture_->SetPaused(!capture_->Paused());
    ImGui::EndDisabled();
    ImGui::SameLine();
    if (theme::PillButton("Очистить")) {
        packets_.clear();
        capSel_ = -1;
    }
    ImGui::SameLine();
    ImGui::BeginDisabled(packets_.empty());
    if (theme::PillButton("Сохранить .pcap…", true)) {
        wchar_t file[MAX_PATH] = {};
        time_t now = time(nullptr);
        tm lt{};
        localtime_s(&lt, &now);
        swprintf_s(file, L"%s-%04d%02d%02d-%02d%02d.pcap", FromUtf8(captureName_).c_str(), lt.tm_year + 1900, lt.tm_mon + 1,
                   lt.tm_mday, lt.tm_hour, lt.tm_min);
        for (wchar_t* c = file; *c; ++c)
            if (wcschr(L"\\/:*?\"<>| ", *c)) *c = L'_';
        OPENFILENAMEW ofn{sizeof(ofn)};
        ofn.hwndOwner = hwnd_;
        ofn.lpstrFilter = L"Захват пакетов (*.pcap)\0*.pcap\0";
        ofn.lpstrFile = file;
        ofn.nMaxFile = MAX_PATH;
        ofn.lpstrDefExt = L"pcap";
        ofn.Flags = OFN_OVERWRITEPROMPT | OFN_PATHMUSTEXIST;
        if (GetSaveFileNameW(&ofn)) {
            if (SavePcap(file, packets_)) SetStatus("Сохранено: " + ToUtf8(file) + " — откройте в Wireshark", false);
            else SetStatus("Не удалось сохранить файл", true);
        }
    }
    ImGui::EndDisabled();

    // --- Stats line
    size_t in = 0, out = 0;
    for (const auto& p : packets_) (p.out ? out : in)++;
    ImGui::PushFont(nullptr, ImGui::GetStyle().FontSizeBase * 0.88f);
    ImGui::TextDisabled("Пакетов: %zu  (↓ %zu  ↑ %zu)   ·   всех кадров на адаптерах: %llu   ·   пакеты приложения определяются по его "
                        "TCP/UDP-портам",
                        packets_.size(), in, out, capture_ ? (unsigned long long)capture_->Seen() : 0ull);
    ImGui::PopFont();
    ImGui::SameLine();
    ImGui::Checkbox("Следить за новыми", &capFollow_);
    if (!capture_ && !elevated) {
        if (theme::PillButton("Перезапустить от администратора", true)) {
            std::string err;
            if (RelaunchElevated(true, err)) PostQuitMessage(0);
            else SetStatus(err, true);
        }
    }

    // --- Packet list (filtered by the search box)
    std::vector<int> rows;
    rows.reserve(packets_.size());
    for (int i = 0; i < (int)packets_.size(); ++i) {
        const CapturedPacket& p = packets_[i];
        if (!filterLower_.empty()) {
            const std::string hay = LowerUtf8(p.info) + " " + p.src + " " + p.dst + " " + std::to_string(p.sport) + " " +
                                    std::to_string(p.dport) + " " + LowerUtf8(ProtoName(p.proto));
            if (hay.find(filterLower_) == std::string::npos) continue;
        }
        rows.push_back(i);
    }
    const float listH = std::max(8 * em, ImGui::GetContentRegionAvail().y * 0.58f);
    const ImGuiTableFlags flags = ImGuiTableFlags_Resizable | ImGuiTableFlags_RowBg | ImGuiTableFlags_BordersInnerV |
                                  ImGuiTableFlags_ScrollY | ImGuiTableFlags_SizingFixedFit | ImGuiTableFlags_Hideable;
    if (ImGui::BeginTable("cap_tbl", 8, flags, ImVec2(0, listH))) {
        ImGui::TableSetupScrollFreeze(0, 1);
        ImGui::TableSetupColumn("№", ImGuiTableColumnFlags_WidthFixed, 4.5f * em);
        ImGui::TableSetupColumn("Время, с", ImGuiTableColumnFlags_WidthFixed, 5.5f * em);
        ImGui::TableSetupColumn("", ImGuiTableColumnFlags_WidthFixed, 1.5f * em);
        ImGui::TableSetupColumn("Протокол", ImGuiTableColumnFlags_WidthFixed, 4.5f * em);
        ImGui::TableSetupColumn("Источник", ImGuiTableColumnFlags_WidthFixed, 14 * em);
        ImGui::TableSetupColumn("Назначение", ImGuiTableColumnFlags_WidthFixed, 14 * em);
        ImGui::TableSetupColumn("Длина", ImGuiTableColumnFlags_WidthFixed, 4 * em);
        ImGui::TableSetupColumn("Инфо", ImGuiTableColumnFlags_WidthStretch);
        theme::HeadersRow();
        ImGuiListClipper clipper;
        clipper.Begin((int)rows.size());
        while (clipper.Step()) {
            for (int r = clipper.DisplayStart; r < clipper.DisplayEnd; ++r) {
                const int i = rows[r];
                const CapturedPacket& p = packets_[i];
                ImGui::TableNextRow();
                ImGui::PushID(i);
                ImGui::TableSetColumnIndex(0);
                char no[24];
                snprintf(no, sizeof(no), "%llu", (unsigned long long)p.no);
                if (ImGui::Selectable(no, capSel_ == i, ImGuiSelectableFlags_SpanAllColumns)) {
                    capSel_ = i;
                    capFollow_ = false;
                }
                ImGui::TableSetColumnIndex(1);
                ImGui::TextDisabled("%.3f", p.ft > captureStartFt_ ? (p.ft - captureStartFt_) / 1e7 : 0.0);
                ImGui::TableSetColumnIndex(2);
                ImGui::TextColored(p.out ? theme::kPink : theme::kAccent, "%s", p.out ? "↑" : "↓");
                ImGui::TableSetColumnIndex(3);
                ImGui::TextUnformatted(ProtoName(p.proto));
                ImGui::TableSetColumnIndex(4);
                ImGui::TextUnformatted(Endpoint(p.src, p.sport, p.v6).c_str());
                ImGui::TableSetColumnIndex(5);
                ImGui::TextUnformatted(Endpoint(p.dst, p.dport, p.v6).c_str());
                ImGui::TableSetColumnIndex(6);
                TextRightF("%.0f", (double)p.len);
                ImGui::TableSetColumnIndex(7);
                const bool alarm = p.info.find("STRATUM") != std::string::npos;
                const bool named = p.info.rfind("DNS", 0) == 0 || p.info.rfind("TLS ClientHello", 0) == 0;
                if (alarm) ImGui::TextColored(theme::kRed, "%s", p.info.c_str());
                else if (named) ImGui::TextColored(theme::kGreen, "%s", p.info.c_str());
                else ImGui::TextDisabled("%s", p.info.c_str());
                ImGui::PopID();
            }
        }
        if (capFollow_ && added) ImGui::SetScrollHereY(1.0f);
        if (rows.empty()) {
            ImGui::TableNextRow();
            ImGui::TableSetColumnIndex(7);
            ImGui::TextDisabled(capture_ ? "Ждём пакеты приложения… (откройте в нём что-нибудь сетевое)" : "Захват не запущен");
        }
        ImGui::EndTable();
    }

    // --- Details: decoded headers + hex dump
    ImGui::Dummy(ImVec2(0, 4 * sc));
    ImGui::PushStyleColor(ImGuiCol_ChildBg, theme::kInset);
    ImGui::PushStyleVar(ImGuiStyleVar_ChildRounding, 12 * sc);
    ImGui::PushStyleVar(ImGuiStyleVar_WindowPadding, ImVec2(14 * sc, 10 * sc));
    ImGui::BeginChild("cap_detail", ImVec2(0, 0), ImGuiChildFlags_AlwaysUseWindowPadding);
    if (capSel_ < 0 || capSel_ >= (int)packets_.size()) {
        ImGui::TextDisabled("Выберите пакет, чтобы увидеть заголовки и байты.");
    } else {
        const CapturedPacket& p = packets_[capSel_];
        for (const std::string& line : Describe(p)) ImGui::TextUnformatted(line.c_str());
        ImGui::Separator();
        ImGui::PushFont(theme::Mono(), ImGui::GetStyle().FontSizeBase * 0.95f);
        char line[128];
        for (size_t off = 0; off < p.frame.size(); off += 16) {
            int n = snprintf(line, sizeof(line), "%04zx   ", off);
            for (size_t j = 0; j < 16; ++j)
                n += off + j < p.frame.size() ? snprintf(line + n, sizeof(line) - n, "%02x ", p.frame[off + j])
                                              : snprintf(line + n, sizeof(line) - n, "   ");
            n += snprintf(line + n, sizeof(line) - n, "  ");
            for (size_t j = 0; j < 16 && off + j < p.frame.size(); ++j) {
                const uint8_t c = p.frame[off + j];
                line[n++] = c >= 32 && c < 127 ? (char)c : '.';
            }
            line[n] = 0;
            ImGui::TextUnformatted(line);
        }
        ImGui::PopFont();
    }
    ImGui::EndChild();
    ImGui::PopStyleVar(2);
    ImGui::PopStyleColor();
}
