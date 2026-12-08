// "Network" page: traffic per process (ETW) and TCP connections (always).
#include <cfloat>
#include <cmath>
#include "ui.h"

#include <algorithm>
#include <unordered_map>

#include "elevation.h"
#include "launch_tracker.h"
#include "monitor.h"
#include "network.h"
#include "security.h"
#include "signature.h"
#include "ui_helpers.h"
#include "ui_theme.h"
#include "util.h"

using namespace uih;

namespace {
enum NCol : ImGuiID { NName = 0, NPid, NRecv, NSend, NRecvTotal, NSendTotal, NTotal, NConns, NSigner, NCapture };
constexpr uint32_t kTimeWait = 11;  // MIB_TCP_STATE_TIME_WAIT
}  // namespace

void Ui::DrawNetworkPage() {
    if (captureView_) {
        DrawCaptureView();
        return;
    }
    const Snapshot& s = *snap_;
    const float em = ImGui::GetFontSize();
    const float sc = dpiScale_;
    static const bool elevated = IsElevated();

    // --- Mode line + options
    if (s.netPerProcess) {
        ImGui::TextColored(theme::kGreen, "● ETW: трафик виден по каждому процессу");
    } else {
        ImGui::AlignTextToFramePadding();
        ImGui::TextColored(theme::kYellow, "● Скорость и объём по процессам видны только с правами администратора (ETW); соединения видны и так");
        if (!elevated) {
            ImGui::SameLine();
            if (theme::PillButton("Перезапустить от администратора", true)) {
                std::string err;
                if (RelaunchElevated(true, err)) PostQuitMessage(0);
                else SetStatus(err, true);
            }
        }
    }
    ImGui::Dummy(ImVec2(0, 2 * sc));
    // --- Totals for the whole machine: received, sent, both.
    {
        const float gap = 14 * sc, pad = 12 * sc;
        const float lineH = ImGui::GetTextLineHeight(), valueSize = ImGui::GetStyle().FontSizeBase * 1.45f;
        const float h = std::floor(pad + lineH + 4 * sc + valueSize + pad);
        const float w = (ImGui::GetContentRegionAvail().x - gap * 2) / 3;
        const ImVec2 origin = ImGui::GetCursorScreenPos();  // all three tiles from one point: same height
        int index = 0;
        auto tile = [&](const char* icon, const ImVec4& col, const char* label, const std::string& value, const std::string& rate) {
            ImDrawList* dl = ImGui::GetWindowDrawList();
            const ImVec2 p(std::floor(origin.x + index++ * (w + gap)), origin.y), q(std::floor(p.x + w), p.y + h);
            const float r = 12 * sc;
            dl->AddRectFilled(p, q, ImGui::GetColorU32(theme::kInset), r);
            dl->AddRect(ImVec2(p.x + 0.5f, p.y + 0.5f), ImVec2(q.x - 0.5f, q.y - 0.5f), IM_COL32(0, 0, 0, 90), r, 0, 2 * sc);
            float x = p.x + pad + 2 * sc, y = p.y + pad;
            (void)icon;  // a colored dot reads better than thin arrow glyphs
            const float dot = 4 * sc;
            dl->AddCircleFilled(ImVec2(x + dot, y + lineH * 0.5f + 1.5f * sc), dot, ImGui::GetColorU32(col), 16);
            dl->AddText(ImVec2(x + dot * 2 + 8 * sc, y), ImGui::GetColorU32(theme::kTextDim), label);
            y += lineH + 4 * sc;
            ImFont* bold = theme::Bold() ? theme::Bold() : ImGui::GetFont();
            dl->AddText(bold, valueSize, ImVec2(x, y), ImGui::GetColorU32(theme::kText), value.c_str());
            // Rate in the small font on the value's baseline.
            const float vw = bold->CalcTextSizeA(valueSize, FLT_MAX, 0, value.c_str()).x;
            const std::string now = "сейчас " + rate;
            const float small = ImGui::GetFontSize() * 0.92f;
            dl->AddText(ImGui::GetFont(), small, ImVec2(x + vw + 9 * sc, y + (valueSize - small) * 0.78f),
                        ImGui::GetColorU32(theme::kTextDim), now.c_str());
            if (ImGui::IsMouseHoveringRect(p, q) && ImGui::IsWindowHovered())
                ImGui::SetTooltip("%s: %s\nСкорость сейчас: %s", label, value.c_str(), rate.c_str());
        };
        tile("↓", theme::kAccent, "Принято", FormatBytes(s.netRecvTotal), FormatRate(s.netRecvBps));
        tile("↑", theme::kPink, "Отдано", FormatBytes(s.netSendTotal), FormatRate(s.netSendBps));
        tile("Σ", theme::kGreen, "Всего", FormatBytes(s.netRecvTotal + s.netSendTotal), FormatRate(s.netRecvBps + s.netSendBps));
        ImGui::SetCursorScreenPos(origin);
        ImGui::Dummy(ImVec2(ImGui::GetContentRegionAvail().x, h));
        ImGui::Dummy(ImVec2(0, 1 * sc));
        ImGui::PushFont(nullptr, ImGui::GetStyle().FontSizeBase * 0.86f);
        ImGui::TextDisabled("По всем сетевым адаптерам с запуска minitasks (%s). В таблице ниже — по процессам.",
                            FormatFileTimeClock(mon_.Tracker().ObservedSince(), false).c_str());
        ImGui::PopFont();
    }
    theme::Check("Показывать завершённые соединения (TIME_WAIT)", &netShowClosed_);

    // --- Connections by PID
    std::unordered_map<uint32_t, std::vector<const NetConn*>> byPid;
    if (s.conns)
        for (const NetConn& c : *s.conns)
            if (netShowClosed_ || c.state != kTimeWait) byPid[c.pid].push_back(&c);

    std::vector<int> rows;
    for (int i = 0; i < (int)s.procs.size(); ++i) {
        const ProcInfo& p = s.procs[i];
        auto c = byPid.find(p.pid);
        const bool has = p.netRecvTotal + p.netSendTotal > 0 || c != byPid.end();
        if (!has) continue;
        if (!filterLower_.empty()) {
            bool m = MatchProc(p);
            if (!m && c != byPid.end())
                for (const NetConn* nc : c->second) m = m || nc->remote.find(filterLower_) != std::string::npos ||
                                                       std::to_string(nc->remotePort) == filterLower_;
            if (!m) continue;
        }
        rows.push_back(i);
    }

    const ImGuiTableFlags flags = ImGuiTableFlags_Resizable | ImGuiTableFlags_Reorderable | ImGuiTableFlags_Hideable |
                                  ImGuiTableFlags_Sortable | ImGuiTableFlags_RowBg | ImGuiTableFlags_BordersInnerV |
                                  ImGuiTableFlags_ScrollY | ImGuiTableFlags_SizingFixedFit;
    if (!ImGui::BeginTable("net_tbl", 10, flags)) return;
    const ImGuiTableColumnFlags num = ImGuiTableColumnFlags_WidthFixed | ImGuiTableColumnFlags_PreferSortDescending;
    ImGui::TableSetupScrollFreeze(0, 1);
    ImGui::TableSetupColumn("Процесс", ImGuiTableColumnFlags_WidthStretch | ImGuiTableColumnFlags_NoHide, 0, NName);
    ImGui::TableSetupColumn("PID", ImGuiTableColumnFlags_WidthFixed, 4.5f * em, NPid);
    ImGui::TableSetupColumn("↓ Приём", num, 6.5f * em, NRecv);
    ImGui::TableSetupColumn("↑ Отправка", num, 6.5f * em, NSend);
    ImGui::TableSetupColumn("↓ Всего", num | ImGuiTableColumnFlags_DefaultHide, 6.5f * em, NRecvTotal);
    ImGui::TableSetupColumn("↑ Всего", num | ImGuiTableColumnFlags_DefaultHide, 6.5f * em, NSendTotal);
    ImGui::TableSetupColumn("Σ Всего", num | ImGuiTableColumnFlags_DefaultSort, 6.5f * em, NTotal);
    ImGui::TableSetupColumn("Соединений", num, 6.5f * em, NConns);
    ImGui::TableSetupColumn("Подпись", ImGuiTableColumnFlags_WidthFixed, 11 * em, NSigner);
    ImGui::TableSetupColumn("Захват", ImGuiTableColumnFlags_WidthFixed | ImGuiTableColumnFlags_NoSort, 6.5f * em, NCapture);
    theme::HeadersRow();

    auto connCount = [&](uint32_t pid) {
        auto c = byPid.find(pid);
        return c == byPid.end() ? (size_t)0 : c->second.size();
    };
    // Calm sorting: smoothed values with sticky steps, frozen while the mouse is over the table.
    CalmSortState& calm = calm_["network"];
    CalmSortRows(
        calm, rows, s.procs, ImGui::TableGetSortSpecs(), [](const ProcInfo& p) { return p.createTime * 31 + p.pid; },
        [&](const ProcInfo& p, ImGuiID col, double& v) {
            switch (col) {
                case NPid: v = p.pid; return SortKind::Exact;
                case NRecv: v = p.netRecvBps; return SortKind::Log;
                case NSend: v = p.netSendBps; return SortKind::Log;
                case NRecvTotal: v = (double)p.netRecvTotal; return SortKind::Log;
                case NSendTotal: v = (double)p.netSendTotal; return SortKind::Log;
                case NTotal: v = (double)(p.netRecvTotal + p.netSendTotal); return SortKind::Log;
                case NConns: v = (double)connCount(p.pid); return SortKind::Exact;
                default: return SortKind::Text;
            }
        },
        [](const ProcInfo& a, const ProcInfo& b, ImGuiID col) {
            return col == NSigner ? a.signer.compare(b.signer) : a.nameLower.compare(b.nameLower);
        },
        [](const ProcInfo&) { return false; });

    const float arrowW = ImGui::CalcTextSize("▶").x;
    const float spacing = ImGui::GetStyle().ItemSpacing.x;
    for (int i : rows) {
        const ProcInfo& p = s.procs[i];
        const auto cit = byPid.find(p.pid);
        const std::vector<const NetConn*>* list = cit == byPid.end() ? nullptr : &cit->second;
        bool pool = false;
        if (list)
            for (const NetConn* c : *list) pool = pool || (IsMiningPoolPort(c->remotePort) && !IsPrivateAddress(c->remote));
        const uint64_t key = TreeKey(p);
        const bool open = list && netExpanded_.count(key);

        ImGui::TableNextRow();
        ImGui::PushID((int)p.pid);
        ImGui::TableSetColumnIndex(NName);
        const ImVec2 cell = ImGui::GetCursorScreenPos();
        if (ImGui::Selectable("##row", selPid_ == p.pid,
                              ImGuiSelectableFlags_SpanAllColumns | ImGuiSelectableFlags_AllowOverlap |
                                  ImGuiSelectableFlags_AllowDoubleClick)) {
            selPid_ = p.pid;
            selKey_ = p.group >= 0 ? s.groups[p.group].key : p.nameLower;
            if (list && ImGui::IsMouseDoubleClicked(ImGuiMouseButton_Left) && !netExpanded_.erase(key)) netExpanded_.insert(key);
        }
        if (ImGui::IsItemHovered() && ImGui::IsMouseReleased(ImGuiMouseButton_Right)) OpenContextMenu(MakeTarget(p));
        ImGui::SetCursorScreenPos(cell);
        const float x0 = ImGui::GetCursorPosX();
        if (list) {
            ImGui::TextDisabled(open ? "▼" : "▶");
            if (ItemClickedRaw() && !netExpanded_.erase(key)) netExpanded_.insert(key);
            ImGui::SameLine();
        }
        ImGui::SetCursorPosX(x0 + arrowW + spacing);
        const std::string label = p.group >= 0 ? s.groups[p.group].displayName : p.name;
        if (pool) ImGui::TextColored(theme::kRed, "%s", label.c_str());
        else ImGui::TextUnformatted(label.c_str());
        if (ItemHoveredRaw()) DrawProcTooltip(p, label.c_str());
        SuspicionBadge(p.suspicion);

        ImGui::TableSetColumnIndex(NPid);
        TextRightF("%.0f", (double)p.pid);
        auto rate = [&](double v) {
            if (!s.netPerProcess) TextRight("—");
            else if (v < 1) ImGui::TextDisabled("%s", "");
            else TextRight(FormatRate(v).c_str());
        };
        auto total = [&](uint64_t v) {
            if (!s.netPerProcess) TextRight("—");
            else TextRight(v ? FormatBytes(v).c_str() : "0");
        };
        ImGui::TableSetColumnIndex(NRecv);
        rate(p.netRecvBps);
        ImGui::TableSetColumnIndex(NSend);
        rate(p.netSendBps);
        ImGui::TableSetColumnIndex(NRecvTotal);
        total(p.netRecvTotal);
        ImGui::TableSetColumnIndex(NSendTotal);
        total(p.netSendTotal);
        ImGui::TableSetColumnIndex(NTotal);
        total(p.netRecvTotal + p.netSendTotal);
        ImGui::TableSetColumnIndex(NConns);
        TextRightF("%.0f", (double)(list ? list->size() : 0));
        if (ImGui::TableSetColumnIndex(NSigner)) {
            const SigInfo sig{(SigState)p.sigState, p.signer};
            if (sig.Trusted()) ImGui::TextColored(theme::kGreen, "%s", sig.signer.c_str());
            else if (sig.Checked()) ImGui::TextColored(theme::kRed, "%s", signature::StateText(sig.state));
        }
        if (ImGui::TableSetColumnIndex(NCapture)) {
            if (theme::PillButton("● Пакеты", false, true)) {
                // The whole app: all processes of the same executable.
                std::vector<uint32_t> pids;
                std::string key = p.nameLower;
                if (p.group >= 0) {
                    key = s.groups[p.group].key;
                    for (int gi : s.groups[p.group].procs) pids.push_back(s.procs[gi].pid);
                } else {
                    pids.push_back(p.pid);
                }
                StartCapture(key, label, pids);
            }
            if (ImGui::IsItemHovered()) ImGui::SetTooltip("Отслеживать пакеты приложения");
        }
        ImGui::PopID();

        if (!open) continue;
        for (const NetConn* c : *list) {
            ImGui::TableNextRow();
            ImGui::TableSetColumnIndex(NName);
            ImGui::SetCursorPosX(ImGui::GetCursorPosX() + arrowW + spacing + em);
            const bool priv = IsPrivateAddress(c->remote);
            const bool poolPort = IsMiningPoolPort(c->remotePort) && !priv;
            const std::string addr = (c->v6 ? "[" + c->remote + "]" : c->remote) + ":" + std::to_string(c->remotePort);
            if (poolPort) ImGui::TextColored(theme::kRed, "%s  %s", theme::kIconWarning, addr.c_str());
            else if (priv) ImGui::TextDisabled("%s", addr.c_str());
            else ImGui::TextUnformatted(addr.c_str());
            if (ItemHoveredRaw()) {
                ImGui::SetTooltip("%s\nЛокальный порт %u · %s%s", addr.c_str(), c->localPort, TcpStateName(c->state),
                                  poolPort ? "\nТипичный порт майнинг-пула" : (priv ? "\nЛокальная сеть" : ""));
            }
            ImGui::SameLine();
            ImGui::TextDisabled("·  %s%s", TcpStateName(c->state), priv ? "  ·  локальная сеть" : "");
        }
    }
    if (rows.empty()) {
        ImGui::TableNextRow();
        ImGui::TableSetColumnIndex(NName);
        ImGui::TextDisabled(filterLower_.empty() ? "Нет сетевой активности" : "Ничего не найдено");
    }
    CalmSortEndRows(calm);
    ImGui::EndTable();
}
