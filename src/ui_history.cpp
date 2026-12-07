// "Launch history" tab: everything started since minitasks started (live) or
// a day from the on-disk log.
#include "ui.h"

#include <shellapi.h>

#include <algorithm>
#include <functional>

#include "elevation.h"
#include "launch_tracker.h"
#include "monitor.h"
#include "security.h"
#include "ui_helpers.h"
#include "ui_theme.h"
#include "util.h"

using namespace uih;

namespace {

enum HCol : ImGuiID { HName = 0, HPid, HStart, HDur, HExit, HCpu, HMem, HParent, HCmd };
constexpr uint64_t kShortLived = 100'000'000;  // 10 s (FILETIME units)

uint64_t Lifetime(const LaunchRecord& r, uint64_t now) {
    if (!r.createFt) return 0;
    const uint64_t end = r.endFt ? r.endFt : now;
    return end > r.createFt ? end - r.createFt : 0;
}

int CompareHist(const LaunchRecord& a, const LaunchRecord& b, ImGuiID col, uint64_t now) {
    switch (col) {
        case HName: return _stricmp(a.name.c_str(), b.name.c_str());
        case HPid: return Cmp(a.pid, b.pid);
        case HStart: return Cmp(a.createFt, b.createFt);
        case HDur: return Cmp(Lifetime(a, now), Lifetime(b, now));
        case HExit: return Cmp(a.hasExitCode ? (int64_t)a.exitCode : -1, b.hasExitCode ? (int64_t)b.exitCode : -1);
        case HCpu: return Cmp(a.peakCpu, b.peakCpu);
        case HMem: return Cmp(a.peakMem, b.peakMem);
        case HParent: return _stricmp(a.parentName.c_str(), b.parentName.c_str());
        case HCmd: return _stricmp(a.cmdLine.c_str(), b.cmdLine.c_str());
        default: return 0;
    }
}

std::string ExitText(const LaunchRecord& r, bool* crash) {
    *crash = false;
    if (r.Running()) return "—";
    if (!r.hasExitCode) return "?";
    char buf[24];
    if (r.exitCode >= 0xC0000000u) {  // NTSTATUS error: crash, access violation, killed...
        *crash = true;
        snprintf(buf, sizeof(buf), "0x%08X", r.exitCode);
    } else {
        snprintf(buf, sizeof(buf), "%u", r.exitCode);
    }
    return buf;
}

}  // namespace

void Ui::RefreshHistory() {
    if (histDay_ != 0) return;  // a file is loaded
    LaunchTracker& t = mon_.Tracker();
    if (t.Version() == histVersion_ || NowSeconds() - histCopiedAt_ < 0.5) return;
    t.Copy(hist_, histVersion_);
    histCopiedAt_ = NowSeconds();
    histIndexDirty_ = histLowerDirty_ = true;
}

void Ui::RebuildHistoryIndex() {
    histIndex_.clear();
    histKids_.assign(hist_.size(), {});
    histRoots_.clear();
    for (int i = 0; i < (int)hist_.size(); ++i) histIndex_[hist_[i].id] = i;
    for (int i = 0; i < (int)hist_.size(); ++i) {
        auto it = hist_[i].parentId ? histIndex_.find(hist_[i].parentId) : histIndex_.end();
        if (it != histIndex_.end() && it->second != i) histKids_[it->second].push_back(i);
        else histRoots_.push_back(i);
    }
    histIndexDirty_ = false;
}

bool Ui::HistoryPasses(int i) const {
    const LaunchRecord& r = hist_[i];
    if (!histShowPre_ && r.preexisting) return false;
    if (histOnlyEnded_ && r.Running()) return false;
    if (histOnlyShort_ && (r.Running() || !r.createFt || r.endFt - r.createFt >= kShortLived)) return false;
    if (!filterLower_.empty() && histLower_[i].find(filterLower_) == std::string::npos &&
        std::to_string(r.pid).rfind(filterLower_, 0) != 0)
        return false;
    return true;
}

std::string Ui::HistoryChain(const LaunchRecord& r) const {
    std::string s = r.name;
    const LaunchRecord* cur = &r;
    for (int depth = 0; depth < 16; ++depth) {
        auto it = cur->parentId ? histIndex_.find(cur->parentId) : histIndex_.end();
        if (it == histIndex_.end()) {
            if (!cur->parentName.empty()) s += "  ←  " + cur->parentName;
            else if (cur->ppid) s += "  ←  [PID " + std::to_string(cur->ppid) + "]";
            break;
        }
        cur = &hist_[it->second];
        s += "  ←  " + cur->name;
    }
    return s;
}

void Ui::DrawHistoryTooltip(const LaunchRecord& r) const {
    ImGui::BeginTooltip();
    ImGui::PushTextWrapPos(ImGui::GetFontSize() * 45);
    ImGui::TextUnformatted(r.name.c_str());
    ImGui::TextDisabled("%s", r.path.empty() ? "путь неизвестен" : r.path.c_str());
    if (!r.cmdLine.empty()) {
        ImGui::Spacing();
        ImGui::TextUnformatted(r.cmdLine.c_str());
    }
    ImGui::Spacing();
    ImGui::Text("PID %u   ·   запущен в %s", r.pid, FormatFileTimeClock(r.createFt, true).c_str());
    if (r.preexisting) ImGui::TextDisabled("Работал ещё до запуска minitasks");
    if (!r.Running()) ImGui::Text("Завершён в %s", FormatFileTimeClock(r.endFt, true).c_str());
    ImGui::Text("Цепочка запуска:");
    ImGui::TextColored(kColNew, "%s", HistoryChain(r).c_str());
    ImGui::TextDisabled("Источник: %s", r.fromEtw ? "ETW" : "опрос");
    ImGui::PopTextWrapPos();
    ImGui::EndTooltip();
}

void Ui::DrawHistoryTab() {
    LaunchTracker& tracker = mon_.Tracker();
    const float em = ImGui::GetFontSize();
    const bool live = histDay_ == 0;

    // --- Source line
    if (live) {
        if (tracker.EtwActive()) {
            ImGui::TextColored(kColOk, "● ETW: видны все запуски, даже процессы на доли секунды");
        } else {
            ImGui::AlignTextToFramePadding();
            ImGui::TextColored(kColWarn, "● Опрос раз в %d мс: процессы короче ~1 с в историю не попадут", cfg_.settings.intervalMs);
            if (!IsElevated()) {
                ImGui::SameLine();
                if (ImGui::SmallButton("Перезапустить с правами администратора")) {
                    std::string err;
                    if (RelaunchElevated(true, err)) PostQuitMessage(0);
                    else SetStatus(err, true);
                }
            } else if (!tracker.EtwError().empty()) {
                ImGui::SameLine();
                ImGui::TextDisabled("(ETW: %s)", tracker.EtwError().c_str());
            }
        }
        ImGui::SameLine();
        ImGui::TextDisabled("   наблюдение с %s", FormatFileTimeClock(tracker.ObservedSince(), false).c_str());
    }

    // --- Controls
    ImGui::SetNextItemWidth(13 * em);
    const std::string preview = live ? "Сейчас (вживую)" : histDates_[histDay_ - 1] + " (из журнала)";
    if (ImGui::BeginCombo("##day", preview.c_str())) {
        if (ImGui::IsWindowAppearing()) histDates_ = ListLogDates();
        if (ImGui::Selectable("Сейчас (вживую)", live)) {
            histDay_ = 0;
            histVersion_ = ~0ull;
            histCopiedAt_ = 0;
        }
        for (int d = 0; d < (int)histDates_.size(); ++d) {
            const std::string label = histDates_[d] + " (из журнала)";
            if (ImGui::Selectable(label.c_str(), histDay_ == d + 1)) {
                histDay_ = d + 1;
                ReadLog(histDates_[d], hist_);
                histIndexDirty_ = histLowerDirty_ = true;
                histCollapsed_.clear();
            }
        }
        ImGui::EndCombo();
    }
    ImGui::SameLine();
    if (ImGui::RadioButton("Дерево", histTree_)) histTree_ = true;
    ImGui::SameLine();
    if (ImGui::RadioButton("Хронология", !histTree_)) histTree_ = false;
    ImGui::SameLine(0, em);
    ImGui::Checkbox("Только завершившиеся", &histOnlyEnded_);
    ImGui::SameLine();
    ImGui::Checkbox("Только короткие (< 10 с)", &histOnlyShort_);
    ImGui::SameLine();
    ImGui::Checkbox("Работавшие до запуска", &histShowPre_);
    ImGui::SameLine();
    if (ImGui::SmallButton("Папка журнала")) {
        CreateDirectoryW(LaunchLogDir().c_str(), nullptr);
        ShellExecuteW(nullptr, L"open", LaunchLogDir().c_str(), nullptr, nullptr, SW_SHOWNORMAL);
    }

    RefreshHistory();
    if (histIndexDirty_) RebuildHistoryIndex();
    if (!filterLower_.empty() && histLowerDirty_) {
        histLower_.resize(hist_.size());
        for (size_t i = 0; i < hist_.size(); ++i)
            histLower_[i] = LowerUtf8(hist_[i].name + " " + hist_[i].path + " " + hist_[i].cmdLine);
        histLowerDirty_ = false;
    }

    // --- Rows to show
    const uint64_t now = NowFileTime();
    struct Row {
        int idx;
        int depth;
        bool hasKids;
        bool open;
        bool context;  // shown only because a descendant matches
    };
    std::vector<Row> rows;
    std::vector<char> pass(hist_.size());
    for (int i = 0; i < (int)hist_.size(); ++i) pass[i] = HistoryPasses(i);

    const ImGuiTableFlags flags = ImGuiTableFlags_Resizable | ImGuiTableFlags_Reorderable | ImGuiTableFlags_Hideable |
                                  ImGuiTableFlags_Sortable | ImGuiTableFlags_SortMulti | ImGuiTableFlags_RowBg |
                                  ImGuiTableFlags_BordersInnerV | ImGuiTableFlags_ScrollY | ImGuiTableFlags_SizingFixedFit;
    if (!ImGui::BeginTable(histTree_ ? "hist_tree" : "hist_list", 9, flags)) return;
    const ImGuiTableColumnFlags num = ImGuiTableColumnFlags_WidthFixed | ImGuiTableColumnFlags_PreferSortDescending;
    ImGui::TableSetupScrollFreeze(0, 1);
    ImGui::TableSetupColumn("Имя", ImGuiTableColumnFlags_WidthFixed | ImGuiTableColumnFlags_NoHide,
                            (histTree_ ? 18.0f : 12.0f) * em, HName);
    ImGui::TableSetupColumn("PID", ImGuiTableColumnFlags_WidthFixed, 4.0f * em, HPid);
    ImGui::TableSetupColumn("Запуск", ImGuiTableColumnFlags_WidthFixed | ImGuiTableColumnFlags_DefaultSort |
                                          (histTree_ ? 0 : ImGuiTableColumnFlags_PreferSortDescending),
                            6.0f * em, HStart);
    ImGui::TableSetupColumn("Работал", num, 6.5f * em, HDur);
    ImGui::TableSetupColumn("Код выхода", num, 5.5f * em, HExit);
    ImGui::TableSetupColumn("Пик ЦП", num, 4.5f * em, HCpu);
    ImGui::TableSetupColumn("Пик памяти", num, 5.5f * em, HMem);
    ImGui::TableSetupColumn("Родитель", ImGuiTableColumnFlags_WidthFixed, 10.0f * em, HParent);
    ImGui::TableSetupColumn("Командная строка", ImGuiTableColumnFlags_WidthStretch, 0, HCmd);
    theme::HeadersRow();
    ImGuiTableSortSpecs* specs = ImGui::TableGetSortSpecs();

    auto sortIdx = [&](std::vector<int>& v) {
        std::sort(v.begin(), v.end(), [&](int ia, int ib) {
            if (specs)
                for (int n = 0; n < specs->SpecsCount; ++n) {
                    const auto& s = specs->Specs[n];
                    const int c = CompareHist(hist_[ia], hist_[ib], s.ColumnUserID, now);
                    if (c) return s.SortDirection == ImGuiSortDirection_Ascending ? c < 0 : c > 0;
                }
            return ia < ib;
        });
    };

    if (!histTree_) {
        std::vector<int> idx;
        for (int i = 0; i < (int)hist_.size(); ++i)
            if (pass[i]) idx.push_back(i);
        sortIdx(idx);
        for (int i : idx) rows.push_back({i, 0, false, false, false});
    } else {
        std::vector<char> visible(hist_.size(), 0);
        std::function<bool(int)> calc = [&](int i) -> bool {
            bool v = pass[i] != 0;
            for (int c : histKids_[i]) v = calc(c) || v;
            visible[i] = v;
            return v;
        };
        for (int r : histRoots_) calc(r);
        const bool forceOpen = !filterLower_.empty();
        std::function<void(std::vector<int>, int)> emit = [&](std::vector<int> sibs, int depth) {
            sortIdx(sibs);
            for (int i : sibs) {
                if (!visible[i]) continue;
                bool kids = false;
                for (int c : histKids_[i]) kids |= visible[c] != 0;
                const bool open = kids && (forceOpen || !histCollapsed_.count(hist_[i].id));
                rows.push_back({i, depth, kids, open, !pass[i]});
                if (open) emit(histKids_[i], depth + 1);
            }
        };
        emit(histRoots_, 0);
    }
    if (specs) specs->SpecsDirty = false;

    ImGuiListClipper clipper;
    clipper.Begin((int)rows.size());
    int gotoRow = -1;
    if (histGoto_) {
        for (int r = 0; r < (int)rows.size(); ++r)
            if (hist_[rows[r].idx].id == histGoto_) gotoRow = r;
        if (gotoRow >= 0) clipper.IncludeItemByIndex(gotoRow);
        else histGoto_ = 0;
    }
    while (clipper.Step())
        for (int r = clipper.DisplayStart; r < clipper.DisplayEnd; ++r)
            DrawHistoryRow(rows[r].idx, rows[r].depth, rows[r].hasKids, rows[r].open, rows[r].context);
    if (rows.empty()) {
        ImGui::TableNextRow();
        ImGui::TableSetColumnIndex(HName);
        ImGui::TextDisabled(hist_.empty() ? "Пока пусто" : "Ничего не подходит под фильтры");
    }
    ImGui::EndTable();
    DrawHistoryPopup();
}

void Ui::DrawHistoryRow(int i, int depth, bool hasKids, bool open, bool contextOnly) {
    const LaunchRecord& r = hist_[i];
    const uint64_t now = NowFileTime();
    const float arrowW = ImGui::CalcTextSize("▶").x;
    ImGui::TableNextRow();
    ImGui::PushID((int)(r.id & 0x7fffffff));

    ImGui::TableSetColumnIndex(HName);
    const ImVec2 cell = ImGui::GetCursorScreenPos();
    if (ImGui::Selectable("##row", histSel_ == r.id,
                          ImGuiSelectableFlags_SpanAllColumns | ImGuiSelectableFlags_AllowOverlap |
                              ImGuiSelectableFlags_AllowDoubleClick)) {
        histSel_ = r.id;
        if (hasKids && ImGui::IsMouseDoubleClicked(ImGuiMouseButton_Left) && !histCollapsed_.erase(r.id))
            histCollapsed_.insert(r.id);
    }
    if (ImGui::IsItemHovered() && ImGui::IsMouseReleased(ImGuiMouseButton_Right)) {
        histSel_ = r.id;
        histCtx_ = r;
        openHistCtx_ = true;
    }
    if (histGoto_ == r.id) {
        ImGui::SetScrollHereY(0.5f);
        histGoto_ = 0;
    }
    ImGui::SetCursorScreenPos(cell);
    const float x0 = ImGui::GetCursorPosX() + depth * ImGui::GetFontSize() * 1.1f;
    ImGui::SetCursorPosX(x0);
    if (histTree_) {
        if (hasKids) {
            ImGui::TextDisabled(open ? "▼" : "▶");
            if (ItemClickedRaw() && !histCollapsed_.erase(r.id)) histCollapsed_.insert(r.id);
            ImGui::SameLine();
        }
        ImGui::SetCursorPosX(x0 + arrowW + ImGui::GetStyle().ItemSpacing.x);
    }
    const bool dim = contextOnly || !r.Running();
    const std::string miner = MinerCommandLineReason(r.cmdLine);
    if (!miner.empty()) ImGui::TextColored(theme::kRed, "%s", r.name.c_str());
    else if (dim) ImGui::TextDisabled("%s", r.name.c_str());
    else ImGui::TextUnformatted(r.name.c_str());
    if (ItemHoveredRaw()) DrawHistoryTooltip(r);
    if (!miner.empty()) {
        ImGui::SameLine();
        ImGui::TextColored(theme::kRed, "%s", theme::kIconWarning);
        if (ItemHoveredRaw()) ImGui::SetTooltip("Похоже на майнер: %s", miner.c_str());
    }

    ImGui::TableSetColumnIndex(HPid);
    TextRightF("%.0f", (double)r.pid);
    ImGui::TableSetColumnIndex(HStart);
    if (r.preexisting) ImGui::TextDisabled("%s", FormatFileTimeClock(r.createFt, false).c_str());
    else ImGui::TextUnformatted(FormatFileTimeClock(r.createFt, false).c_str());

    ImGui::TableSetColumnIndex(HDur);
    if (!r.createFt) {
        TextRight("?");
    } else if (r.Running()) {
        TextRight(("идёт " + FormatSpan(Lifetime(r, now))).c_str());
    } else {
        const uint64_t life = Lifetime(r, now);
        const std::string t = FormatSpan(life);
        if (life < kShortLived) {
            const float w = ImGui::CalcTextSize(t.c_str()).x;
            const float avail = ImGui::GetContentRegionAvail().x;
            if (avail > w) ImGui::SetCursorPosX(ImGui::GetCursorPosX() + avail - w);
            ImGui::TextColored(kColNew, "%s", t.c_str());
        } else {
            TextRight(t.c_str());
        }
    }

    ImGui::TableSetColumnIndex(HExit);
    bool crash = false;
    const std::string exit = ExitText(r, &crash);
    if (crash) {
        const float w = ImGui::CalcTextSize(exit.c_str()).x;
        const float avail = ImGui::GetContentRegionAvail().x;
        if (avail > w) ImGui::SetCursorPosX(ImGui::GetCursorPosX() + avail - w);
        ImGui::TextColored(kColErr, "%s", exit.c_str());
    } else {
        TextRight(exit.c_str());
    }

    ImGui::TableSetColumnIndex(HCpu);
    if (r.peakCpu < 0) TextRight("—");
    else TextRightF("%.1f%%", r.peakCpu);
    ImGui::TableSetColumnIndex(HMem);
    TextRight(r.peakMem ? FormatBytes(r.peakMem).c_str() : "—");

    ImGui::TableSetColumnIndex(HParent);
    if (!r.parentName.empty()) ImGui::Text("%s (%u)", r.parentName.c_str(), r.ppid);
    else if (r.ppid) ImGui::TextDisabled("PID %u", r.ppid);
    else ImGui::TextDisabled("—");

    if (ImGui::TableSetColumnIndex(HCmd)) ImGui::TextDisabled("%s", r.cmdLine.empty() ? "—" : r.cmdLine.c_str());
    ImGui::PopID();
}

void Ui::DrawHistoryPopup() {
    if (openHistCtx_) {
        ImGui::OpenPopup("hist_ctx");
        openHistCtx_ = false;
    }
    if (!ImGui::BeginPopup("hist_ctx")) return;
    const LaunchRecord& r = histCtx_;
    ImGui::TextDisabled("%s (PID %u)", r.name.c_str(), r.pid);
    ImGui::Separator();
    if (ImGui::MenuItem("Показать в «Все процессы»", nullptr, false, histDay_ == 0 && r.Running() && snap_))
        GoToProcess(r.pid, r.createFt);
    auto parent = r.parentId ? histIndex_.find(r.parentId) : histIndex_.end();
    if (ImGui::MenuItem("Перейти к родителю", nullptr, false, parent != histIndex_.end())) {
        histTree_ = true;
        for (auto it = parent; it != histIndex_.end();) {  // expand the way up
            histCollapsed_.erase(hist_[it->second].id);
            it = hist_[it->second].parentId ? histIndex_.find(hist_[it->second].parentId) : histIndex_.end();
        }
        histSel_ = hist_[parent->second].id;
        histGoto_ = histSel_;
    }
    ImGui::Separator();
    if (ImGui::MenuItem("Копировать командную строку", nullptr, false, !r.cmdLine.empty()))
        ImGui::SetClipboardText(r.cmdLine.c_str());
    if (ImGui::MenuItem("Копировать путь", nullptr, false, !r.path.empty())) ImGui::SetClipboardText(r.path.c_str());
    if (ImGui::MenuItem("Копировать PID")) ImGui::SetClipboardText(std::to_string(r.pid).c_str());
    if (ImGui::MenuItem("Открыть расположение файла", nullptr, false, !r.path.empty())) {
        const std::wstring args = L"/select,\"" + FromUtf8(r.path) + L"\"";
        ShellExecuteW(nullptr, L"open", L"explorer.exe", args.c_str(), nullptr, SW_SHOWNORMAL);
    }
    ImGui::EndPopup();
}
