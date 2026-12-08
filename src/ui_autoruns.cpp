// "Autostart" tab: what starts with Windows and from where, tied to the
// processes running right now.
#include "ui.h"

#include <objbase.h>
#include <shellapi.h>

#include <algorithm>
#include <atomic>
#include <mutex>
#include <thread>

#include "elevation.h"
#include "monitor.h"
#include "ui_helpers.h"
#include "ui_theme.h"
#include "signature.h"
#include "util.h"

using namespace uih;

struct AutoScanJob {
    std::mutex mutex;
    std::unique_ptr<AutoScan> result;
    std::atomic<bool> done{false};
};

namespace {

enum ACol : ImGuiID { AName = 0, AState, AProcs, ACpu, AMem, APublisher, ACommand, ALocation };
enum PCol : ImGuiID { PName = 0, PPid, PCpu, PMem, POrigin, PChain };

const ImVec4 kColCategory(0.55f, 0.75f, 1.0f, 1.0f);

std::string StateText(const AutoEntry& e) {
    switch (e.kind) {
        case AutoKind::Service:
            return e.startType + (e.serviceRunning ? " · работает" : " · остановлена");
        case AutoKind::Task:
            return std::string(e.enabled ? "Включено" : "Отключено") + " · " + e.trigger;
        case AutoKind::Winlogon:
            return "Системная";
        default:
            return e.enabled ? "Включено" : "Отключено";
    }
}

std::string FileNameOf(const std::string& path) {
    size_t p = path.find_last_of("\\/");
    return p == std::string::npos ? path : path.substr(p + 1);
}

bool UnderWindowsDir(const std::string& keyLower) {
    static const std::string win = [] {
        wchar_t buf[MAX_PATH];
        GetWindowsDirectoryW(buf, MAX_PATH);
        return LowerUtf8(ToUtf8(buf)) + "\\";
    }();
    return keyLower.rfind(win, 0) == 0;
}

}  // namespace

void Ui::StartAutorunsScan() {
    if (autoJob_ && !autoJob_->done) return;  // already running
    auto job = std::make_shared<AutoScanJob>();
    autoJob_ = job;
    HWND wnd = hwnd_;
    std::thread([job, wnd] {
        CoInitializeEx(nullptr, COINIT_MULTITHREADED);
        auto result = std::make_unique<AutoScan>(ScanAutostart());
        CoUninitialize();
        {
            std::lock_guard lock(job->mutex);
            job->result = std::move(result);
        }
        job->done = true;
        PostMessageW(wnd, WM_APP + 10, 0, 0);  // harmless if the window is gone
    }).detach();
}

// Running processes that belong to an entry: for services the service PID,
// otherwise the root processes of the exe's group (not every Chrome renderer).
std::vector<int> Ui::EntryProcs(int entry) const {
    std::vector<int> out;
    if (!snap_ || !autoScan_) return out;
    const AutoEntry& e = autoScan_->entries[entry];
    if (e.kind == AutoKind::Service) {
        if (e.serviceRunning && e.servicePid) {
            auto it = autoProcByPid_.find(e.servicePid);
            if (it != autoProcByPid_.end()) out.push_back(it->second);
        }
        return out;
    }
    // Commands run through rundll32/cmd/powershell can't be told apart by exe.
    if (e.exeKey.empty() || !e.host.empty()) return out;
    auto g = autoGroupByKey_.find(e.exeKey);
    if (g == autoGroupByKey_.end()) return out;
    const auto& procs = snap_->procs;
    for (int i : snap_->groups[g->second].procs) {
        const ProcInfo& p = procs[i];
        if (p.parent < 0 || procs[p.parent].group != p.group) out.push_back(i);
    }
    return out;
}

// Where a process came from when no autostart entry explains it.
std::string Ui::ProcessOrigin(const ProcInfo& p) const {
    const auto& procs = snap_->procs;
    if (p.pid == 4) return "Ядро Windows";
    if (p.parent < 0) {
        if (p.ppid == 0) return "Ядро Windows";
        return "Родитель завершился (PID " + std::to_string(p.ppid) + ")";
    }
    const ProcInfo& par = procs[p.parent];
    const std::string& n = par.nameLower;
    if (n == "explorer.exe") return "Запущен пользователем через Проводник";
    if (n == "services.exe") return "Служба";
    if (n == "svchost.exe") return "Запущен системной службой (svchost.exe, PID " + std::to_string(par.pid) + ")";
    if (n == "system" || n == "smss.exe" || n == "wininit.exe" || n == "winlogon.exe" || n == "csrss.exe")
        return "Системный процесс (" + par.name + ")";
    if (n == "userinit.exe") return "Вход в систему (userinit.exe)";
    return "Дочерний процесс " + par.name + " (PID " + std::to_string(par.pid) + ")";
}

void Ui::DrawAutoTooltip(const AutoEntry& e) const {
    ImGui::BeginTooltip();
    ImGui::PushTextWrapPos(ImGui::GetFontSize() * 48);
    ImGui::TextUnformatted(e.name.c_str());
    if (!e.description.empty()) ImGui::TextDisabled("%s", e.description.c_str());
    ImGui::Spacing();
    ImGui::Text("Откуда: %s", autoScan_->categories[e.category].title.c_str());
    ImGui::TextColored(kColNew, "%s", e.location.c_str());
    ImGui::Spacing();
    ImGui::Text("Команда:");
    ImGui::TextUnformatted(e.command.empty() ? "—" : e.command.c_str());
    if (!e.exePath.empty()) ImGui::Text("Файл: %s%s", e.exePath.c_str(), e.fileExists ? "" : "   (НЕ НАЙДЕН)");
    if (!e.host.empty()) ImGui::TextColored(kColWarn, "Запускается через %s", e.host.c_str());
    if (!e.serviceDll.empty()) ImGui::Text("DLL службы: %s", e.serviceDll.c_str());
    {
        const SigInfo sig{(SigState)e.sigState, e.signer};
        if (sig.Trusted()) ImGui::TextColored(theme::kGreen, "Подписано: %s", sig.signer.c_str());
        else if (sig.Checked()) ImGui::TextColored(theme::kRed, "Подпись: %s", signature::StateText(sig.state));
    }
    if (!e.publisher.empty()) ImGui::Text("В свойствах файла: %s", e.publisher.c_str());
    if (!e.risk.empty()) ImGui::TextColored(theme::kRed, "Опасно: %s", e.risk.c_str());
    if (!e.account.empty()) ImGui::Text("Учётная запись: %s", e.account.c_str());
    if (!e.author.empty()) ImGui::Text("Автор задачи: %s", e.author.c_str());
    if (e.hasLastRun) ImGui::Text("Последний запуск: %s, результат 0x%08X", e.lastRun.c_str(), (uint32_t)e.lastResult);
    ImGui::PopTextWrapPos();
    ImGui::EndTooltip();
}

void Ui::DrawAutorunsTab() {
    const float em = ImGui::GetFontSize();
    if (autoJob_ && autoJob_->done) {
        std::lock_guard lock(autoJob_->mutex);
        if (autoJob_->result) {
            autoScan_ = std::move(autoJob_->result);
            autoSel_ = autoCtx_ = -1;
            autoExpanded_.clear();
        }
    }
    if (!autoScan_ && !autoJob_) StartAutorunsScan();
    const bool scanning = autoJob_ && !autoJob_->done;

    // --- Controls
    ImGui::BeginDisabled(scanning);
    if (ImGui::Button(scanning ? "Сканирование…" : "Обновить")) StartAutorunsScan();
    ImGui::EndDisabled();
    ImGui::SameLine();
    if (theme::Radio("По источникам", !autoByProcess_)) autoByProcess_ = false;
    ImGui::SameLine();
    if (theme::Radio("По процессам (всё, что запущено)", autoByProcess_)) autoByProcess_ = true;
    ImGui::SameLine(0, em);
    theme::Check("Скрывать компоненты Microsoft/Windows", &autoHideMs_);
    if (autoScan_) {
        ImGui::SameLine();
        ImGui::TextDisabled("   записей: %zu, сканирование %.0f мс", autoScan_->entries.size(), autoScan_->tookMs);
    }
    if (autoScan_ && !autoScan_->elevated) {
        ImGui::AlignTextToFramePadding();
        ImGui::TextColored(kColWarn, "Без прав администратора часть источников недоступна (WMI-подписки, некоторые задачи и службы).");
        ImGui::SameLine();
        if (ImGui::SmallButton("Перезапустить с правами администратора")) {
            std::string err;
            if (RelaunchElevated(true, err)) PostQuitMessage(0);
            else SetStatus(err, true);
        }
    }
    if (!autoScan_ || !snap_) {
        ImGui::TextDisabled("Сканирование автозагрузки…");
        return;
    }

    // Per-frame lookups between entries and live processes.
    autoGroupByKey_.clear();
    for (int i = 0; i < (int)snap_->groups.size(); ++i) autoGroupByKey_[snap_->groups[i].key] = i;
    autoProcByPid_.clear();
    for (int i = 0; i < (int)snap_->procs.size(); ++i) autoProcByPid_[snap_->procs[i].pid] = i;
    autoEntriesByProc_.clear();
    for (int e = 0; e < (int)autoScan_->entries.size(); ++e)
        for (int p : EntryProcs(e)) autoEntriesByProc_[p].push_back(e);

    if (autoByProcess_) DrawAutorunsByProcess();
    else DrawAutorunsBySource();
    DrawAutoPopup();
}

void Ui::DrawAutorunsBySource() {
    const AutoScan& scan = *autoScan_;
    const auto& procs = snap_->procs;
    const float em = ImGui::GetFontSize();
    const float arrowW = ImGui::CalcTextSize("▶").x;
    const float spacing = ImGui::GetStyle().ItemSpacing.x;

    const ImGuiTableFlags flags = ImGuiTableFlags_Resizable | ImGuiTableFlags_Reorderable | ImGuiTableFlags_Hideable |
                                  ImGuiTableFlags_Sortable | ImGuiTableFlags_RowBg | ImGuiTableFlags_BordersInnerV |
                                  ImGuiTableFlags_ScrollY | ImGuiTableFlags_ScrollX | ImGuiTableFlags_SizingFixedFit;
    const float innerW = std::max(ImGui::GetContentRegionAvail().x, 106 * em);
    if (!ImGui::BeginTable("auto_src", 8, flags, ImVec2(0, 0), innerW)) return;
    ImGui::TableSetupScrollFreeze(1, 1);
    ImGui::TableSetupColumn("Имя", ImGuiTableColumnFlags_WidthFixed | ImGuiTableColumnFlags_NoHide | ImGuiTableColumnFlags_DefaultSort,
                            26 * em, AName);
    ImGui::TableSetupColumn("Состояние", ImGuiTableColumnFlags_WidthFixed, 11 * em, AState);
    ImGui::TableSetupColumn("Процессы", ImGuiTableColumnFlags_WidthFixed | ImGuiTableColumnFlags_PreferSortDescending, 5 * em, AProcs);
    ImGui::TableSetupColumn("ЦП", ImGuiTableColumnFlags_WidthFixed | ImGuiTableColumnFlags_PreferSortDescending, 4.5f * em, ACpu);
    ImGui::TableSetupColumn("Память", ImGuiTableColumnFlags_WidthFixed | ImGuiTableColumnFlags_PreferSortDescending, 6 * em, AMem);
    ImGui::TableSetupColumn("Подпись", ImGuiTableColumnFlags_WidthFixed, 11 * em, APublisher);
    ImGui::TableSetupColumn("Команда", ImGuiTableColumnFlags_WidthFixed, 22 * em, ACommand);
    ImGui::TableSetupColumn("Расположение", ImGuiTableColumnFlags_WidthStretch, 0, ALocation);
    theme::HeadersRow();
    ImGuiTableSortSpecs* specs = ImGui::TableGetSortSpecs();

    // Per-entry live stats.
    struct Stat {
        int count = 0;
        float cpu = 0;
        uint64_t mem = 0;
    };
    std::vector<Stat> stats(scan.entries.size());
    std::vector<std::vector<int>> entryProcs(scan.entries.size());
    for (int e = 0; e < (int)scan.entries.size(); ++e) {
        entryProcs[e] = EntryProcs(e);
        for (int pi : entryProcs[e]) {
            const ProcInfo& p = procs[pi];
            if (scan.entries[e].kind != AutoKind::Service && p.group >= 0) {
                const AppGroup& g = snap_->groups[p.group];
                stats[e] = {(int)g.procs.size(), g.cpu, g.mem};  // whole app (all its processes)
            } else {
                stats[e].count++;
                stats[e].cpu += p.cpu;
                stats[e].mem += p.privateWs;
            }
        }
    }

    auto cmp = [&](int a, int b) {
        const AutoEntry &ea = scan.entries[a], &eb = scan.entries[b];
        if (specs)
            for (int n = 0; n < specs->SpecsCount; ++n) {
                const auto& s = specs->Specs[n];
                int c = 0;
                switch (s.ColumnUserID) {
                    case AName: c = _stricmp(ea.name.c_str(), eb.name.c_str()); break;
                    case AState: c = StateText(ea).compare(StateText(eb)); break;
                    case AProcs: c = Cmp(stats[a].count, stats[b].count); break;
                    case ACpu: c = Cmp(stats[a].cpu, stats[b].cpu); break;
                    case AMem: c = Cmp(stats[a].mem, stats[b].mem); break;
                    case APublisher: c = Cmp(ea.sigState, eb.sigState) ? Cmp(ea.sigState, eb.sigState) : _stricmp(ea.signer.c_str(), eb.signer.c_str()); break;
                    case ACommand: c = _stricmp(ea.command.c_str(), eb.command.c_str()); break;
                    case ALocation: c = _stricmp(ea.location.c_str(), eb.location.c_str()); break;
                }
                if (c) return s.SortDirection == ImGuiSortDirection_Ascending ? c < 0 : c > 0;
            }
        return a < b;
    };
    if (specs) specs->SpecsDirty = false;

    int shownTotal = 0;
    for (int c = 0; c < (int)scan.categories.size(); ++c) {
        const AutoCategory& cat = scan.categories[c];
        std::vector<int> items;
        int hidden = 0;
        for (int e = 0; e < (int)scan.entries.size(); ++e) {
            const AutoEntry& en = scan.entries[e];
            if (en.category != c) continue;
            if (autoHideMs_ && en.microsoft) { ++hidden; continue; }
            if (!filterLower_.empty() && en.search.find(filterLower_) == std::string::npos) continue;
            items.push_back(e);
        }
        if (items.empty() && cat.note.empty()) continue;
        std::sort(items.begin(), items.end(), cmp);
        shownTotal += (int)items.size();

        // Category row
        ImGui::TableNextRow();
        ImGui::TableSetBgColor(ImGuiTableBgTarget_RowBg0, ImGui::GetColorU32(ImVec4(0.20f, 0.30f, 0.45f, 0.35f)));
        ImGui::TableSetColumnIndex(AName);
        ImGui::PushID(1000000 + c);
        const bool open = !autoCollapsedCat_.count(c);
        const ImVec2 catPos = ImGui::GetCursorScreenPos();
        if (ImGui::Selectable("##cat", false, ImGuiSelectableFlags_SpanAllColumns | ImGuiSelectableFlags_AllowOverlap))
            if (!autoCollapsedCat_.erase(c)) autoCollapsedCat_.insert(c);
        ImGui::SetCursorScreenPos(catPos);
        ImGui::TextColored(kColCategory, "%s %s", open ? "▼" : "▶", cat.title.c_str());
        if (ItemHoveredRaw()) ImGui::SetTooltip("%s", cat.location.c_str());
        ImGui::TableSetColumnIndex(AState);
        if (!cat.note.empty()) ImGui::TextColored(kColWarn, "%s", cat.note.c_str());
        else if (hidden) ImGui::TextDisabled("%zu (+%d от Microsoft скрыто)", items.size(), hidden);
        else ImGui::TextDisabled("%zu", items.size());
        ImGui::PopID();
        if (!open) continue;

        for (int ei : items) {
            const AutoEntry& e = scan.entries[ei];
            const bool hasProcs = !entryProcs[ei].empty();
            const bool expanded = hasProcs && autoExpanded_.count(ei);
            ImGui::TableNextRow();
            ImGui::PushID(ei);
            ImGui::TableSetColumnIndex(AName);
            const ImVec2 cell = ImGui::GetCursorScreenPos();
            if (ImGui::Selectable("##row", autoSel_ == ei,
                                  ImGuiSelectableFlags_SpanAllColumns | ImGuiSelectableFlags_AllowOverlap |
                                      ImGuiSelectableFlags_AllowDoubleClick)) {
                autoSel_ = ei;
                if (hasProcs && ImGui::IsMouseDoubleClicked(ImGuiMouseButton_Left) && !autoExpanded_.erase(ei))
                    autoExpanded_.insert(ei);
            }
            if (ImGui::IsItemHovered() && ImGui::IsMouseReleased(ImGuiMouseButton_Right)) {
                autoSel_ = autoCtx_ = ei;
                openAutoCtx_ = true;
            }
            ImGui::SetCursorScreenPos(cell);
            const float x0 = ImGui::GetCursorPosX() + em;
            ImGui::SetCursorPosX(x0);
            if (hasProcs) {
                ImGui::TextDisabled(expanded ? "▼" : "▶");
                if (ItemClickedRaw() && !autoExpanded_.erase(ei)) autoExpanded_.insert(ei);
                ImGui::SameLine();
            }
            ImGui::SetCursorPosX(x0 + arrowW + spacing);
            if (!e.fileExists || !e.risk.empty()) ImGui::TextColored(kColErr, "%s", e.name.c_str());
            else if (!e.enabled) ImGui::TextDisabled("%s", e.name.c_str());
            else ImGui::TextUnformatted(e.name.c_str());
            if (ItemHoveredRaw()) DrawAutoTooltip(e);
            if (!e.risk.empty()) {
                ImGui::SameLine();
                ImGui::TextColored(theme::kRed, "%s", theme::kIconWarning);
                if (ItemHoveredRaw()) ImGui::SetTooltip("Опасно: %s", e.risk.c_str());
            }

            ImGui::TableSetColumnIndex(AState);
            const std::string st = StateText(e);
            if (e.enabled) ImGui::TextUnformatted(st.c_str());
            else ImGui::TextDisabled("%s", st.c_str());
            ImGui::TableSetColumnIndex(AProcs);
            if (stats[ei].count) TextRightF("%.0f", stats[ei].count);
            else TextRight(e.host.empty() ? "—" : "?");
            ImGui::TableSetColumnIndex(ACpu);
            if (stats[ei].count) TextRightF("%.1f%%", stats[ei].cpu);
            ImGui::TableSetColumnIndex(AMem);
            if (stats[ei].count) TextRight(FormatBytes(stats[ei].mem).c_str());
            ImGui::TableSetColumnIndex(APublisher);
            {
                const SigInfo sig{(SigState)e.sigState, e.signer};
                if (sig.Trusted()) ImGui::TextColored(theme::kGreen, "%s", sig.signer.c_str());
                else if (sig.Checked()) ImGui::TextColored(theme::kRed, "%s", signature::StateText(sig.state));
                else ImGui::TextDisabled("—");
            }
            ImGui::TableSetColumnIndex(ACommand);
            ImGui::TextDisabled("%s", e.command.c_str());
            if (ImGui::TableSetColumnIndex(ALocation)) ImGui::TextDisabled("%s", e.location.c_str());
            ImGui::PopID();

            if (!expanded) continue;
            for (int pi : entryProcs[ei]) {
                const ProcInfo& p = procs[pi];
                ImGui::TableNextRow();
                ImGui::PushID(2000000 + (int)p.pid);
                ImGui::TableSetColumnIndex(AName);
                const ImVec2 pc = ImGui::GetCursorScreenPos();
                ImGui::Selectable("##proc", false, ImGuiSelectableFlags_SpanAllColumns | ImGuiSelectableFlags_AllowOverlap);
                if (ImGui::IsItemHovered() && ImGui::IsMouseReleased(ImGuiMouseButton_Right)) OpenContextMenu(MakeTarget(p));
                ImGui::SetCursorScreenPos(pc);
                ImGui::SetCursorPosX(x0 + arrowW + spacing + em);
                ImGui::Text("%s  (PID %u)", p.name.c_str(), p.pid);
                if (ItemHoveredRaw()) DrawProcTooltip(p, nullptr);
                ImGui::TableSetColumnIndex(AState);
                ImGui::TextDisabled("работает");
                ImGui::TableSetColumnIndex(ACpu);
                TextRightF("%.1f%%", p.cpu);
                ImGui::TableSetColumnIndex(AMem);
                TextRight(FormatBytes(p.privateWs).c_str());
                if (ImGui::TableSetColumnIndex(ALocation)) ImGui::TextDisabled("запущен из: %s", ParentChain(p).c_str());
                ImGui::PopID();
            }
        }
    }
    if (shownTotal == 0) {
        ImGui::TableNextRow();
        ImGui::TableSetColumnIndex(AName);
        ImGui::TextDisabled("Ничего не найдено");
    }
    ImGui::EndTable();
}

void Ui::DrawAutorunsByProcess() {
    const AutoScan& scan = *autoScan_;
    const auto& procs = snap_->procs;
    const auto& groups = snap_->groups;
    const float em = ImGui::GetFontSize();
    const float arrowW = ImGui::CalcTextSize("▶").x;
    const float spacing = ImGui::GetStyle().ItemSpacing.x;

    // One row per "launched" process: the root of each app (its parent runs a
    // different exe). CPU/RAM include the same-exe processes under it.
    std::vector<int> roots;
    std::vector<float> cpu(procs.size(), 0);
    std::vector<uint64_t> mem(procs.size(), 0);
    std::vector<int> sub(procs.size(), 0);
    for (int i = 0; i < (int)procs.size(); ++i) {
        int r = i;
        for (int d = 0; d < 64 && procs[r].parent >= 0 && procs[procs[r].parent].group == procs[r].group; ++d) r = procs[r].parent;
        cpu[r] += procs[i].cpu;
        mem[r] += procs[i].privateWs;
        sub[r]++;
        if (r == i) roots.push_back(i);
    }
    auto visibleEntries = [&](int pi) {
        std::vector<int> out;
        auto it = autoEntriesByProc_.find(pi);
        if (it != autoEntriesByProc_.end())
            for (int e : it->second)
                if (!(autoHideMs_ && scan.entries[e].microsoft)) out.push_back(e);
        return out;
    };
    auto originText = [&](int pi, const std::vector<int>& ents) {
        if (ents.empty()) {
            auto it = autoEntriesByProc_.find(pi);
            if (it != autoEntriesByProc_.end() && !it->second.empty()) {
                const AutoEntry& e = scan.entries[it->second.front()];
                return "Автозагрузка: " + scan.categories[e.category].title.substr(0, scan.categories[e.category].title.find(" —")) +
                       " (" + std::to_string(it->second.size()) + ")";
            }
            return ProcessOrigin(procs[pi]);
        }
        const AutoEntry& e = scan.entries[ents.front()];
        std::string s = scan.categories[e.category].title;
        s = s.substr(0, s.find(" —")) + ": " + e.name;
        if (ents.size() > 1) s += "  (+" + std::to_string(ents.size() - 1) + ")";
        return s;
    };

    std::vector<int> rows;
    for (int r : roots) {
        const ProcInfo& p = procs[r];
        const std::string& key = p.group >= 0 ? groups[p.group].key : p.nameLower;
        const auto ents = visibleEntries(r);
        if (autoHideMs_ && ents.empty() && (UnderWindowsDir(key) || p.pid <= 4 || p.path.empty())) continue;
        if (!filterLower_.empty()) {
            bool m = p.nameLower.find(filterLower_) != std::string::npos || key.find(filterLower_) != std::string::npos;
            for (int e : ents) m = m || scan.entries[e].search.find(filterLower_) != std::string::npos;
            if (!m) continue;
        }
        rows.push_back(r);
    }

    const ImGuiTableFlags flags = ImGuiTableFlags_Resizable | ImGuiTableFlags_Reorderable | ImGuiTableFlags_Hideable |
                                  ImGuiTableFlags_Sortable | ImGuiTableFlags_RowBg | ImGuiTableFlags_BordersInnerV |
                                  ImGuiTableFlags_ScrollY | ImGuiTableFlags_SizingFixedFit;
    if (!ImGui::BeginTable("auto_proc", 6, flags)) return;
    ImGui::TableSetupScrollFreeze(0, 1);
    ImGui::TableSetupColumn("Процесс", ImGuiTableColumnFlags_WidthFixed | ImGuiTableColumnFlags_NoHide, 16 * em, PName);
    ImGui::TableSetupColumn("PID", ImGuiTableColumnFlags_WidthFixed, 4 * em, PPid);
    ImGui::TableSetupColumn("ЦП", ImGuiTableColumnFlags_WidthFixed | ImGuiTableColumnFlags_DefaultSort | ImGuiTableColumnFlags_PreferSortDescending,
                            4.5f * em, PCpu);
    ImGui::TableSetupColumn("Память", ImGuiTableColumnFlags_WidthFixed | ImGuiTableColumnFlags_PreferSortDescending, 6 * em, PMem);
    ImGui::TableSetupColumn("Откуда запущен", ImGuiTableColumnFlags_WidthFixed, 24 * em, POrigin);
    ImGui::TableSetupColumn("Цепочка запуска", ImGuiTableColumnFlags_WidthStretch, 0, PChain);
    theme::HeadersRow();
    if (ImGuiTableSortSpecs* specs = ImGui::TableGetSortSpecs()) {
        std::sort(rows.begin(), rows.end(), [&](int a, int b) {
            for (int n = 0; n < specs->SpecsCount; ++n) {
                const auto& s = specs->Specs[n];
                int c = 0;
                switch (s.ColumnUserID) {
                    case PName: c = procs[a].nameLower.compare(procs[b].nameLower); break;
                    case PPid: c = Cmp(procs[a].pid, procs[b].pid); break;
                    case PCpu: c = Cmp(cpu[a], cpu[b]); break;
                    case PMem: c = Cmp(mem[a], mem[b]); break;
                    case POrigin: c = originText(a, visibleEntries(a)).compare(originText(b, visibleEntries(b))); break;
                    case PChain: c = ParentChain(procs[a]).compare(ParentChain(procs[b])); break;
                }
                if (c) return s.SortDirection == ImGuiSortDirection_Ascending ? c < 0 : c > 0;
            }
            return a < b;
        });
        specs->SpecsDirty = false;
    }

    for (int r : rows) {
        const ProcInfo& p = procs[r];
        const auto ents = visibleEntries(r);
        const uint64_t key = TreeKey(p);
        const bool expanded = !ents.empty() && autoProcExpanded_.count(key);
        ImGui::TableNextRow();
        ImGui::PushID((int)p.pid);
        ImGui::TableSetColumnIndex(PName);
        const ImVec2 cell = ImGui::GetCursorScreenPos();
        if (ImGui::Selectable("##row", false,
                              ImGuiSelectableFlags_SpanAllColumns | ImGuiSelectableFlags_AllowOverlap |
                                  ImGuiSelectableFlags_AllowDoubleClick) &&
            !ents.empty() && ImGui::IsMouseDoubleClicked(ImGuiMouseButton_Left) && !autoProcExpanded_.erase(key))
            autoProcExpanded_.insert(key);
        if (ImGui::IsItemHovered() && ImGui::IsMouseReleased(ImGuiMouseButton_Right)) OpenContextMenu(MakeTarget(p));
        ImGui::SetCursorScreenPos(cell);
        const float x0 = ImGui::GetCursorPosX();
        if (!ents.empty()) {
            ImGui::TextDisabled(expanded ? "▼" : "▶");
            if (ItemClickedRaw() && !autoProcExpanded_.erase(key)) autoProcExpanded_.insert(key);
            ImGui::SameLine();
        }
        ImGui::SetCursorPosX(x0 + arrowW + spacing);
        const std::string label = p.group >= 0 ? groups[p.group].displayName : p.name;
        if (sub[r] > 1) ImGui::Text("%s  ×%d", label.c_str(), sub[r]);
        else ImGui::TextUnformatted(label.c_str());
        if (ItemHoveredRaw()) DrawProcTooltip(p, label.c_str());
        ImGui::TableSetColumnIndex(PPid);
        TextRightF("%.0f", (double)p.pid);
        ImGui::TableSetColumnIndex(PCpu);
        TextRightF("%.1f%%", cpu[r]);
        ImGui::TableSetColumnIndex(PMem);
        TextRight(FormatBytes(mem[r]).c_str());
        ImGui::TableSetColumnIndex(POrigin);
        const std::string origin = originText(r, ents);
        if (!ents.empty()) ImGui::TextColored(kColNew, "%s", origin.c_str());
        else ImGui::TextUnformatted(origin.c_str());
        if (ImGui::TableSetColumnIndex(PChain)) ImGui::TextDisabled("%s", ParentChain(p).c_str());
        ImGui::PopID();

        if (!expanded) continue;
        for (int ei : ents) {
            const AutoEntry& e = scan.entries[ei];
            ImGui::TableNextRow();
            ImGui::PushID(3000000 + ei);
            ImGui::TableSetColumnIndex(PName);
            const ImVec2 ec = ImGui::GetCursorScreenPos();
            ImGui::Selectable("##entry", autoSel_ == ei, ImGuiSelectableFlags_SpanAllColumns | ImGuiSelectableFlags_AllowOverlap);
            if (ImGui::IsItemHovered() && ImGui::IsMouseReleased(ImGuiMouseButton_Right)) {
                autoSel_ = autoCtx_ = ei;
                openAutoCtx_ = true;
            }
            ImGui::SetCursorScreenPos(ec);
            ImGui::SetCursorPosX(x0 + arrowW + spacing + em);
            ImGui::TextUnformatted(e.name.c_str());
            if (ItemHoveredRaw()) DrawAutoTooltip(e);
            ImGui::TableSetColumnIndex(POrigin);
            ImGui::TextDisabled("%s", scan.categories[e.category].title.c_str());
            if (ImGui::TableSetColumnIndex(PChain)) ImGui::TextDisabled("%s", e.command.c_str());
            ImGui::PopID();
        }
    }
    if (rows.empty()) {
        ImGui::TableNextRow();
        ImGui::TableSetColumnIndex(PName);
        ImGui::TextDisabled("Ничего не найдено");
    }
    ImGui::EndTable();
}

void Ui::DrawAutoPopup() {
    if (openAutoCtx_) {
        ImGui::OpenPopup("auto_ctx");
        openAutoCtx_ = false;
    }
    if (!autoScan_ || autoCtx_ < 0 || autoCtx_ >= (int)autoScan_->entries.size()) return;
    if (!ImGui::BeginPopup("auto_ctx")) return;
    AutoEntry& e = autoScan_->entries[autoCtx_];
    ImGui::TextDisabled("%s", e.name.c_str());
    ImGui::Separator();
    if (e.canToggle) {
        const bool allowed = !e.toggleNeedsAdmin || autoScan_->elevated;
        std::string label = e.enabled ? "Отключить автозапуск" : "Включить автозапуск";
        if (!allowed) label += " (нужны права администратора)";
        if (ImGui::MenuItem(label.c_str(), nullptr, false, allowed)) {
            std::string err;
            if (SetStartupApproved(e, !e.enabled, err))
                SetStatus(e.enabled ? "Автозапуск включён: " + e.name : "Автозапуск отключён: " + e.name, false);
            else
                SetStatus(err, true);
        }
    }
    const std::vector<int> ps = EntryProcs(autoCtx_);
    if (ImGui::MenuItem("Показать процесс", nullptr, false, !ps.empty()))
        GoToProcess(snap_->procs[ps.front()].pid, snap_->procs[ps.front()].createTime);
    ImGui::Separator();
    if (ImGui::MenuItem("Открыть в редакторе реестра", nullptr, false, !e.regKey.empty())) OpenInRegedit(e.regKey);
    if (e.kind == AutoKind::StartupFolder && ImGui::MenuItem("Показать ярлык в папке автозагрузки")) {
        const std::wstring args = L"/select,\"" + e.file + L"\"";
        ShellExecuteW(nullptr, L"open", L"explorer.exe", args.c_str(), nullptr, SW_SHOWNORMAL);
    }
    if (ImGui::MenuItem("Открыть расположение файла", nullptr, false, e.fileExists && !e.exePath.empty())) {
        const std::wstring args = L"/select,\"" + FromUtf8(e.exePath) + L"\"";
        ShellExecuteW(nullptr, L"open", L"explorer.exe", args.c_str(), nullptr, SW_SHOWNORMAL);
    }
    if (e.kind == AutoKind::Task && ImGui::MenuItem("Открыть Планировщик заданий"))
        ShellExecuteW(nullptr, L"open", L"taskschd.msc", nullptr, nullptr, SW_SHOWNORMAL);
    if (e.kind == AutoKind::Service && e.servicePid != 0 && ImGui::MenuItem("Открыть «Службы»"))
        ShellExecuteW(nullptr, L"open", L"services.msc", nullptr, nullptr, SW_SHOWNORMAL);
    ImGui::Separator();
    if (ImGui::MenuItem("Копировать команду", nullptr, false, !e.command.empty())) ImGui::SetClipboardText(e.command.c_str());
    if (ImGui::MenuItem("Копировать путь к файлу", nullptr, false, !e.exePath.empty())) ImGui::SetClipboardText(e.exePath.c_str());
    if (ImGui::MenuItem("Копировать расположение")) ImGui::SetClipboardText(e.location.c_str());
    ImGui::EndPopup();
}
