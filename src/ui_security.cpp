// "Security" page: miner / malware findings, clipboard (Ctrl+C) watchers,
// global hotkeys, foreign DLLs, and the persistent 7-day log.
#include "ui.h"

#include <shellapi.h>

#include <algorithm>
#include <ctime>

#include "security.h"
#include "signature.h"
#include "ui_helpers.h"
#include "ui_theme.h"
#include "util.h"

using namespace uih;

namespace {

ImVec4 SeverityColor(int sev) {
    return sev >= 3 ? theme::kRed : sev == 2 ? theme::kYellow : theme::kTextDim;
}
const char* SeverityName(int sev) { return sev >= 3 ? "высокий" : sev == 2 ? "средний" : "инфо"; }

std::string Ago(int64_t t) {
    const int64_t d = (int64_t)std::time(nullptr) - t;
    if (d < 86400) return FormatClock(t) + "  (" + FormatDuration(d) + " назад)";
    time_t tt = (time_t)t;
    tm lt{};
    localtime_s(&lt, &tt);
    char b[32];
    strftime(b, sizeof(b), "%d.%m %H:%M", &lt);
    return b;
}

void Section(const char* title, const char* hint = nullptr) {
    ImGui::Dummy(ImVec2(0, 6 * theme::Scale()));
    theme::Title(title, 1.08f);
    if (hint) {
        ImGui::PushFont(nullptr, ImGui::GetStyle().FontSizeBase * 0.88f);
        ImGui::PushTextWrapPos(0);
        ImGui::TextDisabled("%s", hint);
        ImGui::PopTextWrapPos();
        ImGui::PopFont();
    }
}

}  // namespace

const ProcInfo* Ui::FindProc(uint32_t pid, uint64_t create) const {
    if (!snap_) return nullptr;
    for (const ProcInfo& p : snap_->procs)
        if (p.pid == pid && (create == 0 || p.createTime == create)) return &p;
    return nullptr;
}

// Small warning sign after a process name; tooltip lists the reasons.
void Ui::SuspicionBadge(uint32_t bits) {
    int sev = 0;
    const std::string text = SuspicionText(bits, &sev);
    if (sev < 2) return;
    ImGui::SameLine();
    ImGui::TextColored(SeverityColor(sev), "%s", theme::kIconWarning);
    if (ItemHoveredRaw()) ImGui::SetTooltip("Подозрительно: %s", text.c_str());
}

void Ui::DrawSecurityPage() {
    const Snapshot& s = *snap_;
    const float em = ImGui::GetFontSize();
    const float sc = dpiScale_;

    ImGui::BeginChild("##sec_scroll", ImVec2(0, 0), ImGuiChildFlags_None, ImGuiWindowFlags_NoBackground);

    // --- Summary chips
    int high = 0, warn = 0;
    for (const Finding& f : s.findings) {
        if (f.severity >= 3) ++high;
        else if (f.severity == 2) ++warn;
    }
    auto chip = [&](const ImVec4& col, const char* icon, const std::string& text) {
        ImGui::PushStyleColor(ImGuiCol_Button, theme::kHover);
        ImGui::PushStyleColor(ImGuiCol_ButtonHovered, theme::kHover);
        ImGui::PushStyleColor(ImGuiCol_ButtonActive, theme::kHover);
        ImGui::PushStyleColor(ImGuiCol_Text, col);
        theme::PillButton((std::string(icon) + "  " + text).c_str());
        ImGui::PopStyleColor(4);
        ImGui::SameLine();
    };
    char b[160];
    if (high + warn == 0) chip(theme::kGreen, "", "Угроз не найдено");
    else {
        snprintf(b, sizeof(b), "Высокий риск: %d   ·   средний: %d", high, warn);
        chip(high ? theme::kRed : theme::kYellow, theme::kIconWarning, b);
    }
    snprintf(b, sizeof(b), "Неучтённая нагрузка ЦП: %.0f%%", s.hiddenCpu);
    chip(s.hiddenCpu >= 15 ? theme::kRed : theme::kTextDim, theme::kIconCpu, b);
    snprintf(b, sizeof(b), "Копирований с запуска: %d", s.clipChanges);
    chip(theme::kTextDim, "", b);
    snprintf(b, sizeof(b), "Ctrl+C: %s   Ctrl+V: %s", s.ctrlCTaken ? "занята" : "свободна", s.ctrlVTaken ? "занята" : "свободна");
    chip(s.ctrlCTaken || s.ctrlVTaken ? theme::kYellow : theme::kTextDim, "", b);
    ImGui::NewLine();

    const ImGuiTableFlags tflags = ImGuiTableFlags_RowBg | ImGuiTableFlags_Resizable | ImGuiTableFlags_SizingFixedFit |
                                   ImGuiTableFlags_BordersInnerV;

    // --- Active findings
    Section("Сейчас", "Майнеры выдают себя командной строкой, соединением с пулом, маскировкой под системные файлы и "
                      "нагрузкой в фоне — особенно когда вы не за компьютером. Правая кнопка по строке — действия с процессом.");
    if (s.findings.empty()) {
        ImGui::TextColored(theme::kGreen, "Активных находок нет.");
    } else if (ImGui::BeginTable("sec_active", 5, tflags)) {
        ImGui::TableSetupColumn("Риск", ImGuiTableColumnFlags_WidthFixed, 5.5f * em);
        ImGui::TableSetupColumn("Что найдено", ImGuiTableColumnFlags_WidthFixed, 17 * em);
        ImGui::TableSetupColumn("Процесс", ImGuiTableColumnFlags_WidthFixed, 13 * em);
        ImGui::TableSetupColumn("Подробности", ImGuiTableColumnFlags_WidthStretch);
        ImGui::TableSetupColumn("С", ImGuiTableColumnFlags_WidthFixed, 11 * em);
        theme::HeadersRow();
        int row = 0;
        for (const Finding& f : s.findings) {
            ImGui::TableNextRow();
            ImGui::PushID(row++);
            ImGui::TableSetColumnIndex(0);
            const ProcInfo* p = f.pid ? FindProc(f.pid, f.create) : nullptr;
            const ImVec2 cell = ImGui::GetCursorScreenPos();
            ImGui::Selectable("##f", false, ImGuiSelectableFlags_SpanAllColumns | ImGuiSelectableFlags_AllowOverlap);
            if (ImGui::IsItemHovered() && ImGui::IsMouseReleased(ImGuiMouseButton_Right) && p) OpenContextMenu(MakeTarget(*p));
            if (ImGui::IsItemHovered() && ImGui::IsMouseDoubleClicked(ImGuiMouseButton_Left) && p) GoToProcess(p->pid, p->createTime);
            ImGui::SetCursorScreenPos(cell);
            ImGui::TextColored(SeverityColor(f.severity), "● %s", SeverityName(f.severity));
            ImGui::TableSetColumnIndex(1);
            ImGui::TextUnformatted(f.title.c_str());
            ImGui::TableSetColumnIndex(2);
            if (p) ImGui::Text("%s (%u)", f.name.c_str(), f.pid);
            else ImGui::TextDisabled("%s", f.name.empty() ? "—" : f.name.c_str());
            if (!f.exe.empty() && ItemHoveredRaw()) ImGui::SetTooltip("%s", f.exe.c_str());
            ImGui::TableSetColumnIndex(3);
            ImGui::PushTextWrapPos(0);
            ImGui::TextDisabled("%s", f.detail.c_str());
            ImGui::PopTextWrapPos();
            ImGui::TableSetColumnIndex(4);
            ImGui::TextDisabled("%s", Ago(f.time).c_str());
            ImGui::PopID();
        }
        ImGui::EndTable();
    }

    // --- Clipboard
    Section("Буфер обмена (Ctrl+C)",
            "Кто записывает в буфер при каждом копировании и кто открывает его сразу после. Клиппер — вирус, который "
            "подменяет скопированный адрес кошелька своим; такая подмена поднимается как находка высокого риска. "
            "Содержимое буфера не сохраняется. Список тех, кто подписан на буфер или держит низкоуровневый хук "
            "клавиатуры, Windows без драйвера не отдаёт — поэтому здесь видны те, кто реально трогал буфер.");
    std::vector<ClipActor> actors = s.clipActors;
    std::sort(actors.begin(), actors.end(), [](const ClipActor& a, const ClipActor& b) {
        return a.reads + a.writes > b.reads + b.writes;
    });
    if (actors.empty()) {
        ImGui::TextDisabled("Пока ничего не копировали после запуска minitasks.");
    } else if (ImGui::BeginTable("sec_clip", 6, tflags)) {
        ImGui::TableSetupColumn("Процесс", ImGuiTableColumnFlags_WidthFixed, 14 * em);
        ImGui::TableSetupColumn("PID", ImGuiTableColumnFlags_WidthFixed, 4 * em);
        ImGui::TableSetupColumn("Записал", ImGuiTableColumnFlags_WidthFixed, 5 * em);
        ImGui::TableSetupColumn("Прочитал сразу", ImGuiTableColumnFlags_WidthFixed, 7.5f * em);
        ImGui::TableSetupColumn("Последний раз", ImGuiTableColumnFlags_WidthFixed, 11 * em);
        ImGui::TableSetupColumn("Подпись / путь", ImGuiTableColumnFlags_WidthStretch);
        theme::HeadersRow();
        for (const ClipActor& a : actors) {
            ImGui::TableNextRow();
            ImGui::PushID((int)a.pid);
            ImGui::TableSetColumnIndex(0);
            const ProcInfo* p = FindProc(a.pid, 0);
            ImGui::Selectable(a.name.c_str(), false, ImGuiSelectableFlags_SpanAllColumns);
            if (ImGui::IsItemHovered() && ImGui::IsMouseReleased(ImGuiMouseButton_Right) && p) OpenContextMenu(MakeTarget(*p));
            if (p) SuspicionBadge(p->suspicion);
            ImGui::TableSetColumnIndex(1);
            TextRightF("%.0f", (double)a.pid);
            ImGui::TableSetColumnIndex(2);
            TextRightF("%.0f", (double)a.writes);
            ImGui::TableSetColumnIndex(3);
            TextRightF("%.0f", (double)a.reads);
            ImGui::TableSetColumnIndex(4);
            ImGui::TextDisabled("%s", Ago(std::max(a.lastRead, a.lastWrite)).c_str());
            ImGui::TableSetColumnIndex(5);
            const SigInfo sig = signature::Lookup(FromUtf8(a.exe));
            if (sig.Trusted()) ImGui::TextColored(theme::kGreen, " %s", sig.signer.c_str());
            else if (sig.Checked()) ImGui::TextColored(theme::kRed, "%s", signature::StateText(sig.state));
            ImGui::SameLine();
            ImGui::TextDisabled("%s", a.exe.empty() ? (p ? "" : "процесс завершился") : a.exe.c_str());
            ImGui::PopID();
        }
        ImGui::EndTable();
    }

    // --- Hooks
    Section("Перехват клавиатуры",
            "Глобальные горячие клавиши проверяются пробной регистрацией. Программы с хуком клавиатуры через DLL "
            "подгружают её во все окна — в том числе в minitasks; ниже все DLL не из Windows внутри minitasks.");
    ImGui::Text("Ctrl+C как глобальная горячая клавиша: ");
    ImGui::SameLine(0, 0);
    ImGui::TextColored(s.ctrlCTaken ? theme::kYellow : theme::kGreen, "%s", s.ctrlCTaken ? "занята другой программой" : "свободна");
    ImGui::Text("Ctrl+V как глобальная горячая клавиша: ");
    ImGui::SameLine(0, 0);
    ImGui::TextColored(s.ctrlVTaken ? theme::kYellow : theme::kGreen, "%s", s.ctrlVTaken ? "занята другой программой" : "свободна");
    if (s.injectedModules.empty()) {
        ImGui::TextColored(theme::kGreen, "Чужих DLL внутри minitasks нет.");
    } else {
        ImGui::Text("Чужие DLL внутри minitasks (%zu):", s.injectedModules.size());
        for (const std::string& m : s.injectedModules) {
            const bool bad = m.find("без подписи") != std::string::npos || m.find("недействительна") != std::string::npos;
            ImGui::TextColored(bad ? theme::kRed : theme::kTextDim, "   %s", m.c_str());
        }
    }

    // --- Log
    Section("Журнал за 7 дней", "Находки и события нагрузки сохраняются на диск: видно, что происходило ночью или до перезагрузки.");
    static bool onlyImportant = true;
    ImGui::Checkbox("Только важное (без событий нагрузки)", &onlyImportant);
    ImGui::SameLine();
    if (theme::PillButton("Папка журнала")) {
        CreateDirectoryW(LaunchLogDir().c_str(), nullptr);
        ShellExecuteW(nullptr, L"open", LaunchLogDir().c_str(), nullptr, nullptr, SW_SHOWNORMAL);
    }
    const auto& log = s.findingLog;
    int shown = 0;
    if (log && ImGui::BeginTable("sec_log", 4, tflags)) {
        ImGui::TableSetupColumn("Когда", ImGuiTableColumnFlags_WidthFixed, 11 * em);
        ImGui::TableSetupColumn("Риск", ImGuiTableColumnFlags_WidthFixed, 5.5f * em);
        ImGui::TableSetupColumn("Процесс", ImGuiTableColumnFlags_WidthFixed, 13 * em);
        ImGui::TableSetupColumn("Что", ImGuiTableColumnFlags_WidthStretch);
        theme::HeadersRow();
        for (auto it = log->rbegin(); it != log->rend() && shown < 300; ++it) {
            const Finding& f = *it;
            if (onlyImportant && f.severity < 2) continue;
            if (!filterLower_.empty() && LowerUtf8(f.name + " " + f.title + " " + f.detail + " " + f.exe).find(filterLower_) == std::string::npos)
                continue;
            ++shown;
            ImGui::TableNextRow();
            ImGui::TableSetColumnIndex(0);
            ImGui::TextDisabled("%s", Ago(f.time).c_str());
            ImGui::TableSetColumnIndex(1);
            ImGui::TextColored(SeverityColor(f.severity), "● %s", SeverityName(f.severity));
            ImGui::TableSetColumnIndex(2);
            ImGui::TextUnformatted(f.name.c_str());
            if (!f.exe.empty() && ItemHoveredRaw()) ImGui::SetTooltip("%s", f.exe.c_str());
            ImGui::TableSetColumnIndex(3);
            ImGui::PushTextWrapPos(0);
            ImGui::Text("%s", f.title.c_str());
            ImGui::SameLine();
            ImGui::TextDisabled("— %s", f.detail.c_str());
            ImGui::PopTextWrapPos();
        }
        ImGui::EndTable();
    }
    if (shown == 0) ImGui::TextDisabled("Записей нет.");
    ImGui::Dummy(ImVec2(0, 10 * sc));
    ImGui::EndChild();
}
