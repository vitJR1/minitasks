// "Settings" page: Telegram-like list of sunken groups; changes apply at once.
#include "ui.h"

#include <shellapi.h>

#include "autostart.h"
#include "elevation.h"
#include "instance.h"
#include "launch_log.h"
#include "monitor.h"
#include "ui_helpers.h"
#include "ui_theme.h"
#include "util.h"

using namespace uih;

void Ui::DrawSettingsPage() {
    const float sc = dpiScale_;
    static const bool elevated = IsElevated();
    if (!settingsFresh_) {  // re-read things that live outside the config when the page is opened
        autostartKind_ = (int)GetAutostart();
        editAutostart_ = autostartKind_ != (int)AutostartKind::None;
        settingsFresh_ = true;
    }

    Settings e = cfg_.settings;
    bool changed = false, commit = false;
    // Sliders apply while dragging and are written to disk on release.
    auto track = [&](bool edited) {
        changed |= edited;
        commit |= ImGui::IsItemDeactivatedAfterEdit();
    };

    ImGui::BeginChild("##settings_scroll", ImVec2(0, 0), ImGuiChildFlags_None, ImGuiWindowFlags_NoBackground);

    theme::BeginSettingsGroup("##g_monitor", "МОНИТОРИНГ");
    theme::SettingRow("Интервал опроса", "Как часто снимать данные о процессах. Реже — меньше нагрузка, чаще — точнее графики.");
    track(theme::SliderInt("##interval", &e.intervalMs, 250, 5000, "%d мс"));
    theme::EndSettingsGroup();

    theme::BeginSettingsGroup("##g_heavy", "КОГДА ПРИЛОЖЕНИЕ СЧИТАЕТСЯ РЕСУРСОЁМКИМ");
    theme::SettingRow("Процессор", "Средняя загрузка за ~10 секунд, в процентах от всей системы.");
    track(theme::SliderFloat("##cpu", &e.cpuThreshold, 5, 100, "%.0f%%"));
    theme::SettingRow("Видеокарта", "Средняя загрузка GPU.");
    track(theme::SliderFloat("##gpu", &e.gpuThreshold, 5, 100, "%.0f%%"));
    theme::SettingRow("…и держится дольше", "Сколько секунд нагрузка ЦП или GPU должна оставаться выше порога.");
    track(theme::SliderInt("##sustain", &e.cpuSustainSec, 5, 600, "%d с"));
    theme::SettingRow("Память больше", "Собственная память приложения (все его процессы вместе).");
    track(theme::SliderInt("##ram", &e.ramThresholdMb, 256, 32768, "%d МБ", true));
    theme::SettingRow("Память растёт быстрее", "Признак утечки: прирост памяти за время ниже.");
    track(theme::SliderInt("##growth", &e.ramGrowthMb, 50, 8192, "+%d МБ", true));
    theme::SettingRow("…за время", nullptr);
    track(theme::SliderInt("##window", &e.ramGrowthWindowMin, 2, 120, "%d мин"));
    theme::EndSettingsGroup();

    theme::BeginSettingsGroup("##g_games", "ИГРЫ И ИСКЛЮЧЕНИЯ");
    theme::SettingRow("Не предупреждать о нагрузке от игр",
                      "Игры узнаются по папкам Steam, Epic, Riot, GOG, Battle.net, Ubisoft, EA, Xbox, \\Games\\ и по "
                      "известным exe. Проверки на майнеры, пулы, маскировку и клипперы работают всегда.");
    if (theme::Toggle("##ignore_games", &e.ignoreGames)) changed = commit = true;
    if (e.ignored.empty()) {
        theme::SettingRow("Ваш список пуст",
                          "Добавить приложение: правая кнопка по нему в любом списке → «Не предупреждать о нагрузке».");
    }
    for (size_t i = 0; i < e.ignored.size(); ++i) {
        const std::string& key = e.ignored[i];
        const size_t slash = key.find_last_of('\\');
        const std::string file = slash == std::string::npos ? key : key.substr(slash + 1);
        theme::SettingRow(file.c_str(), key.c_str());
        ImGui::PushID((int)i);
        if (theme::PillButton("Убрать из списка")) {
            e.ignored.erase(e.ignored.begin() + i);
            changed = commit = true;
            ImGui::PopID();
            break;
        }
        ImGui::PopID();
    }
    theme::EndSettingsGroup();

    theme::BeginSettingsGroup("##g_notify", "УВЕДОМЛЕНИЯ И ЗАПУСК");
    theme::SettingRow("Уведомления в трее", "О ресурсоёмких приложениях и находках раздела «Безопасность».");
    if (theme::Toggle("##notify", &e.notifications)) changed = commit = true;
    const AutostartKind kind = (AutostartKind)autostartKind_;
    const char* autoDesc =
        kind == AutostartKind::Elevated ? "Включён с правами администратора: задача в Планировщике заданий, при входе в Windows "
                                          "без запроса UAC. Видна вся история запусков (ETW)."
        : kind == AutostartKind::Normal ? "Включён без прав администратора: короткие процессы не попадут в историю. "
                                          "Переведите на права администратора кнопкой ниже."
                                        : "Выключен. При включении Windows один раз спросит подтверждение (UAC) — после этого "
                                          "minitasks будет стартовать при входе сразу с правами администратора.";
    theme::SettingRow("Запускать вместе с Windows", autoDesc);
    if (theme::Toggle("##autostart", &editAutostart_)) {
        std::string err;
        if (!SetAutostartAsAdmin(editAutostart_, err)) SetStatus(err, true);
        else SetStatus(editAutostart_ ? "Автозапуск с правами администратора включён" : "Автозапуск выключен", false);
        autostartKind_ = (int)GetAutostart();
        editAutostart_ = autostartKind_ != (int)AutostartKind::None;
    }
    if (kind == AutostartKind::Normal) {
        theme::SettingRow("Обычный автозапуск → с правами администратора", "Один запрос UAC, дальше — без запросов при входе.");
        if (theme::PillButton("Перевести", true)) {
            std::string err;
            if (!SetAutostartAsAdmin(true, err)) SetStatus(err, true);
            else SetStatus("Автозапуск теперь с правами администратора", false);
            autostartKind_ = (int)GetAutostart();
            editAutostart_ = autostartKind_ != (int)AutostartKind::None;
        }
    }
    theme::EndSettingsGroup();

    theme::BeginSettingsGroup("##g_rights", "ПРАВА");
    theme::SettingRow(elevated ? "Запущен с правами администратора" : "Обычный режим",
                      elevated ? "Видна вся история запусков (ETW), все задачи, службы и WMI-подписки."
                               : "Процессы короче ~1 секунды не попадают в историю, часть источников автозагрузки недоступна.");
    if (elevated) {
        ImGui::TextColored(theme::kGreen, "  администратор");
    } else if (theme::PillButton("Перезапустить от администратора", true)) {
        std::string err;
        if (RelaunchElevated(true, err)) PostQuitMessage(0);
        else SetStatus(err, true);
    }
    theme::EndSettingsGroup();

    theme::BeginSettingsGroup("##g_about", "О ПРОГРАММЕ");
    const std::string build = "Сборка от " + FormatBuildStamp(OwnBuildStamp());
    theme::SettingRow("minitasks", build.c_str());
    theme::SettingRow("Файлы программы", "%APPDATA%\\minitasks — настройки, история запусков, журнал находок.");
    if (theme::PillButton("Открыть папку")) {
        const std::wstring dir = LaunchLogDir().substr(0, LaunchLogDir().rfind(L'\\'));
        CreateDirectoryW(dir.c_str(), nullptr);
        ShellExecuteW(nullptr, L"open", dir.c_str(), nullptr, nullptr, SW_SHOWNORMAL);
    }
    theme::SettingRow("Сбросить пороги", "Вернуть значения по умолчанию. Список исключений и автозапуск не меняются.");
    if (theme::PillButton("Сбросить")) {
        Settings d;
        d.ignored = e.ignored;
        d.watched = e.watched;
        d.watchTree = e.watchTree;
        d.ignoreGames = e.ignoreGames;
        d.notifications = e.notifications;
        e = d;
        changed = commit = true;
    }
    theme::EndSettingsGroup();
    ImGui::Dummy(ImVec2(0, 12 * sc));
    ImGui::EndChild();

    if (changed) {
        e.Clamp();
        cfg_.settings = e;
        mon_.SetSettings(e);
    }
    if (commit) cfg_.Save();
}
