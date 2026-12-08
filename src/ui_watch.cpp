// "Отслеживание" page: what a chosen app spends and what it talks to.
#include "ui.h"

#include <algorithm>
#include <ctime>

#include "app_watch.h"
#include "elevation.h"
#include "monitor.h"
#include "ui_helpers.h"
#include "ui_theme.h"
#include "util.h"

using namespace uih;

namespace {

enum DCol : ImGuiID { DName = 0, DType, DAnswer, DStatus, DCount, DFirst, DLast };
enum ECol : ImGuiID { EHost = 0, EAddr, EPort, EProto, ERecv, ESend, ETotal, EConns, ELast };
enum CCol : ImGuiID { CTime = 0, CName, CPid, CCmd, CState };

// "14:05:31" today, "08.12 14:05" earlier.
std::string When(int64_t t) {
    if (t <= 0) return "—";
    const time_t tt = (time_t)t, now = time(nullptr);
    tm a{}, b{};
    localtime_s(&a, &tt);
    localtime_s(&b, &now);
    char buf[32];
    if (a.tm_yday == b.tm_yday && a.tm_year == b.tm_year) strftime(buf, sizeof(buf), "%H:%M:%S", &a);
    else strftime(buf, sizeof(buf), "%d.%m %H:%M", &a);
    return buf;
}

const char* PortName(uint16_t port, uint8_t proto) {
    switch (port) {
        case 443: return proto == 17 ? "QUIC" : "HTTPS";
        case 80: return "HTTP";
        case 53: return "DNS";
        case 853: return "DoT";
        case 123: return "NTP";
        case 22: return "SSH";
        case 25: case 465: case 587: return "SMTP";
        case 993: return "IMAPS";
        case 3478: case 3479: case 19302: return "STUN";
        case 5228: return "Google Push";
        case 5222: case 5223: return "XMPP/Push";
        case 1900: return "SSDP";
        case 5353: return "mDNS";
        case 3389: return "RDP";
        case 27015: case 27036: return "Steam";
        default: return "";
    }
}

std::string CpuTimeText(double sec) {
    if (sec < 60) {
        char b[32];
        snprintf(b, sizeof(b), "%.1f с", sec);
        return b;
    }
    return FormatDuration((int64_t)sec);
}

std::string MemText(float mb) {
    char b[32];
    if (mb >= 1024) snprintf(b, sizeof(b), "%.2f ГБ", mb / 1024);
    else snprintf(b, sizeof(b), "%.0f МБ", mb);
    return b;
}

template <class T, class Cmp>
void SortBySpecs(std::vector<const T*>& rows, ImGuiTableSortSpecs* specs, Cmp cmp) {
    if (!specs || specs->SpecsCount == 0) return;
    const ImGuiTableColumnSortSpecs& sp = specs->Specs[0];
    const bool desc = sp.SortDirection == ImGuiSortDirection_Descending;
    std::stable_sort(rows.begin(), rows.end(), [&](const T* a, const T* b) {
        const int c = cmp(*a, *b, sp.ColumnUserID);
        return desc ? c > 0 : c < 0;
    });
}

template <class V>
int Cmp3(V a, V b) { return a < b ? -1 : (b < a ? 1 : 0); }

bool Contains(const std::string& hay, const std::string& needleLower) {
    return needleLower.empty() || LowerUtf8(hay).find(needleLower) != std::string::npos;
}

}  // namespace

bool Ui::IsWatched(const std::string& key) const {
    const auto& w = cfg_.settings.watched;
    return std::find(w.begin(), w.end(), key) != w.end();
}

void Ui::ToggleWatch(const std::string& key, const std::string& name) {
    auto& w = cfg_.settings.watched;
    auto& t = cfg_.settings.watchTree;
    if (auto it = std::find(w.begin(), w.end(), key); it != w.end()) {
        w.erase(it);
        t.erase(std::remove(t.begin(), t.end(), key), t.end());
        SetStatus("«" + name + "» больше не отслеживается", false);
        if (watchSel_ == key) watchSel_.clear();
    } else {
        w.push_back(key);
        watchSel_ = key;
        page_ = Page::Watch;
        SetStatus("Отслеживается: " + name, false);
    }
    cfg_.Save();
    mon_.SetSettings(cfg_.settings);
}

// Line chart of one or two series over the visible range; hover shows the values.
static void WatchChart(const char* id, const std::vector<WatchPoint>& pts, int metric, float height, float sc) {
    struct Series { float WatchPoint::*f; ImVec4 col; const char* name; };
    std::vector<Series> series;
    bool bytes = false, percent = false;
    switch (metric) {
        case 0: series = {{&WatchPoint::cpu, theme::kAccent, "ЦП"}}; percent = true; break;
        case 1: series = {{&WatchPoint::memMb, theme::kPurple, "Память"}}; break;
        case 2: series = {{&WatchPoint::gpu, theme::kGreen, "GPU"}}; percent = true; break;
        case 3: series = {{&WatchPoint::diskRead, theme::kTeal, "Чтение"}, {&WatchPoint::diskWrite, theme::kYellow, "Запись"}}; bytes = true; break;
        default: series = {{&WatchPoint::netRecv, theme::kAccent, "Приём"}, {&WatchPoint::netSend, theme::kPink, "Отдача"}}; bytes = true; break;
    }
    const float w = ImGui::GetContentRegionAvail().x;
    const ImVec2 a = ImGui::GetCursorScreenPos(), b(a.x + w, a.y + height);
    ImGui::InvisibleButton(id, ImVec2(w, height));
    const bool hovered = ImGui::IsItemHovered();
    ImDrawList* dl = ImGui::GetWindowDrawList();
    const float r = 10 * sc;
    dl->AddRectFilled(a, b, ImGui::GetColorU32(theme::kInset), r);

    auto fmt = [&](float v) -> std::string {
        if (bytes) return FormatRate(v);
        if (percent) {
            char t[32];
            snprintf(t, sizeof(t), "%.1f%%", v);
            return t;
        }
        return MemText(v);
    };
    const float padL = 10 * sc, padR = 10 * sc, padT = 22 * sc, padB = 18 * sc;
    const ImVec2 pa(a.x + padL, a.y + padT), pb(b.x - padR, b.y - padB);
    float maxV = percent ? 5.0f : (bytes ? 10240.0f : 64.0f);
    for (const WatchPoint& p : pts)
        for (const Series& s : series) maxV = std::max(maxV, p.*(s.f));
    maxV *= 1.1f;
    if (percent) maxV = std::min(maxV, 100.0f);
    // Grid and labels.
    for (int i = 1; i <= 3; ++i) {
        const float y = pb.y - (pb.y - pa.y) * i / 4;
        dl->AddLine(ImVec2(pa.x, y), ImVec2(pb.x, y), IM_COL32(255, 255, 255, 14));
    }
    const ImU32 dim = ImGui::GetColorU32(theme::kTextDim);
    dl->AddText(ImVec2(a.x + padL, a.y + 4 * sc), dim, ("макс " + fmt(maxV / 1.1f)).c_str());
    {
        float x = b.x - padR;
        for (auto it = series.rbegin(); it != series.rend(); ++it) {
            const float tw = ImGui::CalcTextSize(it->name).x;
            x -= tw;
            dl->AddText(ImVec2(x, a.y + 4 * sc), ImGui::GetColorU32(it->col), it->name);
            x -= 12 * sc;
        }
    }
    if (pts.size() < 2) {
        dl->AddText(ImVec2(pa.x, (pa.y + pb.y) * 0.5f - 8 * sc), dim, "Данные появятся через несколько секунд");
        return;
    }
    const int64_t t0 = pts.front().time, t1 = std::max(pts.back().time, t0 + 1);
    auto px = [&](int64_t t) { return pa.x + (pb.x - pa.x) * (float)(t - t0) / (float)(t1 - t0); };
    dl->AddText(ImVec2(pa.x, pb.y + 2 * sc), dim, When(t0).c_str());
    const std::string end = When(t1);
    dl->AddText(ImVec2(pb.x - ImGui::CalcTextSize(end.c_str()).x, pb.y + 2 * sc), dim, end.c_str());

    std::vector<ImVec2> line(pts.size());
    for (const Series& s : series) {
        for (size_t i = 0; i < pts.size(); ++i) {
            const float v = std::clamp(pts[i].*(s.f) / maxV, 0.0f, 1.0f);
            line[i] = ImVec2(px(pts[i].time), pb.y - v * (pb.y - pa.y));
        }
        if (series.size() == 1)
            for (size_t i = 0; i + 1 < line.size(); ++i)
                dl->AddQuadFilled(line[i], line[i + 1], ImVec2(line[i + 1].x, pb.y), ImVec2(line[i].x, pb.y),
                                  ImGui::GetColorU32(ImVec4(s.col.x, s.col.y, s.col.z, 0.13f)));
        dl->AddPolyline(line.data(), (int)line.size(), ImGui::GetColorU32(s.col), 0, 2.0f * sc);
    }
    if (hovered) {
        const float mx = ImGui::GetIO().MousePos.x;
        size_t best = 0;
        for (size_t i = 0; i < pts.size(); ++i)
            if (std::abs(px(pts[i].time) - mx) < std::abs(px(pts[best].time) - mx)) best = i;
        const float x = px(pts[best].time);
        dl->AddLine(ImVec2(x, pa.y), ImVec2(x, pb.y), IM_COL32(255, 255, 255, 60), 1.0f * sc);
        std::string tip = When(pts[best].time);
        for (const Series& s : series) tip += std::string("\n") + s.name + ": " + fmt(pts[best].*(s.f));
        ImGui::SetTooltip("%s", tip.c_str());
    }
}

void Ui::DrawWatchPage() {
    const Snapshot& s = *snap_;
    const float em = ImGui::GetFontSize();
    const float sc = dpiScale_;
    static const bool elevated = IsElevated();
    const std::vector<WatchStats> empty;
    const std::vector<WatchStats>& apps = s.watch ? *s.watch : empty;

    // --- App selector: one pill per tracked app, then "+ Добавить".
    const WatchStats* cur = nullptr;
    for (const WatchStats& w : apps)
        if (w.key == watchSel_) cur = &w;
    if (!cur && !apps.empty()) {
        cur = &apps.front();
        watchSel_ = cur->key;
    }
    for (const WatchStats& w : apps) {
        ImGui::PushID(w.key.c_str());
        std::string label = (w.procsNow ? "● " : "○ ") + w.name;
        if (theme::PillButton(label.c_str(), &w == cur)) watchSel_ = w.key;
        if (ImGui::IsItemHovered())
            ImGui::SetTooltip("%s\n%s", ToUtf8(w.path.empty() ? FromUtf8(w.key) : w.path).c_str(),
                              w.procsNow ? "работает" : "не запущено");
        ImGui::PopID();
        ImGui::SameLine();
    }
    if (theme::PillButton("+ Добавить приложение", apps.empty())) {
        watchAddFilter_[0] = 0;
        ImGui::OpenPopup("watch_add");
    }
    // Popup: pick a running app.
    ImGui::SetNextWindowSizeConstraints(ImVec2(26 * em, 0), ImVec2(40 * em, 28 * em));
    if (ImGui::BeginPopup("watch_add")) {
        ImGui::TextDisabled("Какое приложение отслеживать?");
        ImGui::SetNextItemWidth(-1);
        if (ImGui::IsWindowAppearing()) ImGui::SetKeyboardFocusHere();
        ImGui::InputTextWithHint("##wf", "поиск", watchAddFilter_, sizeof(watchAddFilter_));
        const std::string f = LowerUtf8(watchAddFilter_);
        std::vector<const AppGroup*> list;
        for (const AppGroup& g : s.groups)
            if (!IsWatched(g.key) && (f.empty() || g.displayLower.find(f) != std::string::npos || g.key.find(f) != std::string::npos))
                list.push_back(&g);
        std::sort(list.begin(), list.end(), [](const AppGroup* a, const AppGroup* b) {
            if (a->hasWindow != b->hasWindow) return a->hasWindow;
            return a->displayLower < b->displayLower;
        });
        ImGui::BeginChild("##wl", ImVec2(0, std::min(22 * em, (float)list.size() * ImGui::GetTextLineHeightWithSpacing() + 8 * sc)));
        bool bgHeader = false;
        for (const AppGroup* g : list) {
            if (!g->hasWindow && !bgHeader) {
                ImGui::SeparatorText("фоновые");
                bgHeader = true;
            }
            ImGui::PushID(g->key.c_str());
            if (ImGui::Selectable(g->displayName.c_str())) {
                ToggleWatch(g->key, g->displayName);
                ImGui::CloseCurrentPopup();
            }
            if (ImGui::IsItemHovered()) ImGui::SetTooltip("%s", ToUtf8(g->path.empty() ? FromUtf8(g->key) : g->path).c_str());
            ImGui::PopID();
        }
        ImGui::EndChild();
        ImGui::EndPopup();
    }

    if (!cur) {
        ImGui::Dummy(ImVec2(0, 3 * em));
        ImGui::Indent(2 * em);
        theme::Title("Ничего не отслеживается", 1.15f);
        ImGui::TextDisabled("Выберите приложение кнопкой «+ Добавить приложение» или правой кнопкой по нему в любом списке → «Отслеживать».");
        ImGui::TextDisabled("minitasks будет считать в фоне, даже при закрытом окне:");
        ImGui::BulletText("сколько ЦП, памяти, GPU, диска и сети приложение потратило, с пиками и графиком за 24 часа;");
        ImGui::BulletText("какие DNS-имена оно запрашивает и с какими адресами обменивается данными (сколько байт каждому);");
        ImGui::BulletText("какие процессы оно запускает и что о нём нашла «Безопасность».");
        ImGui::TextDisabled("Счётчики сохраняются и переживают перезапуск.");
        ImGui::Unindent(2 * em);
        return;
    }
    const WatchStats& w = *cur;
    ImGui::Dummy(ImVec2(0, 4 * sc));

    // --- Status line and actions.
    {
        ImGui::AlignTextToFramePadding();
        if (w.procsNow) ImGui::TextColored(theme::kGreen, "● работает: %u %s", w.procsNow, w.procsNow == 1 ? "процесс" : "процессов");
        else ImGui::TextDisabled("○ не запущено");
        ImGui::SameLine();
        const int64_t since = w.since;
        ImGui::TextDisabled("· отслеживается с %s (%s), активно %s", When(since).c_str(),
                            FormatDuration(std::max<int64_t>(0, s.time - since)).c_str(),
                            FormatDuration((int64_t)w.runSeconds).c_str());
        ImGui::SameLine();
        const float btns = 30 * em;
        ImGui::SetCursorPosX(std::max(ImGui::GetCursorPosX(), ImGui::GetCursorPosX() + ImGui::GetContentRegionAvail().x - btns));
        bool tree = w.withChildren;
        if (theme::Toggle("##tree", &tree)) {
            auto& t = cfg_.settings.watchTree;
            if (tree) t.push_back(w.key);
            else t.erase(std::remove(t.begin(), t.end(), w.key), t.end());
            cfg_.Save();
            mon_.SetSettings(cfg_.settings);
        }
        ImGui::SameLine();
        ImGui::TextDisabled("+ дочерние");
        if (ImGui::IsItemHovered())
            ImGui::SetTooltip("Считать вместе с приложением процессы, которые оно запустило\n(помощники, обновлялки, браузерные процессы и т. п.)");
        ImGui::SameLine();
        if (theme::PillButton("Захват пакетов", false, false)) {
            std::vector<uint32_t> pids;
            for (const ProcInfo& p : s.procs)
                if (p.group >= 0 && s.groups[p.group].key == w.key) pids.push_back(p.pid);
            if (pids.empty()) SetStatus("Приложение не запущено", true);
            else StartCapture(w.key, w.name, pids);
        }
        ImGui::SameLine();
        if (theme::PillButton("Сбросить")) {
            mon_.Watch().Reset(w.key);
            SetStatus("Счётчики «" + w.name + "» обнулены", false);
        }
        ImGui::SameLine();
        if (theme::PillButton("Убрать")) {
            ToggleWatch(w.key, w.name);
            return;
        }
    }
    if (!s.netPerProcess || !s.watchDnsError.empty()) {
        std::string msg;
        if (!s.netPerProcess)
            msg = "Трафик и байты по каждому адресу видны только с правами администратора (ETW). "
                  "DNS-запросы, соединения и ресурсы видны и так.";
        if (!s.watchDnsError.empty()) msg += (msg.empty() ? "" : " ") + ("DNS: " + s.watchDnsError + ".");
        ImGui::AlignTextToFramePadding();
        ImGui::TextColored(theme::kYellow, "● %s", msg.c_str());
        if (!elevated) {
            ImGui::SameLine();
            if (theme::PillButton("Перезапустить от администратора", true, true)) {
                std::string err;
                if (RelaunchElevated(true, err)) PostQuitMessage(0);
                else SetStatus(err, true);
            }
        }
    }
    ImGui::Dummy(ImVec2(0, 4 * sc));

    // --- Tiles: totals and peaks.
    {
        const int n = 6;
        const float gap = 12 * sc, h = 4.9f * em;
        const float tw = (ImGui::GetContentRegionAvail().x - gap * (n - 1)) / n;
        const ImVec2 origin = ImGui::GetCursorScreenPos();
        int index = 0;
        auto tile = [&](const char* icon, const ImVec4& col, const char* label, const std::string& value,
                        const std::string& line1, const std::string& line2, const char* tip) {
            ImDrawList* dl = ImGui::GetWindowDrawList();
            const ImVec2 p(origin.x + index++ * (tw + gap), origin.y);
            const float r = 12 * sc;
            dl->AddRectFilled(p, ImVec2(p.x + tw, p.y + h), ImGui::GetColorU32(theme::kInset), r);
            dl->AddRect(ImVec2(p.x + 0.5f, p.y + 0.5f), ImVec2(p.x + tw - 0.5f, p.y + h - 0.5f), IM_COL32(0, 0, 0, 90), r, 0, 2 * sc);
            ImGui::SetCursorScreenPos(p);
            ImGui::InvisibleButton(label, ImVec2(tw, h));
            if (ImGui::IsItemHovered() && tip) ImGui::SetTooltip("%s", tip);
            ImGui::PushClipRect(p, ImVec2(p.x + tw - 6 * sc, p.y + h), true);
            ImGui::SetCursorScreenPos(ImVec2(p.x + 12 * sc, p.y + 7 * sc));
            ImGui::TextColored(col, "%s", icon);
            ImGui::SameLine();
            ImGui::TextDisabled("%s", label);
            ImGui::SetCursorScreenPos(ImVec2(p.x + 12 * sc, p.y + 7 * sc + ImGui::GetTextLineHeightWithSpacing()));
            ImGui::PushFont(theme::Bold(), ImGui::GetStyle().FontSizeBase * 1.3f);
            ImGui::TextUnformatted(value.c_str());
            ImGui::PopFont();
            ImGui::SetCursorScreenPos(ImVec2(p.x + 12 * sc, ImGui::GetCursorScreenPos().y - 2 * sc));
            ImGui::PushFont(nullptr, ImGui::GetStyle().FontSizeBase * 0.86f);
            ImGui::TextDisabled("%s", line1.c_str());
            ImGui::SetCursorScreenPos(ImVec2(p.x + 12 * sc, ImGui::GetCursorScreenPos().y - 3 * sc));
            ImGui::TextDisabled("%s", line2.c_str());
            ImGui::PopFont();
            ImGui::PopClipRect();
        };
        char a[64], b[64];
        snprintf(a, sizeof(a), "сейчас %.1f%% · среднее %.1f%%", w.cpuNow, w.cpuAvg);
        snprintf(b, sizeof(b), "пик %.1f%%", w.cpuPeak);
        tile(theme::kIconCpu, theme::kAccent, "Время ЦП", CpuTimeText(w.cpuSeconds), a, b,
             "Процессорное время за всё время отслеживания.\n1 с = одно ядро, занятое на секунду.\nПроценты — от всего процессора.");
        tile(theme::kIconMemory, theme::kPurple, "Память", FormatBytes(w.memNow), "пик " + FormatBytes(w.memPeak),
             w.procsSeen ? "процессов было: " + std::to_string(w.procsSeen) : std::string(), "Частный рабочий набор: память, которую занимает только этот процесс");
        snprintf(a, sizeof(a), "сейчас %.0f%% · пик %.0f%%", w.gpuNow, w.gpuPeak);
        snprintf(b, sizeof(b), "%.0f%%", w.gpuNow);
        tile(theme::kIconGpu, theme::kGreen, "GPU", b, a,
             "видеопамять пик " + FormatBytes(w.vramPeak), nullptr);
        tile(theme::kIconDisk, theme::kTeal, "Диск", FormatBytes((uint64_t)(w.diskRead + w.diskWrite)),
             "чтение " + FormatBytes((uint64_t)w.diskRead) + " · запись " + FormatBytes((uint64_t)w.diskWrite),
             "сейчас " + FormatRate(w.readBps + w.writeBps),
             "Весь ввод-вывод процесса: файлы, а также сеть и устройства через файловый API");
        tile(theme::kIconNetwork, theme::kPink, "Сеть", s.netPerProcess ? FormatBytes((uint64_t)(w.netRecv + w.netSend)) : "—",
             "↓ " + FormatBytes((uint64_t)w.netRecv) + " · ↑ " + FormatBytes((uint64_t)w.netSend),
             "сейчас ↓ " + FormatRate(w.recvBps) + " ↑ " + FormatRate(w.sendBps), nullptr);
        size_t active = 0;
        for (const WatchEndpoint& e : w.endpoints) active += e.active;
        tile(theme::kIconSearch, theme::kYellow, "Запросы", std::to_string(w.dnsQueries) + " DNS",
             std::to_string(w.dns.size()) + " имён · " + std::to_string(w.endpoints.size()) + " адресов",
             std::to_string(active) + " открыто · " + std::to_string(w.children.size()) + " запусков", nullptr);
        ImGui::SetCursorScreenPos(origin);
        ImGui::Dummy(ImVec2(ImGui::GetContentRegionAvail().x, h));
    }
    ImGui::Dummy(ImVec2(0, 2 * sc));

    // --- Chart.
    {
        static const char* kMetrics[] = {"ЦП", "Память", "GPU", "Диск", "Сеть"};
        for (int i = 0; i < 5; ++i) {
            ImGui::PushID(i);
            if (theme::PillButton(kMetrics[i], watchMetric_ == i, true)) watchMetric_ = i;
            ImGui::PopID();
            ImGui::SameLine();
        }
        ImGui::SetCursorPosX(ImGui::GetCursorPosX() + 12 * sc);
        if (theme::PillButton("10 минут", watchRange_ == 0, true)) watchRange_ = 0;
        ImGui::SameLine();
        if (theme::PillButton("24 часа", watchRange_ == 1, true)) watchRange_ = 1;
        const float avail = ImGui::GetContentRegionAvail().y;
        WatchChart("##chart", watchRange_ == 0 ? w.recent : w.minutes, watchMetric_, std::clamp(avail * 0.3f, 6 * em, 11 * em), sc);
    }
    ImGui::Dummy(ImVec2(0, 2 * sc));

    // --- Details: DNS, addresses, launched processes, security.
    std::vector<const Finding*> findings;
    if (s.findingLog)
        for (const Finding& f : *s.findingLog)
            if (LowerUtf8(f.exe) == w.key) findings.push_back(&f);
    {
        char l0[48], l1[48], l2[48], l3[48];
        snprintf(l0, sizeof(l0), "DNS-запросы (%zu)", w.dns.size());
        snprintf(l1, sizeof(l1), "Адреса (%zu)", w.endpoints.size());
        snprintf(l2, sizeof(l2), "Запущенные процессы (%zu)", w.children.size());
        snprintf(l3, sizeof(l3), "Безопасность (%zu)", findings.size());
        const char* labels[] = {l0, l1, l2, l3};
        for (int i = 0; i < 4; ++i) {
            ImGui::PushID(100 + i);
            if (theme::PillButton(labels[i], watchTab_ == i, true)) watchTab_ = i;
            ImGui::PopID();
            if (i < 3) ImGui::SameLine();
        }
    }
    const ImGuiTableFlags flags = ImGuiTableFlags_Resizable | ImGuiTableFlags_Hideable | ImGuiTableFlags_Sortable |
                                  ImGuiTableFlags_RowBg | ImGuiTableFlags_BordersInnerV | ImGuiTableFlags_ScrollY |
                                  ImGuiTableFlags_SizingFixedFit;
    const ImGuiTableColumnFlags num = ImGuiTableColumnFlags_WidthFixed | ImGuiTableColumnFlags_PreferSortDescending;
    const std::string& f = filterLower_;

    if (watchTab_ == 0) {
        std::vector<const WatchDns*> rows;
        for (const WatchDns& d : w.dns)
            if (Contains(d.name, f) || d.results.find(f) != std::string::npos) rows.push_back(&d);
        if (rows.empty()) {
            ImGui::TextDisabled(w.dns.empty() ? (s.watchDns ? "Пока ни одного DNS-запроса. Они появятся, когда приложение обратится к сети по имени."
                                                            : "Журнал DNS не запущен.")
                                              : "Ничего не найдено по фильтру.");
            return;
        }
        if (!ImGui::BeginTable("watch_dns", 7, flags)) return;
        ImGui::TableSetupScrollFreeze(0, 1);
        ImGui::TableSetupColumn("Имя", ImGuiTableColumnFlags_WidthStretch | ImGuiTableColumnFlags_NoHide, 0, DName);
        ImGui::TableSetupColumn("Типы", ImGuiTableColumnFlags_WidthFixed, 6 * em, DType);
        ImGui::TableSetupColumn("Ответ", ImGuiTableColumnFlags_WidthFixed, 16 * em, DAnswer);
        ImGui::TableSetupColumn("Статус", ImGuiTableColumnFlags_WidthFixed, 7 * em, DStatus);
        ImGui::TableSetupColumn("Раз", num, 4 * em, DCount);
        ImGui::TableSetupColumn("Первый", num | ImGuiTableColumnFlags_DefaultHide, 6 * em, DFirst);
        ImGui::TableSetupColumn("Последний", num | ImGuiTableColumnFlags_DefaultSort, 6 * em, DLast);
        theme::HeadersRow();
        SortBySpecs(rows, ImGui::TableGetSortSpecs(), [](const WatchDns& a, const WatchDns& b, ImGuiID col) {
            switch (col) {
                case DType: return a.types.compare(b.types);
                case DAnswer: return a.results.compare(b.results);
                case DStatus: return Cmp3(a.status, b.status);
                case DCount: return Cmp3(a.count, b.count);
                case DFirst: return Cmp3(a.first, b.first);
                case DLast: return a.last != b.last ? Cmp3(a.last, b.last) : -a.name.compare(b.name);
                default: return a.name.compare(b.name);
            }
        });
        ImGuiListClipper clip;
        clip.Begin((int)rows.size());
        while (clip.Step()) {
            for (int i = clip.DisplayStart; i < clip.DisplayEnd; ++i) {
                const WatchDns& d = *rows[i];
                ImGui::TableNextRow();
                ImGui::PushID(i);
                ImGui::TableSetColumnIndex(DName);
                if (ImGui::Selectable(d.name.c_str(), false, ImGuiSelectableFlags_SpanAllColumns | ImGuiSelectableFlags_AllowOverlap))
                    ImGui::SetClipboardText(d.name.c_str());
                if (ImGui::IsItemHovered())
                    ImGui::SetTooltip("%s\nОтвет: %s\nЗапросов: %u, первый %s, последний %s\n\nЩелчок — скопировать имя", d.name.c_str(),
                                      d.results.empty() ? "—" : d.results.c_str(), d.count, When(d.first).c_str(), When(d.last).c_str());
                ImGui::TableSetColumnIndex(DType);
                ImGui::TextDisabled("%s", d.types.c_str());
                ImGui::TableSetColumnIndex(DAnswer);
                ImGui::TextDisabled("%s", d.results.empty() ? "—" : d.results.c_str());
                ImGui::TableSetColumnIndex(DStatus);
                if (d.status == 0) ImGui::TextColored(theme::kGreen, "ok");
                else ImGui::TextColored(d.status == 9003 || d.status == 9501 || d.status == 9701 ? theme::kTextDim : theme::kYellow, "%s",
                                        DnsStatusText(d.status).c_str());
                ImGui::TableSetColumnIndex(DCount);
                TextRightF("%.0f", d.count);
                ImGui::TableSetColumnIndex(DFirst);
                TextRight(When(d.first).c_str());
                ImGui::TableSetColumnIndex(DLast);
                TextRight(When(d.last).c_str());
                ImGui::PopID();
            }
        }
        ImGui::EndTable();
    } else if (watchTab_ == 1) {
        std::vector<const WatchEndpoint*> rows;
        for (const WatchEndpoint& e : w.endpoints)
            if (Contains(e.host, f) || e.addr.find(f) != std::string::npos || std::to_string(e.port) == f) rows.push_back(&e);
        if (rows.empty()) {
            ImGui::TextDisabled(w.endpoints.empty() ? "Приложение пока ни с кем не соединялось." : "Ничего не найдено по фильтру.");
            return;
        }
        if (!ImGui::BeginTable("watch_ep", 9, flags)) return;
        ImGui::TableSetupScrollFreeze(0, 1);
        ImGui::TableSetupColumn("Хост", ImGuiTableColumnFlags_WidthStretch | ImGuiTableColumnFlags_NoHide, 0, EHost);
        ImGui::TableSetupColumn("Адрес", ImGuiTableColumnFlags_WidthFixed, 12 * em, EAddr);
        ImGui::TableSetupColumn("Порт", ImGuiTableColumnFlags_WidthFixed, 7.5f * em, EPort);
        ImGui::TableSetupColumn("Протокол", ImGuiTableColumnFlags_WidthFixed, 4.5f * em, EProto);
        ImGui::TableSetupColumn("↓ Получено", num, 6.5f * em, ERecv);
        ImGui::TableSetupColumn("↑ Отправлено", num, 6.5f * em, ESend);
        ImGui::TableSetupColumn("Σ Всего", num | ImGuiTableColumnFlags_DefaultSort, 6.5f * em, ETotal);
        ImGui::TableSetupColumn("Соединений", num, 6 * em, EConns);
        ImGui::TableSetupColumn("Последний", num, 6 * em, ELast);
        theme::HeadersRow();
        SortBySpecs(rows, ImGui::TableGetSortSpecs(), [](const WatchEndpoint& a, const WatchEndpoint& b, ImGuiID col) {
            switch (col) {
                case EAddr: return a.addr.compare(b.addr);
                case EPort: return Cmp3(a.port, b.port);
                case EProto: return Cmp3(a.proto, b.proto);
                case ERecv: return Cmp3(a.recv, b.recv);
                case ESend: return Cmp3(a.sent, b.sent);
                case ETotal: return a.recv + a.sent != b.recv + b.sent ? Cmp3(a.recv + a.sent, b.recv + b.sent) : Cmp3(a.last, b.last);
                case EConns: return Cmp3(a.conns, b.conns);
                case ELast: return Cmp3(a.last, b.last);
                default: return (a.host.empty() ? a.addr : a.host).compare(b.host.empty() ? b.addr : b.host);
            }
        });
        ImGuiListClipper clip;
        clip.Begin((int)rows.size());
        while (clip.Step()) {
            for (int i = clip.DisplayStart; i < clip.DisplayEnd; ++i) {
                const WatchEndpoint& e = *rows[i];
                ImGui::TableNextRow();
                ImGui::PushID(i);
                ImGui::TableSetColumnIndex(EHost);
                const std::string label = std::string(e.active ? "● " : "   ") + (e.host.empty() ? "—" : e.host);
                if (ImGui::Selectable("##ep", false, ImGuiSelectableFlags_SpanAllColumns | ImGuiSelectableFlags_AllowOverlap))
                    ImGui::SetClipboardText((e.host.empty() ? e.addr : e.host).c_str());
                if (ImGui::IsItemHovered())
                    ImGui::SetTooltip("%s%s:%u (%s)\nПолучено %s, отправлено %s\nПервый раз %s, последний %s%s\n\nЩелчок — скопировать %s",
                                      e.host.empty() ? "" : (e.host + "\n").c_str(), e.addr.c_str(), e.port, e.proto == 17 ? "UDP" : "TCP",
                                      FormatBytes(e.recv).c_str(), FormatBytes(e.sent).c_str(), When(e.first).c_str(), When(e.last).c_str(),
                                      e.active ? "\nСоединение открыто сейчас" : "", e.host.empty() ? "адрес" : "имя");
                ImGui::SameLine(0, 0);
                if (e.active) ImGui::TextColored(theme::kGreen, "●");
                else ImGui::TextDisabled(" ");
                ImGui::SameLine();
                if (e.host.empty()) ImGui::TextDisabled("—");
                else ImGui::TextUnformatted(e.host.c_str());
                ImGui::TableSetColumnIndex(EAddr);
                ImGui::TextUnformatted(e.addr.c_str());
                ImGui::TableSetColumnIndex(EPort);
                const char* pn = PortName(e.port, e.proto);
                if (*pn) ImGui::Text("%u %s", e.port, pn);
                else ImGui::Text("%u", e.port);
                ImGui::TableSetColumnIndex(EProto);
                ImGui::TextDisabled("%s", e.proto == 17 ? "UDP" : "TCP");
                auto bytes = [&](uint64_t v) {
                    if (!s.netPerProcess && v == 0) TextRight("—");
                    else TextRight(FormatBytes(v).c_str());
                };
                ImGui::TableSetColumnIndex(ERecv);
                bytes(e.recv);
                ImGui::TableSetColumnIndex(ESend);
                bytes(e.sent);
                ImGui::TableSetColumnIndex(ETotal);
                bytes(e.recv + e.sent);
                ImGui::TableSetColumnIndex(EConns);
                TextRightF("%.0f", e.conns);
                ImGui::TableSetColumnIndex(ELast);
                TextRight(When(e.last).c_str());
                ImGui::PopID();
            }
        }
        ImGui::EndTable();
    } else if (watchTab_ == 2) {
        std::vector<const WatchChild*> rows;
        for (const WatchChild& c : w.children)
            if (Contains(c.name, f) || Contains(c.cmd, f)) rows.push_back(&c);
        if (rows.empty()) {
            ImGui::TextDisabled(w.children.empty() ? "Приложение пока ничего не запускало." : "Ничего не найдено по фильтру.");
            return;
        }
        if (!ImGui::BeginTable("watch_kids", 5, flags)) return;
        ImGui::TableSetupScrollFreeze(0, 1);
        ImGui::TableSetupColumn("Время", num | ImGuiTableColumnFlags_DefaultSort, 6 * em, CTime);
        ImGui::TableSetupColumn("Процесс", ImGuiTableColumnFlags_WidthFixed, 12 * em, CName);
        ImGui::TableSetupColumn("PID", ImGuiTableColumnFlags_WidthFixed, 4.5f * em, CPid);
        ImGui::TableSetupColumn("Командная строка", ImGuiTableColumnFlags_WidthStretch, 0, CCmd);
        ImGui::TableSetupColumn("Состояние", ImGuiTableColumnFlags_WidthFixed, 6.5f * em, CState);
        theme::HeadersRow();
        SortBySpecs(rows, ImGui::TableGetSortSpecs(), [](const WatchChild& a, const WatchChild& b, ImGuiID col) {
            switch (col) {
                case CName: return LowerUtf8(a.name).compare(LowerUtf8(b.name));
                case CPid: return Cmp3(a.pid, b.pid);
                case CCmd: return a.cmd.compare(b.cmd);
                case CState: return Cmp3(a.running, b.running);
                default: return a.time != b.time ? Cmp3(a.time, b.time) : Cmp3(a.createFt, b.createFt);
            }
        });
        ImGuiListClipper clip;
        clip.Begin((int)rows.size());
        while (clip.Step()) {
            for (int i = clip.DisplayStart; i < clip.DisplayEnd; ++i) {
                const WatchChild& c = *rows[i];
                ImGui::TableNextRow();
                ImGui::PushID(i);
                ImGui::TableSetColumnIndex(CTime);
                if (ImGui::Selectable(When(c.time).c_str(), false, ImGuiSelectableFlags_SpanAllColumns | ImGuiSelectableFlags_AllowOverlap) &&
                    c.running)
                    GoToProcess(c.pid, c.createFt);
                if (ImGui::IsItemHovered())
                    ImGui::SetTooltip("%s\n%s\n\n%s", c.path.empty() ? c.name.c_str() : c.path.c_str(), c.cmd.c_str(),
                                      c.running ? "Щелчок — показать в «Все процессы»" : "Процесс уже завершён");
                ImGui::TableSetColumnIndex(CName);
                ImGui::TextUnformatted(c.name.c_str());
                ImGui::TableSetColumnIndex(CPid);
                TextRightF("%.0f", c.pid);
                ImGui::TableSetColumnIndex(CCmd);
                ImGui::TextDisabled("%s", c.cmd.empty() ? "—" : c.cmd.c_str());
                ImGui::TableSetColumnIndex(CState);
                if (c.running) ImGui::TextColored(theme::kGreen, "работает");
                else ImGui::TextDisabled("завершён");
                ImGui::PopID();
            }
        }
        ImGui::EndTable();
    } else {
        if (findings.empty()) {
            ImGui::TextColored(theme::kGreen, "Подозрительного за последние 7 дней не найдено.");
            return;
        }
        if (!ImGui::BeginTable("watch_find", 3, flags & ~ImGuiTableFlags_Sortable)) return;
        ImGui::TableSetupScrollFreeze(0, 1);
        ImGui::TableSetupColumn("Когда", ImGuiTableColumnFlags_WidthFixed, 6 * em);
        ImGui::TableSetupColumn("Находка", ImGuiTableColumnFlags_WidthFixed, 22 * em);
        ImGui::TableSetupColumn("Подробности", ImGuiTableColumnFlags_WidthStretch);
        theme::HeadersRow();
        for (auto it = findings.rbegin(); it != findings.rend(); ++it) {
            const Finding& fd = **it;
            ImGui::TableNextRow();
            ImGui::TableSetColumnIndex(0);
            ImGui::TextDisabled("%s", When(fd.time).c_str());
            ImGui::TableSetColumnIndex(1);
            ImGui::TextColored(fd.severity >= 3 ? theme::kRed : fd.severity == 2 ? theme::kYellow : theme::kTextDim, "%s", fd.title.c_str());
            ImGui::TableSetColumnIndex(2);
            ImGui::TextDisabled("%s", fd.detail.c_str());
        }
        ImGui::EndTable();
    }
}
