// Details windows behind the metric cards: processor, memory, video card, disks, network.
// All share one frame: header with a round close button, a row of tiles, sections.
#include "ui.h"

#include <algorithm>
#include <map>

#include "network.h"
#include "ui_helpers.h"
#include "ui_theme.h"
#include "util.h"

using namespace uih;

namespace {

float g_sc = 1;  // dpi scale of the current frame

ImVec4 Mix(const ImVec4& a, const ImVec4& b, float t) {
    return ImVec4(a.x + (b.x - a.x) * t, a.y + (b.y - a.y) * t, a.z + (b.z - a.z) * t, a.w + (b.w - a.w) * t);
}
ImVec4 Alpha(const ImVec4& c, float a) { return ImVec4(c.x, c.y, c.z, a); }

// Color by load: accent -> yellow -> red.
ImVec4 LoadColor(float pct, const ImVec4& base = theme::kAccent) {
    if (pct < 50) return base;
    if (pct < 85) return Mix(base, theme::kYellow, (pct - 50) / 35);
    return Mix(theme::kYellow, theme::kRed, std::min(1.0f, (pct - 85) / 15));
}

std::string Fmt(const char* fmt, double v) {
    char b[64];
    snprintf(b, sizeof(b), fmt, v);
    return b;
}
std::string Pct(double v) { return Fmt("%.0f%%", v); }
std::string GHz(float mhz) { return mhz > 0 ? Fmt("%.2f ГГц", mhz / 1000) : "—"; }
std::string CacheText(uint64_t bytes) {
    return bytes >= 1024 * 1024 ? Fmt("%.0f МБ", bytes / 1048576.0) : Fmt("%.0f КБ", bytes / 1024.0);
}
std::string LinkText(uint64_t bps) {
    if (!bps) return "—";
    if (bps >= 1000000000ull) return Fmt(bps % 1000000000ull ? "%.1f Гбит/с" : "%.0f Гбит/с", bps / 1e9);
    return Fmt("%.0f Мбит/с", bps / 1e6);
}
std::string Join(const std::vector<std::string>& v, const char* sep = ", ") {
    std::string out;
    for (const auto& s : v) out += (out.empty() ? "" : sep) + s;
    return out;
}

void Border(ImDrawList* dl, ImVec2 a, ImVec2 b, float r) {
    dl->AddRect(ImVec2(a.x + 0.5f, a.y + 0.5f), ImVec2(b.x - 0.5f, b.y - 0.5f), IM_COL32(0, 0, 0, 90), r, 0, 2 * g_sc);
}
void InsetRect(ImDrawList* dl, ImVec2 a, ImVec2 b, float r) {
    dl->AddRectFilled(a, b, ImGui::GetColorU32(theme::kInset), r);
    Border(dl, a, b, r);
}

// Text clipped to a width (no wrapping).
void ClippedText(ImDrawList* dl, ImFont* font, float size, ImVec2 pos, ImU32 col, const std::string& text, float maxX) {
    dl->PushClipRect(ImVec2(pos.x, pos.y - 2), ImVec2(maxX, pos.y + size * 1.5f), true);
    dl->AddText(font ? font : ImGui::GetFont(), size, pos, col, text.c_str());
    dl->PopClipRect();
}

// A row of equal tiles: label, big value, gray line.
class TileRow {
public:
    explicit TileRow(int n) : n_(n) {
        const ImGuiStyle& st = ImGui::GetStyle();
        gap_ = 12 * g_sc;
        pad_ = 11 * g_sc;
        labelH_ = ImGui::GetTextLineHeight();
        valueSize_ = st.FontSizeBase * 1.4f;
        subSize_ = st.FontSizeBase * 0.86f;
        h_ = pad_ + labelH_ + 3 * g_sc + valueSize_ + 5 * g_sc + subSize_ + pad_;
        w_ = (ImGui::GetContentRegionAvail().x - gap_ * (n - 1)) / n;
        origin_ = ImGui::GetCursorScreenPos();
    }
    void Tile(const char* label, const std::string& value, const std::string& sub, const ImVec4& col = theme::kText,
              const char* tip = nullptr) {
        ImDrawList* dl = ImGui::GetWindowDrawList();
        const ImVec2 p(origin_.x + idx_++ * (w_ + gap_), origin_.y), q(p.x + w_, p.y + h_);
        InsetRect(dl, p, q, 12 * g_sc);
        const float x = p.x + pad_, maxX = q.x - pad_ * 0.5f;
        float y = p.y + pad_;
        ClippedText(dl, nullptr, ImGui::GetFontSize(), ImVec2(x, y), ImGui::GetColorU32(theme::kTextDim), label, maxX);
        y += labelH_ + 3 * g_sc;
        ClippedText(dl, theme::Bold(), valueSize_, ImVec2(x, y), ImGui::GetColorU32(col), value, maxX);
        y += valueSize_ + 5 * g_sc;
        ClippedText(dl, nullptr, subSize_, ImVec2(x, y), ImGui::GetColorU32(theme::kTextDim), sub, maxX);
        if (ImGui::IsMouseHoveringRect(p, q) && ImGui::IsWindowHovered()) {
            const std::string t = tip ? std::string(tip) : std::string(label) + ": " + value + "\n" + sub;
            ImGui::SetTooltip("%s", t.c_str());
        }
    }
    ~TileRow() {
        ImGui::SetCursorScreenPos(origin_);
        ImGui::Dummy(ImVec2((w_ + gap_) * n_ - gap_, h_));
        ImGui::Dummy(ImVec2(0, 4 * g_sc));
    }

private:
    int n_, idx_ = 0;
    float gap_, pad_, labelH_, valueSize_, subSize_, h_, w_;
    ImVec2 origin_;
};

void Section(const char* text, const char* hint = nullptr) {
    ImGui::Dummy(ImVec2(0, 6 * g_sc));
    ImGui::PushFont(theme::Bold(), ImGui::GetStyle().FontSizeBase * 0.86f);
    ImGui::TextColored(theme::kTextDim, "%s", text);
    ImGui::PopFont();
    if (hint) {
        ImGui::SameLine(0, 10 * g_sc);
        ImGui::PushFont(nullptr, ImGui::GetStyle().FontSizeBase * 0.86f);
        ImGui::TextDisabled("%s", hint);
        ImGui::PopFont();
    }
    ImGui::Dummy(ImVec2(0, 1 * g_sc));
}

// Wide chart of a history, with the current value and the scale.
void Chart(const char* id, const std::deque<float>& h, float maxV, const ImVec4& col, const std::string& caption, float height) {
    const float w = ImGui::GetContentRegionAvail().x;
    const ImVec2 a = ImGui::GetCursorScreenPos(), b(a.x + w, a.y + height);
    ImGui::InvisibleButton(id, ImVec2(w, height));
    ImDrawList* dl = ImGui::GetWindowDrawList();
    InsetRect(dl, a, b, 12 * g_sc);
    const float padX = 12 * g_sc, top = 26 * g_sc;
    for (int i = 1; i <= 3; ++i) {
        const float y = b.y - 8 * g_sc - (b.y - 8 * g_sc - a.y - top) * i / 4;
        dl->AddLine(ImVec2(a.x + padX, y), ImVec2(b.x - padX, y), IM_COL32(255, 255, 255, 12));
    }
    dl->AddLine(ImVec2(a.x + padX, b.y - 8 * g_sc), ImVec2(b.x - padX, b.y - 8 * g_sc), IM_COL32(255, 255, 255, 22));
    dl->AddText(ImVec2(a.x + padX, a.y + 6 * g_sc), ImGui::GetColorU32(theme::kTextDim), caption.c_str());
    const char* span = "90 секунд";
    dl->AddText(ImVec2(b.x - padX - ImGui::CalcTextSize(span).x, a.y + 6 * g_sc), ImGui::GetColorU32(theme::kTextDim), span);
    theme::Sparkline(dl, ImVec2(a.x + padX, a.y + top), ImVec2(b.x - padX, b.y - 8 * g_sc), h, 90, std::max(maxV, 0.001f), col);
}

// Horizontal meter: label left, "used of total" right, bar below.
void Meter(const char* label, const std::string& right, float frac, const ImVec4& col, const char* tip = nullptr, float width = 0) {
    const float w = width > 0 ? width : ImGui::GetContentRegionAvail().x;
    const ImVec2 p = ImGui::GetCursorScreenPos();
    ImGui::TextUnformatted(label);
    ImGui::SameLine();
    const float rw = ImGui::CalcTextSize(right.c_str()).x;
    ImGui::SetCursorScreenPos(ImVec2(std::max(ImGui::GetCursorScreenPos().x, p.x + w - rw), p.y));
    ImGui::TextDisabled("%s", right.c_str());
    ImGui::SetCursorScreenPos(ImVec2(p.x, ImGui::GetCursorScreenPos().y));
    ImDrawList* dl = ImGui::GetWindowDrawList();
    const float y = ImGui::GetCursorScreenPos().y + 1 * g_sc, bh = 7 * g_sc;
    dl->AddRectFilled(ImVec2(p.x, y), ImVec2(p.x + w, y + bh), ImGui::GetColorU32(theme::kInset), bh);
    frac = std::clamp(frac, 0.0f, 1.0f);
    if (frac > 0) dl->AddRectFilled(ImVec2(p.x, y), ImVec2(p.x + std::max(w * frac, bh), y + bh), ImGui::GetColorU32(col), bh);
    ImGui::Dummy(ImVec2(w, bh + 8 * g_sc));
    if (tip && ImGui::IsMouseHoveringRect(p, ImVec2(p.x + w, y + bh)) && ImGui::IsWindowHovered()) ImGui::SetTooltip("%s", tip);
}

// Grid of small cells (logical processors, GPU engines).
struct Cell {
    std::string title, badge, value, side;
    float load = 0;  // 0..100: color and bottom bar
    const std::deque<float>* hist = nullptr;
    float histMax = 100;
    ImVec4 badgeCol = theme::kTextDim;
    ImVec4 base = theme::kAccent;
    std::string tip;
};

void CellGrid(const char* id, const std::vector<Cell>& cells, float minW) {
    const float gap = 10 * g_sc, avail = ImGui::GetContentRegionAvail().x;
    const int cols = std::max(1, (int)((avail + gap) / (minW + gap)));
    const float cw = (avail - gap * (cols - 1)) / cols;
    const float lineH = ImGui::GetTextLineHeight(), big = ImGui::GetStyle().FontSizeBase * 1.4f;
    const float ch = 9 * g_sc + lineH + 2 * g_sc + big + 6 * g_sc + 1.7f * lineH + 14 * g_sc;
    const ImVec2 origin = ImGui::GetCursorScreenPos();
    ImDrawList* dl = ImGui::GetWindowDrawList();
    ImGui::PushID(id);
    for (int k = 0; k < (int)cells.size(); ++k) {
        const Cell& c = cells[k];
        const ImVec2 p(origin.x + (k % cols) * (cw + gap), origin.y + (k / cols) * (ch + gap)), q(p.x + cw, p.y + ch);
        const ImVec4 col = LoadColor(c.load, c.base);
        const float pad = 10 * g_sc;
        ImGui::SetCursorScreenPos(p);
        ImGui::PushID(k);
        ImGui::InvisibleButton("##cell", ImVec2(cw, ch));
        ImGui::PopID();
        const bool hov = ImGui::IsItemHovered();
        dl->AddRectFilled(p, q, ImGui::GetColorU32(hov ? Mix(theme::kInset, theme::kHover, 0.6f) : theme::kInset), 10 * g_sc);
        Border(dl, p, q, 10 * g_sc);
        float y = p.y + 9 * g_sc;
        ClippedText(dl, nullptr, ImGui::GetFontSize(), ImVec2(p.x + pad, y), ImGui::GetColorU32(theme::kTextDim), c.title, q.x - pad);
        if (!c.badge.empty()) {
            const float bw = ImGui::CalcTextSize(c.badge.c_str()).x;
            dl->AddText(ImVec2(q.x - pad - bw, y), ImGui::GetColorU32(c.badgeCol), c.badge.c_str());
        }
        y += lineH + 2 * g_sc;
        dl->AddText(theme::Bold() ? theme::Bold() : ImGui::GetFont(), big, ImVec2(p.x + pad, y), ImGui::GetColorU32(col), c.value.c_str());
        if (!c.side.empty()) {
            const float sw = ImGui::CalcTextSize(c.side.c_str()).x;
            dl->AddText(ImVec2(q.x - pad - sw, y + (big - lineH) * 0.5f), ImGui::GetColorU32(theme::kTextDim), c.side.c_str());
        }
        y += big + 6 * g_sc;
        // History above a thin load bar.
        const float barY = q.y - 9 * g_sc, bh = 4 * g_sc;
        const ImVec2 sa(p.x + pad, y), sb(q.x - pad, barY - 5 * g_sc);
        dl->AddLine(ImVec2(sa.x, sb.y), ImVec2(sb.x, sb.y), IM_COL32(255, 255, 255, 18));
        if (c.hist) theme::Sparkline(dl, sa, sb, *c.hist, 90, c.histMax, col);
        dl->AddRectFilled(ImVec2(p.x + pad, barY), ImVec2(q.x - pad, barY + bh), IM_COL32(255, 255, 255, 14), bh);
        const float fw = (q.x - p.x - pad * 2) * std::clamp(c.load / 100.0f, 0.0f, 1.0f);
        if (fw > 0.5f) dl->AddRectFilled(ImVec2(p.x + pad, barY), ImVec2(p.x + pad + std::max(fw, bh), barY + bh), ImGui::GetColorU32(col), bh);
        if (hov) {
            dl->AddRect(p, q, ImGui::GetColorU32(Alpha(col, 0.6f)), 10 * g_sc, 0, 1.5f * g_sc);
            if (!c.tip.empty()) ImGui::SetTooltip("%s", c.tip.c_str());
        }
    }
    ImGui::PopID();
    const int rows = ((int)cells.size() + cols - 1) / cols;
    ImGui::SetCursorScreenPos(origin);
    ImGui::Dummy(ImVec2(avail, rows * ch + std::max(0, rows - 1) * gap));
}

// Round close button in the window's top-right corner; true when clicked.
bool CloseButton() {
    const float d = 32 * g_sc;
    const ImVec2 wp = ImGui::GetWindowPos(), ws = ImGui::GetWindowSize();
    const ImVec2 pos(wp.x + ws.x - ImGui::GetStyle().WindowPadding.x - d, wp.y + ImGui::GetStyle().WindowPadding.y - 2 * g_sc);
    const ImVec2 back = ImGui::GetCursorScreenPos();
    ImGui::SetCursorScreenPos(pos);
    const bool clicked = ImGui::InvisibleButton("##close", ImVec2(d, d));
    const bool hov = ImGui::IsItemHovered(), held = ImGui::IsItemActive();
    ImDrawList* dl = ImGui::GetWindowDrawList();
    const ImVec2 c(pos.x + d * 0.5f, pos.y + d * 0.5f);
    dl->AddCircleFilled(c, d * 0.5f,
                        ImGui::GetColorU32(held ? Mix(theme::kRed, theme::kInset, 0.3f) : hov ? theme::kRed : theme::kInset), 32);
    if (!hov) dl->AddCircle(c, d * 0.5f - 0.5f, IM_COL32(255, 255, 255, 16), 32, 1.0f * g_sc);
    const float r = d * 0.17f;
    const ImU32 xc = ImGui::GetColorU32(hov ? theme::kText : theme::kTextDim);
    dl->AddLine(ImVec2(c.x - r, c.y - r), ImVec2(c.x + r, c.y + r), xc, 1.7f * g_sc);
    dl->AddLine(ImVec2(c.x - r, c.y + r), ImVec2(c.x + r, c.y - r), xc, 1.7f * g_sc);
    if (hov) ImGui::SetTooltip("Закрыть (Esc)");
    ImGui::SetCursorScreenPos(back);
    return clicked;
}

void Header(const char* icon, const ImVec4& col, const char* title, const std::string& sub, const std::string& info) {
    const float sc = g_sc;
    // Icon in a round tinted badge.
    const float d = 34 * sc;
    const ImVec2 p = ImGui::GetCursorScreenPos();
    ImDrawList* dl = ImGui::GetWindowDrawList();
    dl->AddCircleFilled(ImVec2(p.x + d * 0.5f, p.y + d * 0.5f), d * 0.5f, ImGui::GetColorU32(Alpha(col, 0.16f)), 32);
    const ImVec2 is = ImGui::CalcTextSize(icon);
    dl->AddText(ImVec2(p.x + (d - is.x) * 0.5f, p.y + (d - is.y) * 0.5f), ImGui::GetColorU32(col), icon);
    ImGui::SetCursorScreenPos(ImVec2(p.x + d + 12 * sc, p.y - 2 * sc));
    ImGui::BeginGroup();
    theme::Title(title, 1.3f);
    if (!sub.empty()) {
        ImGui::SameLine(0, 10 * sc);
        ImGui::SetCursorPosY(ImGui::GetCursorPosY() + 5 * sc);
        ImGui::TextDisabled("%s", sub.c_str());
    }
    ImGui::PushFont(nullptr, ImGui::GetStyle().FontSizeBase * 0.9f);
    if (!info.empty()) ImGui::TextDisabled("%s", info.c_str());
    ImGui::PopFont();
    ImGui::EndGroup();
    ImGui::SetCursorScreenPos(ImVec2(p.x, std::max(ImGui::GetCursorScreenPos().y, p.y + d)));
    ImGui::Dummy(ImVec2(0, 8 * sc));
}

uint32_t ConnStateCount(const Snapshot& s, uint32_t state) {
    uint32_t n = 0;
    if (s.conns)
        for (const NetConn& c : *s.conns) n += c.state == state;
    return n;
}

}  // namespace

// ---------------------------------------------------------------------------

void Ui::DrawDetails() {
    if (!snap_) return;
    g_sc = dpiScale_;
    if (openDetails_) {
        details_ = openDetails_;
        openDetails_ = 0;
        ImGui::OpenPopup("###details");
    }
    const float em = ImGui::GetFontSize();
    const ImGuiViewport* vp = ImGui::GetMainViewport();
    const ImVec2 size(std::min(vp->WorkSize.x - 80 * g_sc, 76 * em), std::min(vp->WorkSize.y - 70 * g_sc, 54 * em));
    ImGui::SetNextWindowPos(ImVec2(vp->WorkPos.x + vp->WorkSize.x * 0.5f, vp->WorkPos.y + vp->WorkSize.y * 0.5f), ImGuiCond_Always,
                            ImVec2(0.5f, 0.5f));
    ImGui::SetNextWindowSize(size);
    ImGui::PushStyleVar(ImGuiStyleVar_WindowPadding, ImVec2(22 * g_sc, 18 * g_sc));
    ImGui::PushStyleVar(ImGuiStyleVar_WindowRounding, 18 * g_sc);
    ImGui::PushStyleVar(ImGuiStyleVar_WindowBorderSize, 1.0f);
    ImGui::PushStyleColor(ImGuiCol_PopupBg, theme::kCard);
    ImGui::PushStyleColor(ImGuiCol_Border, ImVec4(1, 1, 1, 0.06f));
    const bool open = ImGui::BeginPopupModal("###details", nullptr,
                                             ImGuiWindowFlags_NoMove | ImGuiWindowFlags_NoTitleBar | ImGuiWindowFlags_NoResize |
                                                 ImGuiWindowFlags_NoScrollbar | ImGuiWindowFlags_NoScrollWithMouse);
    ImGui::PopStyleColor(2);
    ImGui::PopStyleVar(3);
    if (!open) return;
    bool close = ImGui::IsKeyPressed(ImGuiKey_Escape);
    {
        const ImVec2 wp = ImGui::GetWindowPos(), ws = ImGui::GetWindowSize();
        // Not on the frame it opens: that click was on the card.
        close |= !ImGui::IsWindowAppearing() && ImGui::IsMouseClicked(ImGuiMouseButton_Left) &&
                 !ImGui::IsMouseHoveringRect(wp, ImVec2(wp.x + ws.x, wp.y + ws.y), false);
    }
    close |= CloseButton();
    switch (details_) {
        case DetCpu: DetailsCpu(); break;
        case DetMem: DetailsMem(); break;
        case DetGpu: DetailsGpu(); break;
        case DetDisk: DetailsDisk(); break;
        case DetNet: DetailsNet(); break;
        default: close = true; break;
    }
    if (close) {
        ImGui::CloseCurrentPopup();
        details_ = DetNone;
    }
    ImGui::EndPopup();
}

void Ui::DetailsProcList(std::vector<std::pair<const ProcInfo*, double>> rows, const ImVec4& color, std::string (*valueText)(double),
                         const std::function<std::string(const ProcInfo&)>& extra) {
    const Snapshot& s = *snap_;
    const float em = ImGui::GetFontSize();
    std::sort(rows.begin(), rows.end(), [](const auto& a, const auto& b) { return a.second > b.second; });
    if (rows.size() > 10) rows.resize(10);
    if (rows.empty()) {
        ImGui::TextDisabled("Сейчас никто.");
        return;
    }
    const double top = std::max(rows.front().second, 1e-9);
    // Value column as wide as the widest value: numbers line up right next to the bars.
    float valW = 0;
    for (const auto& r : rows) valW = std::max(valW, ImGui::CalcTextSize(valueText(r.second).c_str()).x);
    const float barW = 12 * em;
    for (const auto& [p, v] : rows) {
        ImGui::PushID((int)p->pid);
        const std::string name = p->group >= 0 ? s.groups[p->group].displayName : p->name;
        const ImVec2 row = ImGui::GetCursorScreenPos();
        const float h = ImGui::GetTextLineHeight() + 6 * g_sc;
        if (ImGui::Selectable("##p", false, ImGuiSelectableFlags_None, ImVec2(0, h))) {
            GoToProcess(p->pid, p->createTime);
            ImGui::CloseCurrentPopup();
            details_ = DetNone;
        }
        if (ItemHoveredRaw()) DrawProcTooltip(*p, name.c_str());
        ImDrawList* dl = ImGui::GetWindowDrawList();
        const float y = row.y + h * 0.5f, bh = 6 * g_sc;
        dl->AddRectFilled(ImVec2(row.x, y - bh * 0.5f), ImVec2(row.x + barW, y + bh * 0.5f), ImGui::GetColorU32(theme::kInset), bh);
        dl->AddRectFilled(ImVec2(row.x, y - bh * 0.5f), ImVec2(row.x + std::max(barW * (float)(v / top), bh), y + bh * 0.5f),
                          ImGui::GetColorU32(color), bh);
        const std::string val = valueText(v);
        const float ty = row.y + 3 * g_sc;
        dl->AddText(ImVec2(row.x + barW + 12 * g_sc + valW - ImGui::CalcTextSize(val.c_str()).x, ty), ImGui::GetColorU32(theme::kText),
                    val.c_str());
        const float nx = row.x + barW + 24 * g_sc + valW;
        dl->AddText(ImVec2(nx, ty), ImGui::GetColorU32(theme::kText), name.c_str());
        const std::string ex = extra(*p);
        if (!ex.empty())
            dl->AddText(ImVec2(nx + ImGui::CalcTextSize(name.c_str()).x + 12 * g_sc, ty), ImGui::GetColorU32(theme::kTextDim), ex.c_str());
        ImGui::PopID();
    }
}

// --- Processor --------------------------------------------------------------

void Ui::DetailsCpu() {
    const Snapshot& s = *snap_;
    const CpuInfo* info = s.cpuInfo.get();
    std::string line;
    if (info) {
        line = std::to_string(info->cores) + " ядер · " + std::to_string(info->logical) + " потоков";
        if (info->sockets > 1) line += " · " + std::to_string(info->sockets) + " процессора";
        if (info->baseMhz > 0) line += " · базовая частота " + GHz(info->baseMhz);
        if (info->l1) line += " · L1 " + CacheText(info->l1);
        if (info->l2) line += " · L2 " + CacheText(info->l2);
        if (info->l3) line += " · L3 " + CacheText(info->l3);
        if (info->hybrid) line += " · гибридный: P- и E-ядра";
    }
    Header(theme::kIconCpu, theme::kAccent, "Процессор", info ? info->name : "", line);
    {
        uint32_t threads = 0, handles = 0;
        for (const ProcInfo& p : s.procs) threads += p.threads, handles += p.handles;
        TileRow t(5);
        t.Tile("Загрузка", Pct(s.cpuTotal),
               "программы " + Pct(std::max(0.0f, s.cpuTotal - s.cpuKernel)) + " · ядро ОС " + Pct(s.cpuKernel), LoadColor(s.cpuTotal));
        t.Tile("Скорость", GHz(s.cpuMhz),
               info && info->baseMhz > 0 && s.cpuMhz > 0 ? Pct(100.0f * s.cpuMhz / info->baseMhz) + " от базовой" : "нет данных");
        t.Tile("Процессы", std::to_string(s.procs.size()),
               "потоков " + std::to_string(threads) + " · дескрипторов " + std::to_string(handles));
        t.Tile("Прерывания и DPC", Fmt("%.1f%%", s.cpuDpc), "время драйверов и устройств", s.cpuDpc > 5 ? theme::kYellow : theme::kText,
               "Время, которое процессор тратит на прерывания устройств и отложенные вызовы драйверов.\n"
               "Устойчиво больше 5% обычно значит проблемный драйвер.");
        t.Tile("Время работы", FormatDuration(s.uptime), "с последней загрузки Windows");
    }

    ImGui::BeginChild("##body", ImVec2(0, 0), ImGuiChildFlags_None, ImGuiWindowFlags_NoBackground);
    std::vector<int> order(s.cores.size());
    for (int i = 0; i < (int)order.size(); ++i) order[i] = i;
    std::stable_sort(order.begin(), order.end(), [&](int a, int b) {
        const CpuCore &x = s.cores[a], &y = s.cores[b];
        return x.core != y.core ? x.core < y.core : x.thread < y.thread;
    });
    Section("ЛОГИЧЕСКИЕ ПРОЦЕССОРЫ", "по физическим ядрам · наведите для подробностей");
    std::vector<Cell> cells;
    for (int i : order) {
        const CpuCore& c = s.cores[i];
        Cell cell;
        cell.title = "ЦП " + std::to_string(i);
        const bool p = info && info->hybrid && c.eff == info->maxEff;
        if (c.core >= 0) cell.badge = "ядро " + std::to_string(c.core) + (info && info->hybrid ? (p ? " · P" : " · E") : "");
        if (p) cell.badgeCol = theme::kPurple;
        cell.value = Pct(c.load);
        cell.side = c.mhz > 0 ? GHz(c.mhz) : "";
        cell.load = c.load;
        if (i < (int)hCores_.size()) cell.hist = &hCores_[i];
        float peak = 0, avg = 0;
        if (cell.hist && !cell.hist->empty()) {
            for (float x : *cell.hist) peak = std::max(peak, x), avg += x;
            avg /= cell.hist->size();
        }
        cell.tip = "Логический процессор " + std::to_string(i);
        if (c.core >= 0) {
            cell.tip += "\nФизическое ядро " + std::to_string(c.core) + ", поток " + std::to_string(c.thread + 1);
            if (info && info->hybrid) cell.tip += p ? " (производительное, P)" : " (энергоэффективное, E)";
        }
        cell.tip += "\nЗагрузка " + Pct(c.load) + " (ядро ОС " + Pct(c.kernel) + ")";
        cell.tip += "\nЗа 90 с: среднее " + Pct(avg) + ", пик " + Pct(peak);
        if (c.mhz > 0) cell.tip += "\nЧастота " + GHz(c.mhz);
        cells.push_back(std::move(cell));
    }
    CellGrid("cores", cells, 9.5f * ImGui::GetFontSize());
    if (s.cores.size() < s.cpuCount)
        ImGui::TextDisabled("Показаны %zu из %u логических процессоров (первая группа процессоров).", s.cores.size(), s.cpuCount);

    Section("БОЛЬШЕ ВСЕГО ГРУЗЯТ ПРОЦЕССОР", "щелчок — показать процесс");
    std::vector<std::pair<const ProcInfo*, double>> rows;
    for (const ProcInfo& p : s.procs)
        if (p.cpu >= 0.05f) rows.emplace_back(&p, p.cpu);
    const uint32_t cpus = s.cpuCount;
    DetailsProcList(rows, theme::kAccent, [](double v) { return Fmt("%.1f%%", v); }, [cpus](const ProcInfo& p) {
        const float cores = p.cpu / 100.0f * cpus;
        return "PID " + std::to_string(p.pid) + " · потоков " + std::to_string(p.threads) +
               (cores >= 0.1f ? Fmt(" · ≈ %.1f ядра", cores) : std::string());
    });
    ImGui::Dummy(ImVec2(0, 8 * g_sc));
    ImGui::EndChild();
}

// --- Memory -----------------------------------------------------------------

void Ui::DetailsMem() {
    const Snapshot& s = *snap_;
    const MemHardware* hw = s.memHw.get();
    const MemDetails& m = s.mem;
    std::string sub, line = "Всего " + FormatBytes(s.memTotal);
    if (hw) {
        if (!hw->type.empty()) sub = hw->type;
        if (hw->speed) sub += (sub.empty() ? "" : " · ") + std::to_string(hw->speed) + " МТ/с";
        if (hw->slotsTotal) line += " · занято слотов: " + std::to_string(hw->slotsUsed) + " из " + std::to_string(hw->slotsTotal);
    }
    Header(theme::kIconMemory, theme::kPurple, "Память", sub, line);
    const float usedPct = s.memTotal ? 100.0f * s.memUsed / s.memTotal : 0;
    {
        TileRow t(5);
        t.Tile("Используется", FormatBytes(s.memUsed), Pct(usedPct) + " от " + FormatBytes(s.memTotal), LoadColor(usedPct, theme::kPurple));
        t.Tile("Доступно", FormatBytes(s.memTotal - std::min(s.memTotal, s.memUsed)), "свободно и в резерве (кэш)");
        t.Tile("Выделено", FormatBytes(m.commitTotal), "из " + FormatBytes(m.commitLimit) + " · пик " + FormatBytes(m.commitPeak),
               m.commitLimit && m.commitTotal > m.commitLimit * 0.9 ? theme::kYellow : theme::kText,
               "Выделенная (commit) память: сколько программы запросили у системы.\n"
               "Предел = ОЗУ + файл подкачки. У предела программы начнут получать отказы.");
        t.Tile("Кэш", FormatBytes(m.cache), "файлы в памяти, отдаётся по требованию");
        t.Tile("Пулы ядра", FormatBytes(m.paged + m.nonpaged), "выгр. " + FormatBytes(m.paged) + " · невыгр. " +
               FormatBytes(m.nonpaged), m.nonpaged > (1ull << 30) ? theme::kYellow : theme::kText,
               "Память драйверов и ядра Windows.\nНевыгружаемый пул больше 1 ГБ часто означает утечку в драйвере.");
    }
    ImGui::BeginChild("##body", ImVec2(0, 0), ImGuiChildFlags_None, ImGuiWindowFlags_NoBackground);
    Chart("##memchart", hMem_, 100, theme::kPurple, "Загрузка памяти, %", 6 * ImGui::GetFontSize());
    Section("СОСТАВ");
    Meter("Физическая память", FormatBytes(s.memUsed) + " из " + FormatBytes(s.memTotal), usedPct / 100, LoadColor(usedPct, theme::kPurple));
    if (m.commitLimit)
        Meter("Выделенная память (commit)", FormatBytes(m.commitTotal) + " из " + FormatBytes(m.commitLimit),
              (float)m.commitTotal / m.commitLimit, theme::kAccent);
    if (m.pageFileTotal)
        Meter("Файл подкачки (оценка)", FormatBytes(m.pageFileUsed) + " из " + FormatBytes(m.pageFileTotal),
              (float)m.pageFileUsed / m.pageFileTotal, theme::kTeal,
              "Сколько выделенной памяти не помещается в ОЗУ: оценка занятости файла подкачки.");
    if (hw && !hw->modules.empty()) {
        Section("МОДУЛИ ПАМЯТИ", "из SMBIOS");
        const ImGuiTableFlags f = ImGuiTableFlags_RowBg | ImGuiTableFlags_BordersInnerV | ImGuiTableFlags_SizingStretchProp;
        if (ImGui::BeginTable("mods", 5, f)) {
            ImGui::TableSetupColumn("Слот");
            ImGui::TableSetupColumn("Объём");
            ImGui::TableSetupColumn("Скорость");
            ImGui::TableSetupColumn("Производитель");
            ImGui::TableSetupColumn("Модель");
            theme::HeadersRow();
            for (const MemModule& mm : hw->modules) {
                ImGui::TableNextRow();
                ImGui::TableSetColumnIndex(0);
                ImGui::TextUnformatted(mm.locator.empty() ? "—" : mm.locator.c_str());
                ImGui::TableSetColumnIndex(1);
                ImGui::TextUnformatted(FormatBytes(mm.size).c_str());
                ImGui::TableSetColumnIndex(2);
                if (mm.speed) ImGui::Text("%u МТ/с", mm.speed);
                else ImGui::TextDisabled("—");
                ImGui::TableSetColumnIndex(3);
                ImGui::TextUnformatted(mm.maker.empty() ? "—" : mm.maker.c_str());
                ImGui::TableSetColumnIndex(4);
                ImGui::TextDisabled("%s", mm.part.empty() ? "—" : mm.part.c_str());
            }
            ImGui::EndTable();
        }
    }
    Section("БОЛЬШЕ ВСЕГО ЗАНИМАЮТ ПАМЯТЬ", "частный рабочий набор · щелчок — показать процесс");
    std::vector<std::pair<const ProcInfo*, double>> rows;
    for (const ProcInfo& p : s.procs)
        if (p.privateWs) rows.emplace_back(&p, (double)p.privateWs);
    const uint64_t total = s.memTotal;
    DetailsProcList(rows, theme::kPurple, [](double v) { return FormatBytes((uint64_t)v); }, [total](const ProcInfo& p) {
        return "PID " + std::to_string(p.pid) + (total ? Fmt(" · %.1f%% памяти", 100.0 * p.privateWs / total) : std::string()) +
               " · выделено " + FormatBytes(p.commit);
    });
    ImGui::Dummy(ImVec2(0, 8 * g_sc));
    ImGui::EndChild();
}

// --- Video card ---------------------------------------------------------------

void Ui::DetailsGpu() {
    const Snapshot& s = *snap_;
    Header(theme::kIconGpu, theme::kGreen, "Видеокарта", s.gpuName,
           s.gpuAvailable ? "Выделенная память " + FormatBytes(s.gpuMemTotal) +
                                (s.gpuSharedTotal ? " · общая " + FormatBytes(s.gpuSharedTotal) : std::string())
                          : "Счётчики GPU недоступны (нужен драйвер WDDM 2.x)");
    if (!s.gpuAvailable) return;
    const float vramPct = s.gpuMemTotal ? 100.0f * s.gpuMemUsed / s.gpuMemTotal : 0;
    {
        TileRow t(4);
        t.Tile("Загрузка", Pct(s.gpuTotal), s.gpuEngines.empty() ? "" : "больше всего: " + s.gpuEngines.front().first,
               LoadColor(s.gpuTotal, theme::kGreen), "Загрузка самого занятого движка видеокарты (как в диспетчере задач).");
        t.Tile("Выделенная память", FormatBytes(s.gpuMemUsed), Pct(vramPct) + " от " + FormatBytes(s.gpuMemTotal),
               LoadColor(vramPct, theme::kTeal));
        t.Tile("Общая память", FormatBytes(s.gpuSharedUsed), "из " + FormatBytes(s.gpuSharedTotal) + " ОЗУ",
               theme::kText, "Обычная оперативная память, которую видеокарта берёт, когда своей не хватает.");
        int users = 0;
        for (const ProcInfo& p : s.procs) users += p.gpu >= 0.5f || p.gpuMem > 0;
        t.Tile("Процессы", std::to_string(users), "используют видеокарту");
    }
    ImGui::BeginChild("##body", ImVec2(0, 0), ImGuiChildFlags_None, ImGuiWindowFlags_NoBackground);
    {
        const float gap = 12 * g_sc, w = (ImGui::GetContentRegionAvail().x - gap) / 2, h = 6 * ImGui::GetFontSize();
        ImGui::BeginChild("##c1", ImVec2(w, h), ImGuiChildFlags_None, ImGuiWindowFlags_NoBackground);
        Chart("##gpuchart", hGpu_, 100, theme::kGreen, "Загрузка, %", h);
        ImGui::EndChild();
        ImGui::SameLine(0, gap);
        ImGui::BeginChild("##c2", ImVec2(w, h), ImGuiChildFlags_None, ImGuiWindowFlags_NoBackground);
        Chart("##vramchart", hVram_, 100, theme::kTeal, "Выделенная память, %", h);
        ImGui::EndChild();
    }
    if (!s.gpuEngines.empty()) {
        Section("ДВИЖКИ", "3D — игры и интерфейс, Copy — копирование, Video — видео, Compute — вычисления");
        std::vector<Cell> cells;
        for (const auto& [name, v] : s.gpuEngines) {
            Cell c;
            c.title = name;
            c.value = Pct(v);
            c.load = v;
            c.base = theme::kGreen;
            auto it = hDetail_.find("eng:" + name);
            if (it != hDetail_.end()) c.hist = &it->second;
            cells.push_back(std::move(c));
        }
        CellGrid("eng", cells, 10 * ImGui::GetFontSize());
    }
    Section("БОЛЬШЕ ВСЕГО ГРУЗЯТ ВИДЕОКАРТУ", "щелчок — показать процесс");
    std::vector<std::pair<const ProcInfo*, double>> rows;
    for (const ProcInfo& p : s.procs)
        if (p.gpu >= 0.1f) rows.emplace_back(&p, p.gpu);
    DetailsProcList(rows, theme::kGreen, [](double v) { return Fmt("%.1f%%", v); }, [](const ProcInfo& p) {
        return "PID " + std::to_string(p.pid) + (p.gpuEngine.empty() ? "" : " · " + p.gpuEngine) +
               (p.gpuMem ? " · " + FormatBytes(p.gpuMem) + " видеопамяти" : std::string());
    });
    Section("БОЛЬШЕ ВСЕГО ЗАНИМАЮТ ВИДЕОПАМЯТЬ");
    rows.clear();
    for (const ProcInfo& p : s.procs)
        if (p.gpuMem) rows.emplace_back(&p, (double)p.gpuMem);
    DetailsProcList(rows, theme::kTeal, [](double v) { return FormatBytes((uint64_t)v); },
                    [](const ProcInfo& p) { return "PID " + std::to_string(p.pid) + (p.gpu >= 0.1f ? Fmt(" · загрузка %.1f%%", p.gpu) : ""); });
    ImGui::Dummy(ImVec2(0, 8 * g_sc));
    ImGui::EndChild();
}

// --- Disks --------------------------------------------------------------------

void Ui::DetailsDisk() {
    const Snapshot& s = *snap_;
    double r = 0, w = 0, rt = 0, wt = 0;
    float busiest = 0;
    for (const DiskInfo& d : s.disks) r += d.readBps, w += d.writeBps, rt += d.readTotal, wt += d.writeTotal, busiest = std::max(busiest, d.active);
    uint64_t volTotal = 0, volFree = 0;
    if (s.volumes)
        for (const VolumeInfo& v : *s.volumes) volTotal += v.total, volFree += v.free;
    Header(theme::kIconDisk, theme::kYellow, "Диски", std::to_string(s.disks.size()) + " физических",
           "Томов " + std::to_string(s.volumes ? s.volumes->size() : 0) + " · свободно " + FormatBytes(volFree) + " из " +
               FormatBytes(volTotal));
    {
        TileRow t(4);
        t.Tile("Чтение", FormatRate(r), "с запуска minitasks " + FormatBytes((uint64_t)rt), theme::kTeal);
        t.Tile("Запись", FormatRate(w), "с запуска minitasks " + FormatBytes((uint64_t)wt), theme::kYellow);
        t.Tile("Активность", Pct(busiest), "самый занятый диск", LoadColor(busiest, theme::kYellow),
               "Доля времени, когда диск был занят запросами. 100% — диск не успевает.");
        t.Tile("Свободно", FormatBytes(volFree), "на всех томах из " + FormatBytes(volTotal),
               volTotal && volFree < volTotal / 10 ? theme::kYellow : theme::kText);
    }
    ImGui::BeginChild("##body", ImVec2(0, 0), ImGuiChildFlags_None, ImGuiWindowFlags_NoBackground);
    Section("ФИЗИЧЕСКИЕ ДИСКИ");
    const float em = ImGui::GetFontSize();
    for (const DiskInfo& d : s.disks) {
        ImGui::PushID(d.index);
        const ImVec2 p = ImGui::GetCursorScreenPos();
        const float w0 = ImGui::GetContentRegionAvail().x;
        ImDrawList* dl = ImGui::GetWindowDrawList();
        dl->ChannelsSplit(2);
        dl->ChannelsSetCurrent(1);
        ImGui::SetCursorScreenPos(ImVec2(p.x + 14 * g_sc, p.y + 12 * g_sc));
        ImGui::BeginGroup();
        ImGui::PushFont(theme::Bold(), ImGui::GetStyle().FontSizeBase * 1.05f);
        ImGui::Text("Диск %d", d.index);
        ImGui::PopFont();
        ImGui::SameLine(0, 10 * g_sc);
        ImGui::TextUnformatted(d.model.empty() ? "—" : d.model.c_str());
        std::string tags;
        if (!d.bus.empty()) tags += d.bus;
        if (d.ssdKnown) tags += (tags.empty() ? "" : " · ") + std::string(d.ssd ? "SSD" : "HDD");
        if (d.size) tags += (tags.empty() ? "" : " · ") + FormatBytes(d.size);
        if (!d.letters.empty()) tags += (tags.empty() ? "" : " · ") + d.letters;
        ImGui::SameLine(0, 10 * g_sc);
        ImGui::TextDisabled("%s", tags.c_str());
        // Metrics row + chart on the right.
        const float chartW = std::min(22 * em, w0 * 0.35f);
        const float colW = (w0 - 28 * g_sc - chartW - 16 * g_sc) / 5;
        const float rowY = ImGui::GetCursorPosY() + 4 * g_sc, x0 = ImGui::GetCursorPosX();
        auto metric = [&](int i, const char* label, const std::string& v, const ImVec4& col) {
            ImGui::SetCursorPos(ImVec2(x0 + i * colW, rowY));
            ImGui::BeginGroup();
            ImGui::TextDisabled("%s", label);
            ImGui::PushFont(theme::Bold(), ImGui::GetStyle().FontSizeBase * 1.2f);
            ImGui::TextColored(col, "%s", v.c_str());
            ImGui::PopFont();
            ImGui::EndGroup();
        };
        metric(0, "Активность", Pct(d.active), LoadColor(d.active, theme::kYellow));
        metric(1, "Чтение", FormatRate(d.readBps), theme::kTeal);
        metric(2, "Запись", FormatRate(d.writeBps), theme::kYellow);
        metric(3, "Отклик", d.latencyMs >= 0.05f ? Fmt("%.1f мс", d.latencyMs) : "<0.1 мс", d.latencyMs > 50 ? theme::kRed : theme::kText);
        metric(4, "Очередь", Fmt("%.1f", d.queue), d.queue > 2 ? theme::kYellow : theme::kText);
        ImGui::SetCursorPosX(x0);
        ImGui::Dummy(ImVec2(0, 4 * g_sc));
        // Volumes on this disk.
        if (s.volumes)
            for (const VolumeInfo& v : *s.volumes) {
                if (v.disk != d.index) continue;
                const float used = v.total ? 1.0f - (float)v.free / v.total : 0;
                const std::string label = v.root.substr(0, 2) + "  " + (v.label.empty() ? "Локальный диск" : v.label) + "  " + v.fs;
                ImGui::SetCursorPosX(x0);
                Meter(label.c_str(), FormatBytes(v.free) + " свободно из " + FormatBytes(v.total), used,
                      used > 0.9f ? theme::kRed : used > 0.75f ? theme::kYellow : theme::kAccent, nullptr,
                      w0 - 28 * g_sc - chartW - 16 * g_sc);
            }
        ImGui::EndGroup();
        const float bottom = std::max(ImGui::GetCursorScreenPos().y + 4 * g_sc, p.y + 6.5f * em);
        // Chart: activity over 90 s.
        const ImVec2 ca(p.x + w0 - 14 * g_sc - chartW, p.y + 12 * g_sc), cb(p.x + w0 - 14 * g_sc, bottom - 12 * g_sc);
        dl->AddRectFilled(ca, cb, IM_COL32(0, 0, 0, 40), 8 * g_sc);
        dl->AddText(ImVec2(ca.x + 8 * g_sc, ca.y + 4 * g_sc), ImGui::GetColorU32(theme::kTextDim), "активность, 90 с");
        if (auto it = hDetail_.find("disk" + std::to_string(d.index)); it != hDetail_.end())
            theme::Sparkline(dl, ImVec2(ca.x + 8 * g_sc, ca.y + 22 * g_sc), ImVec2(cb.x - 8 * g_sc, cb.y - 6 * g_sc), it->second, 90, 100,
                             theme::kYellow);
        dl->ChannelsSetCurrent(0);
        InsetRect(dl, p, ImVec2(p.x + w0, bottom), 12 * g_sc);
        dl->ChannelsMerge();
        ImGui::SetCursorScreenPos(p);
        ImGui::Dummy(ImVec2(w0, bottom - p.y));
        ImGui::Dummy(ImVec2(0, 4 * g_sc));
        ImGui::PopID();
    }
    // Volumes not mapped to a listed disk (e.g. removable).
    if (s.volumes) {
        bool header = false;
        for (const VolumeInfo& v : *s.volumes) {
            bool listed = false;
            for (const DiskInfo& d : s.disks) listed |= d.index == v.disk;
            if (listed) continue;
            if (!header) Section("ДРУГИЕ ТОМА"), header = true;
            const float used = v.total ? 1.0f - (float)v.free / v.total : 0;
            const std::string label = v.root.substr(0, 2) + "  " + (v.label.empty() ? "Том" : v.label) + "  " + v.fs +
                                      (v.removable ? "  (съёмный)" : "");
            Meter(label.c_str(), FormatBytes(v.free) + " свободно из " + FormatBytes(v.total), used,
                  used > 0.9f ? theme::kRed : theme::kAccent);
        }
    }
    Section("БОЛЬШЕ ВСЕГО ЧИТАЮТ И ПИШУТ", "щелчок — показать процесс");
    std::vector<std::pair<const ProcInfo*, double>> rows;
    for (const ProcInfo& p : s.procs)
        if (p.ioBps >= 1024) rows.emplace_back(&p, p.ioBps);
    DetailsProcList(rows, theme::kYellow, [](double v) { return FormatRate(v); }, [](const ProcInfo& p) {
        return "PID " + std::to_string(p.pid) + " · чтение " + FormatRate(p.ioReadBps) + " · запись " + FormatRate(p.ioWriteBps);
    });
    ImGui::Dummy(ImVec2(0, 8 * g_sc));
    ImGui::EndChild();
}

// --- Network ------------------------------------------------------------------

void Ui::DetailsNet() {
    const Snapshot& s = *snap_;
    const uint32_t established = ConnStateCount(s, 5), timeWait = ConnStateCount(s, 11);
    int up = 0;
    for (const NetAdapterInfo& a : s.adapters) up += a.up;
    Header(theme::kIconNetwork, theme::kPink, "Сеть", std::to_string(up) + (up == 1 ? " адаптер" : " адаптера"),
           "С запуска minitasks: принято " + FormatBytes(s.netRecvTotal) + " · отдано " + FormatBytes(s.netSendTotal));
    {
        TileRow t(4);
        t.Tile("Приём", FormatRate(s.netRecvBps), "всего " + FormatBytes(s.netRecvTotal), theme::kAccent);
        t.Tile("Отдача", FormatRate(s.netSendBps), "всего " + FormatBytes(s.netSendTotal), theme::kPink);
        t.Tile("Соединения", std::to_string(established), "открыто TCP · ещё " + std::to_string(timeWait) + " закрываются");
        size_t procs = 0;
        {
            std::vector<uint32_t> pids;
            if (s.conns)
                for (const NetConn& c : *s.conns)
                    if (c.state == 5) pids.push_back(c.pid);
            std::sort(pids.begin(), pids.end());
            procs = std::unique(pids.begin(), pids.end()) - pids.begin();
        }
        t.Tile("Процессы", std::to_string(procs), "с открытыми соединениями");
    }
    ImGui::BeginChild("##body", ImVec2(0, 0), ImGuiChildFlags_None, ImGuiWindowFlags_NoBackground);
    float netMax = 0.01f;
    for (float x : hNet_) netMax = std::max(netMax, x);
    Chart("##netchart", hNet_, netMax * 1.15f, theme::kPink, "Трафик всех адаптеров, МБ/с · макс " + Fmt("%.2f", netMax), 5.5f * ImGui::GetFontSize());
    Section("АДАПТЕРЫ");
    const float em = ImGui::GetFontSize();
    for (const NetAdapterInfo& a : s.adapters) {
        ImGui::PushID(a.name.c_str());
        const ImVec2 p = ImGui::GetCursorScreenPos();
        const float w0 = ImGui::GetContentRegionAvail().x;
        ImDrawList* dl = ImGui::GetWindowDrawList();
        dl->ChannelsSplit(2);
        dl->ChannelsSetCurrent(1);
        ImGui::SetCursorScreenPos(ImVec2(p.x + 14 * g_sc, p.y + 12 * g_sc));
        ImGui::BeginGroup();
        ImGui::PushFont(theme::Bold(), ImGui::GetStyle().FontSizeBase * 1.05f);
        ImGui::TextUnformatted(a.name.c_str());
        ImGui::PopFont();
        ImGui::SameLine(0, 10 * g_sc);
        ImGui::TextDisabled("%s · %s · %s", a.type.c_str(), LinkText(a.linkBps).c_str(), a.desc.c_str());
        const float chartW = std::min(22 * em, w0 * 0.35f);
        const float colW = (w0 - 28 * g_sc - chartW - 16 * g_sc) / 4;
        const float rowY = ImGui::GetCursorPosY() + 4 * g_sc, x0 = ImGui::GetCursorPosX();
        auto metric = [&](int i, const char* label, const std::string& v, const ImVec4& col) {
            ImGui::SetCursorPos(ImVec2(x0 + i * colW, rowY));
            ImGui::BeginGroup();
            ImGui::TextDisabled("%s", label);
            ImGui::PushFont(theme::Bold(), ImGui::GetStyle().FontSizeBase * 1.2f);
            ImGui::TextColored(col, "%s", v.c_str());
            ImGui::PopFont();
            ImGui::EndGroup();
        };
        metric(0, "↓ Приём", FormatRate(a.recvBps), theme::kAccent);
        metric(1, "↑ Отдача", FormatRate(a.sendBps), theme::kPink);
        metric(2, "↓ Принято", FormatBytes(a.recvTotal), theme::kText);
        metric(3, "↑ Отдано", FormatBytes(a.sendTotal), theme::kText);
        ImGui::SetCursorPosX(x0);
        ImGui::Dummy(ImVec2(0, 2 * g_sc));
        auto kv = [&](const char* k, const std::string& v) {
            if (v.empty()) return;
            ImGui::SetCursorPosX(x0);
            ImGui::TextDisabled("%s", k);
            ImGui::SameLine(x0 + 7 * em);
            ImGui::TextUnformatted(v.c_str());
        };
        kv("IPv4", Join(a.ipv4));
        kv("IPv6", Join(a.ipv6));
        kv("Шлюз", Join(a.gateways));
        kv("DNS", Join(a.dns));
        kv("MAC", a.mac);
        ImGui::EndGroup();
        const float bottom = ImGui::GetCursorScreenPos().y + 10 * g_sc;
        const ImVec2 ca(p.x + w0 - 14 * g_sc - chartW, p.y + 12 * g_sc), cb(p.x + w0 - 14 * g_sc, bottom - 12 * g_sc);
        dl->AddRectFilled(ca, cb, IM_COL32(0, 0, 0, 40), 8 * g_sc);
        auto it = hDetail_.find("net:" + a.name);
        float mx = 0.01f;
        if (it != hDetail_.end())
            for (float x : it->second) mx = std::max(mx, x);
        const std::string cap = "трафик, 90 с · макс " + Fmt("%.2f МБ/с", mx);
        dl->AddText(ImVec2(ca.x + 8 * g_sc, ca.y + 4 * g_sc), ImGui::GetColorU32(theme::kTextDim), cap.c_str());
        if (it != hDetail_.end())
            theme::Sparkline(dl, ImVec2(ca.x + 8 * g_sc, ca.y + 22 * g_sc), ImVec2(cb.x - 8 * g_sc, cb.y - 6 * g_sc), it->second, 90,
                             mx * 1.15f, theme::kPink);
        dl->ChannelsSetCurrent(0);
        InsetRect(dl, p, ImVec2(p.x + w0, bottom), 12 * g_sc);
        dl->ChannelsMerge();
        ImGui::SetCursorScreenPos(p);
        ImGui::Dummy(ImVec2(w0, bottom - p.y));
        ImGui::Dummy(ImVec2(0, 4 * g_sc));
        ImGui::PopID();
    }
    if (s.adapters.empty()) ImGui::TextDisabled("Нет подключённых адаптеров.");

    if (s.netPerProcess) {
        Section("БОЛЬШЕ ВСЕГО ГРУЗЯТ СЕТЬ", "щелчок — показать процесс");
        std::vector<std::pair<const ProcInfo*, double>> rows;
        for (const ProcInfo& p : s.procs)
            if (p.netRecvBps + p.netSendBps >= 100) rows.emplace_back(&p, p.netRecvBps + p.netSendBps);
        DetailsProcList(rows, theme::kPink, [](double v) { return FormatRate(v); }, [](const ProcInfo& p) {
            return "PID " + std::to_string(p.pid) + " · ↓ " + FormatRate(p.netRecvBps) + " · ↑ " + FormatRate(p.netSendBps);
        });
    }
    Section("БОЛЬШЕ ВСЕГО СОЕДИНЕНИЙ", s.netPerProcess ? "щелчок — показать процесс"
                                                        : "скорость по процессам видна с правами администратора");
    {
        std::map<uint32_t, int> byPid;
        if (s.conns)
            for (const NetConn& c : *s.conns)
                if (c.state == 5) ++byPid[c.pid];
        std::vector<std::pair<const ProcInfo*, double>> rows;
        for (const ProcInfo& p : s.procs)
            if (auto it = byPid.find(p.pid); it != byPid.end()) rows.emplace_back(&p, it->second);
        DetailsProcList(rows, theme::kAccent, [](double v) { return Fmt("%.0f", v); },
                        [](const ProcInfo& p) { return "PID " + std::to_string(p.pid) + " · открытых TCP-соединений"; });
    }
    ImGui::Dummy(ImVec2(0, 8 * g_sc));
    ImGui::EndChild();
}
