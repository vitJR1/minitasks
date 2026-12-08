#include "ui_theme.h"

#include <algorithm>
#include <cfloat>
#include <cmath>
#include <cstring>
#include <vector>

namespace theme {
namespace {

float g_scale = 1.0f;
ImFont* g_bold = nullptr;
ImFont* g_mono = nullptr;
std::vector<ImVec4> g_cardColors;  // stack: color of the card being drawn

ImU32 U32(const ImVec4& c, float alphaMul = 1.0f) { return ImGui::GetColorU32(ImVec4(c.x, c.y, c.z, c.w * alphaMul)); }

}  // namespace

float Scale() { return g_scale; }
void SetBoldFont(ImFont* f) { g_bold = f; }
ImFont* Bold() { return g_bold; }
void SetMonoFont(ImFont* f) { g_mono = f; }
ImFont* Mono() { return g_mono; }

void Apply(float scale) {
    g_scale = scale;
    ImGuiStyle& st = ImGui::GetStyle();
    st = ImGuiStyle();
    ImGui::StyleColorsDark(&st);

    st.WindowRounding = 0;
    st.ChildRounding = 16;
    st.FrameRounding = 10;
    st.PopupRounding = 12;
    st.GrabRounding = 10;
    st.TabRounding = 10;
    st.ScrollbarRounding = 10;
    st.ScrollbarSize = 10;
    st.WindowPadding = ImVec2(16, 16);
    st.FramePadding = ImVec2(10, 6);
    st.ItemSpacing = ImVec2(10, 8);
    st.ItemInnerSpacing = ImVec2(8, 6);
    st.CellPadding = ImVec2(8, 5);
    st.WindowBorderSize = 0;
    st.ChildBorderSize = 0;
    st.PopupBorderSize = 0;
    st.FrameBorderSize = 0;
    st.SeparatorTextBorderSize = 1;

    ImVec4* c = st.Colors;
    c[ImGuiCol_Text] = kText;
    c[ImGuiCol_TextDisabled] = kTextDim;
    c[ImGuiCol_WindowBg] = kBg;
    c[ImGuiCol_ChildBg] = ImVec4(0, 0, 0, 0);
    c[ImGuiCol_PopupBg] = ImVec4(kPanel.x, kPanel.y, kPanel.z, 0.98f);
    c[ImGuiCol_Border] = ImVec4(1, 1, 1, 0.06f);
    c[ImGuiCol_FrameBg] = kHover;
    c[ImGuiCol_FrameBgHovered] = ImVec4(0.16f, 0.21f, 0.27f, 1);
    c[ImGuiCol_FrameBgActive] = ImVec4(0.18f, 0.24f, 0.31f, 1);
    c[ImGuiCol_Button] = kHover;
    c[ImGuiCol_ButtonHovered] = kSelect;
    c[ImGuiCol_ButtonActive] = kAccent;
    c[ImGuiCol_Header] = kSelect;
    c[ImGuiCol_HeaderHovered] = ImVec4(kHover.x, kHover.y, kHover.z, 0.9f);
    c[ImGuiCol_HeaderActive] = kSelect;
    c[ImGuiCol_CheckMark] = kAccent;
    c[ImGuiCol_SliderGrab] = kAccent;
    c[ImGuiCol_SliderGrabActive] = ImVec4(0.35f, 0.65f, 0.98f, 1);
    c[ImGuiCol_Separator] = ImVec4(1, 1, 1, 0.07f);
    c[ImGuiCol_ScrollbarBg] = ImVec4(0, 0, 0, 0);
    c[ImGuiCol_ScrollbarGrab] = ImVec4(1, 1, 1, 0.10f);
    c[ImGuiCol_ScrollbarGrabHovered] = ImVec4(1, 1, 1, 0.18f);
    c[ImGuiCol_ScrollbarGrabActive] = ImVec4(1, 1, 1, 0.25f);
    c[ImGuiCol_TableHeaderBg] = ImVec4(0, 0, 0, 0);
    c[ImGuiCol_TableBorderStrong] = ImVec4(1, 1, 1, 0.05f);
    c[ImGuiCol_TableBorderLight] = ImVec4(1, 1, 1, 0.04f);
    c[ImGuiCol_TableRowBg] = ImVec4(0, 0, 0, 0);
    c[ImGuiCol_TableRowBgAlt] = ImVec4(1, 1, 1, 0.018f);
    c[ImGuiCol_PlotHistogram] = kAccent;
    c[ImGuiCol_ModalWindowDimBg] = ImVec4(0.02f, 0.04f, 0.07f, 0.65f);
    c[ImGuiCol_NavCursor] = kAccent;
    c[ImGuiCol_TextSelectedBg] = ImVec4(kAccent.x, kAccent.y, kAccent.z, 0.35f);

    st.FontSizeBase = 15.0f;
    st.ScaleAllSizes(scale);
    st.FontScaleDpi = scale;
}

void NeuRect(ImDrawList* dl, ImVec2 a, ImVec2 b, float r, ImU32 fill) {
    const float s = g_scale;
    // Soft dark shadow, offset to the bottom-right: stacked translucent layers fake a blur.
    for (int i = 1; i <= 9; ++i) {
        const float e = i * 1.6f * s;
        const ImVec2 off(4.0f * s, 5.0f * s);
        dl->AddRectFilled(ImVec2(a.x + off.x - e, a.y + off.y - e), ImVec2(b.x + off.x + e, b.y + off.y + e),
                          IM_COL32(0, 0, 0, 11), r + e);
    }
    // Faint light rim, offset to the top-left.
    for (int i = 1; i <= 4; ++i) {
        const float e = i * 1.3f * s;
        const ImVec2 off(-2.5f * s, -2.5f * s);
        dl->AddRectFilled(ImVec2(a.x + off.x - e, a.y + off.y - e), ImVec2(b.x + off.x + e, b.y + off.y + e),
                          IM_COL32(120, 160, 210, 3), r + e);
    }
    dl->AddRectFilled(a, b, fill, r);
    // Glassy edge: brighter at the top.
    dl->AddRect(a, b, IM_COL32(255, 255, 255, 12), r, 0, 1.0f);
    dl->AddLine(ImVec2(a.x + r, a.y + 0.5f), ImVec2(b.x - r, a.y + 0.5f), IM_COL32(255, 255, 255, 18), 1.0f);
}

void BeginCard(const char* id, const ImVec2& size, bool autoHeight, const ImVec4& color) {
    g_cardColors.push_back(color);
    ImGui::PushStyleVar(ImGuiStyleVar_WindowPadding, ImVec2(16 * g_scale, 14 * g_scale));
    ImGuiChildFlags flags = ImGuiChildFlags_AlwaysUseWindowPadding;
    if (autoHeight) flags |= ImGuiChildFlags_AutoResizeY;
    ImGui::BeginChild(id, size, flags, ImGuiWindowFlags_NoScrollbar | ImGuiWindowFlags_NoScrollWithMouse);
    ImGui::PopStyleVar();
}

void EndCard() {
    ImGui::EndChild();
    const ImVec4 color = g_cardColors.empty() ? kCard : g_cardColors.back();
    if (!g_cardColors.empty()) g_cardColors.pop_back();
    // Behind every window: the card body sits under its own child window.
    NeuRect(ImGui::GetBackgroundDrawList(), ImGui::GetItemRectMin(), ImGui::GetItemRectMax(), 16 * g_scale, U32(color));
}

bool NavItem(const char* icon, const char* label, const char* badge, bool selected, bool badgeAlert) {
    const float s = g_scale;
    const ImVec2 p = ImGui::GetCursorScreenPos();
    const float w = ImGui::GetContentRegionAvail().x;
    const float h = ImGui::GetFrameHeight() * 1.5f;
    ImGui::PushID(label);
    const bool pressed = ImGui::InvisibleButton("##nav", ImVec2(w, h));
    const bool hovered = ImGui::IsItemHovered();
    ImGui::PopID();

    ImDrawList* dl = ImGui::GetWindowDrawList();
    if (selected) dl->AddRectFilled(p, ImVec2(p.x + w, p.y + h), U32(kSelect), 12 * s);
    else if (hovered) dl->AddRectFilled(p, ImVec2(p.x + w, p.y + h), U32(kHover), 12 * s);

    const float pad = 14 * s;
    const float cy = p.y + h * 0.5f;
    const float lh = ImGui::GetTextLineHeight();
    const ImU32 iconCol = U32(selected ? kText : kAccent);
    dl->AddText(ImVec2(p.x + pad, cy - lh * 0.5f), iconCol, icon);
    dl->AddText(ImVec2(p.x + pad + ImGui::GetFontSize() * 1.9f, cy - lh * 0.5f), U32(selected ? kText : ImVec4(0.85f, 0.88f, 0.92f, 1)), label);

    if (badge && *badge) {
        ImFont* font = ImGui::GetFont();
        const float fs = ImGui::GetFontSize() * 0.82f;
        const ImVec2 ts = font->CalcTextSizeA(fs, FLT_MAX, 0, badge);
        const float bh = ts.y + 4 * s;
        const float bw = std::max(ts.x + 12 * s, bh);
        const ImVec2 b1(p.x + w - pad - bw, cy - bh * 0.5f), b2(p.x + w - pad, cy + bh * 0.5f);
        const ImVec4 bc = badgeAlert ? kRed : (selected ? ImVec4(0.35f, 0.55f, 0.78f, 1) : ImVec4(0.24f, 0.34f, 0.45f, 1));
        dl->AddRectFilled(b1, b2, U32(bc), bh * 0.5f);
        dl->AddText(font, fs, ImVec2((b1.x + b2.x - ts.x) * 0.5f, (b1.y + b2.y - ts.y) * 0.5f), U32(kText), badge);
    }
    return pressed;
}

bool PillButton(const char* label, bool accent, bool compact) {
    ImGui::PushStyleVar(ImGuiStyleVar_FrameRounding, 100.0f);
    ImGui::PushStyleVar(ImGuiStyleVar_FramePadding, compact ? ImVec2(10 * g_scale, 0) : ImVec2(14 * g_scale, 6 * g_scale));
    if (accent) {
        ImGui::PushStyleColor(ImGuiCol_Button, kAccent);
        ImGui::PushStyleColor(ImGuiCol_ButtonHovered, ImVec4(0.30f, 0.64f, 0.97f, 1));
        ImGui::PushStyleColor(ImGuiCol_ButtonActive, ImVec4(0.16f, 0.48f, 0.82f, 1));
    }
    const bool r = ImGui::Button(label);
    if (accent) ImGui::PopStyleColor(3);
    ImGui::PopStyleVar(2);
    return r;
}

void Sparkline(ImDrawList* dl, ImVec2 a, ImVec2 b, const std::deque<float>& v, size_t capacity, float maxValue,
               const ImVec4& color) {
    const size_t n = v.size();
    if (n < 2 || capacity < 2 || maxValue <= 0) return;
    const float w = b.x - a.x, h = b.y - a.y;
    const float step = w / (float)(capacity - 1);
    std::vector<ImVec2> pts(n);
    for (size_t i = 0; i < n; ++i) {
        const float val = std::clamp(v[i] / maxValue, 0.0f, 1.0f);
        pts[i] = ImVec2(b.x - (float)(n - 1 - i) * step, b.y - val * h);
    }
    // Fill: one quad per segment, fading toward the bottom.
    for (size_t i = 0; i + 1 < n; ++i) {
        const ImVec2 &p0 = pts[i], &p1 = pts[i + 1];
        dl->AddQuadFilled(p0, p1, ImVec2(p1.x, b.y), ImVec2(p0.x, b.y), U32(color, 0.13f));
    }
    dl->AddPolyline(pts.data(), (int)n, U32(color, 0.95f), 0, 2.0f * g_scale);
    dl->AddCircleFilled(pts.back(), 3.0f * g_scale, U32(color));
}

void HeadersRow() {
    ImGui::PushStyleColor(ImGuiCol_Text, kTextDim);
    ImGui::TableHeadersRow();
    ImGui::PopStyleColor();
}

bool Toggle(const char* id, bool* v) {
    const float s = g_scale;
    const float h = ImGui::GetFrameHeight() * 0.95f, w = h * 1.85f;
    const ImVec2 p = ImGui::GetCursorScreenPos();
    const bool pressed = ImGui::InvisibleButton(id, ImVec2(w, h));
    if (pressed) *v = !*v;
    const bool hovered = ImGui::IsItemHovered();
    // Knob slides with a short animation; position kept in ImGui state storage.
    ImGuiStorage* store = ImGui::GetStateStorage();
    const ImGuiID sid = ImGui::GetItemID();
    float t = store->GetFloat(sid, *v ? 1.0f : 0.0f);
    t += ((*v ? 1.0f : 0.0f) - t) * std::min(1.0f, ImGui::GetIO().DeltaTime * 14.0f);
    store->SetFloat(sid, t);

    ImDrawList* dl = ImGui::GetWindowDrawList();
    const ImVec4 off = hovered ? ImVec4(0.22f, 0.28f, 0.35f, 1) : ImVec4(0.18f, 0.23f, 0.29f, 1);
    const ImVec4 track(off.x + (kAccent.x - off.x) * t, off.y + (kAccent.y - off.y) * t, off.z + (kAccent.z - off.z) * t, 1);
    dl->AddRectFilled(p, ImVec2(p.x + w, p.y + h), U32(track), h * 0.5f);
    const float r = h * 0.5f - 3 * s;
    const ImVec2 c(p.x + h * 0.5f + t * (w - h), p.y + h * 0.5f);
    dl->AddCircleFilled(ImVec2(c.x + 0.8f * s, c.y + 1.2f * s), r, IM_COL32(0, 0, 0, 60), 32);  // knob shadow
    dl->AddCircleFilled(c, r, IM_COL32(255, 255, 255, 255), 32);
    return pressed;
}

void BeginSettingsGroup(const char* id, const char* title) {
    const float s = g_scale;
    ImGui::Dummy(ImVec2(0, 6 * s));
    ImGui::PushFont(g_bold, ImGui::GetStyle().FontSizeBase * 0.92f);
    ImGui::TextColored(kAccent, "%s", title);
    ImGui::PopFont();
    // Content goes to channel 1; the sunken plate is drawn into channel 0 once the
    // group's height is known (EndSettingsGroup).
    ImDrawList* dl = ImGui::GetWindowDrawList();
    dl->ChannelsSplit(2);
    dl->ChannelsSetCurrent(1);
    ImGui::PushID(id);
    ImGui::BeginGroup();
    ImGui::Dummy(ImVec2(0, 4 * s));
    ImGui::Indent(14 * s);
    ImGui::BeginTable("##rows", 2, ImGuiTableFlags_SizingStretchProp, ImVec2(-14 * s, 0));
    ImGui::TableSetupColumn("label", ImGuiTableColumnFlags_WidthStretch);
    ImGui::TableSetupColumn("control", ImGuiTableColumnFlags_WidthFixed, ImGui::GetFontSize() * 21);
}

void EndSettingsGroup() {
    const float s = g_scale;
    ImGui::EndTable();
    ImGui::Unindent(14 * s);
    ImGui::Dummy(ImVec2(0, 4 * s));
    ImGui::EndGroup();
    ImGui::PopID();
    ImDrawList* dl = ImGui::GetWindowDrawList();
    const ImVec2 a(ImGui::GetItemRectMin().x, ImGui::GetItemRectMin().y);
    const ImVec2 b(ImGui::GetWindowPos().x + ImGui::GetWindowContentRegionMax().x, ImGui::GetItemRectMax().y);
    const float r = 14 * s;
    dl->ChannelsSetCurrent(0);
    dl->AddRectFilled(a, b, U32(kInset), r);
    // Sunken (inset) neumorphic edge: dark at the top-left, faint light at the bottom-right.
    dl->AddRect(ImVec2(a.x + 0.5f, a.y + 0.5f), ImVec2(b.x - 0.5f, b.y - 0.5f), IM_COL32(0, 0, 0, 90), r, 0, 2.0f * s);
    dl->AddLine(ImVec2(a.x + r, b.y - 1), ImVec2(b.x - r, b.y - 1), IM_COL32(255, 255, 255, 14), 1.0f);
    dl->ChannelsMerge();
}

void SettingRow(const char* label, const char* desc) {
    const float s = g_scale;
    ImGui::TableNextRow(ImGuiTableRowFlags_None, ImGui::GetFrameHeight() * 1.9f);
    if (ImGui::TableGetRowIndex() > 0) {  // thin separator between rows
        // Drawn on the window list (not the table's column channels) so it spans both columns.
        const float y = ImGui::GetCursorScreenPos().y - ImGui::GetStyle().CellPadding.y;
        const float x0 = ImGui::GetCursorScreenPos().x;
        const float x1 = ImGui::GetWindowPos().x + ImGui::GetWindowContentRegionMax().x - 14 * s;
        ImGui::PushClipRect(ImVec2(x0, y - 1), ImVec2(x1, y + 1), false);
        ImGui::GetWindowDrawList()->AddLine(ImVec2(x0, y), ImVec2(x1, y), IM_COL32(255, 255, 255, 13), 1.0f);
        ImGui::PopClipRect();
    }
    ImGui::TableSetColumnIndex(0);
    ImGui::Dummy(ImVec2(0, 2 * s));
    ImGui::TextUnformatted(label);
    if (desc && *desc) {
        ImGui::PushFont(nullptr, ImGui::GetStyle().FontSizeBase * 0.86f);
        ImGui::PushTextWrapPos(0);
        ImGui::TextDisabled("%s", desc);
        ImGui::PopTextWrapPos();
        ImGui::PopFont();
    }
    ImGui::Dummy(ImVec2(0, 2 * s));
    ImGui::TableSetColumnIndex(1);
    ImGui::Dummy(ImVec2(0, 3 * s));
}

namespace {
void PushSliderStyle() {
    const float s = g_scale;
    ImGui::PushStyleVar(ImGuiStyleVar_FrameRounding, 100.0f);
    ImGui::PushStyleVar(ImGuiStyleVar_GrabRounding, 100.0f);
    ImGui::PushStyleVar(ImGuiStyleVar_GrabMinSize, 18 * s);
    ImGui::PushStyleVar(ImGuiStyleVar_FramePadding, ImVec2(12 * s, 5 * s));
    ImGui::PushStyleColor(ImGuiCol_FrameBg, ImVec4(0.14f, 0.19f, 0.25f, 1));
    ImGui::PushStyleColor(ImGuiCol_FrameBgHovered, ImVec4(0.17f, 0.23f, 0.30f, 1));
    ImGui::PushStyleColor(ImGuiCol_FrameBgActive, ImVec4(0.17f, 0.23f, 0.30f, 1));
    ImGui::PushStyleColor(ImGuiCol_SliderGrab, kAccent);
    ImGui::PushStyleColor(ImGuiCol_SliderGrabActive, ImVec4(0.35f, 0.65f, 0.98f, 1));
    ImGui::SetNextItemWidth(-FLT_MIN);
}
void PopSliderStyle() {
    ImGui::PopStyleColor(5);
    ImGui::PopStyleVar(4);
}
}  // namespace

bool SliderInt(const char* id, int* v, int lo, int hi, const char* fmt, bool logarithmic) {
    PushSliderStyle();
    const bool r = ImGui::SliderInt(id, v, lo, hi, fmt, logarithmic ? ImGuiSliderFlags_Logarithmic : 0);
    PopSliderStyle();
    return r;
}

bool SliderFloat(const char* id, float* v, float lo, float hi, const char* fmt) {
    PushSliderStyle();
    const bool r = ImGui::SliderFloat(id, v, lo, hi, fmt);
    PopSliderStyle();
    return r;
}

void Title(const char* text, float size) {
    ImGui::PushFont(g_bold, ImGui::GetStyle().FontSizeBase * size);
    ImGui::TextUnformatted(text);
    ImGui::PopFont();
}

void IconCentered(ImDrawList* dl, float cx, float cy, const char* icon, ImU32 col) {
    // Decode the first UTF-8 code point.
    const unsigned char* u = reinterpret_cast<const unsigned char*>(icon);
    unsigned c = u[0];
    if (c >= 0xF0) c = ((c & 0x07) << 18) | ((u[1] & 0x3F) << 12) | ((u[2] & 0x3F) << 6) | (u[3] & 0x3F);
    else if (c >= 0xE0) c = ((c & 0x0F) << 12) | ((u[1] & 0x3F) << 6) | (u[2] & 0x3F);
    else if (c >= 0xC0) c = ((c & 0x1F) << 6) | (u[1] & 0x3F);
    ImFontBaked* baked = ImGui::GetFontBaked();
    const ImFontGlyph* g = baked ? baked->FindGlyph((ImWchar)c) : nullptr;
    if (!g) {
        const ImVec2 ts = ImGui::CalcTextSize(icon);
        dl->AddText(ImVec2(cx - ts.x * 0.5f, cy - ts.y * 0.5f), col, icon);
        return;
    }
    const float x = std::floor(cx - (g->X0 + g->X1) * 0.5f), y = std::floor(cy - (g->Y0 + g->Y1) * 0.5f + 0.5f);
    dl->AddText(ImVec2(x, y), col, icon);
}

namespace {
bool ChoiceItem(const char* label, bool on, bool round) {
    const float s = g_scale;
    const char* end = strstr(label, "##");
    const ImVec2 ts = ImGui::CalcTextSize(label, end);
    const float box = std::floor(ImGui::GetFontSize() * 1.05f), h = ImGui::GetFrameHeight();
    const float w = box + (ts.x > 0 ? 8 * s + ts.x : 0);
    const ImVec2 p = ImGui::GetCursorScreenPos();
    const bool pressed = ImGui::InvisibleButton(label, ImVec2(w, h));
    const bool hov = ImGui::IsItemHovered(), held = ImGui::IsItemActive();
    ImDrawList* dl = ImGui::GetWindowDrawList();
    const float cy = std::floor(p.y + h * 0.5f) + 0.5f;
    const ImVec2 a(p.x, std::floor(cy - box * 0.5f)), b(p.x + box, a.y + box);
    const ImVec2 c((a.x + b.x) * 0.5f, (a.y + b.y) * 0.5f);
    const ImVec4 fill = on ? (held ? ImVec4(0.16f, 0.48f, 0.82f, 1) : hov ? ImVec4(0.30f, 0.64f, 0.97f, 1) : kAccent)
                           : (hov ? ImVec4(0.12f, 0.17f, 0.23f, 1) : kInset);
    const ImU32 border = on ? U32(fill) : IM_COL32(255, 255, 255, hov ? 90 : 55);
    if (round) {
        dl->AddCircleFilled(c, box * 0.5f, U32(fill), 24);
        dl->AddCircle(c, box * 0.5f - 0.6f * s, border, 24, 1.3f * s);
        if (on) dl->AddCircleFilled(c, box * 0.2f, IM_COL32(255, 255, 255, 255), 16);
    } else {
        const float r = 4 * s;
        dl->AddRectFilled(a, b, U32(fill), r);
        dl->AddRect(ImVec2(a.x + 0.5f, a.y + 0.5f), ImVec2(b.x - 0.5f, b.y - 0.5f), border, r, 0, 1.3f * s);
        if (on) {
            const ImVec2 pts[3] = {ImVec2(a.x + box * 0.24f, c.y + box * 0.02f), ImVec2(a.x + box * 0.43f, c.y + box * 0.2f),
                                   ImVec2(a.x + box * 0.77f, c.y - box * 0.2f)};
            dl->AddPolyline(pts, 3, IM_COL32(255, 255, 255, 255), 0, 1.9f * s);
        }
    }
    if (ts.x > 0)
        dl->AddText(ImVec2(b.x + 8 * s, std::floor(cy - ts.y * 0.5f)), U32(on || hov ? kText : ImVec4(kText.x, kText.y, kText.z, 0.85f)),
                    label, end);
    return pressed;
}
}  // namespace

bool Radio(const char* label, bool active) { return ChoiceItem(label, active, true); }

bool Check(const char* label, bool* v) {
    const bool pressed = ChoiceItem(label, *v, false);
    if (pressed) *v = !*v;
    return pressed;
}

bool SearchBox(const char* id, char* buf, size_t size, float width, const char* hint, const char* shortcut, bool focus) {
    const float s = g_scale;
    ImGui::PushID(id);
    const ImVec2 p = ImGui::GetCursorScreenPos();
    const float iconW = ImGui::CalcTextSize(kIconSearch).x;
    const float padL = 14 * s + iconW + 9 * s;
    ImGui::PushStyleVar(ImGuiStyleVar_FrameRounding, 100.0f);
    ImGui::PushStyleVar(ImGuiStyleVar_FramePadding, ImVec2(padL, 7 * s));
    ImGui::PushStyleColor(ImGuiCol_FrameBg, ImVec4(0.10f, 0.14f, 0.19f, 1));
    ImGui::PushStyleColor(ImGuiCol_FrameBgHovered, ImVec4(0.12f, 0.165f, 0.22f, 1));
    ImGui::PushStyleColor(ImGuiCol_FrameBgActive, kInset);
    ImGui::SetNextItemWidth(width);
    if (focus) ImGui::SetKeyboardFocusHere();
    ImGui::SetNextItemAllowOverlap();
    bool changed = ImGui::InputTextWithHint("##q", hint, buf, size);
    const bool active = ImGui::IsItemActive(), hov = ImGui::IsItemHovered();
    ImGui::PopStyleColor(3);
    ImGui::PopStyleVar(2);
    const ImVec2 q = ImGui::GetItemRectMax();
    const float h = q.y - p.y, cy = p.y + h * 0.5f;
    ImDrawList* dl = ImGui::GetWindowDrawList();
    dl->AddRect(ImVec2(p.x + 0.5f, p.y + 0.5f), ImVec2(q.x - 0.5f, q.y - 0.5f),
                active ? U32(kAccent, 0.8f) : IM_COL32(255, 255, 255, hov ? 36 : 20), h * 0.5f, 0, (active ? 1.5f : 1.0f) * s);
    IconCentered(dl, p.x + 14 * s + iconW * 0.5f, cy, kIconSearch, U32(active ? kAccent : kTextDim));
    if (buf[0]) {
        // Clear button.
        const float d = h - 10 * s;
        const ImVec2 bp(q.x - 5 * s - d, p.y + 5 * s);
        const ImVec2 back = ImGui::GetCursorScreenPos();
        ImGui::SetCursorScreenPos(bp);
        if (ImGui::InvisibleButton("##clear", ImVec2(d, d))) {
            buf[0] = 0;
            changed = true;
        }
        const bool ch = ImGui::IsItemHovered();
        const ImVec2 c(bp.x + d * 0.5f, bp.y + d * 0.5f);
        if (ch) dl->AddCircleFilled(c, d * 0.5f, U32(kHover), 20);
        const float r = d * 0.2f;
        const ImU32 xc = U32(ch ? kText : kTextDim);
        dl->AddLine(ImVec2(c.x - r, c.y - r), ImVec2(c.x + r, c.y + r), xc, 1.5f * s);
        dl->AddLine(ImVec2(c.x - r, c.y + r), ImVec2(c.x + r, c.y - r), xc, 1.5f * s);
        if (ch) ImGui::SetTooltip("Очистить (Esc)");
        ImGui::SetCursorScreenPos(back);
        if (active && ImGui::IsKeyPressed(ImGuiKey_Escape)) {
            buf[0] = 0;
            changed = true;
        }
    } else if (shortcut && !active) {
        const float fs = ImGui::GetFontSize() * 0.8f;
        const ImVec2 ts = ImGui::GetFont()->CalcTextSizeA(fs, FLT_MAX, 0, shortcut);
        const float bh = std::floor(h - 12 * s), bw = std::floor(ts.x + 14 * s);
        const ImVec2 b1(std::floor(q.x - 7 * s - bw), std::floor(cy - bh * 0.5f)), b2(b1.x + bw, b1.y + bh);
        dl->AddRectFilled(b1, b2, IM_COL32(255, 255, 255, 16), bh * 0.5f);
        dl->AddRect(b1, b2, IM_COL32(255, 255, 255, 22), bh * 0.5f, 0, 1.0f * s);
        dl->AddText(ImGui::GetFont(), fs, ImVec2(std::floor(b1.x + (bw - ts.x) * 0.5f), std::floor(cy - ts.y * 0.5f)), U32(kTextDim),
                    shortcut);
    }
    ImGui::PopID();
    return changed;
}

}  // namespace theme
