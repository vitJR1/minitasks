#pragma once
// Small ImGui helpers shared by ui.cpp and ui_history.cpp.
#include <algorithm>
#include <cstdio>

#include "imgui.h"

namespace uih {

inline const ImVec4 kColWarn(1.00f, 0.70f, 0.25f, 1.0f);
inline const ImVec4 kColErr(1.00f, 0.45f, 0.42f, 1.0f);
inline const ImVec4 kColOk(0.45f, 0.85f, 0.55f, 1.0f);
inline const ImVec4 kColPin(1.00f, 0.80f, 0.25f, 1.0f);
inline const ImVec4 kColNew(0.45f, 0.80f, 1.00f, 1.0f);

template <class T>
int Cmp(const T& a, const T& b) { return a < b ? -1 : (b < a ? 1 : 0); }

inline void TextRight(const char* text) {
    const float w = ImGui::CalcTextSize(text).x;
    const float avail = ImGui::GetContentRegionAvail().x;
    if (avail > w) ImGui::SetCursorPosX(ImGui::GetCursorPosX() + avail - w);
    ImGui::TextUnformatted(text);
}

inline void TextRightF(const char* fmt, double v) {
    char buf[32];
    snprintf(buf, sizeof(buf), fmt, v);
    TextRight(buf);
}

// Hover/click tests for plain text items (arrows, stars) drawn over a row Selectable.
// The Selectable underneath becomes the active item on mouse down, so the window
// test must allow that, otherwise the click is never seen. The hit area is a bit
// larger than the glyph.
inline bool ItemHoveredRaw() {
    const ImVec2 pad(4.0f, 2.0f);
    const ImVec2 a = ImGui::GetItemRectMin(), b = ImGui::GetItemRectMax();
    return ImGui::IsWindowHovered(ImGuiHoveredFlags_AllowWhenBlockedByActiveItem) &&
           ImGui::IsMouseHoveringRect(ImVec2(a.x - pad.x, a.y - pad.y), ImVec2(b.x + pad.x, b.y + pad.y));
}
inline bool ItemClickedRaw() { return ItemHoveredRaw() && ImGui::IsMouseClicked(ImGuiMouseButton_Left); }

}  // namespace uih
