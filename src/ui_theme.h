#pragma once
// Look of the app: dark blue palette + neumorphic cards (soft dark
// shadow bottom-right, faint light rim top-left), drawn with ImDrawList.
#include <deque>

#include "imgui.h"

namespace theme {

// Palette
inline const ImVec4 kBg(0.055f, 0.086f, 0.129f, 1.0f);       // #0E1621 window background
inline const ImVec4 kPanel(0.090f, 0.129f, 0.169f, 1.0f);    // #17212B sidebar
inline const ImVec4 kCard(0.094f, 0.145f, 0.200f, 1.0f);     // #182533 cards
inline const ImVec4 kHover(0.125f, 0.169f, 0.212f, 1.0f);    // #202B36
inline const ImVec4 kSelect(0.169f, 0.322f, 0.471f, 1.0f);   // #2B5278 selected item
inline const ImVec4 kAccent(0.200f, 0.565f, 0.925f, 1.0f);   // #3390EC
inline const ImVec4 kText(0.961f, 0.961f, 0.961f, 1.0f);
inline const ImVec4 kTextDim(0.439f, 0.518f, 0.600f, 1.0f);  // #708499
inline const ImVec4 kGreen(0.32f, 0.80f, 0.52f, 1.0f);
inline const ImVec4 kYellow(0.98f, 0.75f, 0.30f, 1.0f);
inline const ImVec4 kRed(0.94f, 0.40f, 0.40f, 1.0f);
inline const ImVec4 kPurple(0.66f, 0.52f, 0.98f, 1.0f);
inline const ImVec4 kTeal(0.30f, 0.80f, 0.86f, 1.0f);
inline const ImVec4 kPink(0.95f, 0.47f, 0.72f, 1.0f);

inline constexpr const char* kIconNetwork = "\xEE\x9D\xB4";  // U+E774 globe
inline constexpr const char* kIconWatch = "\xEE\xA2\x90";    // U+E890 eye
// Icons (Segoe Fluent Icons / Segoe MDL2 Assets, merged into the main font)
inline constexpr const char* kIconApps = "";
inline constexpr const char* kIconBackground = "";
inline constexpr const char* kIconList = "";
inline constexpr const char* kIconPower = "";
inline constexpr const char* kIconHistory = "";
inline constexpr const char* kIconSettings = "";
inline constexpr const char* kIconMinimize = "";
inline constexpr const char* kIconClose = "";
inline constexpr const char* kIconSearch = "";
inline constexpr const char* kIconWarning = "";
inline constexpr const char* kIconAdmin = "";
inline constexpr const char* kIconCpu = "";
inline constexpr const char* kIconMemory = "";
inline constexpr const char* kIconGpu = "";
inline constexpr const char* kIconDisk = "";
inline constexpr const char* kIconRefresh = "";
inline constexpr const char* kIconShield = "";

void Apply(float scale);       // style, colors, sizes
void SetBoldFont(ImFont* f);
ImFont* Bold();
void SetMonoFont(ImFont* f);
ImFont* Mono();  // monospace (hex dumps); falls back to the main font
float Scale();

// Card = child window whose body and shadow are drawn behind it.
void BeginCard(const char* id, const ImVec2& size, bool autoHeight = false, const ImVec4& color = kCard);
void EndCard();
void NeuRect(ImDrawList* dl, ImVec2 a, ImVec2 b, float rounding, ImU32 fill);

// Left navigation item: icon, label, optional counter badge.
bool NavItem(const char* icon, const char* label, const char* badge, bool selected, bool badgeAlert = false);
// Pill-shaped button.
bool PillButton(const char* label, bool accent = false, bool compact = false);  // compact: for table rows
// Area chart of the last values (right-aligned, scrolls left).
void Sparkline(ImDrawList* dl, ImVec2 a, ImVec2 b, const std::deque<float>& v, size_t capacity, float maxValue,
               const ImVec4& color);
// Table header row in the dim text color.
void HeadersRow();
// Title text in the bold font, `size` relative to the base font.
void Title(const char* text, float size = 1.25f);
// Draws a one-glyph icon so that its visible pixels are centred on (cx, cy):
// icon glyphs sit higher or lower in the line than letters.
void IconCentered(ImDrawList* dl, float cx, float cy, const char* icon, ImU32 col);
// Compact radio button / checkbox sized to the text line, framed and accent when on.
bool Radio(const char* label, bool active);
bool Check(const char* label, bool* v);
// Search field: magnifier stays visible, shortcut hint on the right when empty,
// a clear button when not. Returns true when the text changed.
bool SearchBox(const char* id, char* buf, size_t size, float width, const char* hint, const char* shortcut, bool focus);

// --- Settings (grouped list) ---------------------------------------
inline const ImVec4 kInset(0.067f, 0.106f, 0.153f, 1.0f);  // sunken block inside a card
// On/off switch; returns true when toggled.
bool Toggle(const char* id, bool* v);
// A sunken block of rows with a small accent title above it.
void BeginSettingsGroup(const char* id, const char* title);
void EndSettingsGroup();
// Starts a row: label and gray description on the left; then the caller draws
// the control, which lands in the right column.
void SettingRow(const char* label, const char* desc = nullptr);
// Slider styled as a rounded track with a round accent knob, full column width.
bool SliderInt(const char* id, int* v, int lo, int hi, const char* fmt, bool logarithmic = false);
bool SliderFloat(const char* id, float* v, float lo, float hi, const char* fmt);

}  // namespace theme
