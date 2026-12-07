#pragma once
// Small ImGui helpers shared by ui.cpp and ui_history.cpp.
#include <algorithm>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <functional>
#include <string>
#include <unordered_map>
#include <vector>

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

// ---------------------------------------------------------------------------
// Calm sorting: rows sorted by a live number (CPU, memory, ...) stop jumping.
//  - the sort value is smoothed over a few seconds (cells still show live numbers);
//  - it is snapped to "sticky" steps (1 % for loads, logarithmic for bytes/rates)
//    and a row changes step only after clearly leaving it;
//  - inside a step the previous order is kept (the ~0 % tail stays put);
//  - while the mouse is over the table (or a menu is open) the order is frozen;
//    clicking a header re-sorts immediately.
// Each row gets precomputed keys, so the comparison is a valid strict ordering.
enum class SortKind { Text, Exact, Percent, Log };

struct CalmSortState {
    struct Smooth {
        double value;
        double time;  // when it was last updated (rows are sorted in several calls per frame)
    };
    std::unordered_map<uint64_t, Smooth> ema;   // per (row, column)
    std::unordered_map<uint64_t, double> step;  // sticky step per (row, column)
    std::unordered_map<uint64_t, int> rank;          // row -> position last time
    double lastTime = 0;
    uint64_t specsHash = 0;
    bool hovered = false;  // set after drawing the rows (see CalmSortEndRows)
#ifndef NDEBUG
    // Measurement: position changes with calm sorting vs. plain sorting by live values.
    std::unordered_map<uint64_t, int> rawRank;
    uint64_t movesCalm = 0, movesRaw = 0, sorts = 0;
#endif
};

// numeric(item, columnId, value&) -> SortKind (Text = not numeric, use textCmp).
template <class T, class KeyFn, class NumFn, class TextCmp, class PinFn>
void CalmSortRows(CalmSortState& st, std::vector<int>& rows, const std::vector<T>& items, ImGuiTableSortSpecs* specs,
                  KeyFn keyOf, NumFn numeric, TextCmp textCmp, PinFn pinned) {
    constexpr int kMaxSpecs = 4;
    const double now = ImGui::GetTime();
    // Several calls per frame (tree siblings, group children) share one time step.
    const bool newFrame = now != st.lastTime;
    st.lastTime = now;

    uint64_t specsHash = 1469598103934665603ull;
    const int nSpecs = specs ? std::min(specs->SpecsCount, kMaxSpecs) : 0;
    for (int n = 0; n < nSpecs; ++n)
        specsHash = (specsHash ^ (specs->Specs[n].ColumnUserID * 4 + (uint64_t)specs->Specs[n].SortDirection)) * 1099511628211ull;
    const bool specsChanged = specsHash != st.specsHash || (specs && specs->SpecsDirty);
    st.specsHash = specsHash;
    const bool frozen = st.hovered && !specsChanged;

    struct Key {
        uint64_t id;
        bool pin;
        int rank;
        SortKind kind[kMaxSpecs];
        double q[kMaxSpecs];
    };
    std::vector<Key> keys(items.size());
    for (int i : rows) {
        Key& k = keys[i];
        k.id = keyOf(items[i]);
        k.pin = pinned(items[i]);
        auto r = st.rank.find(k.id);
        k.rank = r == st.rank.end() ? INT32_MAX : r->second;
        for (int n = 0; n < nSpecs; ++n) {
            double v = 0;
            k.kind[n] = numeric(items[i], specs->Specs[n].ColumnUserID, v);
            if (k.kind[n] == SortKind::Text) continue;
            if (k.kind[n] == SortKind::Exact) {
                k.q[n] = v;
                continue;
            }
            const uint64_t ek = k.id * 1315423911ull ^ specs->Specs[n].ColumnUserID;
            auto [e, eNew] = st.ema.try_emplace(ek, CalmSortState::Smooth{v, now});
            if (!eNew && e->second.time != now) {  // once per row per frame, by the row's own time step
                // Rises fast (a process that starts working moves up within a second or two),
                // falls a bit slower (no shuffling on short dips).
                const double tau = v > e->second.value ? 1.5 : 2.0;
                const double a = 1.0 - std::exp(-(now - e->second.time) / tau);
                e->second.value += a * (v - e->second.value);
                e->second.time = now;
            }
            const double sv = e->second.value;
            const double x = k.kind[n] == SortKind::Percent ? (sv < 0.3 ? 0.0 : sv) : (sv <= 1 ? 0.0 : std::log(sv) / std::log(1.35));
            auto [s, sNew] = st.step.try_emplace(ek, std::round(x));
            if (!sNew && std::fabs(x - s->second) > 0.75) s->second = std::round(x);  // hysteresis
            k.q[n] = s->second;
        }
    }

    std::sort(rows.begin(), rows.end(), [&](int ia, int ib) {
        const Key &a = keys[ia], &b = keys[ib];
        if (a.pin != b.pin) return a.pin;
        if (frozen) {
            if (a.rank != b.rank) return a.rank < b.rank;
            return ia < ib;
        }
        for (int n = 0; n < nSpecs; ++n) {
            int c = 0;
            if (a.kind[n] == SortKind::Text) c = textCmp(items[ia], items[ib], specs->Specs[n].ColumnUserID);
            else c = a.q[n] < b.q[n] ? -1 : (b.q[n] < a.q[n] ? 1 : 0);
            if (c) return specs->Specs[n].SortDirection == ImGuiSortDirection_Ascending ? c < 0 : c > 0;
        }
        if (a.rank != b.rank) return a.rank < b.rank;  // same step: keep the previous order
        return ia < ib;
    });
    if (specs) specs->SpecsDirty = false;
#ifndef NDEBUG
    if (newFrame && nSpecs > 0 && !frozen) {
        std::vector<int> raw(rows);
        std::vector<double> live(items.size());
        for (int i : raw) numeric(items[i], specs->Specs[0].ColumnUserID, live[i]);
        const bool asc = specs->Specs[0].SortDirection == ImGuiSortDirection_Ascending;
        std::stable_sort(raw.begin(), raw.end(), [&](int a, int b) {
            if (keys[a].pin != keys[b].pin) return keys[a].pin;
            return asc ? live[a] < live[b] : live[a] > live[b];
        });
        for (int pos = 0; pos < (int)raw.size(); ++pos) {
            auto it = st.rawRank.find(keys[raw[pos]].id);
            if (it != st.rawRank.end() && it->second != pos) ++st.movesRaw;
            st.rawRank[keys[raw[pos]].id] = pos;
        }
        for (int pos = 0; pos < (int)rows.size(); ++pos) {
            auto it = st.rank.find(keys[rows[pos]].id);
            if (it != st.rank.end() && it->second != pos) ++st.movesCalm;
        }
        ++st.sorts;
    }
#endif
    for (int pos = 0; pos < (int)rows.size(); ++pos) st.rank[keys[rows[pos]].id] = pos;
    if (st.ema.size() > 50000) {  // forget rows that are long gone
        st.ema.clear();
        st.step.clear();
        st.rank.clear();
    }
}

// Call inside the table after its rows: freezes the order while the mouse is over it.
inline void CalmSortEndRows(CalmSortState& st) {
    st.hovered = ImGui::IsWindowHovered(ImGuiHoveredFlags_ChildWindows | ImGuiHoveredFlags_AllowWhenBlockedByActiveItem) ||
                 ImGui::IsPopupOpen(nullptr, ImGuiPopupFlags_AnyPopupId);
}

inline uint64_t HashKey(const std::string& s) { return std::hash<std::string>()(s); }

}  // namespace uih
