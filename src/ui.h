#pragma once
#include <windows.h>

#include <deque>
#include <functional>
#include <memory>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

#include "autoruns.h"
#include "capture.h"
#include "config.h"
#include "launch_log.h"
#include "ui_helpers.h"
#include "model.h"

class Monitor;
struct ID3D11Device;
struct ID3D11DeviceContext;
struct IDXGISwapChain;
struct ID3D11RenderTargetView;
struct ID3D11ShaderResourceView;
struct ImDrawList;
struct ImVec2;
struct ImGuiTableSortSpecs;
struct AutoScanJob;  // ui_autoruns.cpp

// The ImGui window. It exists only while open: Close() destroys the window,
// the D3D11 device and the ImGui context, so the tray-only app stays small.
// Rendering is on demand: on input, on a new snapshot, and briefly after input.
class Ui {
public:
    Ui(Config& cfg, Monitor& mon);
    ~Ui();

    bool IsOpen() const { return hwnd_ != nullptr; }
    bool IsForeground() const { return hwnd_ && GetForegroundWindow() == hwnd_; }
    void Open();
    void Close();
    bool CloseRequested() const { return closeRequested_; }

    void OnSnapshot(std::shared_ptr<const Snapshot> s);
    bool WantsFrame() const;
    void Frame();

private:
    struct Target {
        bool isGroup = false;
        std::string key;   // group key (pins are per executable)
        std::string name;
        std::wstring path;
        std::vector<std::pair<uint32_t, uint64_t>> pids;  // pid + create time
        bool hasWindow = false;
        bool critical = false;
        // Parent of the process (for a group: of its earliest root process).
        uint32_t parentPid = 0;
        uint64_t parentCreate = 0;
        bool parentAlive = false;
        std::string parentName;
        // The process with all its descendants (process targets only).
        std::vector<std::pair<uint32_t, uint64_t>> treePids;
        bool treeCritical = false;
    };
    enum class RowKind { GroupChild, Flat, Tree };

    static LRESULT CALLBACK WndProcThunk(HWND, UINT, WPARAM, LPARAM);
    LRESULT WndProc(HWND, UINT, WPARAM, LPARAM);
    bool CreateDevice();
    void DestroyDevice();
    void CreateRenderTarget();
    void DestroyRenderTarget();
    void CreateAvatarTexture();
    void DrawAvatar(ImDrawList* dl, const ImVec2& p, float size) const;
    void ApplyStyle(float scale);
    void LoadFonts();

    void Draw();
    void DrawSidebar();
    void DrawTitleBar();
    void DrawMetrics();
    bool MetricCard(const char* id, const char* icon, const char* label, const std::string& value, const std::string& sub,
                    const std::deque<float>& hist, float maxValue, const struct ImVec4& color, float width, float height);
    void DrawContentHeader(const char* title, const std::string& subtitle);
    void DrawHeavy();
    void DrawGroupsTable(bool apps);
    void DrawProcessTable();
    void DrawGroupRow(const AppGroup& g);
    void DrawProcRow(const ProcInfo& p, RowKind kind, int depth = 0, bool hasKids = false, bool open = false);
    void DrawProcTooltip(const ProcInfo& p, const char* title) const;
    void DrawPopups();
    void DrawSettingsPage();

    // "Launch history" tab (ui_history.cpp)
    void DrawHistoryTab();
    void RefreshHistory();
    void RebuildHistoryIndex();
    bool HistoryPasses(int i) const;
    void DrawHistoryRow(int i, int depth, bool hasKids, bool open, bool contextOnly);
    void DrawHistoryTooltip(const LaunchRecord& r) const;
    void DrawHistoryPopup();
    std::string HistoryChain(const LaunchRecord& r) const;

    // "Autostart" tab (ui_autoruns.cpp)
    void DrawAutorunsTab();
    void StartAutorunsScan();
    void DrawAutorunsBySource();
    void DrawAutorunsByProcess();
    std::vector<int> EntryProcs(int entry) const;
    std::string ProcessOrigin(const ProcInfo& p) const;
    void DrawAutoTooltip(const AutoEntry& e) const;
    void DrawAutoPopup();

    // "Security" page (ui_security.cpp)
    void DrawSecurityPage();
    void DrawNetworkPage();  // ui_network.cpp
    // "Tracking" page (ui_watch.cpp)
    void DrawWatchPage();
    // Details windows behind the metric cards (ui_details.cpp).
    enum Details { DetNone = 0, DetCpu, DetMem, DetGpu, DetDisk, DetNet };
    void DrawDetails();
    void DetailsCpu();
    void DetailsMem();
    void DetailsGpu();
    void DetailsDisk();
    void DetailsNet();
    // Top processes by `value` (already filtered), bars relative to the largest; click = go to process.
    void DetailsProcList(std::vector<std::pair<const ProcInfo*, double>> rows, const struct ImVec4& color,
                         std::string (*valueText)(double), const std::function<std::string(const ProcInfo&)>& extra);
    bool IsWatched(const std::string& key) const;
    void ToggleWatch(const std::string& key, const std::string& name);
    // Packet capture (ui_capture.cpp); empty groupKey = just these PIDs.
    void StartCapture(const std::string& groupKey, const std::string& name, const std::vector<uint32_t>& pids);
    void StopCapture();
    void DrawCaptureView();
    const ProcInfo* FindProc(uint32_t pid, uint64_t create) const;
    void SuspicionBadge(uint32_t bits);

    bool IsPinned(const std::string& key) const { return pinned_.count(key) != 0; }
    void TogglePin(const std::string& key);
    void ToggleExpanded(const std::string& key);
    bool MatchGroup(const AppGroup& g) const;
    bool MatchProc(const ProcInfo& p) const;
    Target MakeTarget(const AppGroup& g) const;
    Target MakeTarget(const ProcInfo& p) const;
    void OpenContextMenu(Target t);
    void Terminate(const Target& t);
    void CloseWindows(const Target& t);
    void SetStatus(std::string text, bool error);

    // Parent/child helpers
    std::string ParentLabel(const ProcInfo& p) const;
    std::string ParentChain(const ProcInfo& p) const;
    int GroupRoot(const AppGroup& g) const;
    void FillParent(Target& t, const ProcInfo& p) const;
    void GoToProcess(uint32_t pid, uint64_t create);
    static uint64_t TreeKey(const ProcInfo& p) { return p.createTime * 31 + p.pid; }

    Config& cfg_;
    Monitor& mon_;
    HWND hwnd_ = nullptr;
    ID3D11Device* device_ = nullptr;
    ID3D11DeviceContext* context_ = nullptr;
    IDXGISwapChain* swapChain_ = nullptr;
    ID3D11RenderTargetView* rtv_ = nullptr;
    ID3D11ShaderResourceView* avatarSrv_ = nullptr;
    HICON iconBig_ = nullptr, iconSmall_ = nullptr;
    UINT resizeW_ = 0, resizeH_ = 0;
    float pendingDpiScale_ = 0;
    float dpiScale_ = 1;
    bool occluded_ = false;
    bool closeRequested_ = false;
    bool dirty_ = false;
    int framesPending_ = 0;
    double lastInput_ = 0;

    std::shared_ptr<const Snapshot> snap_;
    std::unordered_set<std::string> pinned_;
    std::unordered_set<std::string> expanded_;
    std::string selKey_;
    uint32_t selPid_ = 0;
    char filter_[128] = {};
    std::string filterLower_;
    uint64_t lastSeenEventId_ = 0;   // events newer than this are "new" on open
    uint64_t openSeenEventId_ = 0;   // value of lastSeenEventId_ when the window opened

    Target ctx_;
    bool openCtx_ = false;
    Target confirm_;
    bool openConfirm_ = false;
    bool editAutostart_ = false;
    int autostartKind_ = 0;      // AutostartKind, read when the settings page opens
    bool settingsFresh_ = false;  // autostart state re-read when the page opens

    std::unordered_set<uint64_t> collapsed_;  // tree nodes the user collapsed (TreeKey)
    enum class Page { Apps, Background, All, Autoruns, History, Network, Watch, Security, Settings };
    Page page_ = Page::Apps;
    Page lastPage_ = Page::Apps;
    bool selectAllTab_ = false;               // switch to "All processes" on the next frame
    // Last ~90 s of totals for the metric cards' charts.
    std::deque<float> hCpu_, hMem_, hGpu_, hVram_, hDisk_, hNet_;
    bool journalOpen_ = false;
    std::unordered_set<uint64_t> netExpanded_;  // network page: processes showing their connections
    bool netShowClosed_ = false;
    std::unique_ptr<PacketCapture> capture_;
    std::vector<CapturedPacket> packets_;
    std::string captureKey_, captureName_, captureError_;
    uint64_t captureStartFt_ = 0;
    bool captureView_ = false;
    int capSel_ = -1;
    bool capFollow_ = true;
    int openDetails_ = 0;        // Details to open on the next frame
    int details_ = 0;            // Details shown
    std::unordered_map<std::string, std::deque<float>> hDetail_;  // per disk / adapter / GPU engine, last 90 s
    bool cardHovered_ = false;  // last MetricCard is under the mouse
    std::vector<std::deque<float>> hCores_;  // per logical processor, last 90 s
    std::string watchSel_;        // tracked app shown on the "Отслеживание" page
    int watchTab_ = 0;            // 0 DNS, 1 addresses, 2 launched, 3 security
    int watchRange_ = 0;          // chart: 0 = last 10 min, 1 = 24 h
    int watchMetric_ = 0;         // chart: cpu, memory, gpu, disk, network
    char watchAddFilter_[64] = {};
    std::unordered_map<std::string, uih::CalmSortState> calm_;  // per table: calm sorting state
    std::string testTopRows_;  // Debug: top rows of the background table over time (--test-sortlog)
    std::string testCapture_;  // Debug test hook: "--test-capture=<exe name>"
    float titleBarH_ = 0;       // custom title bar height (client px), for WM_NCHITTEST
    float captionRight_ = 0;    // caption ends here; window buttons start
    bool journalInit_ = false;
    bool gotoPending_ = false;                // scroll to gotoPid_ once its row is drawn
    uint32_t gotoPid_ = 0;
    uint64_t gotoCreate_ = 0;

    // Launch history
    std::vector<LaunchRecord> hist_;
    std::unordered_map<uint64_t, int> histIndex_;   // record id -> index in hist_
    std::vector<std::vector<int>> histKids_;
    std::vector<int> histRoots_;
    std::vector<std::string> histLower_;            // name + cmd + path, lowercase (for search)
    uint64_t histVersion_ = ~0ull;                  // tracker version of hist_ (live mode)
    double histCopiedAt_ = 0;
    bool histIndexDirty_ = true;
    bool histLowerDirty_ = true;
    int histDay_ = 0;                               // 0 = live, else index+1 into histDates_
    std::vector<std::string> histDates_;
    bool histTree_ = true;
    bool histOnlyEnded_ = false;
    bool histOnlyShort_ = false;
    bool histShowPre_ = false;
    uint64_t histSel_ = 0;
    uint64_t histGoto_ = 0;                         // scroll to this record id
    std::unordered_set<uint64_t> histCollapsed_;
    LaunchRecord histCtx_;
    bool openHistCtx_ = false;

    // Autostart
    std::shared_ptr<AutoScanJob> autoJob_;
    std::unique_ptr<AutoScan> autoScan_;
    bool autoByProcess_ = false;
    bool autoHideMs_ = true;
    std::unordered_set<int> autoCollapsedCat_;
    std::unordered_set<int> autoExpanded_;          // entries expanded to their processes
    std::unordered_set<uint64_t> autoProcExpanded_; // processes expanded to their entries (TreeKey)
    std::unordered_map<std::string, int> autoGroupByKey_;  // per frame: group key -> group index
    std::unordered_map<uint32_t, int> autoProcByPid_;      // per frame: pid -> process index
    std::unordered_map<int, std::vector<int>> autoEntriesByProc_;  // per frame: process -> entries
    int autoSel_ = -1;
    int autoCtx_ = -1;
    bool openAutoCtx_ = false;

    std::string status_;
    bool statusError_ = false;
    double statusUntil_ = 0;
};
