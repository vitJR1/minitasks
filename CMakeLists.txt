cmake_minimum_required(VERSION 3.20)
project(minitasks LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
# Static CRT: a single .exe with no VC++ redistributable dependency.
set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")

set(IMGUI_DIR ${CMAKE_SOURCE_DIR}/third_party/imgui)

add_executable(minitasks WIN32
    src/main.cpp
    src/monitor.cpp
    src/analyzer.cpp
    src/config.cpp
    src/autostart.cpp
    src/tray.cpp
    src/ui.cpp
    src/ui_theme.cpp
    src/ui_history.cpp
    src/launch_tracker.cpp
    src/launch_log.cpp
    src/elevation.cpp
    src/instance.cpp
    src/autoruns.cpp
    src/gpu.cpp
    src/network.cpp
    src/capture.cpp
    src/signature.cpp
    src/security.cpp
    src/clipboard_watch.cpp
    src/ui_security.cpp
    src/ui_settings.cpp
    src/ui_network.cpp
    src/ui_watch.cpp
    src/app_watch.cpp
    src/cpu.cpp
    src/ui_details.cpp
    src/sysinfo.cpp
    src/ui_capture.cpp
    src/ui_autoruns.cpp
    src/util.cpp
    src/avatar.cpp
    assets/minitasks.rc
    src/crash_handler.cpp
    ${IMGUI_DIR}/imgui.cpp
    ${IMGUI_DIR}/imgui_draw.cpp
    ${IMGUI_DIR}/imgui_tables.cpp
    ${IMGUI_DIR}/imgui_widgets.cpp
    ${IMGUI_DIR}/imgui_impl_win32.cpp
    ${IMGUI_DIR}/imgui_impl_dx11.cpp
)

target_include_directories(minitasks PRIVATE src ${IMGUI_DIR})
target_compile_definitions(minitasks PRIVATE
    UNICODE _UNICODE NOMINMAX WIN32_LEAN_AND_MEAN _CRT_SECURE_NO_WARNINGS
    IMGUI_DISABLE_DEMO_WINDOWS
    IMGUI_DISABLE_DEBUG_TOOLS
)
target_compile_options(minitasks PRIVATE /utf-8 /W3 /permissive-)

# D3D11 and the shader compiler are loaded only when the window is first opened,
# so a tray-only background run never maps them.
target_link_libraries(minitasks PRIVATE d3d11 d3dcompiler dwmapi version tdh taskschd wbemuuid pdh dxgi wintrust crypt32 iphlpapi ws2_32 psapi windowscodecs delayimp)
target_link_options(minitasks PRIVATE
    /DELAYLOAD:d3d11.dll
    /DELAYLOAD:d3dcompiler_47.dll
    /DELAYLOAD:tdh.dll
    $<$<CONFIG:Release>:/OPT:REF /OPT:ICF>
    $<$<CONFIG:Debug>:/MAP>
)
