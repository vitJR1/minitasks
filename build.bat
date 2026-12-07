@echo off
rem Builds build\minitasks.exe (Release). Usage: build.bat [Debug]
setlocal
set "CONFIG=%~1"
if "%CONFIG%"=="" set "CONFIG=Release"

set "VSWHERE=%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe"
set "VSDIR="
for /f "usebackq delims=" %%i in (`"%VSWHERE%" -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath`) do set "VSDIR=%%i"
if not defined VSDIR (
    echo MSVC toolset not found. Install "Desktop development with C++" in Visual Studio Installer.
    exit /b 1
)

rem vcvars64.bat breaks on some user PATH values, so start it from a minimal PATH.
set "PATH=%SystemRoot%\system32;%SystemRoot%;%SystemRoot%\System32\WindowsPowerShell\v1.0;%ProgramFiles(x86)%\Microsoft Visual Studio\Installer"
call "%VSDIR%\VC\Auxiliary\Build\vcvars64.bat" >nul || exit /b 1

rem English compiler messages: Ninja tracks header dependencies by parsing
rem "Note: including file:" lines; localized ones silently break incremental
rem builds (stale objects with old struct layouts).
set "VSLANG=1033"

set "BUILD_DIR=%~dp0build\%CONFIG%"
cmake -S "%~dp0." -B "%BUILD_DIR%" -G Ninja -DCMAKE_BUILD_TYPE=%CONFIG% >nul || exit /b 1
cmake --build "%BUILD_DIR%" || exit /b 1
echo.
echo OK: %BUILD_DIR%\minitasks.exe
