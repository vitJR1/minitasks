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

rem Ninja tracks header dependencies by parsing the compiler's localized
rem "including file" notes. cl writes them in the console code page, so pin it
rem to UTF-8: otherwise builds started from different shells disagree with the
rem prefix CMake recorded and headers silently stop triggering rebuilds
rem (stale objects with old struct layouts -> heap corruption).
chcp 65001 >nul
set "VSLANG=1033"

set "BUILD_DIR=%~dp0build\%CONFIG%"
cmake -S "%~dp0." -B "%BUILD_DIR%" -G Ninja -DCMAKE_BUILD_TYPE=%CONFIG% >nul || exit /b 1
cmake --build "%BUILD_DIR%" || exit /b 1
echo.
echo OK: %BUILD_DIR%\minitasks.exe
