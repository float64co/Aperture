@echo off
rem ============================================================================
rem  Photon: Windows build.   Usage:  build.bat [Release|Debug] [clean]
rem
rem  Produces  dist\photon.exe  (static, no DLLs to ship) plus dist\examples.
rem  Needs:  CMake, Visual Studio 2019 or newer with the "Desktop development
rem          with C++" workload, and Git (only used to fetch vcpkg, which supplies
rem          the PDCurses terminal library).
rem  Running it needs Npcap (https://npcap.com), installed once, and a console
rem  started as Administrator for live capture.  Reading files (-r) needs neither.
rem
rem  NOTE: written on Linux and not yet run on a Windows machine.
rem ============================================================================
setlocal EnableExtensions
cd /d "%~dp0"

set "CONFIG=Release"
set "CLEAN=0"
for %%A in (%*) do (
  if /I "%%A"=="Debug" set "CONFIG=Debug"
  if /I "%%A"=="Release" set "CONFIG=Release"
  if /I "%%A"=="clean" set "CLEAN=1"
)
set "RUNTIME=MultiThreaded"
if /I "%CONFIG%"=="Debug" set "RUNTIME=MultiThreadedDebug"
set "BUILD=build-win"
set "TRIPLET=x64-windows-static"

rem ---- CMake ----------------------------------------------------------------
where cmake >nul 2>nul
if errorlevel 1 goto :nocmake

rem ---- Visual Studio (found with vswhere, so no special prompt is needed) ----
set "VSWHERE=%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe"
if not exist "%VSWHERE%" goto :novs
set "VSVER="
for /f "usebackq delims=" %%V in (`"%VSWHERE%" -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationVersion`) do set "VSVER=%%V"
if "%VSVER%"=="" goto :novs
for /f "tokens=1 delims=." %%M in ("%VSVER%") do set "VSMAJOR=%%M"
set "GEN="
if "%VSMAJOR%"=="16" set "GEN=Visual Studio 16 2019"
if "%VSMAJOR%"=="17" set "GEN=Visual Studio 17 2022"
if "%VSMAJOR%"=="18" set "GEN=Visual Studio 18 2026"
if "%GEN%"=="" goto :novs
echo [photon] Using %GEN% (%VSVER%), configuration %CONFIG%

rem ---- vcpkg + PDCurses -----------------------------------------------------
set "VCPKG=%VCPKG_ROOT%"
if "%VCPKG%"=="" set "VCPKG=%~dp0vcpkg"
if exist "%VCPKG%\vcpkg.exe" goto :havevcpkg
if exist "%VCPKG%\bootstrap-vcpkg.bat" goto :bootstrap
where git >nul 2>nul
if errorlevel 1 goto :nogit
echo [photon] Fetching vcpkg into "%VCPKG%" ...
git clone --depth 1 https://github.com/microsoft/vcpkg "%VCPKG%"
if errorlevel 1 goto :fail
:bootstrap
call "%VCPKG%\bootstrap-vcpkg.bat" -disableMetrics
if errorlevel 1 goto :fail
:havevcpkg
echo [photon] Installing PDCurses (%TRIPLET%) ...
"%VCPKG%\vcpkg.exe" install pdcurses:%TRIPLET%
if errorlevel 1 goto :fail

rem ---- configure + build ------------------------------------------------------
if "%CLEAN%"=="1" if exist "%BUILD%" rmdir /s /q "%BUILD%"
cmake -S . -B "%BUILD%" -G "%GEN%" -A x64 ^
  -DCMAKE_TOOLCHAIN_FILE="%VCPKG%\scripts\buildsystems\vcpkg.cmake" ^
  -DVCPKG_TARGET_TRIPLET=%TRIPLET% ^
  -DCMAKE_MSVC_RUNTIME_LIBRARY=%RUNTIME%
if errorlevel 1 goto :fail
cmake --build "%BUILD%" --config %CONFIG% --target photon --parallel
if errorlevel 1 goto :fail

rem ---- collect the result -------------------------------------------------------------
if not exist dist mkdir dist
copy /Y "%BUILD%\%CONFIG%\photon.exe" "dist\photon.exe" >nul
if errorlevel 1 goto :fail
xcopy /E /I /Y /Q examples dist\examples >nul

echo.
echo [photon] Built dist\photon.exe
if not exist "%SystemRoot%\System32\Npcap\wpcap.dll" (
  echo [photon] Npcap is not installed. Live capture needs it: https://npcap.com
  echo [photon] You can still open capture files:  dist\photon.exe -r dist\examples\sample.pcap
)
echo [photon] Live capture: run from a console started as Administrator, e.g.  dist\photon.exe
exit /b 0

:nocmake
echo [photon] CMake was not found on PATH. Install it from https://cmake.org/download/ and run this again.
exit /b 1
:novs
echo [photon] Visual Studio 2019 or newer with the "Desktop development with C++" workload was not found.
echo [photon] Get the free Community edition: https://visualstudio.microsoft.com/downloads/
exit /b 1
:nogit
echo [photon] Git was not found, and vcpkg (which provides PDCurses) is not set up.
echo [photon] Install Git from https://git-scm.com/ or point VCPKG_ROOT at an existing vcpkg checkout.
exit /b 1
:fail
echo [photon] Build failed (see the messages above).
exit /b 1
