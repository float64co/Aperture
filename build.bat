@echo off
rem (C) Float64 2016 MIT license

rem ============================================================================
rem  Aperture: Windows build.   Usage:  build.bat [Release|Debug] [clean]
rem                            build.bat install      (build, then install for all users)
rem                            build.bat uninstall
rem                    install and uninstall need an Administrator console.
rem
rem  Produces  dist\aperture.exe  (static, no DLLs to ship) plus dist\examples.
rem  Needs:  CMake, Visual Studio 2019 or newer with the "Desktop development
rem          with C++" workload, and Git (only used to fetch vcpkg, which supplies
rem          the PDCurses terminal library).
rem  Running it needs Npcap (https://npcap.com), installed once, and a console
rem  started as Administrator for live capture.  Reading files (-r) needs neither.
rem
rem ============================================================================
setlocal EnableExtensions
cd /d "%~dp0"

set "CONFIG=Release"
set "CLEAN=0"
set "ACTION=build"
set "DEST=%ProgramFiles%\Aperture"
for %%A in (%*) do (
  if /I "%%A"=="Debug" set "CONFIG=Debug"
  if /I "%%A"=="Release" set "CONFIG=Release"
  if /I "%%A"=="clean" set "CLEAN=1"
  if /I "%%A"=="install" set "ACTION=install"
  if /I "%%A"=="uninstall" set "ACTION=uninstall"
)
if "%ACTION%"=="build" goto :startbuild
if not exist tools\winpath.ps1 goto :noscript
net session >nul 2>nul
if errorlevel 1 goto :noadmin
if "%ACTION%"=="uninstall" goto :uninstall
:startbuild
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
echo [aperture] Using %GEN% (%VSVER%), configuration %CONFIG%

rem ---- vcpkg + PDCurses -----------------------------------------------------
set "VCPKG=%VCPKG_ROOT%"
if "%VCPKG%"=="" set "VCPKG=%~dp0vcpkg"
if exist "%VCPKG%\vcpkg.exe" goto :havevcpkg
if exist "%VCPKG%\bootstrap-vcpkg.bat" goto :bootstrap
where git >nul 2>nul
if errorlevel 1 goto :nogit
echo [aperture] Fetching vcpkg into "%VCPKG%" ...
git clone --depth 1 https://github.com/microsoft/vcpkg "%VCPKG%"
if errorlevel 1 goto :fail
:bootstrap
call "%VCPKG%\bootstrap-vcpkg.bat" -disableMetrics
if errorlevel 1 goto :fail
:havevcpkg
echo [aperture] Installing PDCurses (%TRIPLET%) ...
"%VCPKG%\vcpkg.exe" install pdcurses:%TRIPLET%
if errorlevel 1 goto :fail

rem ---- configure + build ------------------------------------------------------
if "%CLEAN%"=="1" if exist "%BUILD%" rmdir /s /q "%BUILD%"
cmake -S . -B "%BUILD%" -G "%GEN%" -A x64 ^
  -DCMAKE_TOOLCHAIN_FILE="%VCPKG%\scripts\buildsystems\vcpkg.cmake" ^
  -DVCPKG_TARGET_TRIPLET=%TRIPLET% ^
  -DCMAKE_MSVC_RUNTIME_LIBRARY=%RUNTIME%
if errorlevel 1 goto :fail
cmake --build "%BUILD%" --config %CONFIG% --target aperture --parallel
if errorlevel 1 goto :fail

rem ---- collect the result -------------------------------------------------------------
if not exist dist mkdir dist
copy /Y "%BUILD%\%CONFIG%\aperture.exe" "dist\aperture.exe" >nul
if errorlevel 1 goto :fail
xcopy /E /I /Y /Q examples dist\examples >nul
copy /Y LICENSE dist\ >nul
copy /Y THIRD_PARTY_LICENSES dist\ >nul

echo.
echo [aperture] Built dist\aperture.exe
if not "%ACTION%"=="install" goto :report

rem ---- install for all users ---------------------------------------------------------
if not exist "%DEST%" mkdir "%DEST%"
copy /Y dist\aperture.exe "%DEST%\aperture.exe" >nul
if errorlevel 1 goto :fail
xcopy /E /I /Y /Q dist\examples "%DEST%\examples" >nul
copy /Y LICENSE "%DEST%\" >nul
copy /Y THIRD_PARTY_LICENSES "%DEST%\" >nul
if errorlevel 1 goto :fail
powershell -NoProfile -ExecutionPolicy Bypass -File tools\winpath.ps1 add "%DEST%" || goto :fail
echo [aperture] Installed to "%DEST%". Open a new console and run:  aperture
echo [aperture] Live capture needs Npcap and a console started as Administrator.
if not exist "%SystemRoot%\System32\Npcap\wpcap.dll" echo [aperture] Npcap is not installed: https://npcap.com
exit /b 0
:report
if not exist "%SystemRoot%\System32\Npcap\wpcap.dll" (
  echo [aperture] Npcap is not installed. Live capture needs it: https://npcap.com
  echo [aperture] You can still open capture files:  dist\aperture.exe -r dist\examples\sample.pcap
)
echo [aperture] Live capture: run from a console started as Administrator, e.g.  dist\aperture.exe
exit /b 0

:uninstall
powershell -NoProfile -ExecutionPolicy Bypass -File tools\winpath.ps1 remove "%DEST%" || goto :unfail
if exist "%DEST%\aperture.exe" del /f /q "%DEST%\aperture.exe"
if exist "%DEST%\aperture.exe" goto :unfail
if exist "%DEST%\examples" rmdir /s /q "%DEST%\examples"
if exist "%DEST%\LICENSE" del /f /q "%DEST%\LICENSE"
if exist "%DEST%\THIRD_PARTY_LICENSES" del /f /q "%DEST%\THIRD_PARTY_LICENSES"
if exist "%DEST%" rmdir "%DEST%"
echo [aperture] Uninstalled.
exit /b 0

:noadmin
echo [aperture] %ACTION% needs a console started as Administrator.
exit /b 1
:noscript
echo [aperture] tools\winpath.ps1 is missing. Copy it into this checkout and run this again.
exit /b 1
:unfail
echo [aperture] Uninstall failed. Is aperture still running?
exit /b 1
:nocmake
echo [aperture] CMake was not found on PATH. Install it from https://cmake.org/download/ and run this again.
exit /b 1
:novs
echo [aperture] Visual Studio 2019 or newer with the "Desktop development with C++" workload was not found.
echo [aperture] Get the free Community edition: https://visualstudio.microsoft.com/downloads/
exit /b 1
:nogit
echo [aperture] Git was not found, and vcpkg (which provides PDCurses) is not set up.
echo [aperture] Install Git from https://git-scm.com/ or point VCPKG_ROOT at an existing vcpkg checkout.
exit /b 1
:fail
echo [aperture] Build failed (see the messages above).
exit /b 1
