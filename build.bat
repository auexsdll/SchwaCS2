@echo off
rem Build SchwaCS2.exe - the single-file CS2 loader.
setlocal EnableExtensions
cd /d "%~dp0"

set "VCVARS=C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat"
if exist "%VCVARS%" call "%VCVARS%" >nul
where cl >nul 2>&1
if errorlevel 1 (
    echo [ERROR] MSVC not found. Install Visual Studio Build Tools 2022.
    exit /b 1
)

if not exist build mkdir build

rem --- unique string-obfuscation seed per build ------------------------------
set "SEED=%SCHWA_OBF_SEED%"
if "%SEED%"=="" for /f %%R in ('powershell -NoProfile -Command "[int](Get-Random -Minimum 1 -Maximum 2147483646)"') do set "SEED=%%R"
echo [0/2] obfuscation seed 0x%SEED%

echo [1/2] resources
rc /nologo /fo build\resources.res src\resources.rc
if errorlevel 1 exit /b 1

echo [2/2] compile + link
cl /nologo /O2 /MT /EHsc /std:c++17 /utf-8 /DUNICODE /D_UNICODE /W3 ^
   /DSCHWA_OBF_SEED=0x%SEED% ^
   /Fobuild\ /Fe:build\SchwaCS2.exe ^
   src\schwacs2.cpp build\resources.res ^
   /link /SUBSYSTEM:WINDOWS /MANIFEST:NO ^
   user32.lib gdi32.lib gdiplus.lib winhttp.lib bcrypt.lib ole32.lib shell32.lib ^
   advapi32.lib winmm.lib comctl32.lib dwmapi.lib uxtheme.lib iphlpapi.lib
if errorlevel 1 exit /b 1

echo [3/3] verify output
if not exist build\SchwaCS2.exe (
    echo [ERROR] link produced no exe
    exit /b 1
)
for %%F in (build\SchwaCS2.exe) do echo BUILD_OK  -^>  %%~nxF  (%%~zF bytes)
exit /b 0
