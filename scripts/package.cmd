@echo off
setlocal

cd /d "%~dp0.."

set "NAME=vpn-cc"
if not "%~1"=="" set "NAME=%~1"

if /I "%~1"=="-h" (
    echo usage: scripts\package.cmd [output-name]
    echo   output-name defaults to vpn-cc; written to dist\output-name.exe
    exit /b 0
)
if "%~1"=="--help" (
    echo usage: scripts\package.cmd [output-name]
    echo   output-name defaults to vpn-cc; written to dist\output-name.exe
    exit /b 0
)
if /I not "%NAME%"=="%NAME:\=%" (
    echo invalid output name: %NAME%
    exit /b 1
)
if /I not "%NAME%"=="%NAME:/=%" (
    echo invalid output name: %NAME%
    exit /b 1
)
if "%NAME%"=="." (
    echo invalid output name: %NAME%
    exit /b 1
)
if "%NAME%"==".." (
    echo invalid output name: %NAME%
    exit /b 1
)
if /I not "%NAME:~-4%"==".exe" set "NAME=%NAME%.exe"

powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0package.ps1" -StopOnly
if errorlevel 1 (
    echo failed to stop running vpn-cc processes; stop them manually and retry.
    exit /b 1
)

powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0build-web.ps1"
if errorlevel 1 (
    echo Web UI build failed
    exit /b 1
)

cargo build --release --message-format short
if errorlevel 1 (
    echo cargo build --release failed
    exit /b 1
)

if not exist dist mkdir dist

if not exist build\release\vpn-cc.exe (
    echo build artifact not found: build\release\vpn-cc.exe
    exit /b 1
)
copy /Y build\release\vpn-cc.exe "dist\%NAME%" >nul

if /I not "%NAME%"=="vpn.exe" if exist dist\vpn.exe del /f dist\vpn.exe

echo packaged single executable: %cd%\dist\%NAME%
echo first run initializes empty bin/, config/ and data/ next to the exe
