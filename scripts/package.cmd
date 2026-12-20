@echo off
setlocal

cd /d "%~dp0.."

tasklist /FI "IMAGENAME eq vpn-cc.exe" 2>nul | findstr /I /C:"vpn-cc.exe" >nul
if %errorlevel% equ 0 (
    echo vpn-cc.exe is running; exit the TUI before packaging.
    exit /b 1
)
tasklist /FI "IMAGENAME eq vpn.exe" 2>nul | findstr /I /C:"vpn.exe" >nul
if %errorlevel% equ 0 (
    echo vpn.exe is running; exit the TUI before packaging.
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
copy /Y build\release\vpn-cc.exe dist\vpn-cc.exe >nul

if exist dist\vpn.exe del /f dist\vpn.exe

echo packaged single executable: %cd%\dist\vpn-cc.exe
echo first run initializes empty bin/, config/ and data/ next to the exe
