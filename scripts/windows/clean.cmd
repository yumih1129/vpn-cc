@echo off
setlocal EnableExtensions DisableDelayedExpansion

if /I "%~1"=="-h" goto :help
if /I "%~1"=="--help" goto :help
if "%~1"=="/?" goto :help

where powershell.exe >nul 2>nul
if errorlevel 1 (
    echo powershell.exe not found; Windows PowerShell 5.1 or later is required.
    exit /b 1
)

powershell.exe -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%~dp0clean.ps1" %*
set "clean_exit=%errorlevel%"
exit /b %clean_exit%

:help
echo usage: scripts\windows\clean.cmd [-Deps] [-NoStop]
echo   -Deps    also remove web\node_modules
echo   -NoStop  skip stopping running vpn-cc processes; cleanup still aborts if any are detected
exit /b 0
