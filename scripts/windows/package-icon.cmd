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

powershell.exe -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%~dp0package-icon.ps1" %*
set "package_icon_exit=%errorlevel%"
exit /b %package_icon_exit%

:help
echo usage: scripts\windows\package-icon.cmd [output-name] [package-icon.ps1 options]
echo   output-name defaults to vpn-cc; writes dist\output-name.exe with embedded icon
echo   package-icon.ps1 options are forwarded, e.g. -Name name, -SkipBuild, -StopOnly
exit /b 0
