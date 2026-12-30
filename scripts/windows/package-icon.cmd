@echo off
setlocal EnableExtensions DisableDelayedExpansion

if /I "%~1"=="-h" goto :help
if /I "%~1"=="--help" goto :help
if "%~1"=="/?" goto :help

where powershell.exe >nul 2>nul
if errorlevel 1 goto :missing
powershell.exe -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%~dp0package-icon.ps1" %*
exit /b %errorlevel%

:help
where powershell.exe >nul 2>nul
if errorlevel 1 goto :missing
powershell.exe -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%~dp0package-icon.ps1" -Help
exit /b %errorlevel%

:missing
echo 未找到 powershell.exe，请先安装 Windows PowerShell 5.1 或更高版本。
exit /b 1
