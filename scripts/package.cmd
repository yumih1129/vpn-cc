@echo off
setlocal EnableExtensions

if /I "%~1"=="-h" goto :help
if /I "%~1"=="--help" goto :help
if "%~1"=="/?" goto :help

powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0package.ps1" %*
set "package_exit=%errorlevel%"
exit /b %package_exit%

:help
echo usage: scripts\package.cmd [output-name] [package.ps1 options]
echo   output-name defaults to vpn-cc; written to dist\output-name.exe
echo   package.ps1 options are forwarded, e.g. -Name name, -SkipBuild, -StopOnly
exit /b 0
