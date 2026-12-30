param(
    [switch]$Deps,
    [switch]$NoStop,
    [switch]$Help
)

$ErrorActionPreference = 'Stop'

. (Join-Path $PSScriptRoot '..\common\log.ps1')
$script:LogScope = '清理'

trap {
    $message = $_.Exception.Message
    if ([string]::IsNullOrWhiteSpace($message)) {
        $message = '未知错误'
    }
    Write-LogError "未预期错误：$message"
    exit 1
}

function Show-Usage {
    Write-Output '用法：.\scripts\windows\clean.ps1 [-Deps] [-NoStop] [-Help]'
    Write-Output '  -Deps    同时移除 web\node_modules'
    Write-Output '  -NoStop  不自动停止运行中的实例；发现实例时仍中止清理'
}

if ($Help) {
    Show-Usage
    exit 0
}

if ($env:OS -ne 'Windows_NT') {
    Stop-WithLogError "仅支持在 Windows 上运行（当前：$([System.Environment]::OSVersion.Platform)）"
}

$root = [System.IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\..'))

$stopScript = Join-Path $PSScriptRoot 'package.ps1'
if (-not (Test-Path -LiteralPath $stopScript -PathType Leaf)) {
    Stop-WithLogError "未找到停止脚本：$stopScript"
}

$stopExit = 0
$previousScope = $env:VPN_CC_LOG_SCOPE
$env:VPN_CC_LOG_SCOPE = '清理'
try {
    $global:LASTEXITCODE = 0
    if ($NoStop) {
        & $stopScript -CheckOnly
    } else {
        & $stopScript -StopOnly
    }
    $stopExit = $LASTEXITCODE
} finally {
    if ($null -eq $previousScope) {
        Remove-Item Env:VPN_CC_LOG_SCOPE -ErrorAction SilentlyContinue
    } else {
        $env:VPN_CC_LOG_SCOPE = $previousScope
    }
}
if ($stopExit -ne 0) {
    exit $stopExit
}

$targets = @(
    (Join-Path $root 'build'),
    (Join-Path $root 'dist'),
    (Join-Path $root 'web\dist')
)
if ($Deps) {
    $targets += (Join-Path $root 'web\node_modules')
}

$removed = 0
foreach ($target in $targets) {
    if (-not (Test-Path -LiteralPath $target)) {
        continue
    }
    try {
        Remove-Item -LiteralPath $target -Recurse -Force -ErrorAction Stop
    } catch {
        Stop-WithLogError "无法移除：$target"
    }
    Write-LogInfo "移除：$target"
    $removed++
}

if ($removed -eq 0) {
    Write-LogInfo '无需清理'
} else {
    Write-LogInfo "完成：共移除 $removed 项"
}
