param(
    [string]$Name = 'vpn-cc',
    [switch]$SkipBuild,
    [switch]$StopOnly,
    [switch]$Help
)

$ErrorActionPreference = 'Stop'

. (Join-Path $PSScriptRoot '..\common\log.ps1')
$script:LogScope = '打包'

trap {
    $message = $_.Exception.Message
    if ([string]::IsNullOrWhiteSpace($message)) {
        $message = '未知错误'
    }
    Write-LogError "未预期错误：$message"
    exit 1
}

function Show-Usage {
    Write-Output '用法：.\scripts\windows\package-icon.ps1 [-Name <输出名>] [-SkipBuild] [-StopOnly] [-Help]'
    Write-Output '  输出名默认为 vpn-cc，写入 dist\输出名.exe 并嵌入图标'
    Write-Output '  -SkipBuild  跳过 Web UI 与 Release 编译'
    Write-Output '  -StopOnly   停止运行中的实例并退出'
}

if ($Help) {
    Show-Usage
    exit 0
}

$packageScript = Join-Path $PSScriptRoot 'package.ps1'
if (-not (Test-Path -LiteralPath $packageScript -PathType Leaf)) {
    Stop-WithLogError "未找到打包脚本：$packageScript"
}

$previousIcon = $env:VPN_CC_EMBED_ICON
$previousScope = $env:VPN_CC_LOG_SCOPE
$previousSkipSummary = $env:VPN_CC_SKIP_PACKAGE_SUMMARY
$env:VPN_CC_EMBED_ICON = '1'
$env:VPN_CC_LOG_SCOPE = '打包'
$env:VPN_CC_SKIP_PACKAGE_SUMMARY = '1'
$packageExit = 0
try {
    $global:LASTEXITCODE = 0
    & $packageScript -Name $Name -SkipBuild:$SkipBuild -StopOnly:$StopOnly
    $packageExit = $LASTEXITCODE
} finally {
    if ($null -eq $previousIcon) {
        Remove-Item Env:VPN_CC_EMBED_ICON -ErrorAction SilentlyContinue
    } else {
        $env:VPN_CC_EMBED_ICON = $previousIcon
    }
    if ($null -eq $previousScope) {
        Remove-Item Env:VPN_CC_LOG_SCOPE -ErrorAction SilentlyContinue
    } else {
        $env:VPN_CC_LOG_SCOPE = $previousScope
    }
    if ($null -eq $previousSkipSummary) {
        Remove-Item Env:VPN_CC_SKIP_PACKAGE_SUMMARY -ErrorAction SilentlyContinue
    } else {
        $env:VPN_CC_SKIP_PACKAGE_SUMMARY = $previousSkipSummary
    }
}
if ($packageExit -ne 0) {
    exit $packageExit
}

if (-not $StopOnly) {
    $outName = if ($Name.EndsWith('.exe', [System.StringComparison]::OrdinalIgnoreCase)) {
        $Name
    } else {
        "$Name.exe"
    }
    $root = [System.IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\..'))
    $target = Join-Path (Join-Path $root 'dist') $outName
    $versionMatch = Select-String -Path (Join-Path $root 'Cargo.toml') -Pattern '^version\s*=\s*"([^"]+)"' |
        Select-Object -First 1
    if (-not $versionMatch) {
        Stop-WithLogError '无法读取 Cargo.toml 中的版本号'
    }
    $version = $versionMatch.Matches[0].Groups[1].Value
    Write-LogInfo "可执行文件：$target"
    Write-LogInfo '图标：已嵌入'
    Write-LogInfo "版本：$version"
    Write-LogInfo '作者：Yumih'
    Write-LogInfo "平台：Windows $env:PROCESSOR_ARCHITECTURE"
}
