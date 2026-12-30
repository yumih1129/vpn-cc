param(
    [string]$Name = 'vpn-cc',
    [switch]$SkipBuild,
    [switch]$StopOnly,
    [switch]$CheckOnly,
    [switch]$Help
)

$ErrorActionPreference = 'Stop'

. (Join-Path $PSScriptRoot '..\common\log.ps1')
$script:LogScope = if ($env:VPN_CC_LOG_SCOPE) { $env:VPN_CC_LOG_SCOPE } elseif ($CheckOnly) { '清理' } else { '打包' }

trap {
    $message = $_.Exception.Message
    if ([string]::IsNullOrWhiteSpace($message)) {
        $message = '未知错误'
    }
    Write-LogError "未预期错误：$message"
    exit 1
}

function Show-Usage {
    param([switch]$ToError)

    $lines = @(
        '用法：.\scripts\windows\package.ps1 [-Name <输出名>] [-SkipBuild] [-StopOnly] [-CheckOnly] [-Help]',
        '  输出名默认为 vpn-cc，写入 dist\输出名.exe',
        '  -SkipBuild  跳过 Web UI 与 Release 编译',
        '  -StopOnly   停止运行中的实例并退出',
        '  -CheckOnly  仅检查运行中的实例，不自动停止'
    )
    foreach ($line in $lines) {
        if ($ToError) {
            [Console]::Error.WriteLine($line)
        } else {
            Write-Output $line
        }
    }
}

if ($Help) {
    Show-Usage
    exit 0
}

function Resolve-RealPath {
    param([string]$Path, [int]$Depth = 0)

    if ($Depth -gt 128) {
        Stop-WithLogError "符号链接层级过深：$Path"
    }
    $full = [System.IO.Path]::GetFullPath($Path)
    if ($full.StartsWith('\\?\UNC\', [System.StringComparison]::Ordinal)) {
        $full = '\\' + $full.Substring(8)
    } elseif ($full.StartsWith('\\?\', [System.StringComparison]::Ordinal)) {
        $full = $full.Substring(4)
    }
    $item = Get-Item -LiteralPath $full -Force -ErrorAction Stop
    $isReparsePoint = (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0)
    $linkType = [string]$item.LinkType
    if ($isReparsePoint -and $item.Target -and ($linkType -eq 'SymbolicLink' -or $linkType -eq 'Junction')) {
        $target = @($item.Target)[0]
        if (-not [string]::IsNullOrWhiteSpace($target)) {
            if (-not [System.IO.Path]::IsPathRooted($target)) {
                $target = Join-Path (Split-Path -Parent $item.FullName) $target
            }
            return Resolve-RealPath $target ($Depth + 1)
        }
    }
    $parent = Split-Path -Parent $item.FullName
    if (-not [string]::IsNullOrEmpty($parent) -and $parent -ne $item.FullName) {
        $resolvedParent = Resolve-RealPath $parent $Depth
        return Join-Path $resolvedParent $item.Name
    }
    return $item.FullName
}

$root = Resolve-RealPath (Join-Path $PSScriptRoot '..\..')
Set-Location -LiteralPath $root

if ($env:OS -ne 'Windows_NT') {
    Stop-WithLogError "仅支持在 Windows 上运行（当前：$([System.Environment]::OSVersion.Platform)）"
}

if ([string]::IsNullOrWhiteSpace($Name) -or $Name -notmatch '^[A-Za-z0-9][A-Za-z0-9._+-]*\z') {
    Write-LogError "输出名无效：'$Name'（仅允许字母、数字、.、_、+、-，且首字符须为字母或数字）"
    Show-Usage -ToError
    exit 1
}
$outName = if ($Name.EndsWith('.exe', [System.StringComparison]::OrdinalIgnoreCase)) {
    $Name
} else {
    "$Name.exe"
}
if ($outName -match '^(con|prn|aux|nul|com[1-9]|lpt[1-9])(\.|$)') {
    Write-LogError "输出名无效：'$Name'（Windows 保留设备名）"
    Show-Usage -ToError
    exit 1
}

function Get-ProcessPath {
    param($Process)
    try {
        if ($null -eq $Process) { return $null }
        $path = $Process.Path
        if ([string]::IsNullOrWhiteSpace($path)) { return $null }
        return $path
    } catch {
        return $null
    }
}

function Test-VpnCcProcessName {
    param([System.Diagnostics.Process]$Process)

    try {
        $name = $Process.ProcessName
        if ([string]::IsNullOrWhiteSpace($name)) { return $false }
        if ($name -like 'vpn-cc*') { return $true }
        $current = [System.IO.Path]::GetFileNameWithoutExtension($outName)
        return $name.Equals($current, [System.StringComparison]::OrdinalIgnoreCase)
    } catch {
        return $false
    }
}

function Format-ProcessList {
    param([object[]]$Processes)

    $items = foreach ($proc in @($Processes)) {
        if ($null -eq $proc) { continue }
        $id = $null
        try { $id = $proc.Id } catch { continue }
        if ($null -eq $id) { continue }
        $name = ''
        try { $name = [string]$proc.ProcessName } catch { }
        if ([string]::IsNullOrWhiteSpace($name)) {
            "$id"
        } else {
            "$id（$name）"
        }
    }
    return ((@($items) | Sort-Object -Unique) -join '、')
}

function Get-ProcessActionSteps {
    return @(
        '  1. 以管理员身份打开终端，执行：',
        '       vpn-cc web stop',
        '       vpn-cc stop',
        '  2. 打开任务管理器，结束对应 PID 的进程，或退出 VPN-CC'
    )
}

function Write-PromptLine {
    param(
        [AllowEmptyString()][string]$Text,
        [ConsoleColor]$Color = [ConsoleColor]::Gray
    )

    if ([string]::IsNullOrEmpty($Text) -or
        -not [string]::IsNullOrEmpty($env:NO_COLOR) -or
        [Console]::IsErrorRedirected) {
        [Console]::Error.WriteLine($Text)
        return
    }

    $previous = $null
    try {
        $previous = [Console]::ForegroundColor
        [Console]::ForegroundColor = $Color
        [Console]::Error.WriteLine($Text)
    } catch {
        [Console]::Error.WriteLine($Text)
    } finally {
        if ($null -ne $previous) {
            try { [Console]::ForegroundColor = $previous } catch { }
        }
    }
}

function Show-ProcessFailurePrompt {
    param(
        [Parameter(Mandatory = $true)][string]$Title,
        [Parameter(Mandatory = $true)][string]$Processes,
        [Parameter(Mandatory = $true)][string]$Reason,
        [Parameter(Mandatory = $true)][string[]]$StepLines,
        [Parameter(Mandatory = $true)][string]$Footer
    )

    Write-PromptLine ''
    Write-PromptLine $Title -Color Red
    Write-PromptLine ''
    Write-PromptLine "  PID：$Processes" -Color Yellow
    Write-PromptLine "  原因：$Reason" -Color Yellow
    Write-PromptLine ''
    Write-PromptLine '  处理方式（任选其一）：' -Color Cyan
    foreach ($line in $StepLines) {
        Write-PromptLine $line -Color Cyan
    }
    Write-PromptLine ''
    Write-PromptLine "  $Footer" -Color DarkGray
    Write-PromptLine ''
}

function Fail-UninspectableProcesses {
    param(
        [object[]]$Processes,
        [ValidateSet('package', 'clean')][string]$Context = 'package'
    )

    $action = if ($Context -eq 'clean' -or $script:LogScope -eq '清理') { '清理' } else { '打包' }
    $prompt = @{
        Title = "[$action] 失败：检测到无法检查的 vpn-cc 进程"
        Processes = (Format-ProcessList $Processes)
        Reason = '该进程可能以管理员权限运行，当前终端无法读取其路径，也无法安全停止它。'
        StepLines = @(Get-ProcessActionSteps)
        Footer = "完成后重新运行${action}命令。"
    }
    Show-ProcessFailurePrompt @prompt
    exit 1
}

function Fail-UnstoppableProcesses {
    param(
        [object[]]$Processes,
        [string]$Reason = '已尝试正常停止和强制结束该进程，但进程仍在运行，可能以管理员权限运行或受系统保护。'
    )

    $action = if ($script:LogScope -eq '清理') { '清理' } else { '打包' }
    $prompt = @{
        Title = "[$action] 失败：无法停止运行中的 vpn-cc 进程"
        Processes = (Format-ProcessList $Processes)
        Reason = $Reason
        StepLines = @(Get-ProcessActionSteps)
        Footer = "完成后重新运行${action}命令。"
    }
    Show-ProcessFailurePrompt @prompt
    exit 1
}

function Fail-CheckOnlyRunningProcesses {
    param([object[]]$Processes)

    $prompt = @{
        Title = '[清理] 失败：检测到正在运行的 vpn-cc 进程'
        Processes = (Format-ProcessList $Processes)
        Reason = '当前为仅检查模式，不会自动停止运行中的进程。'
        StepLines = @(Get-ProcessActionSteps)
        Footer = '完成后重新运行清理命令。'
    }
    Show-ProcessFailurePrompt @prompt
    exit 1
}

function Get-RunningVpnCc {
    param(
        [ValidateSet('package', 'clean')]
        [string]$Context = 'package'
    )
    $distPath = Join-Path $root 'dist'
    $distDir = if (Test-Path -LiteralPath $distPath) {
        Resolve-RealPath $distPath
    } else {
        [System.IO.Path]::GetFullPath($distPath)
    }
    $buildTargets = @(
        (Join-Path $root 'build\debug\vpn-cc.exe'),
        (Join-Path $root 'build\release\vpn-cc.exe')
    ) | ForEach-Object {
        if (Test-Path -LiteralPath $_) { Resolve-RealPath $_ } else { [System.IO.Path]::GetFullPath($_) }
    }
    $running = @()
    $suspected = @()
    foreach ($proc in @(Get-Process -ErrorAction SilentlyContinue)) {
        $path = $null
        try {
            if (-not [string]::IsNullOrWhiteSpace($proc.Path)) {
                $path = $proc.Path
            }
        } catch {
            $path = $null
        }
        if ([string]::IsNullOrWhiteSpace($path)) {
            if (Test-VpnCcProcessName $proc) {
                $suspected += $proc
            }
            continue
        }
        try {
            $resolved = Resolve-RealPath $path
            $parent = [System.IO.Path]::GetDirectoryName($resolved)
            if ($parent.Equals($distDir, [System.StringComparison]::OrdinalIgnoreCase)) {
                $running += $proc
                continue
            }
            foreach ($target in $buildTargets) {
                if ($resolved.Equals($target, [System.StringComparison]::OrdinalIgnoreCase)) {
                    $running += $proc
                    break
                }
            }
        } catch {
            if (Test-VpnCcProcessName $proc) {
                $suspected += $proc
            }
        }
    }
    if ($suspected.Count -gt 0) {
        Fail-UninspectableProcesses -Processes $suspected -Context $Context
    }
    return $running
}

function Test-ProcessIdentity {
    param([System.Diagnostics.Process]$Process)

    try {
        $current = Get-Process -Id $Process.Id -ErrorAction Stop
        if ($current.StartTime.ToUniversalTime().Ticks -ne $Process.StartTime.ToUniversalTime().Ticks) {
            return $false
        }
        $currentPath = Resolve-RealPath $current.Path
        $expectedPath = Resolve-RealPath $Process.Path
        return $currentPath.Equals($expectedPath, [System.StringComparison]::OrdinalIgnoreCase)
    } catch {
        return $false
    }
}

function Stop-VerifiedProcessTree {
    param([System.Diagnostics.Process]$Process)

    if (-not (Test-ProcessIdentity $Process)) {
        return $false
    }
    $guard = $null
    try {
        $guard = Get-Process -Id $Process.Id -ErrorAction Stop
        $guardStart = $guard.StartTime.ToUniversalTime().Ticks
        $expectedStart = $Process.StartTime.ToUniversalTime().Ticks
        if ($guardStart -ne $expectedStart) {
            return $false
        }
        $null = $guard.Handle
        $currentPath = Resolve-RealPath $guard.Path
        $expectedPath = Resolve-RealPath $Process.Path
        if (-not $currentPath.Equals($expectedPath, [System.StringComparison]::OrdinalIgnoreCase)) {
            return $false
        }
        & taskkill.exe /PID $guard.Id /T /F *> $null
        return ($LASTEXITCODE -eq 0)
    } catch {
        return $false
    } finally {
        if ($null -ne $guard) {
            $guard.Dispose()
        }
    }
}

function Stop-RunningVpnCc {
    $running = @(Get-RunningVpnCc)
    if ($running.Count -eq 0) {
        Write-LogInfo '未检测到运行中的实例'
        return
    }
    $pids = ($running | ForEach-Object { $_.Id } | Sort-Object -Unique) -join '、'
    Write-LogInfo "检测到运行中的实例：PID $pids"
    $paths = @($running | ForEach-Object { Get-ProcessPath $_ } | Where-Object { $_ } | Sort-Object -Unique)
    foreach ($exe in $paths) {
        if (Test-Path -LiteralPath $exe -PathType Leaf) {
            try {
                & $exe web stop *> $null
            } catch {
            }
        }
    }
    Start-Sleep -Milliseconds 500
    $remaining = @(Get-RunningVpnCc)
    if ($remaining.Count -gt 0) {
        $paths = @($remaining | ForEach-Object { Get-ProcessPath $_ } | Where-Object { $_ } | Sort-Object -Unique)
        foreach ($exe in $paths) {
            if (Test-Path -LiteralPath $exe -PathType Leaf) {
                try {
                    & $exe stop *> $null
                } catch {
                }
            }
        }
        Start-Sleep -Milliseconds 500
    }
    $remaining = @(Get-RunningVpnCc)
    if ($remaining.Count -gt 0) {
        foreach ($proc in $remaining) {
            Write-LogInfo "强制结束实例：PID $($proc.Id)"
            if (-not (Stop-VerifiedProcessTree $proc)) {
                Write-Verbose "跳过 PID $($proc.Id)：进程身份已变化或终止失败"
            }
        }
        $deadline = [DateTime]::UtcNow.AddSeconds(5)
        do {
            Start-Sleep -Milliseconds 200
            $remaining = @(Get-RunningVpnCc)
        } while ($remaining.Count -gt 0 -and [DateTime]::UtcNow -lt $deadline)
    }
    if ($remaining.Count -gt 0) {
        Fail-UnstoppableProcesses -Processes $remaining
    }
    Write-LogInfo '已停止运行中的实例'
}

if ($CheckOnly) {
    $running = @(Get-RunningVpnCc -Context 'clean')
    if ($running.Count -gt 0) {
        Fail-CheckOnlyRunningProcesses -Processes $running
    }
    Write-LogInfo '未检测到运行中的实例'
    return
}
Stop-RunningVpnCc
if ($StopOnly) {
    return
}

if (-not $SkipBuild) {
    if (-not (Get-Command cargo -ErrorAction SilentlyContinue) -or
        -not (Get-Command rustc -ErrorAction SilentlyContinue)) {
        Stop-WithLogError '未找到 cargo 或 rustc，请先安装 Rust 工具链（见 README：安装）'
    }
    Write-LogInfo '开始构建 Web UI'
    $previousScope = $env:VPN_CC_LOG_SCOPE
    $env:VPN_CC_LOG_SCOPE = $script:LogScope
    try {
        $global:LASTEXITCODE = 0
        & (Join-Path $PSScriptRoot '..\common\build-web.ps1')
        $buildExit = $LASTEXITCODE
    } finally {
        if ($null -eq $previousScope) {
            Remove-Item Env:VPN_CC_LOG_SCOPE -ErrorAction SilentlyContinue
        } else {
            $env:VPN_CC_LOG_SCOPE = $previousScope
        }
    }
    if ($buildExit -ne 0) { exit $buildExit }
    Write-LogInfo '开始编译 Release'
    & cargo build --release --message-format short
    if ($LASTEXITCODE -ne 0) { Stop-WithLogError 'Release 编译失败' }
}

$dist = Join-Path $root 'dist'
try {
    New-Item -ItemType Directory -Force -Path $dist -ErrorAction Stop | Out-Null
} catch {
    Stop-WithLogError "无法创建输出目录：$dist"
}

$exe = Join-Path $root 'build\release\vpn-cc.exe'
if (-not (Test-Path -LiteralPath $exe -PathType Leaf)) {
    Stop-WithLogError "未找到构建产物：$exe"
}
$target = Join-Path $dist $outName
if (Test-Path -LiteralPath $target -PathType Container) {
    Stop-WithLogError "输出目标不是普通文件：$target"
}

$temporary = Join-Path $dist ('.{0}.{1}.tmp' -f $outName, [guid]::NewGuid().ToString('N'))
try {
    try {
        Copy-Item -LiteralPath $exe -Destination $temporary -Force -ErrorAction Stop
    } catch {
        Stop-WithLogError "无法复制构建产物：$temporary"
    }
    try {
        if (Test-Path -LiteralPath $target) {
            [System.IO.File]::Replace($temporary, $target, [System.Management.Automation.Language.NullString]::Value)
        } else {
            [System.IO.File]::Move($temporary, $target)
        }
    } catch {
        Stop-WithLogError "无法替换产物：$target"
    }
} finally {
    if (Test-Path -LiteralPath $temporary) {
        Remove-Item -LiteralPath $temporary -Force -ErrorAction SilentlyContinue
    }
}

$old = Join-Path $dist 'vpn.exe'
if ($outName -ine 'vpn.exe' -and (Test-Path -LiteralPath $old)) {
    if (-not (Test-Path -LiteralPath $old -PathType Leaf)) {
        Stop-WithLogError "旧版别名不是普通文件：$old"
    }
    try {
        Remove-Item -LiteralPath $old -Force -ErrorAction Stop
    } catch {
        Stop-WithLogError "无法移除旧版别名：$old"
    }
}

$versionMatch = Select-String -Path (Join-Path $root 'Cargo.toml') -Pattern '^version\s*=\s*"([^"]+)"' |
    Select-Object -First 1
if (-not $versionMatch) {
    Stop-WithLogError '无法读取 Cargo.toml 中的版本号'
}
$version = $versionMatch.Matches[0].Groups[1].Value
if ($env:VPN_CC_SKIP_PACKAGE_SUMMARY -ne '1') {
    Write-LogInfo "产物：$target"
    Write-LogInfo "版本：$version"
    Write-LogInfo '作者：Yumih'
    Write-LogInfo "平台：Windows $env:PROCESSOR_ARCHITECTURE"
    Write-LogInfo "运行：$target"
    Write-LogInfo '说明：首次运行时将在同级目录初始化 bin/、config/、data/'
}
