param(
    [string]$Name = 'vpn-cc',
    [switch]$SkipBuild,
    [switch]$StopOnly,
    [switch]$CheckOnly
)

$ErrorActionPreference = 'Stop'

function Resolve-RealPath {
    param([string]$Path, [int]$Depth = 0)

    if ($Depth -gt 128) {
        throw "too many symbolic links while resolving: $Path"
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
    throw 'package.ps1 runs on Windows only.'
}

if ([string]::IsNullOrWhiteSpace($Name) -or $Name -notmatch '^[A-Za-z0-9][A-Za-z0-9._+-]*\z') {
    throw "invalid output name: '$Name'; usage: .\scripts\windows\package.ps1 [-Name <name>] [-SkipBuild]"
}
$outName = if ($Name.EndsWith('.exe', [System.StringComparison]::OrdinalIgnoreCase)) {
    $Name
} else {
    "$Name.exe"
}
if ($outName -match '^(con|prn|aux|nul|com[1-9]|lpt[1-9])(\.|$)') {
    throw "invalid output name: '$Name' (reserved Windows device name)"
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

function Get-RunningVpnCc {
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
        $pids = ($suspected | ForEach-Object { $_.Id } | Sort-Object -Unique) -join ', '
        throw "detected vpn-cc process(es) that cannot be inspected (PID $pids); they may be running as administrator. Stop them with 'vpn-cc web stop' / 'vpn-cc stop', or rerun from an administrator terminal."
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
        Write-Host 'vpn-cc is not running.'
        return
    }
    $pids = ($running | ForEach-Object { $_.Id }) -join ', '
    Write-Host "vpn-cc is running (PID $pids); stopping..."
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
            Write-Host "force stopping vpn-cc PID $($proc.Id)"
            if (-not (Stop-VerifiedProcessTree $proc)) {
                Write-Verbose "skipping PID $($proc.Id): process identity changed or taskkill failed"
            }
        }
        $deadline = [DateTime]::UtcNow.AddSeconds(5)
        do {
            Start-Sleep -Milliseconds 200
            $remaining = @(Get-RunningVpnCc)
        } while ($remaining.Count -gt 0 -and [DateTime]::UtcNow -lt $deadline)
    }
    if ($remaining.Count -gt 0) {
        $pids = ($remaining | ForEach-Object { $_.Id }) -join ', '
        throw "unable to stop running vpn-cc processes (PID $pids); stop them manually with 'vpn-cc web stop' / 'vpn-cc stop' and retry."
    }
    Write-Host 'vpn-cc stopped.'
}

if ($CheckOnly) {
    $running = @(Get-RunningVpnCc)
    if ($running.Count -gt 0) {
        $pids = ($running | ForEach-Object { $_.Id }) -join ', '
        throw "vpn-cc is running (PID $pids); stop it before cleaning, or run cleanup without -NoStop."
    }
    Write-Host 'vpn-cc is not running.'
    return
}
Stop-RunningVpnCc
if ($StopOnly) {
    return
}

if (-not $SkipBuild) {
    if (-not (Get-Command cargo -ErrorAction SilentlyContinue) -or
        -not (Get-Command rustc -ErrorAction SilentlyContinue)) {
        throw 'cargo/rustc not found; install the Rust toolchain first (see README: 安装)'
    }
    & (Join-Path $PSScriptRoot '..\common\build-web.ps1')
    if ($LASTEXITCODE -ne 0) { throw 'Web UI build failed' }
    & cargo build --release --message-format short
    if ($LASTEXITCODE -ne 0) { throw 'cargo build --release failed' }
}

$dist = Join-Path $root 'dist'
try {
    New-Item -ItemType Directory -Force -Path $dist -ErrorAction Stop | Out-Null
} catch {
    throw "cannot create output directory '$dist': $_"
}

$exe = Join-Path $root 'build\release\vpn-cc.exe'
if (-not (Test-Path -LiteralPath $exe -PathType Leaf)) {
    throw "build artifact not found: $exe"
}
$target = Join-Path $dist $outName
if (Test-Path -LiteralPath $target -PathType Container) {
    throw "output target is not a regular file: $target"
}

$temporary = Join-Path $dist ('.{0}.{1}.tmp' -f $outName, [guid]::NewGuid().ToString('N'))
try {
    Copy-Item -LiteralPath $exe -Destination $temporary -Force -ErrorAction Stop
    if (Test-Path -LiteralPath $target) {
        [System.IO.File]::Replace($temporary, $target, [System.Management.Automation.Language.NullString]::Value)
    } else {
        [System.IO.File]::Move($temporary, $target)
    }
} catch {
    throw "cannot replace packaged artifact '$target': $_"
} finally {
    if (Test-Path -LiteralPath $temporary) {
        Remove-Item -LiteralPath $temporary -Force -ErrorAction SilentlyContinue
    }
}

$old = Join-Path $dist 'vpn.exe'
if ($outName -ine 'vpn.exe' -and (Test-Path -LiteralPath $old)) {
    if (-not (Test-Path -LiteralPath $old -PathType Leaf)) {
        throw "stale alias is not a regular file: $old"
    }
    try {
        Remove-Item -LiteralPath $old -Force -ErrorAction Stop
    } catch {
        throw "cannot remove stale alias '$old': $_"
    }
}

$versionMatch = Select-String -Path (Join-Path $root 'Cargo.toml') -Pattern '^version\s*=\s*"([^"]+)"' |
    Select-Object -First 1
if (-not $versionMatch) {
    throw 'cannot read version from Cargo.toml'
}
$version = $versionMatch.Matches[0].Groups[1].Value
Write-Host "packaged single executable: $target"
Write-Host "version: $version, author: Yumih"
Write-Host 'first run initializes empty bin/, config/ and data/ next to the exe'
