param(
    [string]$Name = 'vpn-cc',
    [switch]$SkipBuild,
    [switch]$StopOnly
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root

function Get-RunningVpnCc {
    Get-Process -ErrorAction SilentlyContinue | Where-Object {
        $_.Path -and
        $_.Path.StartsWith($root, [System.StringComparison]::OrdinalIgnoreCase) -and
        ($_.ProcessName -like 'vpn-cc*' -or $_.ProcessName -ieq 'vpn')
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
    $paths = @($running | ForEach-Object { $_.Path } | Sort-Object -Unique)
    foreach ($exe in $paths) {
        if (Test-Path -LiteralPath $exe) {
            try {
                & $exe web stop *> $null
            } catch {
            }
        }
    }
    Start-Sleep -Milliseconds 500
    $remaining = @(Get-RunningVpnCc)
    if ($remaining.Count -gt 0) {
        $paths = @($remaining | ForEach-Object { $_.Path } | Sort-Object -Unique)
        foreach ($exe in $paths) {
            if (Test-Path -LiteralPath $exe) {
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
            try {
                & taskkill.exe /PID $proc.Id /T /F *> $null
            } catch {
            }
        }
        Start-Sleep -Milliseconds 800
        $remaining = @(Get-RunningVpnCc)
    }
    if ($remaining.Count -gt 0) {
        $pids = ($remaining | ForEach-Object { $_.Id }) -join ', '
        throw "unable to stop running vpn-cc processes (PID $pids); stop them manually with 'vpn-cc web stop' / 'vpn-cc stop' and retry."
    }
    Write-Host 'vpn-cc stopped.'
}

Stop-RunningVpnCc
if ($StopOnly) {
    exit 0
}

if ([string]::IsNullOrWhiteSpace($Name) -or $Name -match '[\\/]' -or $Name -in @('.', '..')) {
    throw "invalid output name: '$Name'; usage: .\scripts\package.ps1 [-Name <name>] [-SkipBuild]"
}

$outName = if ($Name.ToLowerInvariant().EndsWith('.exe')) { $Name } else { "$Name.exe" }

if (-not $SkipBuild) {
    & (Join-Path $PSScriptRoot 'build-web.ps1')
    & cargo build --release --message-format short
    if ($LASTEXITCODE -ne 0) { throw 'cargo build --release failed' }
}

$dist = Join-Path $root 'dist'
New-Item -ItemType Directory -Force -Path $dist | Out-Null

$exe = Join-Path $root 'build\release\vpn-cc.exe'
if (-not (Test-Path $exe)) { throw "build artifact not found: $exe" }
$target = Join-Path $dist $outName
Copy-Item -Force $exe $target

$old = Join-Path $dist 'vpn.exe'
if ($outName -ne 'vpn.exe' -and (Test-Path $old)) { Remove-Item -Force $old }

$version = (Select-String -Path (Join-Path $root 'Cargo.toml') -Pattern '^version\s*=\s*"([^"]+)"').Matches[0].Groups[1].Value
Write-Host "packaged single executable: $target"
Write-Host "version: $version, author: Yumih"
Write-Host 'first run initializes empty bin/, config/ and data/ next to the exe'
