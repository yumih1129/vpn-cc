param(
    [string]$Name = 'vpn-cc',
    [switch]$SkipBuild
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root

if ([string]::IsNullOrWhiteSpace($Name) -or $Name -match '[\\/]' -or $Name -in @('.', '..')) {
    throw "invalid output name: '$Name'; usage: .\scripts\package.ps1 [-Name <name>] [-SkipBuild]"
}

$outName = if ($Name.ToLowerInvariant().EndsWith('.exe')) { $Name } else { "$Name.exe" }

$running = @(Get-Process -Name 'vpn-cc', 'vpn' -ErrorAction SilentlyContinue | Where-Object { $_.Path -and $_.Path.StartsWith($root, [System.StringComparison]::OrdinalIgnoreCase) })
if ($running.Count -gt 0) {
    throw "vpn-cc.exe is running (PID $($running.Id -join ', ')); exit the TUI before packaging."
}

if (-not $SkipBuild) {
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
