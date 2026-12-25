param(
    [switch]$Deps,
    [switch]$NoStop,
    [switch]$Help
)

$ErrorActionPreference = 'Stop'

function Show-Usage {
    Write-Host 'usage: .\scripts\windows\clean.ps1 [-Deps] [-NoStop]'
    Write-Host '  -Deps    also remove web\node_modules'
    Write-Host '  -NoStop  skip stopping running vpn-cc processes; cleanup still aborts if any are detected'
}

if ($Help) {
    Show-Usage
    exit 0
}

if ($env:OS -ne 'Windows_NT') {
    throw 'clean.ps1 runs on Windows only.'
}

$root = [System.IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\..'))

$stopScript = Join-Path $PSScriptRoot 'package.ps1'
if (-not (Test-Path -LiteralPath $stopScript -PathType Leaf)) {
    throw "cannot find stop helper: $stopScript"
}
if ($NoStop) {
    & $stopScript -CheckOnly
} else {
    & $stopScript -StopOnly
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
        throw "cannot remove '$target': $($_.Exception.Message)"
    }
    Write-Host "removed: $target"
    $removed++
}

if ($removed -eq 0) {
    Write-Host 'nothing to clean.'
} else {
    Write-Host "clean completed ($removed removed)."
}
