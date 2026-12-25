$ErrorActionPreference = 'Stop'
$root = [System.IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\..'))
Set-Location $root

if (-not (Get-Command node -ErrorAction SilentlyContinue)) {
    throw 'node not found; install Node.js 20+ before building the Web UI'
}

$pnpm = Get-Command pnpm -ErrorAction SilentlyContinue
if ($pnpm) {
    $strict = $env:COREPACK_ENABLE_STRICT
    $env:COREPACK_ENABLE_STRICT = '0'
    try {
        & pnpm --dir web install --frozen-lockfile
        if ($LASTEXITCODE -ne 0) { throw 'pnpm install failed' }
        & pnpm --dir web build
        if ($LASTEXITCODE -ne 0) { throw 'Web UI build failed' }
    } finally {
        if ($null -eq $strict) {
            Remove-Item Env:COREPACK_ENABLE_STRICT -ErrorAction SilentlyContinue
        } else {
            $env:COREPACK_ENABLE_STRICT = $strict
        }
    }
} elseif (Get-Command npm -ErrorAction SilentlyContinue) {
    & npm --prefix web install
    if ($LASTEXITCODE -ne 0) { throw 'npm install failed' }
    & npm --prefix web run build
    if ($LASTEXITCODE -ne 0) { throw 'Web UI build failed' }
} else {
    throw 'pnpm or npm not found; install pnpm (recommended) before building the Web UI'
}

if (-not (Test-Path (Join-Path $root 'web\dist\index.html'))) {
    throw 'web/dist/index.html not found after Web UI build'
}

Write-Host 'Web UI built: web/dist'
