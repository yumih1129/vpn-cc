$ErrorActionPreference = 'Stop'

. (Join-Path $PSScriptRoot 'log.ps1')
$script:LogScope = if ($env:VPN_CC_LOG_SCOPE) { $env:VPN_CC_LOG_SCOPE } else { '构建' }

trap {
    $message = $_.Exception.Message
    if ([string]::IsNullOrWhiteSpace($message)) {
        $message = '未知错误'
    }
    Write-LogError "未预期错误：$message"
    exit 1
}

$root = [System.IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\..'))
Set-Location $root

if (-not (Get-Command node -ErrorAction SilentlyContinue)) {
    Stop-WithLogError '未找到 node，请先安装 Node.js 20+'
}

$pnpm = Get-Command pnpm -ErrorAction SilentlyContinue
if ($pnpm) {
    $strict = $env:COREPACK_ENABLE_STRICT
    $env:COREPACK_ENABLE_STRICT = '0'
    $failed = $false
    try {
        & pnpm --dir web install --frozen-lockfile
        if ($LASTEXITCODE -ne 0) {
            Write-LogError 'Web UI 依赖安装失败'
            $failed = $true
        }
        if (-not $failed) {
            & pnpm --dir web build
            if ($LASTEXITCODE -ne 0) {
                Write-LogError 'Web UI 构建失败'
                $failed = $true
            }
        }
    } finally {
        if ($null -eq $strict) {
            Remove-Item Env:COREPACK_ENABLE_STRICT -ErrorAction SilentlyContinue
        } else {
            $env:COREPACK_ENABLE_STRICT = $strict
        }
    }
    if ($failed) {
        exit 1
    }
} elseif (Get-Command npm -ErrorAction SilentlyContinue) {
    & npm --prefix web install
    if ($LASTEXITCODE -ne 0) {
        Stop-WithLogError 'Web UI 依赖安装失败'
    }
    & npm --prefix web run build
    if ($LASTEXITCODE -ne 0) {
        Stop-WithLogError 'Web UI 构建失败'
    }
} else {
    Stop-WithLogError '未找到 pnpm 或 npm，请先安装 pnpm（推荐）'
}

$webIndex = Join-Path (Join-Path (Join-Path $root 'web') 'dist') 'index.html'
if (-not (Test-Path $webIndex)) {
    Stop-WithLogError '未找到构建产物：web/dist/index.html'
}

Write-LogInfo 'Web UI 构建完成：web/dist'
