param(
    [string]$Name = 'vpn-cc',
    [switch]$SkipBuild,
    [switch]$StopOnly
)

$ErrorActionPreference = 'Stop'

$packageScript = Join-Path $PSScriptRoot 'package.ps1'
if (-not (Test-Path -LiteralPath $packageScript -PathType Leaf)) {
    throw "cannot find package helper: $packageScript"
}

$previous = $env:VPN_CC_EMBED_ICON
$env:VPN_CC_EMBED_ICON = '1'
try {
    & $packageScript -Name $Name -SkipBuild:$SkipBuild -StopOnly:$StopOnly
} finally {
    if ($null -eq $previous) {
        Remove-Item Env:VPN_CC_EMBED_ICON -ErrorAction SilentlyContinue
    } else {
        $env:VPN_CC_EMBED_ICON = $previous
    }
}
