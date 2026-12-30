function Write-LogInfo {
    param([Parameter(Mandatory = $true)][string]$Message)

    Write-Output "[$script:LogScope] $Message"
}

function Write-LogError {
    param([Parameter(Mandatory = $true)][string]$Message)

    [Console]::Error.WriteLine("[$script:LogScope] 错误：$Message")
}

function Stop-WithLogError {
    param([Parameter(Mandatory = $true)][string]$Message)

    Write-LogError $Message
    exit 1
}
