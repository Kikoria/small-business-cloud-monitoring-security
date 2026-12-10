param(
    [Parameter(Mandatory = $true)]
    [string]$ComputerName,

    [Parameter(Mandatory = $true)]
    [string]$Username
)

$ErrorActionPreference = "Stop"
$Target = "$Username@$ComputerName"

$Files = @(
    "install.sh",
    "config.alloy",
    "monitoring.conf",
    "credentials.env",
    "verify.sh",
    "uninstall.sh",
    "update-endpoint-network.py",
    "endpoint-network-inventory.service",
    "endpoint-network-inventory.timer"
)

Write-Host "======================================"
Write-Host " Linux Monitoring Remote Deployment"
Write-Host "======================================"
Write-Host "Target: $Target"


# Verify required files and normalize Unix line endings
$Utf8NoBom = New-Object System.Text.UTF8Encoding($false)

foreach ($File in $Files) {
    $FilePath = Join-Path $PSScriptRoot $File

    if (-not (Test-Path -LiteralPath $FilePath -PathType Leaf)) {
        throw "Required deployment file missing: $File"
    }

    $Content = [System.IO.File]::ReadAllText($FilePath)

    # Normalize all line endings to Unix LF
    $Content = $Content -replace "`r`n", "`n"
    $Content = $Content -replace "`r", "`n"

    # Ensure final newline
    $Content = $Content.TrimEnd("`n") + "`n"

    [System.IO.File]::WriteAllText(
        $FilePath,
        $Content,
        $Utf8NoBom
    )

    Write-Host "Validated and normalized: $File"
}

# Create a private temporary staging directory
Write-Host "Creating remote staging directory..."

$Staging = ssh $Target "umask 077 && mktemp -d /tmp/linux-monitoring.XXXXXXXX"

if ($LASTEXITCODE -ne 0 -or
    $Staging -notmatch '^/tmp/linux-monitoring\.[a-zA-Z0-9]+$') {
    throw "Failed to create remote staging directory."
}

try {
    # Transfer deployment files
    Write-Host "Transferring deployment files..."

    $LocalFiles = @(
        $Files | ForEach-Object {
            Join-Path $PSScriptRoot $_
        }
    )

    scp @LocalFiles "${Target}:${Staging}/"

    if ($LASTEXITCODE -ne 0) {
        throw "File transfer failed."
    }

    # Protect credentials and execute installer
    Write-Host "Executing remote installer..."

    ssh -t $Target "chmod 600 '$Staging/credentials.env' && sudo bash '$Staging/install.sh'"

if ($LASTEXITCODE -ne 0) {
    throw "Remote installation failed."
}

# Verify the monitoring installation
Write-Host "Verifying remote monitoring installation..."

ssh -t $Target "sudo bash '$Staging/verify.sh'"

if ($LASTEXITCODE -ne 0) {
    throw "Remote monitoring verification failed."
}

Write-Host "SUCCESS: Deployment and verification completed." -ForegroundColor Green
}
finally {
    # Remove temporary deployment files
    Write-Host "Cleaning up remote staging directory..."

    ssh $Target "rm -rf -- '$Staging'"

    if ($LASTEXITCODE -ne 0) {
        Write-Warning "Remote cleanup failed. Check $Staging manually."
    }
}