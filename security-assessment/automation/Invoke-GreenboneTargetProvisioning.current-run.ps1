[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidatePattern('^[0-9]{8}-[0-9]{6}-[0-9]{3}$')]
    [string]$RunId
)

$ErrorActionPreference = "Stop"

$ProjectRoot = "C:\greenbone-openvas"
$AutomationRoot = Join-Path $ProjectRoot "automation"
$LogDirectory = Join-Path $AutomationRoot "logs"

$LockPath = Join-Path $AutomationRoot `
    "greenbone-target-provisioning.lock"

$CredentialTarget = "Greenbone-Scan-Provisioner"

$CandidateScript = Join-Path $AutomationRoot `
    "create_greenbone_targets.current-run-snapshots.candidate.py"

$ValidatorScript = Join-Path $AutomationRoot `
    "greenbone_run_reference.py"

$LogPath = Join-Path $LogDirectory `
    "greenbone-provisioning-$(Get-Date -Format 'yyyy-MM-dd').log"

$OriginalLocation = Get-Location
$OriginalEncoding = $OutputEncoding

$LockHandle = $null
$ExitCode = 1
$Started = Get-Date

function Write-ProvisioningLog {
    param(
        [string]$Message,
        [string]$Level = "INFO"
    )

    $Entry = "{0} [{1}] {2}" -f `
        (Get-Date -Format "yyyy-MM-dd HH:mm:ss"),
        $Level,
        $Message

    Add-Content -LiteralPath $LogPath `
        -Value $Entry -Encoding UTF8

    Write-Host $Entry
}

try {
    New-Item -Path $LogDirectory `
        -ItemType Directory -Force | Out-Null

    Write-ProvisioningLog "Current-run provisioning started."
    Write-ProvisioningLog "Mode: LIVE READ-ONLY DRY RUN"
    Write-ProvisioningLog "Expected enrollment run: $RunId"

    # Verify required local files.
    foreach ($File in @(
        $CandidateScript,
        $ValidatorScript,
        (Join-Path $ProjectRoot "docker-compose.yml")
    )) {
        if (-not (Test-Path -LiteralPath $File -PathType Leaf)) {
            throw "Required file missing: $File"
        }
    }

    # Acquire the same lock used by enrollment.
    try {
        $LockHandle = [System.IO.File]::Open(
            $LockPath,
            [System.IO.FileMode]::OpenOrCreate,
            [System.IO.FileAccess]::ReadWrite,
            [System.IO.FileShare]::None
        )
    }
    catch {
        throw "Unable to acquire shared provisioning execution lock."
    }

    Write-ProvisioningLog "Shared execution lock acquired."

    Import-Module CredentialManager -ErrorAction Stop

    $StoredCredential = Get-StoredCredential `
        -Target $CredentialTarget

    if ($null -eq $StoredCredential) {
        throw "Provisioning credentials not found."
    }

    if ($StoredCredential.UserName -cne `
        "greenbone-scan-provisioner") {
        throw "Unexpected provisioning account."
    }

    $AuthenticationJson = @{
        username = $StoredCredential.UserName
        password = $StoredCredential.GetNetworkCredential().Password
    } | ConvertTo-Json -Compress

    Write-ProvisioningLog "Provisioning credentials retrieved."

    Set-Location $ProjectRoot

    $OutputEncoding = [System.Text.UTF8Encoding]::new($false)

    Write-ProvisioningLog "Starting verified current-run provisioner."

    # Pass the exact run ID explicitly.
    # Credentials travel through stdin, not command-line arguments.
    $AuthenticationJson | & docker compose run `
        --rm `
        --no-deps `
        -T `
        -e "EXPECTED_ENROLLMENT_RUN_ID=$RunId" `
        -v "${AutomationRoot}:/automation:ro" `
        gvm-tools `
        python3 -B `
        /automation/create_greenbone_targets.current-run-snapshots.candidate.py

    $PythonExitCode = $LASTEXITCODE

    if ($PythonExitCode -ne 0) {
        throw "Current-run provisioner failed with exit code $PythonExitCode."
    }

    $Duration = ((Get-Date) - $Started).TotalSeconds

    Write-ProvisioningLog (
        "Current-run provisioning completed in {0:N2} seconds." `
            -f $Duration
    )

    $ExitCode = 0
}
catch {
    Write-Warning $_.Exception.Message

    try {
        if (Test-Path -LiteralPath $LogDirectory) {
            Write-ProvisioningLog $_.Exception.Message "ERROR"
        }
    }
    catch {
        Write-Warning "Unable to write provisioning failure log."
    }

    $ExitCode = 1
}
finally {
    $OutputEncoding = $OriginalEncoding

    Remove-Variable `
        StoredCredential, AuthenticationJson `
        -ErrorAction SilentlyContinue

    if ($null -ne $LockHandle) {
        $LockHandle.Dispose()
        $LockHandle = $null

        Write-Host "Shared execution lock released."
    }

    Set-Location -LiteralPath $OriginalLocation.Path
}

exit $ExitCode
