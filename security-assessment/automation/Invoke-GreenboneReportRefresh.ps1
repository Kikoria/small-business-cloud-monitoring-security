
$ErrorActionPreference = "Stop"

# ============================================================
# Configuration
# ============================================================

$ProjectRoot = "C:\greenbone-openvas"
$AutomationRoot = Join-Path $ProjectRoot "automation"
$OutputDirectory = Join-Path $AutomationRoot "output"
$LogDirectory = Join-Path $AutomationRoot "logs"

$CredentialTarget = "Greenbone-Report-Reader"

$ReportJson = Join-Path $OutputDirectory `
    "greenbone-machine-reports.json"

$MetricsConverter = Join-Path $AutomationRoot `
    "Convert-GreenboneMachineMetrics.ps1"

$GeneratedMetrics = Join-Path $OutputDirectory `
    "greenbone-machine-vulnerabilities.prom"

$PublishedMetrics = "C:\Program Files\windows_exporter\textfile_inputs\greenbone-machine-vulnerabilities.prom"

$TemporaryMetrics = "$PublishedMetrics.tmp"
$BackupMetrics = "$PublishedMetrics.bak"

$LockPath = Join-Path $AutomationRoot `
    "greenbone-report-refresh.lock"

$LogPath = Join-Path $LogDirectory `
    ("greenbone-refresh-{0}.log" -f (Get-Date -Format "yyyy-MM-dd"))

$LockHandle = $null
$PreviousEncoding = $OutputEncoding
$OriginalLocation = Get-Location
$ExitCode = 1
$Stage = "Initialization"

# ============================================================
# Logging
# ============================================================

function Write-RefreshLog {
    param(
        [Parameter(Mandatory)]
        [string]$Message,

        [ValidateSet("INFO", "WARNING", "ERROR")]
        [string]$Level = "INFO"
    )

    $Timestamp = Get-Date -Format "yyyy-MM-dd HH:mm:ss"

    $Entry = "[$Timestamp] [$Level] $Message"

    Add-Content -LiteralPath $LogPath `
        -Value $Entry -Encoding UTF8

    Write-Host $Entry
}

# ============================================================
# Refresh workflow
# ============================================================

try {
    New-Item -Path $LogDirectory `
        -ItemType Directory -Force | Out-Null

    # Prevent overlapping controller executions

    $Stage = "Execution lock"

    try {
        $LockHandle = [System.IO.File]::Open(
            $LockPath,
            [System.IO.FileMode]::OpenOrCreate,
            [System.IO.FileAccess]::ReadWrite,
            [System.IO.FileShare]::None
        )
    }
    catch [System.IO.IOException] {
        throw "Unable to acquire the refresh execution lock."
    }

    $RefreshStarted = [DateTimeOffset]::UtcNow

    Write-RefreshLog "Greenbone report refresh started."

    # Validate prerequisites

    $Stage = "Prerequisite validation"

    foreach ($RequiredPath in @(
        $MetricsConverter,
        (Join-Path $AutomationRoot "export_greenbone_machine_reports.py"),
        (Split-Path $PublishedMetrics -Parent)
    )) {
        if (-not (Test-Path -LiteralPath $RequiredPath)) {
            throw "Required path missing: $RequiredPath"
        }
    }

    Get-Command docker -ErrorAction Stop | Out-Null

    # Retrieve credentials

    $Stage = "Credential retrieval"

    Import-Module CredentialManager -ErrorAction Stop

    $StoredCredential = Get-StoredCredential `
        -Target $CredentialTarget

    if ($null -eq $StoredCredential) {
        throw "Greenbone credentials not found."
    }

    if ($StoredCredential.Password.Length -eq 0) {
        throw "Stored password is empty."
    }

    Write-RefreshLog "Stored credentials retrieved."

    # Extract reports

    $Stage = "Greenbone report extraction"

    Set-Location -LiteralPath $ProjectRoot

    $OutputEncoding = [System.Text.UTF8Encoding]::new($false)

    try {
        $AuthenticationJson = @{
            username = $StoredCredential.UserName
            password = $StoredCredential.GetNetworkCredential().Password
        } | ConvertTo-Json -Compress

        Write-RefreshLog "Starting Greenbone report exporter."

        $AuthenticationJson | docker compose run --rm --no-deps -T `
            -v "${AutomationRoot}:/automation:ro" `
            -v "${OutputDirectory}:/output" `
            gvm-tools python3 `
            /automation/export_greenbone_machine_reports.py `
            --non-interactive

        $ExporterExitCode = $LASTEXITCODE

        if ($ExporterExitCode -ne 0) {
            throw "Exporter failed with exit code $ExporterExitCode."
        }
    }
    finally {
        Remove-Variable AuthenticationJson, StoredCredential `
            -ErrorAction SilentlyContinue

        $OutputEncoding = $PreviousEncoding
    }

    Write-RefreshLog "Greenbone report extraction completed."

    # Validate fresh report data

    $Stage = "Report JSON validation"

    if (-not (Test-Path -LiteralPath $ReportJson)) {
        throw "Machine report JSON not found."
    }

    $Report = Get-Content -LiteralPath $ReportJson -Raw |
        ConvertFrom-Json

    $GeneratedAt = [DateTimeOffset]::Parse(
        [string]$Report.generated_at
    )

    if ($GeneratedAt -lt $RefreshStarted) {
        throw "Report JSON is stale."
    }

    if ($GeneratedAt -gt [DateTimeOffset]::UtcNow.AddMinutes(1)) {
        throw "Report timestamp is unexpectedly in the future."
    }

    $MachineCount = @(
        $Report.machines | Where-Object { $null -ne $_ }
    ).Count

    if ($MachineCount -eq 0) {
        throw "No machines found in extracted report."
    }

    Write-RefreshLog "Fresh report validated. Machines: $MachineCount"

    # Convert JSON into Prometheus metrics

    $Stage = "Metrics conversion"

    Write-RefreshLog "Starting metrics conversion."

    $ConversionStarted = [DateTime]::UtcNow

    & $MetricsConverter

    if (-not $?) {
        throw "Metrics conversion failed."
    }

    # Validate generated metrics

    $Stage = "Metrics validation"

    if (-not (Test-Path -LiteralPath $GeneratedMetrics)) {
        throw "Generated metrics file not found."
    }

    $MetricsFile = Get-Item -LiteralPath $GeneratedMetrics

    if ($MetricsFile.Length -eq 0) {
        throw "Generated metrics file is empty."
    }

    if ($MetricsFile.LastWriteTimeUtc -lt $ConversionStarted) {
        throw "Generated metrics file is stale."
    }

    $ExpectedTimestamp = $GeneratedAt.ToUnixTimeSeconds()

    $TimestampPattern = "^greenbone_machine_metrics_generated_timestamp_seconds\s+$ExpectedTimestamp\s*$"

    $TimestampMatches = @(
        Select-String -LiteralPath $GeneratedMetrics `
            -Pattern $TimestampPattern
    )

    if ($TimestampMatches.Count -ne 1) {
        throw "Metrics extraction timestamp validation failed."
    }

    Write-RefreshLog "Generated metrics validated."

    # Publish metrics atomically

    $Stage = "Metrics publication"

    Copy-Item -LiteralPath $GeneratedMetrics `
        -Destination $TemporaryMetrics -Force

    if (Test-Path -LiteralPath $PublishedMetrics) {
        [System.IO.File]::Replace(
            $TemporaryMetrics,
            $PublishedMetrics,
            $BackupMetrics
        )
    }
    else {
        [System.IO.File]::Move(
            $TemporaryMetrics,
            $PublishedMetrics
        )
    }

    Write-RefreshLog "Machine vulnerability metrics published."

    # Record successful execution

    $Stage = "Completion"

    $Duration = [Math]::Round(
        ([DateTimeOffset]::UtcNow - $RefreshStarted).TotalSeconds,
        2
    )

    Write-RefreshLog "Refresh completed successfully."
    Write-RefreshLog "Machines processed: $MachineCount"
    Write-RefreshLog "Duration: $Duration seconds"

    $ExitCode = 0
}
catch {
    Write-RefreshLog `
        -Message "Refresh failed during stage: $Stage" `
        -Level ERROR

    Write-RefreshLog `
        -Message "Refresh terminated with an error." `
        -Level ERROR

    Write-Warning $_.Exception.Message

    $ExitCode = 1
}
finally {
    $OutputEncoding = $PreviousEncoding

    Remove-Variable AuthenticationJson, StoredCredential `
        -ErrorAction SilentlyContinue

    if ($null -ne $LockHandle) {
        try {
            Remove-Item -LiteralPath $TemporaryMetrics `
                -Force -ErrorAction SilentlyContinue
        }
        finally {
            $LockHandle.Dispose()
        }
    }

    Set-Location -LiteralPath $OriginalLocation.Path
}

exit $ExitCode
