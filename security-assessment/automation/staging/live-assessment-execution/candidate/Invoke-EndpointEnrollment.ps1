[CmdletBinding()]
param(
    [Parameter(Mandatory = $false)]
    [ValidatePattern('^[a-f0-9]{32}$')]
    [string]$AssessmentInvocationId
)


$ErrorActionPreference = "Stop"
$ExitCode = 1
$OriginalLocation = Get-Location
$PowerShellExecutable = Join-Path $PSHOME "powershell.exe"

# ==========================================
# CENTRALIZED ENDPOINT ENROLLMENT CONTROLLER
# Phase 5: Audit History
# Manual execution only
# ==========================================

$ProjectPath = "C:\greenbone-openvas"
$AutomationPath = Join-Path $ProjectPath "automation"
$OutputPath = Join-Path $AutomationPath "output"
$HistoryPath = Join-Path $OutputPath "history"

$EnrollmentScript = Join-Path $AutomationPath "Get-EndpointEnrollment.ps1"
$ExporterScript = Join-Path $AutomationPath "export_greenbone_targets.py"
$ReconciliationScript = Join-Path $AutomationPath "Get-GreenboneReconciliation.ps1"

$EnrollmentReport = Join-Path $AutomationPath "endpoint-enrollment-report.csv"
$GreenboneInventory = Join-Path $OutputPath "greenbone-targets.json"
$ReconciliationReport = Join-Path $OutputPath "greenbone-reconciliation-report.csv"

# Run identity is initialized only after acquiring the shared lock.
$RunID = $null
$RunDirectory = $null
$Started = $null
$Metadata = $null
$OwnsRunDirectory = $false
$PublicationPath = $null
$PublicationTemp = $null
$RegistryPath = $null
$EnrollmentRegistryHash = $null

# Optional invocation-specific completion receipt.
$InvocationReceiptPath = $null
$OwnsInvocationReceipt = $false

function Invoke-CheckedChildScript {
    param(
        [Parameter(Mandatory)]
        [string]$ScriptPath
    )

    if (-not (Test-Path -LiteralPath $ScriptPath -PathType Leaf)) {
        throw "Required child script missing: $ScriptPath"
    }

    & $PowerShellExecutable `
        -NoProfile `
        -NonInteractive `
        -ExecutionPolicy Bypass `
        -File $ScriptPath

    $ChildExitCode = $LASTEXITCODE

    if ($ChildExitCode -ne 0) {
        throw "Child script failed: $ScriptPath (exit $ChildExitCode)"
    }
}

function Save-AuditMetadata {
    $Metadata |
        ConvertTo-Json -Depth 8 |
        Set-Content `
            -LiteralPath (Join-Path $RunDirectory "run-metadata.json") `
            -Encoding UTF8
}

function Save-AuditSnapshot {
    param(
        [string]$Source,
        [string]$Destination
    )

    if (-not (Test-Path -LiteralPath $Source -PathType Leaf)) {
        throw "Expected audit source is missing: $Source"
    }

    Copy-Item -LiteralPath $Source -Destination $Destination -Force
}

# Shared execution lock used by enrollment and provisioning.
$LockPath = Join-Path $AutomationPath `
    "greenbone-target-provisioning.lock"

$LockHandle = $null

try {
    $LockHandle = [System.IO.File]::Open(
        $LockPath,
        [System.IO.FileMode]::OpenOrCreate,
        [System.IO.FileAccess]::ReadWrite,
        [System.IO.FileShare]::None
    )
}
catch {
    Write-Host "ENROLLMENT BLOCKED: Unable to acquire shared execution lock." `
        -ForegroundColor Red

    Write-Host $_.Exception.Message -ForegroundColor Red

    exit 1
}
try {
    # CURRENT-RUN BINDING: INITIALIZATION

    $PublicationPath = Join-Path $OutputPath `
        "latest-successful-enrollment.json"

    $RegistryPath = Join-Path $AutomationPath `
        "approved-endpoints.json"

    # Initialize run identity and metadata under the shared lock.
# Unique audit run identifier
$RunID = Get-Date -Format "yyyyMMdd-HHmmss-fff"
$RunDirectory = Join-Path $HistoryPath $RunID

$Started = Get-Date

$Metadata = [ordered]@{
    run_id = $RunID
    started_at = $Started.ToString("o")
    completed_at = $null
    duration_seconds = $null
    execution_mode = "manual"
    grafana_access = "read_only"
    greenbone_access = "read_only"
    target_creation_enabled = $false
    scanning_enabled = $false
    status = "RUNNING"

    stages = [ordered]@{
        grafana_inventory = "PENDING"
        greenbone_inventory = "PENDING"
        reconciliation = "PENDING"
    }

    summary = [ordered]@{
        discovered_endpoints = 0
        approved_endpoints = 0
        pending_endpoints = 0
        existing_targets = 0
        missing_targets = 0
        unauthorized_endpoints = 0
        duplicate_targets = 0
    }
}

    # Invalidate the previous publication while holding the lock.

    if (Test-Path -LiteralPath $PublicationPath) {
        Remove-Item -LiteralPath $PublicationPath `
            -Force -ErrorAction Stop
    }

    if (Test-Path -LiteralPath $PublicationPath) {
        throw "Previous enrollment publication could not be invalidated."
    }

    Write-Host "PASS: Previous enrollment publication invalidated." `
        -ForegroundColor Green

    # CURRENT-RUN BINDING V2: RUN OWNERSHIP

    if (Test-Path -LiteralPath $RunDirectory) {
        throw "Audit run identifier collision."
    }

    New-Item -ItemType Directory `
        -Path $RunDirectory `
        -ErrorAction Stop |
            Out-Null

    $OwnsRunDirectory = $true

Write-Host "`n==========================================" -ForegroundColor Cyan
Write-Host " CENTRALIZED ENDPOINT ENROLLMENT" -ForegroundColor Cyan
Write-Host " PHASE 5: AUDIT HISTORY" -ForegroundColor Cyan
Write-Host "==========================================" -ForegroundColor Cyan

Write-Host "Audit Run ID: $RunID"
Write-Host "Audit Directory: $RunDirectory"

Save-AuditMetadata

    # Validate required scripts.
    foreach ($File in @(
        $EnrollmentScript,
        $ExporterScript,
        $ReconciliationScript
    )) {
        if (-not (Test-Path -LiteralPath $File -PathType Leaf)) {
            throw "Required script missing: $File"
        }
    }

    New-Item -ItemType Directory -Path $OutputPath -Force |
        Out-Null

    Set-Location $ProjectPath

    # Remove previous current snapshots to prevent stale reuse.
    foreach ($Report in @(
        $EnrollmentReport,
        $GreenboneInventory,
        $ReconciliationReport
    )) {
        if (Test-Path -LiteralPath $Report) {
            Remove-Item -LiteralPath $Report -Force -ErrorAction Stop
        }

        if (Test-Path -LiteralPath $Report) {
            throw "Previous report could not be removed: $Report"
        }
    }

    # ======================================
    # STAGE 1: GRAFANA INVENTORY
    # ======================================

    Write-Host "`n[1/3] Retrieving Grafana inventory..." -ForegroundColor Cyan

    Invoke-CheckedChildScript -ScriptPath $EnrollmentScript

    # CURRENT-RUN BINDING V2: REGISTRY CAPTURE

    if (-not (Test-Path -LiteralPath $RegistryPath -PathType Leaf)) {
        throw "Authorization registry missing after enrollment."
    }

    $EnrollmentRegistryHash = (
        Get-FileHash -LiteralPath $RegistryPath -Algorithm SHA256
    ).Hash

    Write-Host "PASS: Post-enrollment registry hash captured." `
        -ForegroundColor Green

    if (-not (Test-Path $EnrollmentReport -PathType Leaf)) {
        throw "Grafana enrollment report was not generated."
    }

    Save-AuditSnapshot `
        -Source $EnrollmentReport `
        -Destination (Join-Path $RunDirectory "enrollment.csv")

    $Endpoints = @(Import-Csv -LiteralPath $EnrollmentReport)

    if ($Endpoints.Count -eq 0) {
        throw "Enrollment report is empty."
    }

    $Metadata.summary.discovered_endpoints = $Endpoints.Count
    $Metadata.summary.approved_endpoints = @(
        $Endpoints | Where-Object {
            $_.EnrollmentStatus -in @("APPROVED", "AUTO_APPROVED")
        }
    ).Count

    $Metadata.summary.pending_endpoints = @(
        $Endpoints | Where-Object EnrollmentStatus -eq "PENDING_APPROVAL"
    ).Count

    $Metadata.stages.grafana_inventory = "SUCCESS"

    Save-AuditMetadata

    Write-Host "PASS: Grafana inventory archived." -ForegroundColor Green

    # ======================================
    # STAGE 2: GREENBONE INVENTORY
    # ======================================

    Write-Host "`n[2/3] Retrieving Greenbone targets..." -ForegroundColor Cyan
    Write-Host "Retrieving stored Greenbone inventory credentials."

    $InventoryCredential = $null
    $InventoryAuthenticationJson = $null
    $InventoryPreviousEncoding = $OutputEncoding

    try {

        Import-Module CredentialManager -ErrorAction Stop

        $InventoryCredential = Get-StoredCredential `
            -Target "Greenbone-Inventory-Reader"

        if ($null -eq $InventoryCredential) {
            throw "Greenbone inventory credential unavailable."
        }

        if (
            $InventoryCredential.UserName -cne
            "greenbone-inventory-reader"
        ) {
            throw "Unexpected Greenbone inventory username."
        }

        if (
            $null -eq $InventoryCredential.Password -or
            $InventoryCredential.Password.Length -eq 0
        ) {
            throw "Greenbone inventory password missing."
        }

        Write-Host "Stored inventory credential verified."

        $OutputEncoding = [System.Text.UTF8Encoding]::new($false)

        $InventoryAuthenticationJson = @{
            username = $InventoryCredential.UserName
            password = $InventoryCredential.GetNetworkCredential().Password
        } | ConvertTo-Json -Compress

        $InventoryAuthenticationJson |
            & docker compose run --rm --no-deps -T `
                -v "${AutomationPath}:/automation:ro" `
                -v "${OutputPath}:/output" `
                gvm-tools python3 -B `
                /automation/export_greenbone_targets.py `
                --non-interactive

        $InventoryExitCode = $LASTEXITCODE

        if ($InventoryExitCode -ne 0) {
            throw "Greenbone inventory retrieval failed."
        }

    }
    finally {

        Remove-Variable `
            InventoryCredential,
            InventoryAuthenticationJson `
            -ErrorAction SilentlyContinue

        $OutputEncoding = $InventoryPreviousEncoding
    }

    if (-not (Test-Path $GreenboneInventory -PathType Leaf)) {
        throw "Greenbone JSON inventory was not generated."
    }

    $Inventory = Get-Content $GreenboneInventory -Raw |
        ConvertFrom-Json -ErrorAction Stop

    if ($null -eq $Inventory.targets) {
        throw "Greenbone inventory has no targets collection."
    }

    Save-AuditSnapshot `
        -Source $GreenboneInventory `
        -Destination (Join-Path $RunDirectory "greenbone-targets.json")

    $Metadata.stages.greenbone_inventory = "SUCCESS"

    Save-AuditMetadata

    Write-Host "PASS: Greenbone inventory archived." -ForegroundColor Green

    # ======================================
    # STAGE 3: RECONCILIATION
    # ======================================

    Write-Host "`n[3/3] Running reconciliation..." -ForegroundColor Cyan

    Invoke-CheckedChildScript -ScriptPath $ReconciliationScript

    if (-not (Test-Path $ReconciliationReport -PathType Leaf)) {
        throw "Reconciliation report was not generated."
    }

    Save-AuditSnapshot `
        -Source $ReconciliationReport `
        -Destination (Join-Path $RunDirectory "reconciliation.csv")

    $Results = @(Import-Csv -LiteralPath $ReconciliationReport)

    if ($Results.Count -eq 0) {
        throw "Reconciliation report is empty."
    }

    if ($Results.Count -ne $Endpoints.Count) {
        throw "Enrollment and reconciliation record counts differ."
    }

    $Metadata.summary.existing_targets = @(
        $Results | Where-Object GreenboneStatus -eq "TARGET_EXISTS"
    ).Count

    $Metadata.summary.missing_targets = @(
        $Results | Where-Object GreenboneStatus -eq "TARGET_MISSING"
    ).Count

    $Metadata.summary.unauthorized_endpoints = @(
        $Results | Where-Object GreenboneStatus -eq "NOT_AUTHORIZED"
    ).Count

    $Metadata.summary.duplicate_targets = @(
        $Results | Where-Object GreenboneStatus -eq "DUPLICATE_TARGETS"
    ).Count

    $Metadata.stages.reconciliation = "SUCCESS"

    Write-Host "`nPASS: Reconciliation archived." -ForegroundColor Green

    $Finished = Get-Date

    $Metadata.completed_at = $Finished.ToString("o")
    $Metadata.duration_seconds = [math]::Round(
        ($Finished - $Started).TotalSeconds, 2
    )

    $AuditFiles = @(
        "enrollment.csv",
        "greenbone-targets.json",
        "reconciliation.csv",
        "run-metadata.json"
    )

    foreach ($FileName in $AuditFiles) {
        $FilePath = Join-Path $RunDirectory $FileName

        if (-not (Test-Path -LiteralPath $FilePath -PathType Leaf)) {
            throw "Required audit file missing: $FileName"
        }

        if ((Get-Item -LiteralPath $FilePath).Length -eq 0) {
            throw "Required audit file is empty: $FileName"
        }
    }

    $Metadata.status = "SUCCESS"

    Save-AuditMetadata

    $FileHashes = foreach ($FileName in $AuditFiles) {
        $FilePath = Join-Path $RunDirectory $FileName

        $File = Get-Item -LiteralPath $FilePath
        $Hash = Get-FileHash -LiteralPath $FilePath -Algorithm SHA256

        [PSCustomObject]@{
            file = $FileName
            algorithm = "SHA256"
            hash = $Hash.Hash
            size_bytes = $File.Length
        }
    }

    $Manifest = [ordered]@{
        manifest_version = 1
        run_id = $RunID
        generated_at = (Get-Date).ToString("o")
        hash_algorithm = "SHA256"
        files = @($FileHashes)
    }

    $ManifestPath = Join-Path $RunDirectory "manifest.json"

    $Manifest |
        ConvertTo-Json -Depth 5 |
        Set-Content -LiteralPath $ManifestPath -Encoding UTF8

    $SavedManifest = Get-Content -LiteralPath $ManifestPath -Raw |
        ConvertFrom-Json

    if ($SavedManifest.run_id -ne $RunID) {
        throw "Audit manifest run identity mismatch."
    }

    if (@($SavedManifest.files).Count -ne $AuditFiles.Count) {
        throw "Audit manifest file count mismatch."
    }

    # CURRENT-RUN BINDING V2: MANIFEST ALLOWLIST

    if (
        $SavedManifest.manifest_version -ne 1 -or
        $SavedManifest.hash_algorithm -cne "SHA256" -or
        $SavedManifest.run_id -cne $RunID -or
        @($SavedManifest.files).Count -ne @($AuditFiles).Count
    ) {
        throw "Invalid audit manifest identity or format."
    }

    foreach ($RequiredName in $AuditFiles) {

        $MatchingEntries = @(
            $SavedManifest.files |
                Where-Object file -CEQ $RequiredName
        )

        if ($MatchingEntries.Count -ne 1) {
            throw "Invalid manifest entry count: $RequiredName"
        }
    }

    foreach ($Entry in $SavedManifest.files) {

        if (
            $Entry.file -cnotin $AuditFiles -or
            $Entry.algorithm -cne "SHA256" -or
            $Entry.hash -notmatch '^[A-Fa-f0-9]{64}$'
        ) {
            throw "Invalid or unexpected manifest entry."
        }

        $FilePath = Join-Path $RunDirectory $Entry.file

        $ActualHash = (
            Get-FileHash -LiteralPath $FilePath -Algorithm SHA256
        ).Hash

        if (
            $ActualHash -ne $Entry.hash -or
            (Get-Item -LiteralPath $FilePath).Length -ne $Entry.size_bytes
        ) {
            throw "Audit manifest integrity mismatch: $($Entry.file)"
        }
    }

    Write-Host "PASS: Audit integrity manifest verified." -ForegroundColor Green

    $IndexScript = Join-Path $AutomationPath "Update-GreenboneAuditIndex.ps1"

    Invoke-CheckedChildScript -ScriptPath $IndexScript
    # CURRENT-RUN BINDING: VALIDATION

    if (
        $SavedManifest.manifest_version -ne 1 -or
        $SavedManifest.hash_algorithm -cne "SHA256"
    ) {
        throw "Unsupported audit manifest format."
    }

    foreach ($RequiredName in $AuditFiles) {

        $Entries = @(
            $SavedManifest.files |
                Where-Object file -CEQ $RequiredName
        )

        if ($Entries.Count -ne 1) {
            throw "Missing or duplicate manifest entry: $RequiredName"
        }

        $Entry = $Entries[0]

        $VerifiedPath = Join-Path $RunDirectory $RequiredName

        if (
            $Entry.algorithm -cne "SHA256" -or
            (Get-FileHash -LiteralPath $VerifiedPath).Hash -ne $Entry.hash -or
            (Get-Item -LiteralPath $VerifiedPath).Length -ne $Entry.size_bytes
        ) {
            throw "Audit manifest entry verification failed: $RequiredName"
        }
    }

    $SnapshotSources = [ordered]@{
        "enrollment.csv" = $EnrollmentReport
        "greenbone-targets.json" = $GreenboneInventory
        "reconciliation.csv" = $ReconciliationReport
    }

    foreach ($SnapshotName in $SnapshotSources.Keys) {

        $CurrentHash = (
            Get-FileHash -LiteralPath $SnapshotSources[$SnapshotName]
        ).Hash

        $SnapshotHash = (
            Get-FileHash -LiteralPath (
                Join-Path $RunDirectory $SnapshotName
            )
        ).Hash

        if ($CurrentHash -ne $SnapshotHash) {
            throw "Current report snapshot mismatch: $SnapshotName"
        }
    }

    $IndexPath = Join-Path $OutputPath "audit-index.csv"

    $CurrentIndexRecords = @(
        Import-Csv -LiteralPath $IndexPath |
            Where-Object RunID -CEQ $RunID
    )

    if ($CurrentIndexRecords.Count -ne 1) {
        throw "Current audit index record missing or duplicated."
    }

    $IndexRecord = $CurrentIndexRecords[0]

    if (
        $IndexRecord.Status -cne "SUCCESS" -or
        $IndexRecord.StartedAt -cne $Metadata.started_at -or
        $IndexRecord.CompletedAt -cne $Metadata.completed_at -or
        $IndexRecord.AuditDirectory -ne $RunDirectory
    ) {
        throw "Current audit index record identity mismatch."
    }

    $IndexSummaryFields = [ordered]@{
        Discovered = "discovered_endpoints"
        Approved = "approved_endpoints"
        Pending = "pending_endpoints"
        ExistingTargets = "existing_targets"
        MissingTargets = "missing_targets"
        Unauthorized = "unauthorized_endpoints"
        DuplicateTargets = "duplicate_targets"
    }

    foreach ($Field in $IndexSummaryFields.Keys) {

        $ExpectedValue = [string](
            $Metadata.summary[$IndexSummaryFields[$Field]]
        )

        if ([string]$IndexRecord.$Field -cne $ExpectedValue) {
            throw "Audit index summary mismatch: $Field"
        }
    }

    Write-Host "PASS: Current audit index record verified." `
        -ForegroundColor Green

    Write-Host "PASS: Current reports match audit snapshots." `
        -ForegroundColor Green


    Write-Host "PASS: Central audit index updated." -ForegroundColor Green

    Write-Host "`n===== ENROLLMENT CONTROLLER COMPLETED =====" -ForegroundColor Green

    Write-Host "Audit Run ID: $RunID"
    Write-Host "Duration: $($Metadata.duration_seconds) seconds"
    Write-Host "Discovered endpoints: $($Metadata.summary.discovered_endpoints)"
    Write-Host "Approved endpoints: $($Metadata.summary.approved_endpoints)"
    Write-Host "Pending endpoints: $($Metadata.summary.pending_endpoints)"
    Write-Host "Existing targets: $($Metadata.summary.existing_targets)"
    Write-Host "Missing targets: $($Metadata.summary.missing_targets)"
    Write-Host "Unauthorized endpoints: $($Metadata.summary.unauthorized_endpoints)"
    Write-Host "Duplicate targets: $($Metadata.summary.duplicate_targets)"
    Write-Host "Audit directory: $RunDirectory"

    # CURRENT-RUN BINDING: PUBLICATION

    # CURRENT-RUN BINDING V2: REGISTRY CONSISTENCY

    if (
        [string]::IsNullOrWhiteSpace($EnrollmentRegistryHash) -or
        (Get-FileHash -LiteralPath $RegistryPath -Algorithm SHA256).Hash -ne
            $EnrollmentRegistryHash
    ) {
        throw "Authorization registry changed after enrollment."
    }

    Write-Host "PASS: Authorization registry consistency verified." `
        -ForegroundColor Green

    $Publication = [ordered]@{
        schema_version = 1
        run_id = $RunID
        status = "SUCCESS"
        completed_at = $Metadata.completed_at
        manifest_sha256 = (
            Get-FileHash -LiteralPath $ManifestPath -Algorithm SHA256
        ).Hash
        registry_sha256 = $EnrollmentRegistryHash
    }

    $PublicationTemp = Join-Path $OutputPath (
        ".latest-successful-enrollment-$RunID-$([guid]::NewGuid().ToString('N')).tmp"
    )

    $PublicationJson = $Publication |
        ConvertTo-Json -Depth 4

    $Utf8NoBom = New-Object System.Text.UTF8Encoding($false)

    [System.IO.File]::WriteAllText(
        $PublicationTemp,
        $PublicationJson,
        $Utf8NoBom
    )

    $SavedPublication = Get-Content `
        -LiteralPath $PublicationTemp -Raw |
            ConvertFrom-Json

    foreach ($Field in $Publication.Keys) {

        if (
            [string]$SavedPublication.$Field -cne
            [string]$Publication[$Field]
        ) {
            throw "Publication staging verification failed: $Field"
        }
    }

    if (Test-Path -LiteralPath $PublicationPath) {
        throw "Unexpected existing enrollment publication."
    }

    if (
        (Get-FileHash -LiteralPath $RegistryPath -Algorithm SHA256).Hash -ne
            $EnrollmentRegistryHash
    ) {
        throw "Authorization registry changed before publication placement."
    }

    [System.IO.File]::Move(
        $PublicationTemp,
        $PublicationPath
    )

    $PublicationTemp = $null

    # Bind this publication to the requesting assessment invocation.
    # The shared execution lock is still held at this point.
    if (-not [string]::IsNullOrEmpty($AssessmentInvocationId)) {

        $InvocationReceiptPath = Join-Path $RunDirectory (
            "assessment-invocation-$AssessmentInvocationId.json"
        )

        $Receipt = [ordered]@{
            schema_version = 1
            invocation_id = $AssessmentInvocationId
            run_id = $RunID
            status = "SUCCESS"
            completed_at = $Metadata.completed_at
            publication_sha256 = (
                Get-FileHash `
                    -LiteralPath $PublicationPath `
                    -Algorithm SHA256
            ).Hash
            manifest_sha256 = $Publication.manifest_sha256
            registry_sha256 = $Publication.registry_sha256
        }

        $ReceiptJson = $Receipt |
            ConvertTo-Json -Depth 4

        $ReceiptBytes = [System.Text.UTF8Encoding]::new(
            $false
        ).GetBytes($ReceiptJson + "`n")

        $ReceiptStream = [System.IO.File]::Open(
            $InvocationReceiptPath,
            [System.IO.FileMode]::CreateNew,
            [System.IO.FileAccess]::Write,
            [System.IO.FileShare]::None
        )

        $OwnsInvocationReceipt = $true

        try {
            $ReceiptStream.Write(
                $ReceiptBytes,
                0,
                $ReceiptBytes.Length
            )

            $ReceiptStream.Flush($true)
        }
        finally {
            $ReceiptStream.Dispose()
        }

        $SavedReceipt = Get-Content `
            -LiteralPath $InvocationReceiptPath `
            -Raw |
            ConvertFrom-Json

        foreach ($Field in $Receipt.Keys) {
            if (
                [string]$SavedReceipt.$Field -cne
                [string]$Receipt[$Field]
            ) {
                throw "Invocation receipt verification failed: $Field"
            }
        }

        if ((
            Get-FileHash `
                -LiteralPath $PublicationPath `
                -Algorithm SHA256
        ).Hash -cne $Receipt.publication_sha256) {
            throw "Publication changed during receipt creation."
        }

        Write-Host "PASS: Invocation-bound enrollment receipt published."
        Write-Host "Assessment invocation ID: $AssessmentInvocationId"
    }

    Write-Host "PASS: Successful enrollment run published." `
        -ForegroundColor Green

    $ExitCode = 0
}
catch {
    $ExitCode = 1

    $FailureReason = $_.Exception.Message

    if ($null -ne $Metadata) {

        $Metadata.status = "FAILED"
        $Metadata.failure_reason = $FailureReason
        $Metadata.completed_at = (Get-Date).ToString("o")

        $Metadata.duration_seconds = [math]::Round(
            ((Get-Date) - $Started).TotalSeconds, 2
        )
    }
    # Remove only a receipt created by this invocation.
    if (
        $OwnsInvocationReceipt -and
        -not [string]::IsNullOrWhiteSpace(
            $InvocationReceiptPath
        )
    ) {
        try {
            if (Test-Path -LiteralPath $InvocationReceiptPath) {
                Remove-Item `
                    -LiteralPath $InvocationReceiptPath `
                    -Force `
                    -ErrorAction Stop
            }

            if (Test-Path -LiteralPath $InvocationReceiptPath) {
                throw "Invocation receipt cleanup failed."
            }
        }
        catch {
            Write-Warning "Unable to remove failed invocation receipt."
        }
    }

    # CURRENT-RUN BINDING: FAILURE CLEANUP

    # CURRENT-RUN BINDING V2: INDEPENDENT CLEANUP

    foreach ($CleanupPath in @(
        $PublicationPath
        $PublicationTemp
    )) {

        if ([string]::IsNullOrWhiteSpace($CleanupPath)) {
            continue
        }

        try {

            if (Test-Path -LiteralPath $CleanupPath) {

                Remove-Item -LiteralPath $CleanupPath `
                    -Force -ErrorAction Stop
            }

            if (Test-Path -LiteralPath $CleanupPath) {
                throw "Publication cleanup verification failed."
            }
        }
        catch {
            Write-Warning "Publication cleanup failed: $CleanupPath : $($_.Exception.Message)"
        }
    }


    Write-Host "`nCONTROLLER FAILED: $FailureReason" `
        -ForegroundColor Red

    if (
        $OwnsRunDirectory -and
        $null -ne $Metadata -and
        (Test-Path -LiteralPath $RunDirectory -PathType Container)
    ) {

        foreach ($Stage in @(
            "grafana_inventory",
            "greenbone_inventory",
            "reconciliation"
        )) {
            if ($Metadata.stages[$Stage] -eq "PENDING") {
                $Metadata.stages[$Stage] = "NOT_COMPLETED"
            }
        }

        try {

            $FailedManifest = Join-Path $RunDirectory "manifest.json"

            if (Test-Path -LiteralPath $FailedManifest) {
                Remove-Item -LiteralPath $FailedManifest `
                    -Force -ErrorAction Stop
            }
        }
        catch {
            Write-Warning "Failed to remove failed-run manifest: $($_.Exception.Message)"
        }

        try {
            Save-AuditMetadata
        }
        catch {
            Write-Warning "Failed to finalize failure metadata: $($_.Exception.Message)"
        }

        try {

            $IndexScript = Join-Path $AutomationPath `
                "Update-GreenboneAuditIndex.ps1"

            if (Test-Path -LiteralPath $IndexScript -PathType Leaf) {
                Invoke-CheckedChildScript -ScriptPath $IndexScript
            }
        }
        catch {
            Write-Warning "Failed to refresh audit index after controller failure."
        }
    }
    else {
        Write-Host "PASS: Unowned audit history left unchanged."
    }
}
finally {
    if ($null -ne $LockHandle) {
        $LockHandle.Dispose()
        $LockHandle = $null

        Write-Host "Shared execution lock released."
    }

    Set-Location -LiteralPath $OriginalLocation.Path
}

exit $ExitCode
