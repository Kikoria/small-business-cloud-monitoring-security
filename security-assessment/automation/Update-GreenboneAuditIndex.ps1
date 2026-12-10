$ErrorActionPreference = "Stop"

$HistoryPath = "C:\greenbone-openvas\automation\output\history"
$IndexPath = "C:\greenbone-openvas\automation\output\audit-index.csv"

if (-not (Test-Path -LiteralPath $HistoryPath -PathType Container)) {
    throw "Audit history directory not found: $HistoryPath"
}

Write-Host "`n==========================================" -ForegroundColor Cyan
Write-Host " GREENBONE CENTRAL AUDIT INDEX" -ForegroundColor Cyan
Write-Host "==========================================" -ForegroundColor Cyan

$Runs = foreach ($Directory in Get-ChildItem $HistoryPath -Directory) {

    $MetadataPath = Join-Path $Directory.FullName "run-metadata.json"

    if (-not (Test-Path -LiteralPath $MetadataPath -PathType Leaf)) {
        Write-Warning "Skipping directory without metadata: $($Directory.Name)"
        continue
    }

    try {
        $Metadata = Get-Content $MetadataPath -Raw |
            ConvertFrom-Json -ErrorAction Stop
    }
    catch {
        Write-Warning "Skipping invalid metadata: $($Directory.Name)"
        continue
    }

    [PSCustomObject]@{
        RunID = $Metadata.run_id
        StartedAt = $Metadata.started_at
        CompletedAt = $Metadata.completed_at
        DurationSeconds = $Metadata.duration_seconds
        Status = $Metadata.status
        Discovered = $Metadata.summary.discovered_endpoints
        Approved = $Metadata.summary.approved_endpoints
        Pending = $Metadata.summary.pending_endpoints
        ExistingTargets = $Metadata.summary.existing_targets
        MissingTargets = $Metadata.summary.missing_targets
        Unauthorized = $Metadata.summary.unauthorized_endpoints
        DuplicateTargets = $Metadata.summary.duplicate_targets
        AuditDirectory = $Directory.FullName
    }
}

$Runs = @($Runs | Sort-Object StartedAt)

if ($Runs.Count -eq 0) {
    throw "No valid audit records were found."
}

$Runs | Export-Csv `
    -LiteralPath $IndexPath `
    -NoTypeInformation `
    -Encoding UTF8

Write-Host "`n===== AUDIT INDEX =====" -ForegroundColor Cyan

$Runs |
    Format-Table RunID, Status, Discovered, Approved,
        Pending, ExistingTargets, Unauthorized -AutoSize

Write-Host "`nTotal historical runs: $($Runs.Count)"
Write-Host "Index saved: $IndexPath" -ForegroundColor Green
