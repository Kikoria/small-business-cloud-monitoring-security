param(
    [Parameter(Mandatory = $true)]
    [string]$RunID
)

$ErrorActionPreference = "Stop"

$HistoryPath = "C:\greenbone-openvas\automation\output\history"
$RunDirectory = Join-Path $HistoryPath $RunID
$ManifestPath = Join-Path $RunDirectory "manifest.json"

if (-not (Test-Path $ManifestPath)) {
    throw "Audit manifest not found: $ManifestPath"
}

$Manifest = Get-Content $ManifestPath -Raw |
    ConvertFrom-Json

if ($Manifest.run_id -ne $RunID) {
    throw "Manifest run ID does not match directory."
}

if ($Manifest.hash_algorithm -ne "SHA256") {
    throw "Unsupported hash algorithm."
}

$Results = foreach ($Entry in $Manifest.files) {

    $FilePath = Join-Path $RunDirectory $Entry.file

    if (-not (Test-Path $FilePath -PathType Leaf)) {
        [PSCustomObject]@{
            File = $Entry.file
            Status = "MISSING"
            ExpectedHash = $Entry.hash
            ActualHash = ""
        }
        continue
    }

    $ActualHash = (
        Get-FileHash $FilePath -Algorithm SHA256
    ).Hash

    $Status = if ($ActualHash -eq $Entry.hash) {
        "PASS"
    }
    else {
        "HASH_MISMATCH"
    }

    [PSCustomObject]@{
        File = $Entry.file
        Status = $Status
        ExpectedHash = $Entry.hash
        ActualHash = $ActualHash
    }
}

Write-Host "`n===== AUDIT INTEGRITY RESULTS =====" -ForegroundColor Cyan

$Results |
    Select-Object File, Status |
    Format-Table -AutoSize

$Failed = @(
    $Results | Where-Object Status -ne "PASS"
)

if ($Failed.Count -gt 0) {
    Write-Host "FAIL: Audit integrity verification failed." -ForegroundColor Red
    exit 1
}

Write-Host "PASS: All audit files match their SHA256 manifest." -ForegroundColor Green
