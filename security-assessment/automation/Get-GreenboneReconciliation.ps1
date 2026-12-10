$ErrorActionPreference = "Stop"

$AutomationPath = "C:\greenbone-openvas\automation"
$EnrollmentPath = Join-Path $AutomationPath "endpoint-enrollment-report.csv"
$InventoryPath = Join-Path $AutomationPath "output\greenbone-targets.json"
$ReportPath = Join-Path $AutomationPath "output\greenbone-reconciliation-report.csv"

Write-Host "`n==========================================" -ForegroundColor Cyan
Write-Host " GREENBONE ENDPOINT RECONCILIATION" -ForegroundColor Cyan
Write-Host "==========================================" -ForegroundColor Cyan

if (-not (Test-Path $EnrollmentPath)) {
    throw "Enrollment report not found."
}

if (-not (Test-Path $InventoryPath)) {
    throw "Greenbone inventory not found."
}

# Validate source inventory freshness.
$MaxAgeMinutes = 60
$Now = Get-Date

foreach ($SourcePath in @($EnrollmentPath, $InventoryPath)) {

    $Item = Get-Item $SourcePath -ErrorAction Stop
    $AgeMinutes = ($Now - $Item.LastWriteTime).TotalMinutes

    if ($AgeMinutes -lt 0 -or $AgeMinutes -gt $MaxAgeMinutes) {
        throw "STALE INVENTORY: $($Item.Name) is $([math]::Round($AgeMinutes, 1)) minutes old."
    }

    Write-Host "FRESH: $($Item.Name) ($([math]::Round($AgeMinutes, 1)) minutes old)" -ForegroundColor Green
}
$Endpoints = @(Import-Csv $EnrollmentPath)
$Inventory = Get-Content $InventoryPath -Raw | ConvertFrom-Json
$Targets = @($Inventory.targets | Where-Object { $null -ne $_ })

$Results = foreach ($Endpoint in $Endpoints) {

    $MatchingTargets = @(
        $Targets | Where-Object {
            @($_.hosts) -contains $Endpoint.IP
        }
    )

    
$AuthorizedStatuses = @(
    "APPROVED",
    "AUTO_APPROVED"
)

$Status = if ($Endpoint.EnrollmentStatus -notin $AuthorizedStatuses) {
    "NOT_AUTHORIZED"
}
elseif ($MatchingTargets.Count -gt 1) {
    "DUPLICATE_TARGETS"
}
elseif ($MatchingTargets.Count -eq 1) {
    "TARGET_EXISTS"
}
else {
    "TARGET_MISSING"
}

    [PSCustomObject]@{
        Hostname = $Endpoint.Hostname
        IP = $Endpoint.IP
        OS = $Endpoint.OS
        EnrollmentStatus = $Endpoint.EnrollmentStatus
        GreenboneStatus = $Status
        TargetName = ($MatchingTargets.name -join "; ")
        TargetID = ($MatchingTargets.target_id -join "; ")
    }
}

Write-Host "`n===== RECONCILIATION REPORT =====" -ForegroundColor Yellow

$Results | Format-Table -AutoSize

$Results | Export-Csv -Path $ReportPath -NoTypeInformation -Encoding UTF8

Write-Host "`n===== SUMMARY =====" -ForegroundColor Yellow
Write-Host "Discovered endpoints: $($Results.Count)"
Write-Host "Existing approved targets: $( @($Results | Where-Object GreenboneStatus -eq 'TARGET_EXISTS').Count )"
Write-Host "Missing approved targets: $( @($Results | Where-Object GreenboneStatus -eq 'TARGET_MISSING').Count )"
Write-Host "Unauthorized endpoints: $( @($Results | Where-Object GreenboneStatus -eq 'NOT_AUTHORIZED').Count )"
Write-Host "Duplicate target matches: $( @($Results | Where-Object GreenboneStatus -eq 'DUPLICATE_TARGETS').Count )"

Write-Host "`nReport saved: $ReportPath" -ForegroundColor Green

