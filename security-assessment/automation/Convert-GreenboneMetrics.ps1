
$ErrorActionPreference = "Stop"

$OutputDirectory = Join-Path $PSScriptRoot "output"
$ReportPath = Join-Path $OutputDirectory "greenbone-reports.json"
$MetricsPath = Join-Path $OutputDirectory "greenbone-vulnerabilities.prom"
$TempPath = "$MetricsPath.tmp"

if (-not (Test-Path -LiteralPath $ReportPath)) {
    throw "Greenbone report JSON not found: $ReportPath"
}

$Data = Get-Content -LiteralPath $ReportPath -Raw |
    ConvertFrom-Json

$Reports = @(
    $Data.reports |
        Where-Object { $_.scan_status -eq "Done" }
)

if ($Reports.Count -eq 0) {
    throw "No completed Greenbone reports found."
}

$LatestReports = @(
    $Reports |
        Group-Object task_id |
        ForEach-Object {
            $_.Group |
                Sort-Object {
                    [DateTimeOffset]::Parse($_.scan_end)
                } -Descending |
                Select-Object -First 1
        }
)

$Metrics = [System.Collections.Generic.List[string]]::new()

$Metrics.Add("# HELP greenbone_vulnerabilities Findings in the latest completed report per task")
$Metrics.Add("# TYPE greenbone_vulnerabilities gauge")

$Categories = @(
    "critical"
    "high"
    "medium"
    "low"
    "log"
    "false_positive"
)

foreach ($Report in $LatestReports) {
    $Task = $Report.task_name.Replace('\', '\\').Replace('"', '\"').Replace("`n", '\n')

    foreach ($Category in $Categories) {
        $RawValue = $Report.result_counts.$Category

        if ([string]$RawValue -notmatch '^\d+$') {
            throw "Invalid result count for $Task / $Category"
        }

        $Value = [long]$RawValue

        $Metrics.Add(
            "greenbone_vulnerabilities{task=`"$Task`",severity=`"$Category`"} $Value"
        )
    }
}

$Metrics.Add("# HELP greenbone_max_cvss Maximum CVSS score in the latest completed report")
$Metrics.Add("# TYPE greenbone_max_cvss gauge")

foreach ($Report in $LatestReports) {
    $Task = $Report.task_name.Replace('\', '\\').Replace('"', '\"').Replace("`n", '\n')

    $Score = [double]::Parse(
        [string]$Report.severity,
        [System.Globalization.CultureInfo]::InvariantCulture
    )

    if ([double]::IsNaN($Score) -or $Score -lt 0 -or $Score -gt 10) {
        throw "Invalid CVSS score for $Task"
    }

    $Severity = $Score.ToString(
        [System.Globalization.CultureInfo]::InvariantCulture
    )

    $Metrics.Add(
        "greenbone_max_cvss{task=`"$Task`"} $Severity"
    )
}

$Metrics.Add("# HELP greenbone_last_scan_timestamp_seconds Completion time of the latest scan")
$Metrics.Add("# TYPE greenbone_last_scan_timestamp_seconds gauge")

foreach ($Report in $LatestReports) {
    $Task = $Report.task_name.Replace('\', '\\').Replace('"', '\"').Replace("`n", '\n')

    $End = [DateTimeOffset]::Parse($Report.scan_end)
    $Timestamp = $End.ToUnixTimeSeconds()

    $Metrics.Add(
        "greenbone_last_scan_timestamp_seconds{task=`"$Task`"} $Timestamp"
    )
}

$Metrics.Add("# HELP greenbone_scan_duration_seconds Duration of the latest completed scan")
$Metrics.Add("# TYPE greenbone_scan_duration_seconds gauge")

foreach ($Report in $LatestReports) {
    $Task = $Report.task_name.Replace('\', '\\').Replace('"', '\"').Replace("`n", '\n')

    $Start = [DateTimeOffset]::Parse($Report.scan_start)
    $End = [DateTimeOffset]::Parse($Report.scan_end)
    $Duration = [long]($End - $Start).TotalSeconds

    if ($Duration -lt 0) {
        throw "Invalid scan duration for $Task"
    }

    $Metrics.Add(
        "greenbone_scan_duration_seconds{task=`"$Task`"} $Duration"
    )
}

$Metrics.Add("# HELP greenbone_completed_reports Number of completed reports retrieved")
$Metrics.Add("# TYPE greenbone_completed_reports gauge")
$Metrics.Add("greenbone_completed_reports $($Reports.Count)")

$Metrics.Add("# HELP greenbone_metrics_generated_timestamp_seconds Metric generation time")
$Metrics.Add("# TYPE greenbone_metrics_generated_timestamp_seconds gauge")
$Metrics.Add("greenbone_metrics_generated_timestamp_seconds $([DateTimeOffset]::UtcNow.ToUnixTimeSeconds())")

[System.IO.File]::WriteAllText(
    $TempPath,
    (($Metrics -join "`n") + "`n"),
    [System.Text.UTF8Encoding]::new($false)
)

if (Test-Path -LiteralPath $MetricsPath) {
    [System.IO.File]::Replace(
        $TempPath,
        $MetricsPath,
        "$MetricsPath.bak"
    )
}
else {
    [System.IO.File]::Move(
        $TempPath,
        $MetricsPath
    )
}

Write-Host ""
Write-Host "Greenbone metrics generated successfully." -ForegroundColor Green
Write-Host "Completed reports: $($Reports.Count)"
Write-Host "Monitored tasks: $($LatestReports.Count)"
Write-Host "Metrics file: $MetricsPath"

Get-Content -LiteralPath $MetricsPath
