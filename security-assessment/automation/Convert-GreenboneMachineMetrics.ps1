
$ErrorActionPreference = "Stop"

$OutputDirectory = Join-Path $PSScriptRoot "output"
$ReportPath = Join-Path $OutputDirectory "greenbone-machine-reports.json"
$MetricsPath = Join-Path $OutputDirectory "greenbone-machine-vulnerabilities.prom"
$TempPath = "$MetricsPath.tmp"

function ConvertTo-PrometheusLabel {
    param([string]$Value)

    return $Value.Replace('\', '\\').Replace('"', '\"').Replace("`n", '\n')
}

if (-not (Test-Path -LiteralPath $ReportPath)) {
    throw "Machine report JSON not found: $ReportPath"
}

$Data = Get-Content -LiteralPath $ReportPath -Raw |
    ConvertFrom-Json

$Machines = @($Data.machines)

if ($Machines.Count -eq 0) {
    throw "No machine reports found."
}

$Categories = @(
    "critical"
    "high"
    "medium"
    "low"
    "log"
    "false_positive"
)

$Definitions = [ordered]@{
    greenbone_machine_vulnerabilities = "Findings by machine and severity"
    greenbone_machine_max_cvss = "Maximum CVSS score per machine"
    greenbone_machine_last_scan_timestamp_seconds = "Latest completed scan timestamp per machine"
    greenbone_machine_scan_duration_seconds = "Report scan duration in seconds"
    greenbone_machine_info = "Scanned machine identity information"
    greenbone_machine_metrics_generated_timestamp_seconds = "Machine report extraction timestamp"
}

$Metrics = [System.Collections.Generic.List[string]]::new()
$Samples = @{}

foreach ($Name in $Definitions.Keys) {
    $Samples[$Name] = [System.Collections.Generic.List[string]]::new()
}

$SeenIPs = @{}

foreach ($Machine in $Machines) {

    if (-not $Machine.hostname -or -not $Machine.ip -or -not $Machine.os) {
        throw "Incomplete machine identity."
    }

    if ($SeenIPs.ContainsKey([string]$Machine.ip)) {
        throw "Duplicate machine IP: $($Machine.ip)"
    }

    $SeenIPs[[string]$Machine.ip] = $true

    $Hostname = ConvertTo-PrometheusLabel $Machine.hostname
    $IP = ConvertTo-PrometheusLabel $Machine.ip
    $OS = ConvertTo-PrometheusLabel $Machine.os
    $Task = ConvertTo-PrometheusLabel $Machine.task_name
    $Identity = ConvertTo-PrometheusLabel $Machine.identity_status

    $Labels = "hostname=`"$Hostname`",ip=`"$IP`",os=`"$OS`""

    $Total = 0

    foreach ($Category in $Categories) {

        $RawValue = $Machine.result_counts.$Category

        if ([string]$RawValue -notmatch '^\d+$') {
            throw "Invalid count: $Hostname / $Category"
        }

        $Value = [long]$RawValue
        $Total += $Value

        $Samples["greenbone_machine_vulnerabilities"].Add(
            "greenbone_machine_vulnerabilities{$Labels,severity=`"$Category`"} $Value"
        )
    }

    if ($Total -ne $Machine.result_count) {
        throw "Result count mismatch for $Hostname"
    }

    $Score = [double]::Parse(
        [string]$Machine.max_cvss,
        [System.Globalization.CultureInfo]::InvariantCulture
    )

    if ([double]::IsNaN($Score) -or $Score -lt 0 -or $Score -gt 10) {
        throw "Invalid CVSS score for $Hostname"
    }

    $ScoreText = $Score.ToString(
        [System.Globalization.CultureInfo]::InvariantCulture
    )

    $Start = [DateTimeOffset]::Parse($Machine.scan_start)
    $End = [DateTimeOffset]::Parse($Machine.scan_end)

    $Timestamp = $End.ToUnixTimeSeconds()
    $Duration = [long]($End - $Start).TotalSeconds

    if ($Duration -lt 0) {
        throw "Invalid scan duration for $Hostname"
    }

    $Samples["greenbone_machine_max_cvss"].Add(
        "greenbone_machine_max_cvss{$Labels} $ScoreText"
    )

    $Samples["greenbone_machine_last_scan_timestamp_seconds"].Add(
        "greenbone_machine_last_scan_timestamp_seconds{$Labels} $Timestamp"
    )

    $Samples["greenbone_machine_scan_duration_seconds"].Add(
        "greenbone_machine_scan_duration_seconds{$Labels} $Duration"
    )

    $Samples["greenbone_machine_info"].Add(
        "greenbone_machine_info{$Labels,task=`"$Task`",identity_status=`"$Identity`"} 1"
    )
}

$Generated = [DateTimeOffset]::Parse(
    $Data.generated_at
).ToUnixTimeSeconds()

$Samples["greenbone_machine_metrics_generated_timestamp_seconds"].Add(
    "greenbone_machine_metrics_generated_timestamp_seconds $Generated"
)

foreach ($Name in $Definitions.Keys) {

    $Metrics.Add("# HELP $Name $($Definitions[$Name])")
    $Metrics.Add("# TYPE $Name gauge")

    foreach ($Sample in $Samples[$Name]) {
        $Metrics.Add($Sample)
    }
}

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
Write-Host "Machine vulnerability metrics generated successfully." -ForegroundColor Green
Write-Host "Scanned machines: $($Machines.Count)"
Write-Host "Metrics file: $MetricsPath"
Write-Host ""

Get-Content -LiteralPath $MetricsPath
