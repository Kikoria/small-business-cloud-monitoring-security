# Windows Endpoint Inventory Generator

$ErrorActionPreference = "Stop"

$TextfileDirectory = "C:\Program Files\windows_exporter\textfile_inputs"
$MetricPath = Join-Path $TextfileDirectory "endpoint_network.prom"
$TempPath = "$MetricPath.tmp"
$BackupPath = "$MetricPath.previous"

$Hostname = $env:COMPUTERNAME

New-Item -Path $TextfileDirectory -ItemType Directory -Force | Out-Null

try {
    # Identify active physical network adapters
    $PhysicalAdapters = @(
        Get-NetAdapter -Physical |
            Where-Object { $_.Status -eq "Up" }
    )

    # Identify eligible IPv4 network configurations
    $Candidates = @(
        Get-NetIPConfiguration |
            Where-Object {
                $_.InterfaceIndex -in $PhysicalAdapters.ifIndex -and
                $_.IPv4DefaultGateway
            } |
            ForEach-Object {
                $Interface = $_

                foreach ($Address in $_.IPv4Address) {
                    if (
                        $Address.AddressState -eq "Preferred" -and
                        $Address.IPAddress -notmatch '^(127\.|169\.254\.|0\.)' -and
                        $Address.IPAddress -notmatch '^100\.(6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])\.'
                    ) {
                        [PSCustomObject]@{
                            InterfaceAlias = $Interface.InterfaceAlias
                            IPAddress = $Address.IPAddress
                        }
                    }
                }
            }
    )

    # Reject ambiguous network identities
    if ($Candidates.Count -ne 1) {
        throw "Expected one eligible LAN address; found $($Candidates.Count)."
    }

    $IPAddress = $Candidates[0].IPAddress

    # Record successful endpoint observation time
    $ObservedAt = [DateTimeOffset]::UtcNow
    $ObservedTimestamp = $ObservedAt.ToUnixTimeSeconds()

    # Generate Prometheus metrics
    $MetricLines = @(
        '# HELP endpoint_network_info Endpoint inventory information'
        '# TYPE endpoint_network_info gauge'
        ('endpoint_network_info{{hostname="{0}",ip="{1}",os="windows"}} 1' -f $Hostname, $IPAddress)
        '# HELP endpoint_network_observed_timestamp_seconds Unix timestamp of successful endpoint inventory collection'
        '# TYPE endpoint_network_observed_timestamp_seconds gauge'
        ('endpoint_network_observed_timestamp_seconds{{hostname="{0}",ip="{1}",os="windows"}} {2}' -f $Hostname, $IPAddress, $ObservedTimestamp)
    )

    $Metric = ($MetricLines -join "`n") + "`n"

    # Write temporary file
    [System.IO.File]::WriteAllText(
        $TempPath,
        $Metric,
        [System.Text.Encoding]::ASCII
    )

    # Publish metrics atomically
    if (Test-Path -LiteralPath $MetricPath) {

        [System.IO.File]::Replace(
            $TempPath,
            $MetricPath,
            $BackupPath
        )

        Remove-Item -LiteralPath $BackupPath `
            -Force -ErrorAction SilentlyContinue
    }
    else {
        [System.IO.File]::Move($TempPath, $MetricPath)
    }

    # Return collection results
    [PSCustomObject]@{
        Hostname          = $Hostname
        IPAddress         = $IPAddress
        InterfaceAlias    = $Candidates[0].InterfaceAlias
        OS                = "windows"
        ObservedAtUTC     = $ObservedAt.ToString("o")
        ObservedTimestamp = $ObservedTimestamp
        MetricPath        = $MetricPath
        InventoryReady    = $true
    }
}
catch {
    # Prevent outdated inventory from continuing to be scraped
    Remove-Item -LiteralPath $MetricPath -Force -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath $TempPath -Force -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath $BackupPath -Force -ErrorAction SilentlyContinue
    throw
}
