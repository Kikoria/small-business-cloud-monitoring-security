
$ErrorActionPreference = "Stop"

# ==========================================
# CENTRALIZED ENDPOINT ENROLLMENT
# Phase 7: Automatic Network Approval
# ==========================================

$ProjectPath = "C:\greenbone-openvas"
$AutomationPath = Join-Path $ProjectPath "automation"
$AllowlistPath = Join-Path $AutomationPath "approved-endpoints.json"

$InstanceId = "3697515"
$QueryEndpoint = "https://prometheus-prod-66-prod-us-east-3.grafana.net/api/prom"

Write-Host "`n==========================================" -ForegroundColor Cyan
Write-Host " AUTOMATIC ENDPOINT ENROLLMENT" -ForegroundColor Cyan
Write-Host "==========================================" -ForegroundColor Cyan

# ------------------------------------------
# IPv4 subnet validation
# ------------------------------------------

function Test-IPv4InCidr {
    param(
        [System.Net.IPAddress]$Address,
        [string]$Network
    )

    $Parts = $Network.Split("/")

    if ($Parts.Count -ne 2) {
        throw "Invalid CIDR configuration: $Network"
    }

    $NetworkAddress = [System.Net.IPAddress]::Parse($Parts[0])
    $Prefix = [int]$Parts[1]

    if ($Address.AddressFamily -ne
        [System.Net.Sockets.AddressFamily]::InterNetwork) {
        return $false
    }

    if ($NetworkAddress.AddressFamily -ne
        [System.Net.Sockets.AddressFamily]::InterNetwork) {
        return $false
    }

    if ($Prefix -lt 0 -or $Prefix -gt 32) {
        throw "Invalid CIDR prefix: $Network"
    }

    $AddressBytes = $Address.GetAddressBytes()
    $NetworkBytes = $NetworkAddress.GetAddressBytes()

    for ($i = 0; $i -lt 4; $i++) {

        $Remaining = $Prefix - ($i * 8)

        if ($Remaining -le 0) {
            $Mask = 0
        }
        elseif ($Remaining -ge 8) {
            $Mask = 255
        }
        else {
            $Mask = 256 - (1 -shl (8 - $Remaining))
        }

        if (($AddressBytes[$i] -band $Mask) -ne
            ($NetworkBytes[$i] -band $Mask)) {
            return $false
        }
    }

    return $true
}

# ------------------------------------------
# Load and validate authorization policy
# ------------------------------------------

if (-not (Test-Path $AllowlistPath)) {
    throw "Authorization policy not found."
}

$Policy = Get-Content $AllowlistPath -Raw |
    ConvertFrom-Json

if (-not $Policy.automatic_approval.enabled) {
    throw "Automatic approval is disabled."
}

if (-not $Policy.approved_networks) {
    throw "No approved networks configured."
}

if ($null -eq $Policy.pending_exceptions) {
    throw "Pending exceptions section is missing."
}

if ($null -eq $Policy.approved_endpoints) {
    throw "Approved endpoints section is missing."
}

# Validate all configured networks before processing devices.
foreach ($Network in $Policy.approved_networks) {
    $Parts = $Network.Split("/")

    if ($Parts.Count -ne 2) {
        throw "Invalid approved network: $Network"
    }

    $null = [System.Net.IPAddress]::Parse($Parts[0])

    $Prefix = 0
    if (-not [int]::TryParse($Parts[1], [ref]$Prefix) -or
        $Prefix -lt 0 -or $Prefix -gt 32) {
        throw "Invalid network prefix: $Network"
    }
}

# ------------------------------------------
# Secure Grafana authentication
# ------------------------------------------

$Credential = Get-StoredCredential `
    -Target "Greenbone-Grafana-Inventory"

if (-not $Credential) {
    throw "Grafana credentials not found."
}

$InstanceId = $Credential.UserName

$Token = [System.Net.NetworkCredential]::new(
    "",
    $Credential.Password
).Password

if ([string]::IsNullOrWhiteSpace($Token)) {
    throw "Grafana credential is empty."
}

$Login = "${InstanceId}:${Token}"

$Encoded = [Convert]::ToBase64String(
    [Text.Encoding]::ASCII.GetBytes($Login)
)

$Headers = @{
    Authorization = "Basic $Encoded"
    Accept = "application/json"
}

try {

    # --------------------------------------
    # Retrieve Grafana endpoint inventory
    # --------------------------------------

    Write-Host "`nRetrieving Grafana endpoint inventory..." -ForegroundColor Cyan

    $MaxSampleAgeSeconds = 120
    $MaxCollectionAgeSeconds = 600

    $EvaluationTime = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()

    $IdentitySelector = 'endpoint_network_info{customer_id="development-lab",environment="development"}'

    $CollectionSelector = 'endpoint_network_observed_timestamp_seconds{customer_id="development-lab",environment="development"}'

    function Get-InventorySeriesKey {
        param($Metric)

        if ($null -eq $Metric) {
            throw "Missing metric labels."
        }

        foreach ($RequiredLabel in @("hostname", "ip", "os")) {
            if ([string]::IsNullOrWhiteSpace(
                [string]$Metric.$RequiredLabel
            )) {
                throw "Missing required metric label: $RequiredLabel"
            }
        }

        $Labels = @(
            $Metric.PSObject.Properties |
                Where-Object { $_.Name -cne "__name__" } |
                Sort-Object Name |
                ForEach-Object {
                    [PSCustomObject]@{
                        Name = $_.Name
                        Value = [string]$_.Value
                    }
                }
        )

        return (ConvertTo-Json -InputObject $Labels -Compress)
    }

    function Get-InventoryVector {
        param(
            [string]$Query,
            [string]$Description
        )

        $QueryUri = "$QueryEndpoint/api/v1/query?query=$([uri]::EscapeDataString($Query))&time=$EvaluationTime"

        $QueryResponse = Invoke-RestMethod `
            -Uri $QueryUri `
            -Headers $Headers `
            -Method Get `
            -ErrorAction Stop

        if ($QueryResponse.status -ne "success" -or
            $QueryResponse.data.resultType -ne "vector") {

            throw "Invalid query response: $Description"
        }

        if ($QueryResponse.warnings -or $QueryResponse.infos) {
            throw "Query returned warnings or annotations: $Description"
        }

        $Records = @($QueryResponse.data.result)

        if ($Records.Count -eq 0) {
            throw "No records returned: $Description"
        }

        $Index = [System.Collections.Generic.Dictionary[string,object]]::new(
            [System.StringComparer]::Ordinal
        )

        foreach ($Item in $Records) {

            if ($null -eq $Item -or $Item.value.Count -ne 2) {
                throw "Malformed observation: $Description"
            }

            $Key = Get-InventorySeriesKey $Item.metric

            if ($Index.ContainsKey($Key)) {
                throw "Duplicate source series: $Description"
            }

            $Index.Add($Key, $Item)
        }

        Write-Host (
            "Retrieved {0} records: {1}" -f `
                $Index.Count, $Description
        )

        return ,$Index
    }

    function Get-InventoryNumericValue {
        param(
            $Record,
            [string]$Description
        )

        $Number = 0.0

        $Valid = [double]::TryParse(
            [string]$Record.value[1],
            [System.Globalization.NumberStyles]::Float,
            [System.Globalization.CultureInfo]::InvariantCulture,
            [ref]$Number
        )

        if (-not $Valid -or
            [double]::IsNaN($Number) -or
            [double]::IsInfinity($Number)) {

            throw "Invalid numeric value: $Description"
        }

        return $Number
    }

    function Get-ValidatedInventoryAge {
        param(
            [double]$Timestamp,
            [double]$MaximumAge,
            [string]$Description
        )

        if ($Timestamp -le 0) {
            throw "Invalid timestamp: $Description"
        }

        $Age = $CurrentEpoch - $Timestamp

        if ($Age -lt 0 -or $Age -gt $MaximumAge) {
            throw "Stale or future observation: $Description. Age: $Age seconds."
        }

        return $Age
    }

    Write-Host "`n===== METRIC INTEGRITY VALIDATION ====="

    $IdentityIndex = Get-InventoryVector `
        -Query $IdentitySelector `
        -Description "Endpoint identity"

    $IdentitySampleIndex = Get-InventoryVector `
        -Query "timestamp($IdentitySelector)" `
        -Description "Identity sample timestamp"

    $CollectionIndex = Get-InventoryVector `
        -Query $CollectionSelector `
        -Description "Endpoint collection timestamp"

    $CollectionSampleIndex = Get-InventoryVector `
        -Query "timestamp($CollectionSelector)" `
        -Description "Collection sample timestamp"

    foreach ($Index in @(
        $IdentitySampleIndex,
        $CollectionIndex,
        $CollectionSampleIndex
    )) {

        if ($Index.Count -ne $IdentityIndex.Count) {
            throw "Metric inventory record counts do not match."
        }

        foreach ($Key in $IdentityIndex.Keys) {
            if (-not $Index.ContainsKey($Key)) {
                throw "Unmatched metric source labels."
            }
        }
    }

    $CurrentEpoch = [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds() / 1000.0

    $Discovered = @(
        foreach ($Key in $IdentityIndex.Keys) {
            $IdentityIndex[$Key]
        }
    )

    foreach ($Record in $Discovered) {

        $Hostname = [string]$Record.metric.hostname
        $Key = Get-InventorySeriesKey $Record.metric

        $IdentityValue = Get-InventoryNumericValue `
            -Record $Record `
            -Description "$Hostname identity"

        if ($IdentityValue -ne 1) {
            throw "Invalid identity metric value for $Hostname."
        }

        $SampleTimestamp = Get-InventoryNumericValue `
            -Record $IdentitySampleIndex[$Key] `
            -Description "$Hostname identity sample"

        $CollectionTimestamp = Get-InventoryNumericValue `
            -Record $CollectionIndex[$Key] `
            -Description "$Hostname collection timestamp"

        $CollectionSampleTimestamp = Get-InventoryNumericValue `
            -Record $CollectionSampleIndex[$Key] `
            -Description "$Hostname collection sample"

        $SampleAge = Get-ValidatedInventoryAge `
            -Timestamp $SampleTimestamp `
            -MaximumAge $MaxSampleAgeSeconds `
            -Description "$Hostname identity sample"

        $CollectionAge = Get-ValidatedInventoryAge `
            -Timestamp $CollectionTimestamp `
            -MaximumAge $MaxCollectionAgeSeconds `
            -Description "$Hostname endpoint collection"

        $CollectionSampleAge = Get-ValidatedInventoryAge `
            -Timestamp $CollectionSampleTimestamp `
            -MaximumAge $MaxSampleAgeSeconds `
            -Description "$Hostname collection sample"

        $ValidatedFields = @{
            IdentityValue = $IdentityValue
            SampleTimestamp = $SampleTimestamp
            SampleAgeSeconds = [math]::Round($SampleAge, 2)
            CollectionTimestamp = $CollectionTimestamp
            CollectionAgeSeconds = [math]::Round($CollectionAge, 2)
            CollectionSampleTimestamp = $CollectionSampleTimestamp
            CollectionSampleAgeSeconds = [math]::Round(
                $CollectionSampleAge, 2
            )
        }

        foreach ($Field in $ValidatedFields.Keys) {
            $Record | Add-Member `
                -NotePropertyName $Field `
                -NotePropertyValue $ValidatedFields[$Field] `
                -Force
        }

        Write-Host (
            "VALID: {0} | Identity: {1} | Sample: {2:N2}s | Collection: {3:N2}s | Collection sample: {4:N2}s" -f `
                $Hostname,
                $IdentityValue,
                $SampleAge,
                $CollectionAge,
                $CollectionSampleAge
        ) -ForegroundColor Green
    }

    Write-Host "Identity value validation: PASSED"
    Write-Host "Sample freshness validation: PASSED"
    Write-Host "Collection freshness validation: PASSED"
    Write-Host "Collection sample freshness validation: PASSED"
    Write-Host "Source label correlation: PASSED"
    Write-Host "Metric integrity validation: PASSED"

    # --------------------------------------
    # Detect duplicate IPs and hostnames
    # --------------------------------------

    $DuplicateIPs = @(
        $Discovered |
            Where-Object { $_.metric.ip } |
            Group-Object { ([string]$_.metric.ip).Trim() } |
            Where-Object Count -gt 1
    )

    $DuplicateHostnames = @(
        $Discovered |
            Where-Object { $_.metric.hostname } |
            Group-Object {
                ([string]$_.metric.hostname).Trim().ToLowerInvariant()
            } |
            Where-Object Count -gt 1
    )

    $Results = @()
    $NewApprovals = @()

    # --------------------------------------
    # Process discovered endpoints
    # --------------------------------------

    foreach ($Record in $Discovered) {

        $Metric = $Record.metric

        $Hostname = ([string]$Metric.hostname).Trim()
        $IP = ([string]$Metric.ip).Trim()
        $OS = ([string]$Metric.os).Trim().ToLowerInvariant()

        $ValidIP = $false
        $NetworkApproved = $false
        $ScanAuthorized = $false
        $EnrollmentStatus = "PENDING_APPROVAL"

        $Address = $null

        # Validate identity fields.
        if ([string]::IsNullOrWhiteSpace($Hostname) -or
            [string]::IsNullOrWhiteSpace($OS)) {

            $EnrollmentStatus = "INVALID_IDENTITY"
        }
        else {

            try {
                $Address = [System.Net.IPAddress]::Parse($IP)

                $ValidIP = (
                    $Address.AddressFamily -eq
                    [System.Net.Sockets.AddressFamily]::InterNetwork
                )
            }
            catch {
                $ValidIP = $false
            }

            if (-not $ValidIP) {
                $EnrollmentStatus = "INVALID_IP"
            }
            elseif ($Policy.automatic_approval.require_os -and
                    $OS -notin @("windows", "linux")) {

                $EnrollmentStatus = "UNSUPPORTED_OS"
            }
            else {

                # Check approved networks.
                foreach ($Network in $Policy.approved_networks) {

                    if (Test-IPv4InCidr -Address $Address -Network $Network) {
                        $NetworkApproved = $true
                        break
                    }
                }

                if (-not $NetworkApproved) {
                    $EnrollmentStatus = "OUTSIDE_APPROVED_NETWORK"
                }
                else {

                    # Check duplicate inventory identities.
                    $DuplicateIP = @(
                        $DuplicateIPs |
                            Where-Object Name -eq $IP
                    ).Count -gt 0

                    $DuplicateHostname = @(
                        $DuplicateHostnames |
                            Where-Object {
                                $_.Name -eq $Hostname.ToLowerInvariant()
                            }
                    ).Count -gt 0

                    if (($Policy.automatic_approval.require_unique_ip -and $DuplicateIP) -or
                        ($Policy.automatic_approval.require_unique_hostname -and $DuplicateHostname)) {

                        $EnrollmentStatus = "DUPLICATE_IDENTITY"
                    }
                    else {

                        # Explicit pending exceptions take priority.
                        $Exception = @(
                            $Policy.pending_exceptions |
                                Where-Object {
                                    $_.ip -eq $IP -or
                                    $_.name -ieq $Hostname
                                }
                        )

                        if ($Exception.Count -gt 0) {

                            $EnrollmentStatus = "PENDING_APPROVAL"
                        }
                        else {

                            # Check existing approved identities.
                            $ExistingIP = @(
                                $Policy.approved_endpoints |
                                    Where-Object { $_.ip -eq $IP }
                            )

                            $ExistingName = @(
                                $Policy.approved_endpoints |
                                    Where-Object { $_.name -ieq $Hostname }
                            )

                            $ExistingMatch = $null

                            if ($ExistingIP.Count -gt 0 -or
                                $ExistingName.Count -gt 0) {

                                if ($ExistingIP.Count -eq 1 -and
                                    $ExistingName.Count -eq 1 -and
                                    $ExistingIP[0].ip -eq $IP -and
                                    $ExistingIP[0].name -ieq $Hostname -and
                                    $ExistingIP[0].scan_authorized -eq $true) {

                                    $EnrollmentStatus = "APPROVED"
                                    $ScanAuthorized = $true
                                }
                                else {
                                    $EnrollmentStatus = "IDENTITY_CONFLICT"
                                }
                            }
                            else {

                                # Automatically approve new eligible devices.
                                $NewApproval = [PSCustomObject]@{
                                    name = $Hostname
                                    ip = $IP
                                    os = $OS
                                    scan_authorized = $true
                                    approval_method = "automatic_network"
                                    approved_at = (Get-Date).ToUniversalTime().ToString("o")
                                }

                                $NewApprovals += $NewApproval

                                $EnrollmentStatus = "AUTO_APPROVED"
                                $ScanAuthorized = $true
                            }
                        }
                    }
                }
            }
        }

        $Results += [PSCustomObject]@{
            Hostname = $Hostname
            IP = $IP
            OS = $OS
            ValidIP = $ValidIP
            NetworkApproved = $NetworkApproved
            ScanAuthorized = $ScanAuthorized
            EnrollmentStatus = $EnrollmentStatus
            IdentityValue = $Record.IdentityValue
            SampleTimestamp = $Record.SampleTimestamp
            SampleAgeSeconds = $Record.SampleAgeSeconds
            CollectionTimestamp = $Record.CollectionTimestamp
            CollectionAgeSeconds = $Record.CollectionAgeSeconds
            CollectionSampleTimestamp = $Record.CollectionSampleTimestamp
            CollectionSampleAgeSeconds = $Record.CollectionSampleAgeSeconds
        }
    }

    # --------------------------------------
    # Persist new approvals
    # --------------------------------------

    if ($NewApprovals.Count -gt 0) {

        $UpdatedEndpoints = @(
            $Policy.approved_endpoints
        ) + @(
            $NewApprovals
        )

        $Policy.approved_endpoints = $UpdatedEndpoints

        $TempPath = "$AllowlistPath.tmp"

        $Policy |
            ConvertTo-Json -Depth 10 |
            Set-Content -LiteralPath $TempPath -Encoding UTF8

        Move-Item `
            -LiteralPath $TempPath `
            -Destination $AllowlistPath `
            -Force

        Write-Host "`nAutomatically approved devices: $($NewApprovals.Count)" -ForegroundColor Green
    }
    else {
        Write-Host "`nNo new devices qualified for automatic approval."
    }

    # --------------------------------------
    # Display enrollment results
    # --------------------------------------

    Write-Host "`n===== ENDPOINT ENROLLMENT REPORT =====" -ForegroundColor Cyan

    $Results |
        Sort-Object Hostname |
        Format-Table Hostname, IP, OS, NetworkApproved,
            ScanAuthorized, EnrollmentStatus -AutoSize

    Write-Host "`n===== SUMMARY ====="

    Write-Host "Discovered endpoints: $($Results.Count)"
    Write-Host "Previously approved: $( @($Results | Where-Object EnrollmentStatus -eq 'APPROVED').Count )"
    Write-Host "Automatically approved: $( @($Results | Where-Object EnrollmentStatus -eq 'AUTO_APPROVED').Count )"
    Write-Host "Pending: $( @($Results | Where-Object EnrollmentStatus -eq 'PENDING_APPROVAL').Count )"
    Write-Host "Identity conflicts: $( @($Results | Where-Object EnrollmentStatus -eq 'IDENTITY_CONFLICT').Count )"
    Write-Host "Duplicate identities: $( @($Results | Where-Object EnrollmentStatus -eq 'DUPLICATE_IDENTITY').Count )"
    Write-Host "Invalid IPs: $( @($Results | Where-Object EnrollmentStatus -eq 'INVALID_IP').Count )"
    Write-Host "Outside network: $( @($Results | Where-Object EnrollmentStatus -eq 'OUTSIDE_APPROVED_NETWORK').Count )"

    # --------------------------------------
    # Export enrollment report
    # --------------------------------------

    $ReportPath = Join-Path $AutomationPath "endpoint-enrollment-report.csv"

    $Results |
        Export-Csv -Path $ReportPath -NoTypeInformation -Encoding UTF8

    Write-Host "`nReport saved: $ReportPath" -ForegroundColor Green

}
finally {

    $Token = $null
    $Login = $null
    $Encoded = $null
    $Headers = $null
    $Credential = $null
}
