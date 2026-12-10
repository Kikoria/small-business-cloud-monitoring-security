
$ErrorActionPreference = "Stop"

$ProjectPath = "C:\greenbone-openvas"
$AutomationPath = Join-Path $ProjectPath "automation"

$PolicyPath = Join-Path $AutomationPath "approved-endpoints.json"

Write-Host "`n==========================================" -ForegroundColor Cyan
Write-Host " PHASE 7 AUTOMATIC APPROVAL TEST" -ForegroundColor Cyan
Write-Host "==========================================" -ForegroundColor Cyan

# Load production policy without modifying it.
$Policy = Get-Content $PolicyPath -Raw | ConvertFrom-Json

# Create isolated in-memory test inventory.
$TestEndpoint = [PSCustomObject]@{
    name = "Phase7-Test"
    ip = "192.168.86.250"
    os = "windows"
}

# Validate IPv4.
$Address = [System.Net.IPAddress]::Parse($TestEndpoint.ip)

if ($Address.AddressFamily -ne
    [System.Net.Sockets.AddressFamily]::InterNetwork) {
    throw "Invalid IPv4 address."
}

# Validate subnet.
$NetworkApproved = $false

foreach ($Network in $Policy.approved_networks) {

    $Parts = $Network.Split("/")
    $NetworkAddress = [System.Net.IPAddress]::Parse($Parts[0])
    $Prefix = [int]$Parts[1]

    $AddressBytes = $Address.GetAddressBytes()
    $NetworkBytes = $NetworkAddress.GetAddressBytes()

    $Matches = $true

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
            $Matches = $false
            break
        }
    }

    if ($Matches) {
        $NetworkApproved = $true
        break
    }
}

if (-not $NetworkApproved) {
    throw "Test endpoint is outside approved networks."
}

# Check pending exceptions.
$PendingException = @(
    $Policy.pending_exceptions |
        Where-Object {
            $_.ip -eq $TestEndpoint.ip -or
            $_.name -ieq $TestEndpoint.name
        }
)

if ($PendingException.Count -gt 0) {
    throw "Test endpoint has a pending exception."
}

# Check duplicate IP and hostname.
$DuplicateIP = @(
    $Policy.approved_endpoints |
        Where-Object ip -eq $TestEndpoint.ip
)

$DuplicateName = @(
    $Policy.approved_endpoints |
        Where-Object {
            $_.name -ieq $TestEndpoint.name
        }
)

if ($DuplicateIP.Count -gt 0 -or $DuplicateName.Count -gt 0) {
    throw "Duplicate endpoint identity detected."
}

# Simulate automatic approval in memory only.
$SimulatedApproval = [PSCustomObject]@{
    name = $TestEndpoint.name
    ip = $TestEndpoint.ip
    os = $TestEndpoint.os
    scan_authorized = $true
    approval_method = "automatic_network"
    approved_at = (Get-Date).ToUniversalTime().ToString("o")
}

$TestPolicy = @($Policy.approved_endpoints) + @($SimulatedApproval)

# Verify Ubuntu exceptions remain pending.
$UbuntuExceptions = @(
    $Policy.pending_exceptions |
        Where-Object {
            $_.name -in @("Ubuntu-Test", "ubuntu-loaner")
        }
)

if ($UbuntuExceptions.Count -ne 2) {
    throw "Ubuntu pending exceptions were not preserved."
}

Write-Host "`n===== TEST RESULT =====" -ForegroundColor Cyan

[PSCustomObject]@{
    Hostname = $TestEndpoint.name
    IP = $TestEndpoint.ip
    NetworkApproved = $NetworkApproved
    ScanAuthorized = $SimulatedApproval.scan_authorized
    EnrollmentStatus = "AUTO_APPROVED"
    ProductionPolicyModified = $false
    UbuntuExceptionsPreserved = $true
} | Format-List

Write-Host "PASS: Isolated automatic approval test completed." -ForegroundColor Green
