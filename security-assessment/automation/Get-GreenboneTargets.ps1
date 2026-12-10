$ErrorActionPreference = 'Stop'

Set-Location 'C:\greenbone-openvas'

Write-Host "Retrieving Greenbone targets..." -ForegroundColor Cyan

# Execute a read-only GMP request through Docker.
$response = docker compose run --rm --no-deps gvm-tools `
    gvm-cli socket `
    --socketpath /run/gvmd/gvmd.sock `
    --xml '<get_targets/>'

if ($LASTEXITCODE -ne 0) {
    throw "Greenbone GMP request failed."
}

# Extract the XML response from Docker output.
$xmlText = ($response | Where-Object {
    $_ -match '<get_targets_response'
}) -join "`n"

if (-not $xmlText) {
    throw "No Greenbone XML response received."
}

[xml]$xml = $xmlText

if ($xml.get_targets_response.status -ne '200') {
    throw "Greenbone returned an unsuccessful status."
}

$targets = @($xml.get_targets_response.target)

if ($targets.Count -eq 0 -or -not $targets[0]) {
    Write-Host "No Greenbone targets found."
    return
}

$targets | ForEach-Object {
    [PSCustomObject]@{
        Name = $_.name
        IPAddress = $_.hosts
        TargetID = $_.id
    }
} | Format-Table -AutoSize
