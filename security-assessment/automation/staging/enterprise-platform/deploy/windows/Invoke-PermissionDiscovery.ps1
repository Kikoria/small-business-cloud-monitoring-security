[CmdletBinding()]
param(
    [ValidateRange(1, 300)]
    [int]$MaxEvidenceAgeSeconds = 60
)

$ErrorActionPreference = "Stop"

$Workspace = (
    Resolve-Path (Join-Path $PSScriptRoot "..\..")
).Path

$Deployment = Get-Content `
    -LiteralPath (Join-Path $Workspace "config\deployment.json") `
    -Raw | ConvertFrom-Json

$Policy = Get-Content `
    -LiteralPath (Join-Path $Workspace "config\permission-policy.json") `
    -Raw | ConvertFrom-Json

if (
    $Policy.mode -cne "dry_run" -or
    $Policy.application.enabled -ne $false
) {
    throw "Permission application must remain disabled"
}

$CredentialConfig = $Deployment.greenbone.credentials.inventory

if ($CredentialConfig.provider -cne "windows_credential_manager") {
    throw "Unsupported Windows credential provider"
}

Import-Module CredentialManager -ErrorAction Stop

$Credential = Get-StoredCredential `
    -Target $CredentialConfig.reference

if ($null -eq $Credential) {
    throw "Configured inventory credential unavailable"
}

$PrincipalName = $Credential.UserName

Remove-Variable Credential

if ([string]::IsNullOrWhiteSpace($PrincipalName)) {
    throw "Configured principal name unavailable"
}

$Sql = Get-Content `
    -LiteralPath (
        Join-Path $Workspace "adapters\greenbone\sql\permissions.sql"
    ) `
    -Raw

Push-Location $Deployment.runtime.compose_project_directory

try {
    $ComposeOutput = @(docker compose config --format json)

    if ($global:LASTEXITCODE -ne 0) {
        throw "Compose configuration resolution failed"
    }

    $ComposeConfig = ($ComposeOutput -join "`n") |
        ConvertFrom-Json

    $Candidates = @(
        $ComposeConfig.services.PSObject.Properties |
            Where-Object {
                $_.Value.image -match '(^|/)pg-gvm([:@]|$)'
            }
    )

    if ($Candidates.Count -ne 1) {
        throw "Unable to uniquely resolve database service"
    }

    $DatabaseService = $Candidates[0].Name

    $Runtime = $ComposeConfig.services.PSObject.Properties[
        $Deployment.runtime.tools_service
    ]

    if ($null -eq $Runtime) {
        throw "Configured tools service unavailable"
    }

    $ImageIds = @(
        docker image inspect --format '{{.Id}}' $Runtime.Value.image
    )

    if (
        $global:LASTEXITCODE -ne 0 -or
        $ImageIds.Count -ne 1
    ) {
        throw "Runtime image resolution failed"
    }

    $ImageId = $ImageIds[0].Trim()

    if ($ImageId -cnotmatch '^sha256:[a-f0-9]{64}$') {
        throw "Invalid runtime image identifier"
    }

    Remove-Variable ComposeOutput, ComposeConfig, Candidates, Runtime

    Write-Host "`n=== Collect read-only permission evidence ==="

    $Raw = @(
        $Sql | docker compose exec `
            -T `
            --user postgres `
            $DatabaseService `
            psql `
            -X -q -A -t `
            --no-password `
            --dbname=gvmd `
            --set=ON_ERROR_STOP=1
    )

    if ($global:LASTEXITCODE -ne 0) {
        throw "Permission evidence collection failed"
    }

    if ($Raw.Count -ne 1) {
        throw "Unexpected database evidence output"
    }

    $PreviousEncoding = $OutputEncoding

    try {
        $OutputEncoding = New-Object System.Text.UTF8Encoding($false)

        Write-Host "`n=== Reconcile permission evidence ==="

        $Report = @(
            $Raw[0] | docker run `
                --rm `
                -i `
                --pull never `
                --network none `
                --read-only `
                --env "PYTHONPATH=/workspace:/workspace/src" `
                --mount "type=bind,source=$Workspace,target=/workspace,readonly" `
                --workdir /workspace `
                --entrypoint python3 `
                $ImageId `
                -B -m adapters.greenbone.permission_reconciliation `
                --policy /workspace/config/permission-policy.json `
                --principal "$PrincipalName" `
                --max-age $MaxEvidenceAgeSeconds
        )

        if ($global:LASTEXITCODE -ne 0) {
            throw "Permission reconciliation failed"
        }
    }
    finally {
        $OutputEncoding = $PreviousEncoding
    }

    $Result = ($Report -join "`n") | ConvertFrom-Json

    foreach ($Field in @(
        "permission_application_authorized",
        "assessment_execution_authorized",
        "effective_access_verified",
        "mutations_performed"
    )) {
        if ($Result.$Field -ne $false) {
            throw "Unexpected authorization result: $Field"
        }
    }

    Write-Host "`n=== Integrated reconciliation report ==="

    $Result | ConvertTo-Json -Depth 20

    Write-Host "`n=== Operational summary ==="

    Write-Host "Evidence collected: True"
    Write-Host "Evidence freshness verified: $($Result.evidence_freshness_verified)"
    Write-Host "Relevant permission records: $($Result.relevant_permission_count)"
    Write-Host "Resource count: $($Result.resource_count)"
    Write-Host "Blocker count: $(@($Result.blockers).Count)"
    Write-Host "Effective permissions verified: False"
    Write-Host "Permission application authorized: False"
    Write-Host "Permission changes performed: False"
    Write-Host "New assessments started: 0"

    Write-Host "`nPASS: Integrated read-only permission reconciliation"
}
finally {
    Remove-Variable Raw, Report, Result, PrincipalName `
        -ErrorAction SilentlyContinue

    Pop-Location
}