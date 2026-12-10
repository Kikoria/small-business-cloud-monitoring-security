[CmdletBinding()]
param(
    [ValidateRange(1, 300)]
    [int]$MaxEvidenceAgeSeconds = 60,

    [ValidateRange(60, 3600)]
    [int]$ReviewLifetimeSeconds = 900
)

$ErrorActionPreference = "Stop"

$Workspace = (
    Resolve-Path (Join-Path $PSScriptRoot "..\..")
).Path

$DiscoveryLauncher = Join-Path $PSScriptRoot `
    "Invoke-PermissionDiscovery.ps1"

$DeploymentPath = Join-Path $Workspace `
    "config\deployment.json"

$PolicyPath = Join-Path $Workspace `
    "config\permission-policy.json"

$Deployment = Get-Content `
    -LiteralPath $DeploymentPath `
    -Raw | ConvertFrom-Json

$Policy = Get-Content `
    -LiteralPath $PolicyPath `
    -Raw | ConvertFrom-Json

if (
    $Policy.mode -cne "dry_run" -or
    $Policy.application.enabled -ne $false
) {
    throw "Permission application must remain disabled"
}

$Protected = @{}

Get-ChildItem -LiteralPath $Workspace -Recurse -File |
    Where-Object {
        $_.Extension -in @(".py", ".ps1", ".json", ".sql")
    } |
    ForEach-Object {
        $Protected[$_.FullName] = (
            Get-FileHash `
                -LiteralPath $_.FullName `
                -Algorithm SHA256
        ).Hash
    }

Write-Host "`n=== Resolve configured runtime ==="

Push-Location $Deployment.runtime.compose_project_directory

try {
    $ComposeOutput = @(docker compose config --format json)

    if ($global:LASTEXITCODE -ne 0) {
        throw "Compose configuration resolution failed"
    }

    $ComposeConfig = ($ComposeOutput -join "`n") |
        ConvertFrom-Json

    $Service = $ComposeConfig.services.PSObject.Properties[
        $Deployment.runtime.tools_service
    ]

    if ($null -eq $Service) {
        throw "Configured tools service unavailable"
    }

    $ImageIds = @(
        docker image inspect --format '{{.Id}}' $Service.Value.image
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

    Remove-Variable ComposeOutput, ComposeConfig, Service
}
finally {
    Pop-Location
}

Write-Host "`n=== Collect fresh reconciliation report ==="

# Capture the success output stream only.
# Write-Host diagnostic messages remain separate.

$ReportOutput = @(
    & $DiscoveryLauncher `
        -MaxEvidenceAgeSeconds $MaxEvidenceAgeSeconds
)

$ReportJson = $ReportOutput -join "`n"

if ([string]::IsNullOrWhiteSpace($ReportJson)) {
    throw "Reconciliation report unavailable"
}

$Report = $ReportJson | ConvertFrom-Json

foreach ($Field in @(
    "permission_application_authorized",
    "assessment_execution_authorized",
    "mutations_performed"
)) {
    if (
        $null -eq $Report.PSObject.Properties[$Field] -or
        $Report.$Field -isnot [bool] -or
        $Report.$Field
    ) {
        throw "Unexpected reconciliation authorization"
    }
}

Write-Host "`n=== Generate permission review publication ==="

$PreviousEncoding = $OutputEncoding

try {
    $OutputEncoding = New-Object System.Text.UTF8Encoding($false)

    $PublicationOutput = @(
        $ReportJson | docker run `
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
            -B -m adapters.greenbone.permission_publication `
            --policy /workspace/config/permission-policy.json `
            --max-evidence-age $MaxEvidenceAgeSeconds `
            --lifetime $ReviewLifetimeSeconds
    )

    if ($global:LASTEXITCODE -ne 0) {
        throw "Permission publication generation failed"
    }
}
finally {
    $OutputEncoding = $PreviousEncoding
}

$PublicationJson = $PublicationOutput -join "`n"

$Publication = $PublicationJson | ConvertFrom-Json

foreach ($Field in @(
    "approval_granted",
    "approval_authenticated",
    "executable",
    "permission_application_authorized",
    "assessment_execution_authorized",
    "mutations_performed"
)) {
    if (
        $null -eq $Publication.PSObject.Properties[$Field] -or
        $Publication.$Field -isnot [bool] -or
        $Publication.$Field
    ) {
        throw "Unexpected publication authorization"
    }
}

if (
    $Publication.status -cne
    "PENDING_ADMINISTRATIVE_REVIEW"
) {
    throw "Unexpected publication status"
}

$Identifier = [Guid]::Empty

if (
    -not [Guid]::TryParseExact(
        $Publication.publication_id,
        "D",
        [ref]$Identifier
    ) -or
    $Identifier -eq [Guid]::Empty
) {
    throw "Invalid publication identifier"
}

Write-Host "`n=== Verify protected workspace ==="

foreach ($Path in $Protected.Keys) {
    $Hash = (
        Get-FileHash `
            -LiteralPath $Path `
            -Algorithm SHA256
    ).Hash

    if ($Hash -cne $Protected[$Path]) {
        throw "Protected file changed: $Path"
    }
}

Write-Host "PASS: Existing workspace unchanged"

# Publication destination is derived from deployment configuration.

$OutputSetting = [string]$Deployment.paths.output

if (
    [string]::IsNullOrWhiteSpace($OutputSetting) -or
    [System.IO.Path]::IsPathRooted($OutputSetting)
) {
    throw "Invalid configured output directory"
}

$OutputRoot = [System.IO.Path]::GetFullPath(
    (Join-Path $Workspace $OutputSetting)
)

$WorkspacePrefix = $Workspace.TrimEnd('\') + '\'

if (
    -not $OutputRoot.StartsWith(
        $WorkspacePrefix,
        [System.StringComparison]::OrdinalIgnoreCase
    )
) {
    throw "Output directory escapes workspace"
}

$ReviewDirectory = Join-Path $OutputRoot `
    "permission-reviews"

# Reject existing reparse points along the publication path.

$Current = $ReviewDirectory

while ($Current.Length -ge $Workspace.Length) {
    if (Test-Path -LiteralPath $Current) {
        $Item = Get-Item -LiteralPath $Current -Force

        if (
            ($Item.Attributes -band
            [System.IO.FileAttributes]::ReparsePoint) -ne 0
        ) {
            throw "Reparse point in publication path"
        }
    }

    if ($Current -ieq $Workspace) {
        break
    }

    $Current = Split-Path -Parent $Current
}

$null = New-Item `
    -ItemType Directory `
    -Path $ReviewDirectory `
    -Force

$Destination = Join-Path $ReviewDirectory `
    "$($Identifier.ToString('D')).json"

$Temporary = Join-Path $ReviewDirectory `
    "$($Identifier.ToString('D')).pending"

$Utf8 = New-Object System.Text.UTF8Encoding($false)

$TemporaryCreated = $false

try {
    $Stream = [System.IO.File]::Open(
        $Temporary,
        [System.IO.FileMode]::CreateNew
    )

    $TemporaryCreated = $true

    try {
        $Bytes = $Utf8.GetBytes($PublicationJson)

        $Stream.Write($Bytes, 0, $Bytes.Length)
        $Stream.Flush($true)
    }
    finally {
        $Stream.Dispose()
    }

    # Same-directory publication; existing files are not replaced.

    [System.IO.File]::Move(
        $Temporary,
        $Destination
    )

    $TemporaryCreated = $false
}
finally {
    if (
        $TemporaryCreated -and
        (Test-Path -LiteralPath $Temporary)
    ) {
        Remove-Item -LiteralPath $Temporary -Force
    }
}

Write-Host "`n=== Permission initialization proposals ==="

$Publication.plan.proposals |
    Group-Object operation |
    Sort-Object Name |
    Select-Object Name, Count |
    Format-Table -AutoSize

Write-Host "`n=== Withheld resource reasons ==="

$Publication.plan.withheld_resources |
    Group-Object reason |
    Sort-Object Name |
    Select-Object Name, Count |
    Format-Table -AutoSize

Write-Host "`n=== Outstanding blockers ==="

$Publication.plan.blockers |
    ForEach-Object {
        Write-Host "- $_"
    }

Write-Host "`n=== Publication summary ==="

Write-Host "Publication ID: $($Publication.publication_id)"
Write-Host "Status: $($Publication.status)"
Write-Host "Publication path: $Destination"
Write-Host "Publication SHA256: $($Publication.publication_sha256)"
Write-Host "Plan SHA256: $($Publication.plan_sha256)"
Write-Host "Review lifetime: $ReviewLifetimeSeconds seconds"
Write-Host "Proposals: $(@($Publication.plan.proposals).Count)"
Write-Host "Withheld resources: $(@($Publication.plan.withheld_resources).Count)"
Write-Host "Administrative approval granted: False"
Write-Host "Executable permission plan: False"
Write-Host "Permission application authorized: False"
Write-Host "Permission changes performed: False"
Write-Host "Roles created: 0"
Write-Host "New assessments started: 0"

Write-Host "`nPASS: Live permission review publication"