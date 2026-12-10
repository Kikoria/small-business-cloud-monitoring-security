[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)]
    [ValidatePattern('^[0-9]{8}-[0-9]{6}-[0-9]{3}$')]
    [string]$RunId
)

$ErrorActionPreference = "Stop"

$SandboxRoot = Split-Path (
    Split-Path $PSScriptRoot -Parent
) -Parent

$MarkerPath = Join-Path $SandboxRoot ".synthetic-workflow-test"
$ScenarioPath = Join-Path $SandboxRoot "scenario.json"

if (-not (Test-Path -LiteralPath $MarkerPath -PathType Leaf)) {
    throw "Synthetic test marker missing."
}

if (
    [System.IO.File]::ReadAllText($MarkerPath) -cne
    "SYNTHETIC_WORKFLOW_TEST_ONLY"
) {
    throw "Invalid synthetic test marker."
}

if ($SandboxRoot -notmatch '\\sandbox\\[^\\]+$') {
    throw "Unexpected synthetic assessment directory."
}

$Scenario = Get-Content `
    -LiteralPath $ScenarioPath `
    -Raw `
    -Encoding UTF8 |
    ConvertFrom-Json

$PublicationPath = Join-Path $SandboxRoot `
    "output\latest-successful-enrollment.json"

$TracePath = Join-Path $SandboxRoot `
    "synthetic-assessment.trace"

[System.IO.File]::WriteAllText(
    $TracePath,
    "SYNTHETIC_ASSESSMENT_REACHED:$RunId",
    [System.Text.UTF8Encoding]::new($false)
)

Write-Output "SYNTHETIC ASSESSMENT ONLY"

if ($RunId -cne "20990101-120000-001") {
    Write-Output "Unexpected synthetic run identity"
    exit 11
}

$Publication = Get-Content `
    -LiteralPath $PublicationPath `
    -Raw `
    -Encoding UTF8 |
    ConvertFrom-Json

if (
    $Publication.run_id -cne $RunId -or
    $Publication.status -cne "SUCCESS"
) {
    Write-Output "Synthetic publication mismatch"
    exit 12
}

if ($Scenario.name -ceq "AssessmentFailure") {
    Write-Output "Simulated assessment failure"
    exit 9
}

if ($Scenario.name -ceq "ChangedPublication") {
    $Publication.manifest_sha256 = ("C" * 64)

    [System.IO.File]::WriteAllText(
        $PublicationPath,
        ($Publication | ConvertTo-Json -Compress),
        [System.Text.UTF8Encoding]::new($false)
    )
}

Write-Output "Expected enrollment run: $RunId"

if ($Scenario.name -cne "MissingAssessmentMarker") {
    Write-Output "Decision: VALIDATED_DRY_RUN"
}

Write-Output "PASS: Enrollment evidence remains consistent"
Write-Output "Assessment execution authorized: False"
Write-Output "Assessment execution enabled: False"
Write-Output "Greenbone resources modified: False"
Write-Output "Assessments started: 0"
Write-Output "Python exit code: 0"
Write-Output "Assessment dry run: PASSED"

exit 0