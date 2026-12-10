[CmdletBinding()]
param()

$ErrorActionPreference = "Stop"

$SandboxRoot = $PSScriptRoot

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
    throw "Unexpected synthetic enrollment directory."
}

$Scenario = Get-Content `
    -LiteralPath $ScenarioPath `
    -Raw `
    -Encoding UTF8 |
    ConvertFrom-Json

$PublicationPath = Join-Path $SandboxRoot `
    "output\latest-successful-enrollment.json"

$TracePath = Join-Path $SandboxRoot `
    "synthetic-enrollment.trace"

[System.IO.File]::WriteAllText(
    $TracePath,
    "SYNTHETIC_ENROLLMENT_REACHED",
    [System.Text.UTF8Encoding]::new($false)
)

$AllowedScenarios = @(
    "EnrollmentFailure"
    "AmbiguousRunId"
    "MissingEnrollmentMarker"
    "MismatchedPublication"
    "FailedPublication"
    "StalePublication"
    "UnchangedPublication"
    "AssessmentFailure"
    "MissingAssessmentMarker"
    "ChangedPublication"
    "Success"
)

if ($AllowedScenarios -cnotcontains $Scenario.name) {
    throw "Unknown synthetic scenario."
}

Write-Output "SYNTHETIC ENROLLMENT ONLY"

if ($Scenario.name -ceq "EnrollmentFailure") {
    Write-Output "Simulated enrollment failure"
    exit 7
}

$RunId = "20990101-120000-001"
$PublishedRunId = $RunId
$Status = "SUCCESS"
$CompletedAt = [DateTimeOffset]::UtcNow

switch -CaseSensitive ($Scenario.name) {
    "MismatchedPublication" {
        $PublishedRunId = "20990101-120000-002"
    }

    "FailedPublication" {
        $Status = "FAILED"
    }

    "StalePublication" {
        $CompletedAt = $CompletedAt.AddMinutes(-10)
    }
}

$Publication = [ordered]@{
    schema_version = 1
    run_id = $PublishedRunId
    status = $Status
    completed_at = $CompletedAt.ToString("o")
    manifest_sha256 = ("A" * 64)
    registry_sha256 = ("B" * 64)
}

if ($Scenario.name -cne "UnchangedPublication") {
    [System.IO.File]::WriteAllText(
        $PublicationPath,
        ($Publication | ConvertTo-Json -Compress),
        [System.Text.UTF8Encoding]::new($false)
    )
}

Write-Output "Audit Run ID: $RunId"

if ($Scenario.name -ceq "AmbiguousRunId") {
    Write-Output "Audit Run ID: 20990101-120000-002"
}

if ($Scenario.name -cne "MissingEnrollmentMarker") {
    Write-Output "PASS: Successful enrollment run published."
}

exit 0