[CmdletBinding()]
param()

$ErrorActionPreference = "Stop"

$Root = "C:\greenbone-openvas\automation"
$Stage = Join-Path $Root "staging\automated-assessments"

$EnrollmentPath = Join-Path $Root "Invoke-EndpointEnrollment.ps1"
$AssessmentPath = Join-Path $Stage "Invoke-GreenboneAssessment.ps1"
$PolicyPath = Join-Path $Stage "assessment-policy.json"

$PublicationPath = Join-Path $Root `
    "output\latest-successful-enrollment.json"

$SharedLockPath = Join-Path $Root `
    "greenbone-target-provisioning.lock"

$WorkflowLockPath = Join-Path $Root `
    "greenbone-assessment-workflow.lock"

$LogDirectory = Join-Path $Stage "logs"

$PowerShellPath = Join-Path $env:SystemRoot `
    "System32\WindowsPowerShell\v1.0\powershell.exe"

$WorkflowLock = $null
$SharedLock = $null
$LogPath = $null
$ExitCode = 1
$RunId = $null

$TrustedFiles = [ordered]@{
    "staging\automated-assessments\Invoke-GreenboneAssessment.ps1" = "F0E850C99FBC6B0CBF463A76FF03806B24E835EB925B03BF3D84AF7001CA56E2"
    "staging\automated-assessments\invoke_greenbone_assessments.py" = "56467DF11AE7A918DACC68C56DB1925B3008455EF0511C131D1609A172684B7E"
    "staging\automated-assessments\assessment-policy.json" = "9A303A554FF1B9CE029E86432D92F84118E1F3CED52512854364F2E0EDE0B6EF"
    "Invoke-EndpointEnrollment.ps1" = "2992A3735C1E1F81BD45B00D1129E44FDB4DFA54C16CF4D803ABFE18050E9C44"
    "export_greenbone_targets.py" = "5F717206D82163DB08ADE7E6871B8B0AE3B0366BF303ABA87D09A28A1B2C993A"
    "greenbone_run_reference.py" = "F4BDEDB72BFA48ED0270EA8058B50F60CB98697B4A8A2F9872C0C7B24B930FF5"
    "create_greenbone_targets.py" = "39BC024D4B5CD61AD7C8A73F14D43B485810BAFFCB412949ABB10564B808814D"
    "greenbone_target_inventory.py" = "E98615F9B8B22318098918762F05E379A9AD998D6AA0459159FD9CB5372E5AA5"
    "approved-endpoints.json" = "D799D1CFF7F76B2F0858398D4897F5972BF20884C8480143B21DB5BCD55DD2A8"
}

function Write-WorkflowLog {
    param([Parameter(Mandatory=$true)][string]$Message)

    $Line = "[{0}] {1}" -f `
        (Get-Date -Format "yyyy-MM-dd HH:mm:ss.fff"),
        $Message

    if ($null -ne $LogPath) {
        [System.IO.File]::AppendAllText(
            $LogPath,
            $Line + [Environment]::NewLine,
            [System.Text.UTF8Encoding]::new($false)
        )
    }

    Write-Host $Line
}

function Assert-WorkflowDependencies {
    foreach ($Entry in $TrustedFiles.GetEnumerator()) {
        $Path = Join-Path $Root $Entry.Key

        if ((Get-FileHash -LiteralPath $Path).Hash `
            -ne $Entry.Value) {

            throw "Workflow dependency checksum mismatch: $($Entry.Key)"
        }

        Write-WorkflowLog "PASS: $($Entry.Key)"
    }
}

function Get-SharedExecutionLock {
    $Timer = [System.Diagnostics.Stopwatch]::StartNew()

    while ($true) {
        try {
            return [System.IO.File]::Open(
                $SharedLockPath,
                [System.IO.FileMode]::OpenOrCreate,
                [System.IO.FileAccess]::ReadWrite,
                [System.IO.FileShare]::None
            )
        }
        catch {
            $Cause = $_.Exception.GetBaseException()

            if (-not ($Cause -is [System.IO.IOException])) {
                throw
            }

            $Win32Code = $Cause.HResult -band 0xFFFF

            if ($Win32Code -notin @(32, 33)) {
                throw
            }

            if ($Timer.Elapsed.TotalSeconds -ge 30) {
                throw "Shared execution lock wait timed out."
            }

            Start-Sleep -Seconds 2
        }
    }
}

try {
    if ($PSScriptRoot -ine $Stage) {
        throw "Unexpected workflow execution directory."
    }

    $WorkflowLock = [System.IO.File]::Open(
        $WorkflowLockPath,
        [System.IO.FileMode]::OpenOrCreate,
        [System.IO.FileAccess]::ReadWrite,
        [System.IO.FileShare]::None
    )

    $WorkflowId = (
        Get-Date -Format "yyyyMMdd-HHmmss-fff"
    ) + "-" + [Guid]::NewGuid().ToString("N")

    $LogPath = Join-Path $LogDirectory (
        "assessment-workflow-$WorkflowId.log"
    )

    Write-WorkflowLog "Workflow lock acquired"
    Write-WorkflowLog "Workflow ID: $WorkflowId"
    Write-WorkflowLog "Execution mode: dry_run"
    Write-WorkflowLog "Assessment execution enabled: False"

    Write-WorkflowLog "Stage 1: Dependency validation"

    Assert-WorkflowDependencies

    $Policy = Get-Content `
        -LiteralPath $PolicyPath `
        -Raw `
        -Encoding UTF8 |
        ConvertFrom-Json

    if (
        $Policy.execution_mode -cne "dry_run" -or
        $Policy.assessment_execution_enabled -isnot [bool] -or
        $Policy.assessment_execution_enabled -ne $false
    ) {
        throw "Workflow requires disabled assessment execution."
    }

    Write-WorkflowLog "PASS: Dry-run policy"

    Write-WorkflowLog "Stage 2: Shared lock preflight"

    $SharedLock = Get-SharedExecutionLock

    $PreviousPublicationHash = $null

    if (Test-Path -LiteralPath $PublicationPath) {
        $PreviousPublicationHash = (
            Get-FileHash -LiteralPath $PublicationPath
        ).Hash
    }

    $SharedLock.Dispose()
    $SharedLock = $null

    Write-WorkflowLog "PASS: Shared lock preflight"
    Write-WorkflowLog "Shared lock released before enrollment"

    Write-WorkflowLog "Stage 3: Fresh endpoint enrollment"

    $EnrollmentStarted = [DateTimeOffset]::UtcNow

    $PreviousPreference = $ErrorActionPreference

    try {
        $ErrorActionPreference = "Continue"

        $EnrollmentOutput = @(
            & $PowerShellPath `
                -NoProfile `
                -NonInteractive `
                -ExecutionPolicy RemoteSigned `
                -File $EnrollmentPath 2>&1
        )

        $EnrollmentExitCode = $LASTEXITCODE
    }
    finally {
        $ErrorActionPreference = $PreviousPreference
    }

    Write-WorkflowLog "Enrollment exit code: $EnrollmentExitCode"

    if ($EnrollmentExitCode -ne 0) {
        $ExitCode = $EnrollmentExitCode
        throw "Endpoint enrollment failed."
    }

    $EnrollmentText = (
        ($EnrollmentOutput | ForEach-Object {
            $_.ToString()
        }) -join "`n"
    )

    $PublishedRunMatches = [regex]::Matches(
        $EnrollmentText,
        '(?m)^Audit Run ID:\s*([0-9]{8}-[0-9]{6}-[0-9]{3})\s*$'
    )

    $ReportedRunIds = @(
        $PublishedRunMatches |
            ForEach-Object {
                $_.Groups[1].Value
            } |
            Select-Object -Unique
    )

    if ($ReportedRunIds.Count -ne 1) {
        throw "Enrollment output run identity is ambiguous."
    }

    $RunId = [string]$ReportedRunIds[0]

    if (-not $EnrollmentText.Contains(
        "PASS: Successful enrollment run published."
    )) {
        throw "Enrollment publication success marker missing."
    }

    Remove-Variable EnrollmentOutput, EnrollmentText `
        -ErrorAction SilentlyContinue

    Write-WorkflowLog "Enrollment run ID: $RunId"
    Write-WorkflowLog "PASS: Fresh endpoint enrollment"

    Write-WorkflowLog "Stage 4: Publication validation"

    $SharedLock = Get-SharedExecutionLock

    $PublicationHash = (
        Get-FileHash -LiteralPath $PublicationPath
    ).Hash

    if ($PublicationHash -eq $PreviousPublicationHash) {
        throw "Enrollment publication was not refreshed."
    }

    $Publication = Get-Content `
        -LiteralPath $PublicationPath `
        -Raw `
        -Encoding UTF8 |
        ConvertFrom-Json

    if ($Publication.status -cne "SUCCESS") {
        throw "Enrollment publication is not SUCCESS."
    }

    if ([string]$Publication.run_id -cne $RunId) {
        throw "Publication does not match child enrollment run."
    }

    $CompletedAt = [DateTimeOffset]::Parse(
        [string]$Publication.completed_at
    )

    $PublicationAge = (
        [DateTimeOffset]::UtcNow - $CompletedAt
    ).TotalSeconds

    if (
        $CompletedAt -lt $EnrollmentStarted -or
        $PublicationAge -lt 0 -or
        $PublicationAge -gt 60
    ) {
        throw "Enrollment publication freshness rejected."
    }

    Assert-WorkflowDependencies

    Write-WorkflowLog "PASS: Exact enrollment run binding"

    Write-WorkflowLog (
        "Publication age: {0:N2} seconds" -f $PublicationAge
    )

    Write-WorkflowLog "PASS: Fresh successful publication"

    $SharedLock.Dispose()
    $SharedLock = $null

    Write-WorkflowLog "Shared lock released before assessment"

    Write-WorkflowLog "Stage 5: Assessment dry run"

    $PreviousPreference = $ErrorActionPreference

    try {
        $ErrorActionPreference = "Continue"

        $AssessmentOutput = @(
            & $PowerShellPath `
                -NoProfile `
                -NonInteractive `
                -ExecutionPolicy RemoteSigned `
                -File $AssessmentPath `
                -RunId $RunId 2>&1
        )

        $AssessmentExitCode = $LASTEXITCODE
    }
    finally {
        $ErrorActionPreference = $PreviousPreference
    }

    Write-WorkflowLog "Assessment exit code: $AssessmentExitCode"

    if ($AssessmentExitCode -ne 0) {
        $ExitCode = $AssessmentExitCode
        throw "Assessment controller rejected execution."
    }

    $AssessmentText = (
        ($AssessmentOutput | ForEach-Object {
            $_.ToString()
        }) -join "`n"
    )

    $RequiredMarkers = @(
        "Expected enrollment run: $RunId"
        "Decision: VALIDATED_DRY_RUN"
        "PASS: Enrollment evidence remains consistent"
        "Assessment execution authorized: False"
        "Assessment execution enabled: False"
        "Greenbone resources modified: False"
        "Assessments started: 0"
        "Python exit code: 0"
        "Assessment dry run: PASSED"
    )

    foreach ($Marker in $RequiredMarkers) {
        if (-not $AssessmentText.Contains($Marker)) {
            throw "Required assessment result marker missing."
        }

        Write-WorkflowLog "Verified assessment marker: $Marker"
    }

    if ($AssessmentText -match `
        'ASSESSMENT BLOCKED:|Assessment controller failed') {

        throw "Unexpected assessment failure marker."
    }

    Remove-Variable AssessmentOutput, AssessmentText `
        -ErrorAction SilentlyContinue

    Write-WorkflowLog "PASS: Assessment dry-run result"

    Write-WorkflowLog "Stage 6: Final consistency validation"

    $SharedLock = Get-SharedExecutionLock

    if ((Get-FileHash -LiteralPath $PublicationPath).Hash `
        -ne $PublicationHash) {

        throw "Enrollment publication changed during workflow."
    }

    Assert-WorkflowDependencies

    Write-WorkflowLog "PASS: Enrollment publication unchanged"
    Write-WorkflowLog "PASS: Protected dependencies unchanged"

    $SharedLock.Dispose()
    $SharedLock = $null

    Write-WorkflowLog "PASS: Final shared lock released"
    Write-WorkflowLog "Workflow decision: VALIDATED_DRY_RUN"
    Write-WorkflowLog "Assessment execution enabled: False"
    Write-WorkflowLog "Assessments started: 0"
    Write-WorkflowLog "PASS: Assessment workflow completed"

    $ExitCode = 0
}
catch {
    if ($ExitCode -eq 0) {
        $ExitCode = 1
    }

    $FailureType = $_.Exception.GetType().FullName

    $AllowedFailureReasons = @(
        "Shared execution lock wait timed out."
        "Unexpected workflow execution directory."
        "Workflow requires disabled assessment execution."
        "Endpoint enrollment failed."
        "Enrollment output run identity is ambiguous."
        "Enrollment publication success marker missing."
        "Enrollment publication was not refreshed."
        "Enrollment publication is not SUCCESS."
        "Publication does not match child enrollment run."
        "Enrollment publication freshness rejected."
        "Assessment controller rejected execution."
        "Required assessment result marker missing."
        "Unexpected assessment failure marker."
        "Enrollment publication changed during workflow."
    )

    $FailureReason = "Unexpected workflow error; raw details withheld."

    $CandidateReason = $_.Exception.Message

    if ($AllowedFailureReasons -ccontains $CandidateReason) {
        $FailureReason = $CandidateReason
    }

    Write-Host "Assessment workflow failed: $FailureType"
    Write-Host "Failure reason: $FailureReason"

    if ($null -ne $LogPath) {
        try {
            Write-WorkflowLog "Assessment workflow failed"
            Write-WorkflowLog "Failure type: $FailureType"
            Write-WorkflowLog "Failure reason: $FailureReason"
        }
        catch {
            Write-Host "Workflow failure logging unavailable"
        }
    }
}
finally {
    Remove-Variable EnrollmentOutput, EnrollmentText,
        AssessmentOutput, AssessmentText `
        -ErrorAction SilentlyContinue

    if ($null -ne $SharedLock) {
        $SharedLock.Dispose()
        $SharedLock = $null

        Write-Host "PASS: Shared execution lock released"
    }

    if ($null -ne $WorkflowLock) {
        try {
            if ($null -ne $LogPath) {
                Write-WorkflowLog "Workflow exit code: $ExitCode"
            }
        }
        catch {
            $ExitCode = 1
            Write-Host "Final workflow logging failed"
        }
        finally {
            $WorkflowLock.Dispose()
            $WorkflowLock = $null

            Write-Host "PASS: Workflow lock released"
        }
    }
}

Write-Host "Assessment workflow exit code: $ExitCode"
exit $ExitCode