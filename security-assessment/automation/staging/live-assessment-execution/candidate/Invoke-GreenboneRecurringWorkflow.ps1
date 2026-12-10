[CmdletBinding()]
param(
    [switch]$ValidateOnly
)

$ErrorActionPreference = "Stop"

$Root = "C:\greenbone-openvas\automation"

$Stage = Join-Path $Root `
    "staging\live-assessment-execution\candidate"

$Wrapper = Join-Path $Stage `
    "Invoke-GreenboneRecurringAssessment.ps1"

$LogRoot = Join-Path $Root `
    "logs\recurring-assessments"

$ExpectedHash = "3B9229F9176EBBAE0C6370E934FFDF98F6FA275F3CDBD2EA7E9DB313565B877C"

$PolicyHash = "9A303A554FF1B9CE029E86432D92F84118E1F3CED52512854364F2E0EDE0B6EF"

$InvocationId = [guid]::NewGuid().ToString("N")

$Timestamp = Get-Date -Format "yyyyMMdd-HHmmss-fff"

$LogPath = Join-Path $LogRoot `
    "recurring-assessment-$Timestamp-$InvocationId.log"

$Utf8 = [System.Text.UTF8Encoding]::new($false)

$OriginalEncoding = $OutputEncoding
$OriginalLocation = Get-Location

$ExitCode = 1
$Secrets = @()
$LogInitialized = $false

function Write-WorkflowLog {

    param([string]$Message)

    $Safe = $Message.Replace(
        [string][char]0,
        "[NUL]"
    )

    foreach ($Secret in $Secrets) {

        if (-not [string]::IsNullOrEmpty($Secret)) {
            $Safe = $Safe.Replace(
                $Secret,
                "[REDACTED]"
            )
        }
    }

    foreach ($Secret in $Secrets) {

        if (
            -not [string]::IsNullOrEmpty($Secret) -and
            $Safe.Contains($Secret)
        ) {
            throw "Credential redaction verification failed."
        }
    }

    $Line = "{0} {1}" -f `
        [DateTimeOffset]::UtcNow.ToString("o"),
        $Safe

    [System.IO.File]::AppendAllText(
        $LogPath,
        $Line + [Environment]::NewLine,
        $Utf8
    )

    Write-Host $Safe
}

try {

    $OutputEncoding = $Utf8

    Set-Location "C:\greenbone-openvas"

    if (-not (
        Test-Path -LiteralPath $LogRoot -PathType Container
    )) {
        New-Item `
            -ItemType Directory `
            -Path $LogRoot `
            -Force |
            Out-Null
    }

    $Stream = [System.IO.File]::Open(
        $LogPath,
        "CreateNew",
        "Write",
        "None"
    )

    try {
        $Stream.Flush($true)
    }
    finally {
        $Stream.Dispose()
    }

    $LogInitialized = $true

    Write-WorkflowLog "Recurring assessment workflow initialized"
    Write-WorkflowLog "Launcher invocation: $InvocationId"

    if ((
        Get-FileHash `
            -LiteralPath $Wrapper `
            -Algorithm SHA256
    ).Hash -cne $ExpectedHash) {
        throw "Recurring wrapper checksum mismatch."
    }

    if ((
        Get-FileHash `
            -LiteralPath (Join-Path $Root "assessment-policy.json") `
            -Algorithm SHA256
    ).Hash -cne $PolicyHash) {
        throw "Production policy checksum mismatch."
    }

    Write-WorkflowLog "PASS: Trusted recurring workflow"

    if ($ValidateOnly) {

        Write-WorkflowLog "PASS: Validation-only mode"
        Write-WorkflowLog "Assessment wrapper executed: False"
        Write-WorkflowLog "New assessments started: 0"

        $ExitCode = 0
    }
    else {

        Import-Module CredentialManager -ErrorAction Stop

        $CredentialTargets = @(
            "Greenbone-Grafana-Inventory",
            "Greenbone-Inventory-Reader",
            "Greenbone-Scan-Provisioner"
        )

        foreach ($Target in $CredentialTargets) {

            $Credential = Get-StoredCredential `
                -Target $Target

            if ($null -eq $Credential) {
                throw "Required workflow credential missing."
            }

            $Secret = $Credential.GetNetworkCredential().Password

            if ([string]::IsNullOrWhiteSpace($Secret)) {
                throw "Required credential password missing."
            }

            $Secrets += $Secret

            $Escaped = ConvertTo-Json `
                -InputObject $Secret `
                -Compress

            $Secrets += $Escaped.Substring(
                1,
                $Escaped.Length - 2
            )
        }

        $Secrets = @(
            $Secrets |
                Sort-Object -Property Length -Descending |
                Select-Object -Unique
        )

        Write-WorkflowLog "PASS: Credential redaction initialized"

        Write-WorkflowLog "Starting recurring assessment wrapper"

        $PreviousPreference = $ErrorActionPreference

        try {

            $ErrorActionPreference = "Continue"

            $global:LASTEXITCODE = $null

            $ChildOutput = @(
                & powershell.exe `
                    -NoProfile `
                    -NonInteractive `
                    -ExecutionPolicy RemoteSigned `
                    -File $Wrapper `
                    -ApproveRecurringKikorioAssessment `
                    2>&1
            )

            $ChildExit = $global:LASTEXITCODE
        }
        finally {
            $ErrorActionPreference = $PreviousPreference
        }

        foreach ($Item in $ChildOutput) {
            Write-WorkflowLog $Item.ToString()
        }

        if ($null -eq $ChildExit) {
            throw "Child execution outcome unresolved."
        }

        Write-WorkflowLog "Assessment wrapper exit code: $ChildExit"

        if ($ChildExit -ne 0) {
            throw "Assessment execution failed or was blocked. No automatic retry."
        }

        if ((
            Get-FileHash `
                -LiteralPath $Wrapper `
                -Algorithm SHA256
        ).Hash -cne $ExpectedHash) {
            throw "Recurring wrapper changed during execution."
        }

        if ((
            Get-FileHash `
                -LiteralPath (Join-Path $Root "assessment-policy.json") `
                -Algorithm SHA256
        ).Hash -cne $PolicyHash) {
            throw "Production policy changed during execution."
        }

        Write-WorkflowLog "PASS: Production policy unchanged"
        Write-WorkflowLog "PASS: Recurring assessment workflow"

        $ExitCode = 0
    }
}
catch {

    $ExitCode = 1

    if ($LogInitialized) {

        try {
            Write-WorkflowLog (
                "FAIL: Workflow terminated. Exception type: " +
                $_.Exception.GetType().Name
            )

            Write-WorkflowLog "Automatic retry performed: False"
        }
        catch {
            Write-Host "FAIL: Workflow logging unavailable"
        }
    }
    else {
        Write-Host "FAIL: Workflow initialization failed"
    }
}
finally {

    Remove-Variable `
        -Name Secrets, Secret, Credential,
              Escaped, ChildOutput `
        -ErrorAction SilentlyContinue

    $OutputEncoding = $OriginalEncoding

    Set-Location $OriginalLocation
}

Write-Host "Workflow log: $LogPath"
Write-Host "Workflow exit code: $ExitCode"

exit $ExitCode
