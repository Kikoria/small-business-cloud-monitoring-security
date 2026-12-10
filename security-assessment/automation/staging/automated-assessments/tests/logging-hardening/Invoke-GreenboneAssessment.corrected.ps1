[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidatePattern('^[0-9]{8}-[0-9]{6}-[0-9]{3}$')]
    [string]$RunId
)

$ErrorActionPreference = "Stop"

$ProjectRoot = "C:\greenbone-openvas"
$AutomationRoot = Join-Path $ProjectRoot "automation"

$LockPath = Join-Path $AutomationRoot `
    "greenbone-target-provisioning.lock"

$LogDirectory = Join-Path $PSScriptRoot "logs"

$CredentialTarget = "Greenbone-Scan-Provisioner"
$ExpectedUsername = "greenbone-scan-provisioner"

$ExpectedStagingPath = Join-Path $AutomationRoot `
    "staging\automated-assessments"

$OriginalLocation = Get-Location
$OriginalEncoding = $OutputEncoding

$LockHandle = $null
$StoredCredential = $null
$AuthenticationJson = $null
$LogPath = $null
$ExitCode = 1

$TrustedFiles = [ordered]@{
    "staging\automated-assessments\invoke_greenbone_assessments.py" = "56467DF11AE7A918DACC68C56DB1925B3008455EF0511C131D1609A172684B7E"
    "staging\automated-assessments\assessment-policy.json" = "9A303A554FF1B9CE029E86432D92F84118E1F3CED52512854364F2E0EDE0B6EF"
    "greenbone_run_reference.py" = "F4BDEDB72BFA48ED0270EA8058B50F60CB98697B4A8A2F9872C0C7B24B930FF5"
    "create_greenbone_targets.py" = "39BC024D4B5CD61AD7C8A73F14D43B485810BAFFCB412949ABB10564B808814D"
    "greenbone_target_inventory.py" = "E98615F9B8B22318098918762F05E379A9AD998D6AA0459159FD9CB5372E5AA5"
    "approved-endpoints.json" = "D799D1CFF7F76B2F0858398D4897F5972BF20884C8480143B21DB5BCD55DD2A8"
}

function Write-AssessmentLog {
    param(
        [Parameter(Mandatory = $true)]
        [string]$Message
    )

    $Line = "[{0}] {1}" -f (
        Get-Date -Format "yyyy-MM-dd HH:mm:ss.fff"
    ), $Message

    if ($null -eq $LogPath) {
        throw "Assessment audit log path unavailable."
    }

    [System.IO.File]::AppendAllText(
        $LogPath,
        $Line + [Environment]::NewLine,
        [System.Text.UTF8Encoding]::new($false, $true)
    )

    Write-Host $Line
}

function Assert-AssessmentDependencies {
    foreach ($Entry in $TrustedFiles.GetEnumerator()) {

        $Path = Join-Path $AutomationRoot $Entry.Key

        if ((Get-FileHash -LiteralPath $Path).Hash `
            -ne $Entry.Value) {

            throw "Dependency checksum mismatch: $($Entry.Key)"
        }

        Write-AssessmentLog "PASS: $($Entry.Key)"
    }
}

try {
    if ($PSScriptRoot -ine $ExpectedStagingPath) {
        throw "Controller must execute from its staging directory."
    }

    $LockHandle = [System.IO.File]::Open(
        $LockPath,
        [System.IO.FileMode]::OpenOrCreate,
        [System.IO.FileAccess]::ReadWrite,
        [System.IO.FileShare]::None
    )

    New-Item `
        -ItemType Directory `
        -Path $LogDirectory `
        -Force |
        Out-Null

    $InvocationId = [Guid]::NewGuid().ToString("N")

    $LogPath = Join-Path $LogDirectory (
        "assessment-dry-run-$RunId-$InvocationId.log"
    )

    Write-AssessmentLog "Shared execution lock acquired"
    Write-AssessmentLog "Expected enrollment run: $RunId"
    Write-AssessmentLog "Execution mode: dry_run"
    Write-AssessmentLog "Assessment execution enabled: False"

    Assert-AssessmentDependencies

    Import-Module CredentialManager -ErrorAction Stop

    $StoredCredential = Get-StoredCredential `
        -Target $CredentialTarget

    if ($null -eq $StoredCredential) {
        throw "Stored assessment credential missing."
    }

    if ($StoredCredential.UserName -cne $ExpectedUsername) {
        throw "Unexpected assessment credential identity."
    }

    if ([string]::IsNullOrWhiteSpace(
        $StoredCredential.GetNetworkCredential().Password
    )) {
        throw "Stored assessment password is empty."
    }

    Write-AssessmentLog "PASS: Stored credential identity"

    $AuthenticationJson = @{
        username = $StoredCredential.UserName
        password = $StoredCredential.GetNetworkCredential().Password
    } | ConvertTo-Json -Compress

    Set-Location -LiteralPath $ProjectRoot

    $OutputEncoding = [System.Text.UTF8Encoding]::new($false)

    Write-AssessmentLog "Invoking integrated assessment dry run"

    $PreviousNativePreference = $ErrorActionPreference
    $PythonExitCode = 1

    $NativeOutput = $null
    $NativeItem = $null
    $OutputLine = $null
    $SanitizedOutput = $null
    $Password = $null
    $JsonPassword = $null
    $EscapedPassword = $null
    $Secret = $null

    try {
        # Prepare redaction values under terminating
        # error handling before invoking the child.
        $Password = $StoredCredential.GetNetworkCredential().Password

        if ([string]::IsNullOrEmpty($Password)) {
            throw "Assessment redaction password unavailable."
        }

        $JsonPassword = ConvertTo-Json `
            -InputObject $Password `
            -Compress `
            -ErrorAction Stop

        if (
            $JsonPassword.Length -lt 2 -or
            -not $JsonPassword.StartsWith('"') -or
            -not $JsonPassword.EndsWith('"')
        ) {
            throw "Assessment password encoding rejected."
        }

        $EscapedPassword = $JsonPassword.Substring(
            1, $JsonPassword.Length - 2
        )

        if ([string]::IsNullOrEmpty($EscapedPassword)) {
            throw "Assessment escaped password unavailable."
        }

        # Relax error handling only while capturing
        # native process stdout and stderr.
        try {
            $ErrorActionPreference = "Continue"
            $global:LASTEXITCODE = $null

            $NativeOutput = @(
                $AuthenticationJson | & docker compose run `
                    --rm `
                    --no-deps `
                    -T `
                    -e "PYTHONPATH=/automation" `
                    -v "${AutomationRoot}:/automation:ro" `
                    gvm-tools `
                    python3 -B `
                    /automation/staging/automated-assessments/invoke_greenbone_assessments.py `
                    /automation/staging/automated-assessments/assessment-policy.json `
                    $RunId 2>&1
            )

            $PythonExitCode = $global:LASTEXITCODE
        }
        finally {
            $ErrorActionPreference = $PreviousNativePreference
        }

        if ($ErrorActionPreference -ne "Stop") {
            throw "Terminating logging error handling unavailable."
        }

        if ($null -eq $PythonExitCode) {
            throw "Native assessment exit code unavailable."
        }

        # Sanitize the entire captured output before
        # writing anything to the audit log or console.
        $SanitizedOutput = New-Object `
            'System.Collections.Generic.List[string]'

        foreach ($NativeItem in $NativeOutput) {

            $OutputLine = $NativeItem.ToString()

            foreach ($Secret in @(
                $EscapedPassword,
                $Password
            )) {
                $OutputLine = $OutputLine.Replace(
                    $Secret,
                    "[REDACTED]"
                )
            }

            $OutputLine = $OutputLine.Replace(
                [string][char]0,
                "[NUL]"
            )

            # Reject output if a known secret remains.
            foreach ($Secret in @(
                $EscapedPassword,
                $Password
            )) {
                if (
                    $OutputLine.IndexOf(
                        $Secret,
                        [System.StringComparison]::Ordinal
                    ) -ge 0
                ) {
                    throw "Assessment output redaction rejected."
                }
            }

            $SanitizedOutput.Add($OutputLine)
        }

        # Persist sanitized output before displaying it.
        # Any write failure terminates this controller.
        foreach ($OutputLine in $SanitizedOutput) {

            [System.IO.File]::AppendAllText(
                $LogPath,
                $OutputLine + [Environment]::NewLine,
                [System.Text.UTF8Encoding]::new($false, $true)
            )
        }

        foreach ($OutputLine in $SanitizedOutput) {
            Write-Output $OutputLine
        }
    }
    finally {
        $ErrorActionPreference = $PreviousNativePreference

        Remove-Variable `
            NativeOutput, NativeItem, OutputLine, `
            SanitizedOutput, Password, JsonPassword, `
            EscapedPassword, Secret, AuthenticationJson, `
            StoredCredential `
            -ErrorAction SilentlyContinue
    }

    Write-AssessmentLog "Python exit code: $PythonExitCode"

    if ($PythonExitCode -ne 0) {
        $ExitCode = $PythonExitCode
        throw "Integrated assessment dry run rejected."
    }

    Assert-AssessmentDependencies

    Write-AssessmentLog "Assessment dry run: PASSED"
    Write-AssessmentLog "Assessment execution enabled: False"
    Write-AssessmentLog "Assessments started: 0"

    $ExitCode = 0
}
catch {
    # Avoid logging raw exception contents that might
    # include sensitive authentication information.

    Write-Host (
        "Assessment controller failed: " +
        $_.Exception.GetType().FullName
    )

    if ($null -ne $LogPath) {
        try {
            Write-AssessmentLog "Assessment controller failed"
        }
        catch {
            Write-Host "Assessment failure logging unavailable"
        }
    }

    if ($ExitCode -eq 0) {
        $ExitCode = 1
    }
}
finally {
    Remove-Variable AuthenticationJson, StoredCredential `
        -ErrorAction SilentlyContinue

    if ($null -ne $LockHandle) {
        $LockHandle.Dispose()
        $LockHandle = $null

        Write-Host "PASS: Shared execution lock released"
    }

    $OutputEncoding = $OriginalEncoding

    Set-Location -LiteralPath $OriginalLocation.Path
}

Write-Host "Assessment controller exit code: $ExitCode"

exit $ExitCode