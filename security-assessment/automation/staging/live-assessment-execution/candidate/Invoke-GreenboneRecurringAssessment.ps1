[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [switch]$ApproveRecurringKikorioAssessment
)

$ErrorActionPreference = "Stop"

if (-not $ApproveRecurringKikorioAssessment) {
    throw "Explicit assessment approval required."
}

$Root = "C:\greenbone-openvas\automation"
$ComposeRoot = "C:\greenbone-openvas"

$Stage = Join-Path $Root `
    "staging\live-assessment-execution\candidate"

$Enrollment = Join-Path $Stage `
    "Invoke-EndpointEnrollment.ps1"

$SqlPath = Join-Path $Stage `
    "export_greenbone_global_inventory.sql"

$Publication = Join-Path $Root `
    "output\latest-successful-enrollment.json"

$AuditRoot = Join-Path $Root `
    "output\assessment-execution"

$Executions = Join-Path $AuditRoot "executions"

$InvocationId = [guid]::NewGuid().ToString("N")

$Handshake = Join-Path $Stage `
    "handshake-$InvocationId"

$Trusted = @{
    "$Stage\invoke_greenbone_live_assessment.py" = "209FF711C2B70D4B621A9A821F7BA70224BDBB79375E878EC55BD6F9E884BEDE"
    "$Stage\Invoke-EndpointEnrollment.ps1" = "2EF5A02E8E8924D75C512745F6FDB63C9BAB47FB0489632DA4FAC56DB97D38BA"
    "$Stage\greenbone_execution_policy.py" = "2F1E2EFD79E02059BD3507A99038A4C40DEB1AB6929563FB04B469319649F91B"
    "$Stage\greenbone_execution_audit.py" = "A2139BF6BBBAA73CF65CC0F0A97F8160D7BADAD94A8AC8CEA924E0D3F1FA374A"
    "$Stage\greenbone_controlled_submission.py" = "F79C7F50D7522A071CC1A9ED4982D8063FF84375D99F66E1EE33D37C7D1F06EF"
    "$Stage\invoke_greenbone_global_assessment.py" = "4EEA09A178FBA883C8401AC38BB99AE5E2ABB13A4A93AA73398B360023CE132F"
    "$Stage\invoke_greenbone_execution_candidate.py" = "3EF6D1C0B347EE5C59B4FD5F5997CDF15181A08897D8B655971EDA2947822D50"
    "$Stage\greenbone_global_inventory.py" = "3A3F362A72B888F105E4C10013E5B674F78D7B7DEC06289FAEF8F19782F80D20"
    "$Stage\export_greenbone_global_inventory.sql" = "FF8D7C2CDED70B9199AC5CDD3FC59BAE80468F803D647785FAB3C6E5153390D5"
    "$Stage\export_greenbone_task_inventory.py" = "13419F08BD1FCF027C47AB683A839BEF0D8780C4961D64500E8A06134CECA92E"
    "$Root\Invoke-EndpointEnrollment.ps1" = "2992A3735C1E1F81BD45B00D1129E44FDB4DFA54C16CF4D803ABFE18050E9C44"
    "$Root\assessment-policy.json" = "9A303A554FF1B9CE029E86432D92F84118E1F3CED52512854364F2E0EDE0B6EF"
    "$Root\invoke_greenbone_assessments.py" = "56467DF11AE7A918DACC68C56DB1925B3008455EF0511C131D1609A172684B7E"
    "$Root\greenbone_run_reference.py" = "F4BDEDB72BFA48ED0270EA8058B50F60CB98697B4A8A2F9872C0C7B24B930FF5"
    "$Root\create_greenbone_targets.py" = "39BC024D4B5CD61AD7C8A73F14D43B485810BAFFCB412949ABB10564B808814D"
    "$Root\greenbone_target_inventory.py" = "E98615F9B8B22318098918762F05E379A9AD998D6AA0459159FD9CB5372E5AA5"
    "$Root\export_greenbone_targets.py" = "5F717206D82163DB08ADE7E6871B8B0AE3B0366BF303ABA87D09A28A1B2C993A"
    "$Root\approved-endpoints.json" = "D799D1CFF7F76B2F0858398D4897F5972BF20884C8480143B21DB5BCD55DD2A8"
    "$AuditRoot\ledger-identity.json" = "AF157116AE2515B1E5453E76E489E1C53E19C77D8A58041F9644505F088164F8"
}

$WorkflowLock = $null
$SharedLock = $null
$ExecutionJob = $null
$OwnsHandshake = $false

$OriginalLocation = Get-Location
$OriginalEncoding = $OutputEncoding

$Utf8 = [System.Text.UTF8Encoding]::new($false)

function Assert-TrustedFiles {

    foreach ($Entry in $Trusted.GetEnumerator()) {

        $Hash = (
            Get-FileHash `
                -LiteralPath $Entry.Key `
                -Algorithm SHA256
        ).Hash

        if ($Hash -cne $Entry.Value) {
            throw "Trusted dependency changed: $($Entry.Key)"
        }
    }

    Write-Host "PASS: All trusted dependency checksums"
}

function Enter-SharedLock {

    $Deadline = [DateTime]::UtcNow.AddSeconds(30)

    while ($true) {
        try {
            return [System.IO.File]::Open(
                (Join-Path $Root `
                    "greenbone-target-provisioning.lock"),
                "OpenOrCreate",
                "ReadWrite",
                "None"
            )
        }
        catch [System.IO.IOException] {

            $Code = $_.Exception.HResult -band 0xFFFF

            if (
                $Code -notin @(32, 33) -or
                [DateTime]::UtcNow -ge $Deadline
            ) {
                throw
            }

            Start-Sleep -Seconds 2
        }
    }
}

function Get-DatabaseInventory {

    $PreviousPreference = $ErrorActionPreference

    try {
        $ErrorActionPreference = "Continue"
        $global:LASTEXITCODE = $null

        $Result = @(
            Get-Content `
                -LiteralPath $SqlPath `
                -Raw `
                -Encoding UTF8 |
            & docker compose exec `
                -T `
                -u postgres `
                pg-gvm `
                psql `
                -X -w -q -A -t `
                -U postgres `
                -d gvmd `
                -v ON_ERROR_STOP=1 `
                -P pager=off `
                2>&1
        )

        $ExitCode = $global:LASTEXITCODE
    }
    finally {
        $ErrorActionPreference = $PreviousPreference
    }

    if ($null -eq $ExitCode -or $ExitCode -ne 0) {
        throw "Database inventory collection failed."
    }

    $Lines = @(
        $Result |
            ForEach-Object { $_.ToString() } |
            Where-Object { $_.Trim() }
    )

    if ($Lines.Count -ne 1) {
        throw "Unexpected database inventory output."
    }

    $Json = $Lines[0]

    $Evidence = $Json | ConvertFrom-Json

    if (
        $Evidence.schema_version -ne 1 -or
        $Evidence.source -cne "greenbone-postgresql" -or
        $Evidence.database_name -cne "gvmd" -or
        $Evidence.transaction_read_only -ne $true -or
        $Evidence.inventory_unfiltered -ne $true
    ) {
        throw "Invalid database inventory evidence."
    }

    $Collected = [DateTimeOffset]::Parse(
        $Evidence.collected_at
    )

    $Age = (
        [DateTimeOffset]::UtcNow - $Collected
    ).TotalSeconds

    if ($Age -lt 0 -or $Age -gt 60) {
        throw "Database inventory expired."
    }

    return $Json
}

function Get-AssessmentCredential {

    param(
        [string]$Target,
        [string]$ExpectedUsername
    )

    $Credential = Get-StoredCredential -Target $Target

    if (
        $null -eq $Credential -or
        $Credential.UserName -cne $ExpectedUsername
    ) {
        throw "Required credential missing or incorrect."
    }

    $Password = $Credential.GetNetworkCredential().Password

    if ([string]::IsNullOrWhiteSpace($Password)) {
        throw "Credential password missing."
    }

    return @{
        username = $Credential.UserName
        password = $Password
    }
}

function Assert-CurrentPublication {

    if ((
        Get-FileHash `
            -LiteralPath $Publication `
            -Algorithm SHA256
    ).Hash -cne $PublicationHash) {
        throw "Enrollment publication changed."
    }

    if ((
        Get-FileHash `
            -LiteralPath $ReceiptPath `
            -Algorithm SHA256
    ).Hash -cne $ReceiptHash) {
        throw "Invocation receipt changed."
    }
}

try {
    Set-Location $ComposeRoot

    $OutputEncoding = $Utf8

    Write-Host "`n=== Acquire execution locks ==="

    $WorkflowLock = [System.IO.File]::Open(
        (Join-Path $Root `
            "greenbone-assessment-workflow.lock"),
        "OpenOrCreate",
        "ReadWrite",
        "None"
    )

    $SharedLock = Enter-SharedLock

    Assert-TrustedFiles

    if (-not (
        Test-Path -LiteralPath $Executions -PathType Container
    )) {
        throw "Persistent execution history missing."
    }

    # Recurring execution preserves all historical records.
    # The Python execution ledger validates every prior intent
    # and outcome before authorizing another submission.

    $HistoricalExecutions = @(
        Get-ChildItem -LiteralPath $Executions -Force
    )

    if ($HistoricalExecutions.Count -lt 1) {
        throw "Previously established execution history is missing."
    }

    foreach ($HistoricalExecution in $HistoricalExecutions) {

        if (-not $HistoricalExecution.PSIsContainer) {
            throw "Unexpected execution history entry."
        }

        $HistoricalIntent = Join-Path `
            $HistoricalExecution.FullName "intent.json"

        $HistoricalOutcome = Join-Path `
            $HistoricalExecution.FullName "outcome.json"

        if (
            -not (Test-Path -LiteralPath $HistoricalIntent -PathType Leaf) -or
            -not (Test-Path -LiteralPath $HistoricalOutcome -PathType Leaf)
        ) {
            throw "Unresolved execution history. Manual reconciliation required."
        }

        $HistoricalResult = Get-Content `
            -LiteralPath $HistoricalOutcome `
            -Raw |
            ConvertFrom-Json

        if ($HistoricalResult.state -cnotin @(
            "SUBMITTED",
            "ABORTED_BEFORE_SUBMISSION"
        )) {
            throw "Unresolved historical submission. Execution blocked."
        }
    }

    Write-Host "PASS: Existing execution history preserved"
    Write-Host "Historical execution records: $($HistoricalExecutions.Count)"

    $PreviousHash = $null
    $PreviousRun = $null

    if (Test-Path -LiteralPath $Publication) {

        $PreviousHash = (
            Get-FileHash `
                -LiteralPath $Publication `
                -Algorithm SHA256
        ).Hash

        $PreviousRun = [string](
            Get-Content `
                -LiteralPath $Publication `
                -Raw |
            ConvertFrom-Json
        ).run_id
    }

    Write-Host "Invocation ID: $InvocationId"

    $SharedLock.Dispose()
    $SharedLock = $null

    Write-Host "`n=== Fresh invocation-bound enrollment ==="

    $Started = [DateTimeOffset]::UtcNow

    $PreviousPreference = $ErrorActionPreference

    try {
        $ErrorActionPreference = "Continue"
        $global:LASTEXITCODE = $null

        $EnrollmentOutput = @(
            & powershell.exe `
                -NoProfile `
                -NonInteractive `
                -ExecutionPolicy RemoteSigned `
                -File $Enrollment `
                -AssessmentInvocationId $InvocationId `
                2>&1
        )

        $EnrollmentExit = $global:LASTEXITCODE
    }
    finally {
        $ErrorActionPreference = $PreviousPreference
    }

    if ($null -eq $EnrollmentExit -or $EnrollmentExit -ne 0) {
        throw "Fresh enrollment failed."
    }

    $SharedLock = Enter-SharedLock

    Assert-TrustedFiles

    $PublicationHash = (
        Get-FileHash `
            -LiteralPath $Publication `
            -Algorithm SHA256
    ).Hash

    if ($PublicationHash -ceq $PreviousHash) {
        throw "Previous publication reused."
    }

    $Published = Get-Content `
        -LiteralPath $Publication `
        -Raw |
        ConvertFrom-Json

    $RunId = [string]$Published.run_id

    if (
        $Published.status -cne "SUCCESS" -or
        $RunId -cnotmatch '^[0-9]{8}-[0-9]{6}-[0-9]{3}$' -or
        $RunId -ceq $PreviousRun
    ) {
        throw "Invalid enrollment publication."
    }

    $Completed = [DateTimeOffset]::Parse(
        $Published.completed_at
    )

    $Age = (
        [DateTimeOffset]::UtcNow - $Completed
    ).TotalSeconds

    if (
        $Completed -lt $Started -or
        $Age -lt 0 -or
        $Age -gt 60
    ) {
        throw "Fresh publication required."
    }

    $ReceiptPath = Join-Path `
        (Join-Path $Root "output\history\$RunId") `
        "assessment-invocation-$InvocationId.json"

    $ReceiptHash = (
        Get-FileHash `
            -LiteralPath $ReceiptPath `
            -Algorithm SHA256
    ).Hash

    $Receipt = Get-Content `
        -LiteralPath $ReceiptPath `
        -Raw |
        ConvertFrom-Json

    if (
        $Receipt.schema_version -ne 1 -or
        $Receipt.invocation_id -cne $InvocationId -or
        $Receipt.run_id -cne $RunId -or
        $Receipt.status -cne "SUCCESS" -or
        $Receipt.completed_at -cne $Published.completed_at -or
        $Receipt.publication_sha256 -cne $PublicationHash -or
        $Receipt.manifest_sha256 -cne $Published.manifest_sha256 -or
        $Receipt.registry_sha256 -cne $Published.registry_sha256
    ) {
        throw "Invocation receipt authorization failed."
    }

    Write-Host "PASS: Fresh invocation-bound enrollment"
    Write-Host "Enrollment run: $RunId"

    Write-Host "`n=== Load assessment credentials ==="

    Import-Module CredentialManager -ErrorAction Stop

    $Reader = Get-AssessmentCredential `
        -Target "Greenbone-Inventory-Reader" `
        -ExpectedUsername "greenbone-inventory-reader"

    $Provisioner = Get-AssessmentCredential `
        -Target "Greenbone-Scan-Provisioner" `
        -ExpectedUsername "greenbone-scan-provisioner"

    $CredentialJson = @{
        inventory_reader = $Reader
        scan_provisioner = $Provisioner
    } | ConvertTo-Json -Depth 5 -Compress

    $Secrets = @(
        $Reader.password
        $Provisioner.password
    )

    foreach ($Secret in @($Secrets)) {

        $Escaped = ConvertTo-Json `
            -InputObject $Secret `
            -Compress

        $Secrets += $Escaped.Substring(
            1,
            $Escaped.Length - 2
        )
    }

    if (Test-Path -LiteralPath $Handshake) {
        throw "Handshake directory already exists."
    }

    New-Item `
        -ItemType Directory `
        -Path $Handshake |
        Out-Null

    $OwnsHandshake = $true

    Write-Host "`n=== Collect initial database inventory ==="

    $DatabaseJson = Get-DatabaseInventory

    $BundleJson = '{"database_inventory":' +
        $DatabaseJson + ',' +
        $CredentialJson.Substring(1)

    Assert-CurrentPublication

    Write-Host "PASS: Initial database inventory"

    Write-Host "`n=== Start controlled execution controller ==="

    $ContainerName = "greenbone-assessment-$InvocationId"

    $ExecutionJob = Start-Job `
        -ArgumentList @(
            $ComposeRoot,
            $Root,
            $Stage,
            $Executions,
            $Handshake,
            $RunId,
            $InvocationId,
            $ReceiptHash,
            $ContainerName,
            $BundleJson
        ) `
        -ScriptBlock {

            param(
                $ComposeRoot,
                $Root,
                $Stage,
                $Executions,
                $Handshake,
                $RunId,
                $InvocationId,
                $ReceiptHash,
                $ContainerName,
                $BundleJson
            )

            $ErrorActionPreference = "Continue"

            $OutputEncoding = `
                [System.Text.UTF8Encoding]::new($false)

            Set-Location $ComposeRoot

            $global:LASTEXITCODE = $null

            $BundleJson |
                & docker compose run `
                    --rm `
                    --no-deps `
                    -T `
                    --name $ContainerName `
                    -v "${Root}:/automation:ro" `
                    -v "${Stage}:/candidate:ro" `
                    -v "${Executions}:/automation/output/assessment-execution/executions:rw" `
                    -v "${Handshake}:/handshake:rw" `
                    gvm-tools `
                    python3 -u -B `
                    /candidate/invoke_greenbone_live_assessment.py `
                    $RunId `
                    $InvocationId `
                    $ReceiptHash `
                    APPROVE-KIKORIO-ONE-ASSESSMENT `
                    2>&1 |
                ForEach-Object { $_.ToString() }

            $Code = $global:LASTEXITCODE

            if ($null -eq $Code) {
                $Code = -1
            }

            Write-Output "CONTROLLER_EXIT_CODE=$Code"
        }

    $RequestPath = Join-Path $Handshake `
        "database-request.json"

    $ResponsePath = Join-Path $Handshake `
        "database-response.json"

    $HandshakeServiced = $false
    $HandshakeFailed = $false

    Write-Host "`n=== Service final database handshake ==="

    while (
        $ExecutionJob.State -in @(
            "NotStarted",
            "Running"
        )
    ) {

        if (
            -not $HandshakeServiced -and
            -not $HandshakeFailed -and
            (Test-Path -LiteralPath $RequestPath)
        ) {

            try {
                # Allow the controller to finish writing its request.
                Start-Sleep -Milliseconds 250

                $Request = Get-Content `
                    -LiteralPath $RequestPath `
                    -Raw |
                    ConvertFrom-Json

                if (
                    $Request.schema_version -ne 1 -or
                    $Request.invocation_id -cne $InvocationId -or
                    $Request.run_id -cne $RunId -or
                    $Request.nonce -cnotmatch '^[a-f0-9]{32}$'
                ) {
                    throw "Invalid final database request."
                }

                $RequestedAt = [DateTimeOffset]::Parse(
                    $Request.requested_at
                )

                $RequestAge = (
                    [DateTimeOffset]::UtcNow - $RequestedAt
                ).TotalSeconds

                if (
                    $RequestAge -lt 0 -or
                    $RequestAge -gt 30
                ) {
                    throw "Final database request expired."
                }

                Assert-TrustedFiles
                Assert-CurrentPublication

                $FinalDatabaseJson = Get-DatabaseInventory

                $FinalEvidence = `
                    $FinalDatabaseJson | ConvertFrom-Json

                $CollectedAt = [DateTimeOffset]::Parse(
                    $FinalEvidence.collected_at
                )

                if ($CollectedAt -lt $RequestedAt) {
                    throw "Final inventory predates request."
                }

                $ResponseHeader = @{
                    schema_version = 1
                    invocation_id = $InvocationId
                    run_id = $RunId
                    nonce = $Request.nonce
                } | ConvertTo-Json -Compress

                $ResponseJson = `
                    $ResponseHeader.Substring(
                        0,
                        $ResponseHeader.Length - 1
                    ) +
                    ',"database_inventory":' +
                    $FinalDatabaseJson +
                    '}'

                $TempPath = Join-Path $Handshake `
                    "database-response.tmp"

                [System.IO.File]::WriteAllText(
                    $TempPath,
                    $ResponseJson,
                    $Utf8
                )

                [System.IO.File]::Move(
                    $TempPath,
                    $ResponsePath
                )

                $HandshakeServiced = $true

                Write-Host "PASS: Final database response published"
            }
            catch {
                $HandshakeFailed = $true

                Write-Host "FAIL: Final database handshake"

                # Do not publish a response.
                # The Python controller must time out and abort.
            }
        }

        Start-Sleep -Milliseconds 250
    }

    Wait-Job -Job $ExecutionJob | Out-Null

    $JobOutput = @(
        Receive-Job `
            -Job $ExecutionJob `
            -ErrorAction SilentlyContinue
    )

    $SafeLines = @(
        foreach ($Item in $JobOutput) {

            $Line = $Item.ToString()

            foreach ($Secret in $Secrets) {
                if (-not [string]::IsNullOrEmpty($Secret)) {
                    $Line = $Line.Replace(
                        $Secret,
                        "[REDACTED]"
                    )
                }
            }

            $Line
        }
    )

    foreach ($Line in $SafeLines) {
        Write-Host $Line
    }

    $ExitMarkers = @(
        $SafeLines |
            Where-Object {
                $_ -match '^CONTROLLER_EXIT_CODE=-?[0-9]+$'
            }
    )

    if ($ExitMarkers.Count -ne 1) {
        throw "Controller outcome unresolved. Do not retry."
    }

    $ControllerExit = [int](
        $ExitMarkers[0].Split("=")[1]
    )

    Assert-TrustedFiles
    Assert-CurrentPublication

    if (
        $ControllerExit -ne 0 -or
        -not $HandshakeServiced -or
        $HandshakeFailed -or
        $SafeLines -cnotcontains `
            "PASS: Final authorization handshake" -or
        $SafeLines -cnotcontains `
            "PASS: Controlled assessment submitted"
    ) {
        throw "Controlled execution not confirmed. Do not retry."
    }

    Write-Host "`n=== Controlled assessment summary ==="

    Write-Host "Invocation ID: $InvocationId"
    Write-Host "Enrollment run: $RunId"
    Write-Host "Controller exit code: $ControllerExit"
    Write-Host "Final database handshake: PASS"
    Write-Host "Production policy unchanged: True"
    Write-Host "Execution workflow: Recurring assessment"
    Write-Host "PASS: Controlled live assessment submission"

}
finally {

    if ($null -ne $ExecutionJob) {

        # Do not deliberately release the execution locks while
        # the controller job is still running.
        Wait-Job -Job $ExecutionJob |
            Out-Null

        Remove-Job `
            -Job $ExecutionJob `
            -ErrorAction SilentlyContinue
    }

    if ($OwnsHandshake) {

        Write-Host "Handshake evidence retained: $Handshake"
    }

    Remove-Variable `
        -Name Reader, Provisioner, CredentialJson,
              BundleJson, Secrets, EnrollmentOutput,
              JobOutput `
        -ErrorAction SilentlyContinue

    if ($null -ne $SharedLock) {
        $SharedLock.Dispose()
        Write-Host "PASS: Shared execution lock released"
    }

    if ($null -ne $WorkflowLock) {
        $WorkflowLock.Dispose()
        Write-Host "PASS: Assessment workflow lock released"
    }

    $OutputEncoding = $OriginalEncoding

    Set-Location $OriginalLocation
}
