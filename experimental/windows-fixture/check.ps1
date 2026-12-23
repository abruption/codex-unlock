<#
Static gate for the Windows fixture: parses lab.ps1 and compiles WinLockLab.cs
with Add-Type. It creates no fixture files, starts no agents, and takes no
locks. Passing it says nothing about lock semantics.

  powershell -NoProfile -NonInteractive -File check.ps1
#>
$ErrorActionPreference = 'Stop'
$failed = $false

foreach ($script in 'lab.ps1', 'check.ps1') {
    $tokens = $null
    $errors = $null
    $parsed = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path $PSScriptRoot $script), [ref]$tokens, [ref]$errors)
    if ($script -eq 'lab.ps1') { $lab = $parsed }
    if ($errors.Count -gt 0) {
        $failed = $true
        foreach ($e in $errors) { Write-Output ("parse error {0}:{1}: {2}" -f $script, $e.Extent.StartLineNumber, $e.Message) }
    } else {
        Write-Output "parse ok: $script"
    }
}

try {
    Add-Type -Path (Join-Path $PSScriptRoot 'WinLockLab.cs')
    Write-Output 'compile ok: WinLockLab.cs'
} catch {
    $failed = $true
    Write-Output ('compile error: ' + $_.Exception.Message)
}

if ($failed) { exit 1 }

# Import only the pure comparison functions. Never run the orchestrator.
foreach ($name in 'Test-FixturePid', 'Test-Instance', 'Test-AgentReady', 'Get-RmRole', 'Label-Rm',
    'Test-ExitLineAllowed', 'Test-FixtureReply', 'Test-ReleaseOpen', 'Test-ReleaseSample',
    'Test-CompletedBytes', 'Get-ReleaseVerdict') {
    $fn = $lab.Find({
        param($node)
        $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq $name
    }, $true)
    if ($null -eq $fn) { throw "Missing fixture predicate $name" }
    . ([scriptblock]::Create($fn.Extent.Text))
}

$time = [long]::Parse('134000000000000001')
$packet = '{"ready":true,"pid":42,"start":134000000000000001}' | ConvertFrom-Json
if (-not (Test-AgentReady $packet 42 $time)) { throw 'ready FILETIME was not exact' }
if ((Test-AgentReady $packet 41 $time) -or (Test-AgentReady $packet 42 ($time - 1))) {
    throw 'ready must bind PID and creation time'
}
$self = [pscustomobject]@{ Name = 'orchestrator'; Pid = 42; Start = $time }
$agent = [pscustomobject]@{ Name = 'writer'; Pid = 43; Start = $time + 1 }
$controls = @($self, $agent)
$candidate = [pscustomobject]@{ pid = 42; startFiletime = $time }
if ((Get-RmRole $candidate $controls) -ne 'orchestrator') { throw 'exact orchestrator missing' }
if ((Get-RmRole $candidate @($self, $self)) -ne 'unknown') { throw 'ambiguous control binding accepted' }
foreach ($bad in $null, 0, -1, ($time - 1), ([double]$time), ([string]$time)) {
    $candidate.startFiletime = $bad
    $packet.start = $bad
    if ((Get-RmRole $candidate $controls) -ne 'unknown' -or (Test-AgentReady $packet 42 $time)) {
        throw 'stale or malformed start treated as an exact match'
    }
}
$candidate.startFiletime = $agent.Start
$candidate.pid = '43'
if ((Get-RmRole $candidate $controls) -ne 'unknown') { throw 'coerced PID accepted' }
$candidate.pid = 43
if ((Get-RmRole $candidate $controls) -ne 'writer') { throw 'exact agent missing' }
$candidate.pid = 44
if ((Get-RmRole $candidate $controls) -ne 'other') { throw 'unrelated opener mislabeled' }
$SelfStart = $time
$Agents = New-Object System.Collections.Generic.List[object]
$Agents.Add($agent)
$normal = Label-Rm ([pscustomobject]@{ ok = $true; complete = $true; processes = @(
    [pscustomobject]@{ pid = $PID; startFiletime = $SelfStart },
    [pscustomobject]@{ pid = 43; startFiletime = $agent.Start }
) })
if ($normal.processes[0].role -ne 'orchestrator' -or $normal.processes[1].role -ne 'writer' -or
    $normal.interpretation -ne 'opener_candidates_only') { throw 'exact opener roles lost' }
$empty = Label-Rm ([pscustomobject]@{ ok = $true; complete = $true; processes = @() })
if ($empty.count -ne 0 -or -not $empty.ok) { throw 'empty opener list rejected' }
if ((Label-Rm ([pscustomobject]@{ ok = $true; complete = $true; processes = 'invalid' })).ok -ne $false) {
    throw 'invalid opener list accepted'
}
foreach ($bad in $null, 'bad', $time) {
    $listed = [pscustomobject]@{ ok = $true; complete = $true; processes = @(
        [pscustomobject]@{ pid = 43; startFiletime = $agent.Start },
        [pscustomobject]@{ pid = 43; startFiletime = $bad }
    ) }
    $labels = Label-Rm $listed
    if ($labels.count -ne 2 -or $labels.processes[0].role -ne 'unknown' -or
        $labels.processes[1].role -ne 'unknown') { throw 'duplicate process lost or labeled' }
}
foreach ($field in 'ok', 'complete') {
    foreach ($bad in 'true', 1, $null) {
        $listed = [pscustomobject]@{ ok = $true; complete = $true; processes = @() }
        $listed.$field = $bad
        if ((Label-Rm $listed).ok -ne $false) { throw 'untyped Restart Manager response accepted' }
    }
}
if (-not (Test-ExitLineAllowed ([pscustomobject]@{ EofOnly = $false }))) { throw 'E3 exit line blocked' }
if ((Test-ExitLineAllowed ([pscustomobject]@{ EofOnly = $true; Start = $null })) -or
    (Test-ExitLineAllowed ([pscustomobject]@{}))) { throw 'exit line allowed for EOF-only or untyped agent' }
$listed = [pscustomobject]@{ ok = $true; complete = $true; processes = @(
    [pscustomobject]@{ pid = 43; startFiletime = $agent.Start; role = 'writer' }
) }
if ((Label-Rm $listed).ok -ne $false) { throw 'pre-labelled opener accepted' }
$listed = [pscustomobject]@{ ok = $true; complete = $true; processes = @(); error = 'synthetic' }
if ((Label-Rm $listed).ok -ne $false) { throw 'conflicting error on opener list accepted' }
Write-Output 'Pure process-instance checks passed.'

$bytes = [Text.Encoding]::UTF8.GetBytes('{"type":"event_msg","payload":{"type":"task_complete"}}' + "`n")
$sha = [Security.Cryptography.SHA256]::Create()
try { $hash = [BitConverter]::ToString($sha.ComputeHash($bytes)).Replace('-', '').ToLowerInvariant() }
finally { $sha.Dispose() }
if ($hash -cne '0bf0993e618ef91db92d0012cb5be167a0aa4635d53e5bda692c3b7be531795f') {
    throw 'fixed completed transcript changed'
}
$values = @{ ok = $true; state = 'free'; sha256 = $hash; bytes = $bytes.Length }
$number = 0
foreach ($key in 'directoryId', 'guardId', 'threadId', 'transcriptId') {
    $number++
    $values[$key] = '0000000000000001:' + $number.ToString('x32')
}
$baseline = $values.Clone()
$baseline.state = 'held'
$held = [pscustomobject]$baseline
$free = [pscustomobject]$values
$exitData = [pscustomobject]@{ stdinEof = $true; sameInstance = $true; exitCode = 0 }
$opened = [pscustomobject]@{ ok = $true; fileId = $held.threadId; attributes = 32; tagWin32 = 0; idWin32 = 0; reparseTag = 0 }
if (-not (Test-ReleaseOpen $opened)) { throw 'valid open rejected' }
foreach ($field in 'tagWin32', 'idWin32', 'reparseTag', 'attributes') {
    $badOpen = $opened.PSObject.Copy()
    $badOpen.$field = 0x400
    if (Test-ReleaseOpen $badOpen) { throw 'contradictory open accepted' }
}
$opened | Add-Member -NotePropertyName exception -NotePropertyValue 'synthetic'
if (Test-ReleaseOpen $opened) { throw 'exception accepted in successful reply' }
if ((Get-ReleaseVerdict $held $exitData $free $free) -ne 'match') { throw 'valid EOF fixture rejected' }
if ((Get-ReleaseVerdict $free $exitData $free $free) -ne 'incomplete' -or
    (Get-ReleaseVerdict $held $null $free $free) -ne 'incomplete') { throw 'missing baseline or EOF evidence accepted' }
foreach ($key in 'stdinEof', 'sameInstance') {
    $denied = $exitData.PSObject.Copy()
    $denied.$key = $false
    if ((Get-ReleaseVerdict $held $denied $free $free) -ne 'incomplete') { throw 'missing action binding accepted' }
}
$changed = $values.Clone()
$changed.sha256 = '0' * 64
if ((Get-ReleaseVerdict $held $exitData $free ([pscustomobject]$changed)) -ne 'mismatch') {
    throw 'measured transcript change must mismatch'
}
$aliased = $values.Clone()
$aliased.threadId = $aliased.guardId
if ((Get-ReleaseVerdict $held $exitData ([pscustomobject]$aliased) $free) -ne 'incomplete') {
    throw 'aliased guard and thread accepted'
}
foreach ($key in $values.Keys) {
    $invalid = $values.Clone()
    $invalid.Remove($key)
    if ((Get-ReleaseVerdict $held $exitData ([pscustomobject]$invalid) $free) -ne 'incomplete') {
        throw 'missing W5 evidence accepted'
    }
    if ($key -like '*Id') { $invalid[$key] = '0000000000000002:' + (9).ToString('x32') }
    elseif ($key -eq 'bytes') { $invalid[$key] = 4097 }
    elseif ($key -eq 'sha256') { $invalid[$key] = '0' * 64 }
    elseif ($key -eq 'ok') { $invalid[$key] = 'true' }
    else { $invalid[$key] = 'held' }
    if ((Get-ReleaseVerdict $held $exitData $free ([pscustomobject]$invalid)) -eq 'match') {
        throw 'changed W5 evidence accepted'
    }
}
foreach ($key in 'stdinEof', 'sameInstance', 'exitCode') {
    $badExit = $exitData.PSObject.Copy()
    $badExit.$key = '0'
    if ((Get-ReleaseVerdict $held $badExit $free $free) -ne 'incomplete') { throw 'untyped exit evidence accepted' }
}
if ((Get-ReleaseVerdict $held $exitData $free $null) -ne 'incomplete' -or
    (Get-ReleaseVerdict $held $exitData $held $free) -ne 'mismatch') { throw 'unconfirmed release accepted' }
$failedExit = [pscustomobject]@{ stdinEof = $true; sameInstance = $true; exitCode = 7 }
if ((Get-ReleaseVerdict $held $failedExit $free $free) -ne 'mismatch') { throw 'failed exit accepted' }
foreach ($key in 'exception', 'win32', 'complete') {
    $bad = $values.Clone()
    $bad[$key] = $false
    if ((Get-ReleaseVerdict $held $exitData ([pscustomobject]$bad) $free) -ne 'incomplete') {
        throw 'contradictory status accepted'
    }
}
Write-Output 'Pure EOF sample comparisons passed.'
exit 0
