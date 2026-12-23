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
foreach ($name in 'Test-Instance', 'Test-AgentReady', 'Get-RmRole') {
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
Write-Output 'Pure process-instance checks passed.'
exit 0
