$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false
Set-StrictMode -Version Latest

$root = $env:CODEX_NPM_SMOKE_ROOT
$version = $env:CODEX_NPM_SMOKE_VERSION
$backendVersion = $env:CODEX_NPM_SMOKE_BACKEND
$node = $env:CODEX_NPM_SMOKE_NODE
$npm = Join-Path (Split-Path -Parent $node) 'npm.cmd'
if (-not (Test-Path -LiteralPath $npm -PathType Leaf)) { throw 'Use a Node.js distribution with npm.cmd alongside node.exe' }
$initialPath = $env:Path
$cmdHost = Join-Path $env:SystemRoot 'System32/cmd.exe'
$legacyPowerShell = Join-Path $env:SystemRoot 'System32/WindowsPowerShell/v1.0/powershell.exe'
$supportedHost = [Environment]::OSVersion.Version.Build -eq 19045
$cmdCwd = (New-Item -ItemType Directory -Path (Join-Path $root 'empty command directory')).FullName
$legacyPolicy = (& $legacyPowerShell -NoProfile -NonInteractive -Command 'Get-ExecutionPolicy' | Out-String).Trim()
if ($LASTEXITCODE -ne 0) { throw 'Unable to read Windows PowerShell execution policy' }
$thread = '11111111-2222-4333-8444-555555555555'
$homeDir = (New-Item -ItemType Directory -Path (Join-Path $root 'fixture home')).FullName
$lockDir = (New-Item -ItemType Directory -Path (Join-Path $homeDir 'thread-writer-locks')).FullName
$null = New-Item -ItemType File -Path (Join-Path $lockDir '.coordination.lock')
$lockPath = (New-Item -ItemType File -Path (Join-Path $lockDir "$thread.lock")).FullName
$inspect = @('inspect', '--home', $homeDir, '--thread', $thread, '--json')
$env:CODEX_NPM_SMOKE_FIXTURE_HOME = $homeDir

function Invoke-CheckedShim([string]$Shim, [string[]]$Arguments, [int]$ExpectedExit) {
    if ($Shim -eq 'cmd bare') {
        $tokens = foreach ($arg in $Arguments) {
            if ($arg -ceq $homeDir) { '"%CODEX_NPM_SMOKE_FIXTURE_HOME%"' }
            elseif ($arg -cmatch '^[a-zA-Z0-9-]+$') { $arg }
            else { throw 'Unexpected CMD smoke argument' }
        }
        Push-Location -LiteralPath $cmdCwd
        try { $output = & $cmdHost /d /v:off /c ("codex-unlock " + ($tokens -join ' ')) }
        finally { Pop-Location }
    } elseif ($Shim.StartsWith('Windows PowerShell ')) {
        $env:CODEX_NPM_SMOKE_LEGACY_SHIM = switch ($Shim) {
            'Windows PowerShell fallback' { $cmd }
            'Windows PowerShell ps1' { $ps1 }
            'Windows PowerShell bare' { 'codex-unlock' }
            default { throw 'Unexpected Windows PowerShell smoke mode' }
        }
        $env:CODEX_NPM_SMOKE_LEGACY_ARGS = ConvertTo-Json -InputObject $Arguments -Compress
        $output = & $legacyPowerShell -NoProfile -NonInteractive -Command '
            [string[]]$argList = ConvertFrom-Json -InputObject $env:CODEX_NPM_SMOKE_LEGACY_ARGS
            & $env:CODEX_NPM_SMOKE_LEGACY_SHIM @argList
            exit $LASTEXITCODE
        '
    } else {
        $output = & $Shim @Arguments
    }
    if ($LASTEXITCODE -ne $ExpectedExit) {
        throw "$Shim returned $LASTEXITCODE for $($Arguments[0]); expected $ExpectedExit"
    }
    return ($output -join "`n").Trim()
}

function Assert-Diagnostic($Record) {
    if ($Record.schema -cne 'codex-unlock-windows' -or $Record.schemaVersion -ne 1 -or
        $Record.version -cne $backendVersion -or $Record.releaseChannel -cne 'stable' -or
        $Record.safeToUnlock -isnot [bool] -or $Record.safeToUnlock -or
        $Record.recoveryAvailable -isnot [bool] -or $Record.recoveryAvailable) {
        throw 'The installed CLI did not preserve the Windows diagnostic envelope'
    }
}

function Test-SamePath([string]$Left, [string]$Right) {
    if (-not $Left -or -not $Right) { return $false }
    & $node -e 'const real = require("node:fs").realpathSync.native; if (real(process.argv[1]).toLowerCase() !== real(process.argv[2]).toLowerCase()) process.exit(1)' $Left $Right
    return $LASTEXITCODE -eq 0
}

foreach ($installMode in @('ordinary', 'no scripts')) {
    $prefix = Join-Path $root $installMode
    $cache = Join-Path $root "$installMode cache"
    $install = @('--userconfig', $env:CODEX_NPM_SMOKE_CONFIG, '--globalconfig', $env:CODEX_NPM_SMOKE_GLOBAL_CONFIG,
        'install', '--global', '--prefix', $prefix, '--cache', $cache, '--no-audit',
        '--update-notifier=false', '--registry', $env:CODEX_NPM_SMOKE_REGISTRY, '--replace-registry-host=never',
        "codex-unlock@$version")
    if ($installMode -eq 'no scripts') { $install += '--ignore-scripts' }
    & $npm @install
    if ($LASTEXITCODE -ne 0) { throw "npm $installMode install failed" }
    $packageRoot = Join-Path $prefix 'node_modules/codex-unlock'
    $binary = Join-Path $packageRoot 'dist/windows/codex-unlock-windows.exe'
    if ((Get-FileHash -LiteralPath $binary -Algorithm SHA256).Hash.ToLowerInvariant() -cne $env:CODEX_NPM_SMOKE_BINARY_SHA) {
        throw 'Installed executable digest mismatch'
    }
    # Resolve packages the way the POSIX consumer would, without importing the add-on.
    & $node -e 'const r = require("node:module").createRequire(process.argv[1]); const fs = r("fs-ext-extra-prebuilt/package.json"); const nan = r("node:module").createRequire(r.resolve("fs-ext-extra-prebuilt/package.json"))("nan/package.json"); if (fs.version !== process.argv[2] || nan.version !== process.argv[3]) process.exit(1)' (Join-Path $packageRoot 'package.json') $env:CODEX_NPM_SMOKE_NATIVE_VERSION $env:CODEX_NPM_SMOKE_NAN_VERSION
    if ($LASTEXITCODE -ne 0) { throw 'Windows install changed the runtime pins' }
    # Check that ordinary npm never needs a source build for this Node ABI.
    & $node -e 'const r = require("node:module").createRequire(process.argv[1]); const p = r("fs-ext-extra-prebuilt/load-prebuilt.js").getPrebuiltPath(); if (!p || !p.name.includes("win32-x64-node-abi" + process.versions.modules)) process.exit(1); if (typeof require(p.path).flock !== "function") process.exit(1)' (Join-Path $packageRoot 'package.json')
    if ($LASTEXITCODE -ne 0) { throw 'The exact dependency prebuild did not load for this Node ABI' }
    $env:Path = "$prefix;$initialPath"
    $cmd = Join-Path $prefix 'codex-unlock.cmd'
    $ps1 = Join-Path $prefix 'codex-unlock.ps1'
    $resolved = (Get-Command codex-unlock -ErrorAction Stop | Select-Object -First 1).Path
    if (-not (Test-SamePath $resolved $cmd) -and -not (Test-SamePath $resolved $ps1)) {
        throw "Bare CLI resolved to '$resolved' instead of the candidate shims '$cmd' or '$ps1'"
    }
    Push-Location -LiteralPath $cmdCwd
    try {
        $commands = @(& $cmdHost /d /v:off /c 'where codex-unlock')
        $cmdResolution = @($commands | Where-Object { [IO.Path]::GetExtension($_) -in ($env:PATHEXT -split ';') })
    } finally { Pop-Location }
    if ($LASTEXITCODE -ne 0 -or $cmdResolution.Count -lt 1 -or -not (Test-SamePath $cmdResolution[0] $cmd)) {
        throw 'CMD did not resolve to the candidate shim'
    }
    $shellModes = @('codex-unlock', 'cmd bare', 'Windows PowerShell fallback')
    if ($legacyPolicy -in @('RemoteSigned', 'Unrestricted', 'Bypass')) {
        $shellModes += @('Windows PowerShell ps1', 'Windows PowerShell bare')
    }
    foreach ($shim in @($cmd, $ps1) + $shellModes) {
        if ((Invoke-CheckedShim $shim @('--version') 0) -cne $version) { throw 'Wrong npm version' }
        if ((Invoke-CheckedShim $shim @('--help') 0) -notmatch 'capabilities') { throw 'Missing diagnostic help' }
        $capabilities = (Invoke-CheckedShim $shim @('capabilities', '--json') 0) | ConvertFrom-Json
        Assert-Diagnostic $capabilities
        if ($capabilities.command -cne 'capabilities') { throw 'Missing capabilities operation' }
        $null = Invoke-CheckedShim $shim @('unlock') 64
        if (-not $supportedHost) {
            $blocked = Invoke-CheckedShim $shim $inspect 2
            if ($blocked) { throw 'An unsupported host must return no diagnostic result' }
            continue
        }
        $null = Invoke-CheckedShim $shim @('inspect', '-v') 64
        if ($capabilities.diagnosticsAvailable -eq $true) {
            if ($capabilities.context.integrityRid -ne 8192 -or $capabilities.context.elevated -ne $false -or
                $capabilities.context.appContainer -ne $false) { throw 'Expected an observed Medium caller' }
            $lock = [IO.File]::Open($lockPath, 'Open', 'ReadWrite', 'ReadWrite,Delete')
            try {
                $lock.Lock(0, 1)
                $held = (Invoke-CheckedShim $shim $inspect 0) | ConvertFrom-Json
                Assert-Diagnostic $held
                if ($held.lock.state -cne 'held') { throw 'Synthetic lock was not observed held' }
            } finally { $lock.Dispose() }
            $free = (Invoke-CheckedShim $shim $inspect 0) | ConvertFrom-Json
            Assert-Diagnostic $free
            if ($free.lock.state -cne 'free') { throw 'Synthetic lock was not observed free' }
        } else {
            if ($env:CODEX_NPM_SMOKE_REQUIRE_MEDIUM -eq '1') { throw 'The Windows 10 qualification requires a real Medium caller' }
            $refused = (Invoke-CheckedShim $shim $inspect 2) | ConvertFrom-Json
            Assert-Diagnostic $refused
            if ($refused.lock.state -cne 'unknown' -or $refused.PSObject.Properties.Name -contains 'diagnostic') {
                throw 'An ineligible caller must be refused before inspection'
            }
        }
    }
    # Check argument quoting independently of the production OS gate. Copy the
    # npm-generated shims to a private fixture prefix with an argv-only entry.
    $probePrefix = (New-Item -ItemType Directory -Path (Join-Path $root "$installMode argv fixture")).FullName
    $probeEntry = Join-Path $probePrefix 'node_modules/codex-unlock/dist/entry.js'
    $null = New-Item -ItemType Directory -Path (Split-Path -Parent $probeEntry) -Force
    [IO.File]::WriteAllText($probeEntry, 'process.stdout.write(JSON.stringify(process.argv.slice(2)));')
    Copy-Item -LiteralPath @($cmd, $ps1) -Destination $probePrefix
    $cmd = Join-Path $probePrefix 'codex-unlock.cmd'
    $ps1 = Join-Path $probePrefix 'codex-unlock.ps1'
    $env:Path = "$probePrefix;$initialPath"
    foreach ($shim in @($cmd, $ps1) + $shellModes) {
        $received = @((Invoke-CheckedShim $shim $inspect 0) | ConvertFrom-Json)
        if ($received.Count -ne $inspect.Count) {
            throw "$shim did not preserve the full inspection arguments"
        }
        for ($i = 0; $i -lt $inspect.Count; $i += 1) {
            if ($received[$i] -cne $inspect[$i]) { throw "$shim changed inspection argument $i" }
        }
    }
    if ($env:CODEX_NPM_SMOKE_REQUIRE_MEDIUM -eq '1' -and -not $supportedHost) { throw 'A qualified Windows 10 host is required' }
    Write-Output "Windows $installMode npm shim smoke passed (qualified OS=$supportedHost; Medium eligibility=$($capabilities.diagnosticsAvailable))."
}
