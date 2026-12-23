# Supported platform evidence

The POSIX commands in the stable `codex-unlock` npm CLI support macOS and Linux. They require
Node.js 22.23.4+ (22.x), 24.22.1+ (24.x), or 26.13.1+ (26.x), and `lsof`.
Platform qualification checks that the CLI can load its native advisory-lock
dependency and exercise the full non-mutating evidence path, including native
coordination, against a real lock owner. Linux validation runs in GitHub
Actions. macOS validation runs on a maintainer-controlled Mac.

## Security baseline

The minimum supported versions are **22.23.4** and **24.22.1** from the
[October 2026 security releases](https://nodejs.org/en/blog/vulnerability/october-2026-security-releases),
and **26.13.1** from the
[November 2026 security release](https://nodejs.org/en/blog/release/v26.13.1).
The validation matrix tests a pinned security baseline and the latest release
on each supported line. The pinned baselines are **22.24.0** and **24.24.0** from the
[December 2026 security releases](https://nodejs.org/en/blog/vulnerability/december-2026-security-releases),
and **26.15.1** from the
[December Node.js 26 follow-up](https://nodejs.org/en/blog/release/v26.15.1).
The current compatibility matrix starts at these CI pins. The published
runtime minimums remain the earlier versions listed above.
The automated npm release workflow uses Node.js 24.24.0. To receive Node
security updates, upgrade Node itself.

On Linux, official Node.js 26 binaries link to `libatomic`. If Node reports
that the library is missing, install it with your distribution's package
manager. See the [Node.js 26 LTS release notes](https://nodejs.org/en/blog/release/v26.13.0).

## Verified matrix

The `supported-tests` CI gate requires all hosted Linux rows. Run the macOS
rows using the [local macOS validation guide](https://github.com/abruption/codex-unlock/blob/main/docs/macos-local-validation.md)
and record the evidence for the exact commit under review or release.

| Operating system | Architecture | Validation host | Node.js |
|---|---|---|---|
| Ubuntu 24.04 | x64 | `ubuntu-24.04` | 22.24.0, latest 22.x, 24.24.0, latest 24.x, 26.15.1, latest 26.x |
| Ubuntu 24.04 | arm64 | `ubuntu-24.04-arm` | 22.24.0, latest 22.x, 24.24.0, latest 24.x, 26.15.1, latest 26.x |
| macOS 15 | x64 | Local Intel Mac | 22.24.0, latest 22.x, 24.24.0, latest 24.x, 26.15.1, latest 26.x |
| macOS 15 | arm64 | Local Apple Silicon Mac mini | 22.24.0, latest 22.x, 24.24.0, latest 24.x, 26.15.1, latest 26.x |

The Linux labels and architectures follow GitHub's
[hosted-runner reference](https://docs.github.com/en/actions/reference/runners/github-hosted-runners).
They are intentionally not expressed as `*-latest` aliases.

The published package ships a runtime-only `npm-shrinkwrap.json`. Both
qualification paths test the exact `fs-ext-extra-prebuilt` and `nan` versions
that the package installs.

Each row runs the type and integration suite and then the platform smoke.
The smoke verifies the following on the test host:

- `fs-ext-extra-prebuilt` loads for the active OS, architecture, and Node ABI;
- a separate process holds a real exclusive advisory `flock`;
- the nonblocking lock probe observes `held` independently of `lsof`;
- the probe acquires and releases the existing native coordinator safely;
- `lsof` correlates exactly one owner PID and its only native thread lock;
- `ps` supplies a stable process start time, PPID, uid, command, and arguments;
- the lock's device, inode, ownership, type, and link count are available;
- a stable rollout ending in `event_msg/task_complete` authorizes policy.

The test does not signal the owner through the unlock path. It terminates its
own fixture during cleanup after evidence collection.

This matrix proves the tested lock detection and opener-correlation paths,
not complete process visibility or unique actual-flock-holder attribution.
On macOS a held probe and one stable visible opener can still identify a
nonholder if the actual holder is omitted. See the
[macOS attribution decision proposal](macos-lock-attribution.md) for measured
limits and the human-review gates for a stronger contract. It changes no
current platform support or runtime policy.

## Diagnostic command execution

Stable npm CLI process evidence is collected with the same rules on every supported platform:

- `ps` runs only from `/bin/ps` or `/usr/bin/ps`, and `lsof` only from
  `/usr/sbin/lsof` or `/usr/bin/lsof`. `PATH` is never consulted; when neither
  fixed location exists the evidence is `unknown`.
- Commands run with a fixed environment (`LC_ALL=C`, `LANG=C`, and a system
  `PATH`) instead of the caller's, so `COLUMNS`, `LINES`, `PS_FORMAT`,
  `PS_PERSONALITY`, and locale variables cannot change their output.
- `ps` is invoked with `-ww`, which disables width truncation for both macOS
  BSD `ps` and Linux procps-ng.
- On Linux, `ps` arguments are cross-checked against `/proc/<pid>/cmdline`. If
  the kernel argv is unreadable, or `ps` output disagrees with it, the
  owner's arguments are `null` with an `arguments_unverified:` or
  `arguments_truncated:` error, and identity is incomplete. Verified kernel
  argument boundaries distinguish execution modes from prompts and known
  single-value options: `codex exec 'fix the daemon'` or
  `codex -C /work/app-server` is not a shared-service invocation. Actual
  `app-server`, `remote-control`, `daemon`, `exec-server`, and remote connection
  options remain refused. The historical
  [`mcp-server` mode](https://github.com/openai/codex/blob/41e22fee981a63b3698df7ed36bad393cda24715/codex-rs/cli/src/main.rs#L156)
  is also a shared service. The bounded grammar follows `codex-cli 0.159.2`
  help and CLI source for interactive, exec, resume, and fork modes, pinned to
  [upstream commit ff6aec96948b70d94983af2641a6b67c94faeff5](https://github.com/openai/codex/tree/ff6aec96948b70d94983af2641a6b67c94faeff5).
  `CODEX_GRAMMAR_BASELINE` in `src/process.ts` is internal maintenance metadata;
  it does not identify the running owner's version. Offline tests in
  `test/grammar-contract.test.mjs` use manually reviewed examples and source
  excerpts in `test/fixtures/codex-grammar.json`, recording immutable source
  links and Git blob IDs. These tests preserve the reviewed subset; they do
  not fetch upstream or automatically certify new Codex releases. Before
  adding an option, review its source declaration, arity, aliases, mode scope,
  and shared-service implications at a pinned commit, then add acceptance and
  refusal cases. Never run an owner's executable or trust local `codex --version`
  as evidence of that owner's identity or argument safety. The
  official `--yolo` and `--not-so-yolo` aliases share the recognized scope of
  their canonical flags, and exec accepts `--experimental-json` as an alias
  of `--json`. One separately reviewed extension from `codex-cli 0.162.1`
  ([source commit 092d3acd6bec3e3a14bdc7e7a2810ab628ab759d](https://github.com/openai/codex/blob/092d3acd6bec3e3a14bdc7e7a2810ab628ab759d/codex-rs/exec/src/cli.rs#L31-L34))
  recognizes `--cyber-access-program` in `exec`/`e` only, with exactly one of
  `standard`, `daybreak_blue`, or `daybreak_red`, supplied separately or with
  `=`. Missing, invalid, or repeated values and use before `exec` remain
  unverified; nested exec modes remain unsupported. This does not certify the
  rest of version 0.162.1. `CODEX_EXEC_CYBER_GRAMMAR` and the source fixture
  `test/fixtures/codex-exec-cyber.json` record this narrow extension. Baseline
  metadata stays internal; no runtime version probe or new public JSON field
  is required to authorize an argument spelling. Unknown options,
  variadic image options, unsupported modes (including service-looking root
  tokens such as `daemon-worker`), and ambiguous operands make
  identity incomplete. Linux treats `execpolicy`, `cloud-tasks`,
  `responses-api-proxy`, `tcp-tunnel`, and `stdio-to-uds` as unsupported root
  commands. An unreserved single word can still be an interactive prompt.
  Exact service/subcommand-looking operands after `--`
  also remain conservatively refused; delimiter precedence has not been
  verified for every Codex version. Direct Node shebang execution is recognized only as
  `node /path/to/codex ...`, without arbitrary wrapper or interpreter flags.
  Non-ASCII or control bytes that `ps` renders differently from the kernel
  argv remain refused; the tool does not guess a lossy de-escaping rule.
- macOS supplies a flattened `ps` argument string without verified argument
  boundaries. `app-server`, `remote-control`, `daemon`, `exec-server`, and `mcp-server`
  words anywhere in that string remain a conservative refusal, including
  words inside prompts or paths. Standalone `--remote` and
  `--remote-auth-token-env` spellings also refuse, with whitespace-separated
  values or equals forms, including occurrences inside flattened prompts.
  Unrelated longer option names such as `--remote-extra` do not match those
  spellings. Synthetic owners holding real advisory locks exercise each
  service mode and remote option form on both macOS and Linux, asserting
  refusal and no `SIGTERM` before fixture cleanup. The tool
  does not infer a shell quoting grammar or split this string into argv.
  The exact, case-sensitive `--no-daemon` option surrounded by whitespace
  or string boundaries is excluded from the service-word check. A separate
  service marker or `agents` with those same case and whitespace rules
  still blocks recovery, even inside a flattened prompt. The
  [agents overview requires a shared server](https://github.com/openai/codex/blob/ff6aec96948b70d94983af2641a6b67c94faeff5/codex-rs/cli/src/main.rs#L2383-L2389).
  Longer spellings such as `--no-daemonx` already lack a `daemon` word
  boundary. A non-match does not establish that an option is valid.
  Linux verifies argv separately and rejects unknown options.
- The owner's native lock set is matched to the intended lock by the `lsof`
  device (`D`) and inode (`i`) fields, not by the rendered name, because the
  C locale makes `lsof` escape non-ASCII path bytes as `\xNN`. This also
  works when `thread-writer-locks` points to a differently named directory.
  Any additional open `<uuid>.lock` may belong to another home. Even an
  unrelated UUID lock can block recovery. An unrecognized parent, inconsistent
  identity, a missing or mismatched process identifier, or an unnamed file
  record produces `owner_lock_file_lookup_failed`.
  Detection of additional locks still depends on `lsof` reporting a
  recognizable UUID filename. The descriptor list cannot establish sole
  ownership or rule out a file that the OS omitted.
- Every spawn failure, including a synchronous throw or an `EMFILE`/`ENFILE`
  child without pipes, is reported as a `spawn_error` command failure.

## Failure and unsupported-platform policy

A parser, command, native-module, permission, or identity failure is not
treated as partial success. Inspection returns `unknown` or adds a blocker, and
`unlock` must not send `SIGTERM`. The integration suite separately replaces
`ps` with a failing command through a test-only in-process seam and proves
that this path remains refused; it also proves that a shadowing `ps` or `lsof`
on `PATH` is never executed.

The matrix covers POSIX commands. See the separate Windows diagnostic scope
below for the qualified Windows runtime. Other OS and architecture
combinations remain unverified.

<a id="windows-diagnostic-prerelease"></a>

## Windows 10 diagnostics

The npm package launches the qualified Windows Rust diagnostic executable from
Windows x64 Node.js. Install with
`npm install --global codex-unlock` and run `codex-unlock capabilities --json`
from a non-admin terminal. The supported Node versions are the same as above.
The npm entry point requires Windows 10 22H2 for lock inspection. Windows 10
on Arm only emulates x86 applications, so an x64 Node process on this build
establishes native x64 execution. See
[Microsoft's emulation notes](https://learn.microsoft.com/en-us/windows/arm/apps-on-arm-x86-emulation).
If PowerShell execution policy blocks script shims, install with
`npm.cmd install --global codex-unlock` and run `codex-unlock.cmd`.

For inspection use `codex-unlock inspect --home ABS --thread UUID [--pid PID] [--json]`
with the exact absolute path of an existing local Codex home. Windows outputs
use the existing Windows diagnostic schema and exit codes. The sole
`--version` or `-v` argument reports the npm package version, and
`capabilities --json` reports the embedded diagnostic version.

The separate diagnostic-only channel uses tags `windows-v<version>`; RC tags
are prereleases and the stable target is `windows-v0.5.0`. This channel does
not change the macOS/Linux npm CLI. The
[GitHub Releases page](https://github.com/abruption/codex-unlock/releases)
is authoritative for publication status and asset availability.

For a published Windows release, download
`windows-diagnostics-preview-windows-x86_64.zip`, `SHA256SUMS` and `manifest.json`
from the same release. The ZIP contains the standalone
`codex-unlock-windows.exe`; running it needs no Node.js, Rust or `lsof`
installation. Compare the ZIP's SHA-256 with the sidecar checksum before
extracting it, then compare the executable's hash with the inner checksum and
manifest. Verify the manifest version, target and source commit against the
selected release. Checksums detect changed bytes, not publisher identity.
See the [Windows preview quickstart](https://github.com/abruption/codex-unlock/blob/main/experimental/windows-rust-diagnostics/PREVIEW.md)
for PowerShell commands and JSON/exit-code interpretation.

The supported diagnostic scope is **Windows 10 x64 on local NTFS**, with an actually
observed Medium-integrity token (RID 8192), no elevation and no AppContainer.
Path, ownership and native-file checks still apply. Windows 11 and Windows
Server are outside the qualified scope. `diagnosticsAvailable` describes caller
eligibility, not certification of an OS version or the selected home.

The alpha backend was measured on the designated Windows 10 x64/NTFS host with
a genuine Medium token and a self-started Codex 0.163.0 app-server. Its recorded
Defender real-time state was disabled. The 0.5.0 release qualification uses that
host's Kaspersky Endpoint Security protection, checked with the vendor's
File Threat Protection status command; it does not count this as Defender-on
coverage. Applicable path/process exclusions are reviewed separately; active
protection is not a claim that the vendor scans every individual file operation.
Exact executable versions/hashes, active protection evidence and
case results are recorded in [release qualification #174](https://github.com/abruption/codex-unlock/issues/174).
RC and stable files each require their own actual-host checks before publication.
The tool neither changes antivirus policy nor asks users to disable protection.
This evidence does not qualify other Codex modes or security configurations.
The native app-server observation is held followed by normal shutdown and an
absent thread file (`unknown`), not a measured native free state; separate
synthetic fixtures establish the diagnostic's held-to-free behavior.
ReFS, network/UNC/device paths, reparse paths, hardlinked native
files, and unsupported or uncertain execution contexts are refused.

This executable provides diagnostics only: no Windows unlock, process
termination, lock-file deletion or recovery command. An observed lock conflict
does not identify its holder, and an optional user-supplied PID provides only
process observations, never holder authority. `safeToUnlock` and
`recoveryAvailable` are always `false`. RC/stable use the public
`codex-unlock-windows` schema, version 1, separate from both historical alpha
output and the npm CLI's JSON v1. `releaseChannel` is `rc` or `stable`, and
`preview`/`experimental` are false only for the stable version. The nested
research observation retains its own schema and `experimental` marker; it does
not grant recovery or holder authority. Probes briefly acquire existing native locks;
diagnostics are not guaranteed to be operationally inert.
