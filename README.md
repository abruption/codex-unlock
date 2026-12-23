<div align="center">

# codex-unlock

[한국어](README.ko.md) · [日本語](README.ja.md) · [简体中文](README.zh-CN.md)

[![npm version](https://img.shields.io/npm/v/codex-unlock?color=cb3837&logo=npm)](https://www.npmjs.com/package/codex-unlock)
[![npm downloads (last 18 months)](https://img.shields.io/npm/d18m/codex-unlock?label=downloads%20%2818%20months%29&color=cb3837&logo=npm)](https://www.npmjs.com/package/codex-unlock)
[![node](https://img.shields.io/node/v/codex-unlock?color=339933&logo=node.js)](https://www.npmjs.com/package/codex-unlock)
[![platform](https://img.shields.io/badge/platform-macOS%20%7C%20Linux%20%7C%20Windows%20%28diagnostics%29-lightgrey)](docs/platform-support.md)

**Fail-closed diagnostics and safe recovery for Codex native thread writer locks.**

</div>

For an offline POSIX check of multiple installations on PATH, run
`codex-unlock check-install` (or add `--json`). The result uses local metadata,
not package authenticity checks; see the [CLI reference](docs/cli-reference.md#check-install-posix)
for scan limits and unknown cases.

## Demo

Find a thread and inspect whether its writer is eligible for safe recovery:

![codex-unlock v0.4.2 list and inspect diagnostics showing a live lock owner that is not safe to unlock](https://raw.githubusercontent.com/abruption/codex-unlock/main/docs/assets/codex-unlock-v0.4.2-demo.gif)

*Real macOS `list`/`inspect` output from v0.4.2, re-rendered with personal
identifiers redacted. The live lock owner is not safe to unlock; no session is
terminated in this demo.*

```text
codex-unlock list
codex-unlock inspect <thread-id>
```

Replace `<thread-id>` with a UUID from `list`. Add `--json` for structured output.
For an eligible completed session, `codex-unlock unlock <thread-id>` requests
recovery only when every safety check passes.

## Quick Start

On macOS and Linux the npm CLI requires Node.js **22.23.4+ (22.x), 24.22.1+ (24.x), or 26.13.1+ (26.x)** and `lsof`. See [Windows 10 diagnostics](#windows-10-diagnostics) for the Windows commands.

`list` and `inspect` do not change the contents of Codex's native lock or
transcript files, though each probe briefly takes Codex's coordination lock.
An interactive command may separately refresh codex-unlock's advisory update
cache after printing the primary result; see [update behavior](docs/cli-reference.md#updates).
Local `lsof` checks use numeric addresses and ports. An incomplete lock
lookup blocks recovery and reports the lookup failure.
`unlock` sends `SIGTERM` only after revalidation confirms that exactly one
same-user Codex process owns the target lock. That process must hold exactly one
thread lock, and its stable transcript must end in `task_complete`. Shared
app-server, mcp-server, Remote Control, daemon, and uncertain owners are refused. `unlock`
never deletes native lock files, forces an unlock, or sends `SIGKILL`. See the
[safety model](docs/cli-reference.md#safety-model).
An extra open `<uuid>.lock` can block recovery even in a differently named directory.

A standalone `--no-daemon` flag is compatible with a local owner.
An `agents` command or another shared-service marker still blocks recovery.

### Install

```bash
npm install --global codex-unlock
codex-unlock --help
```

Or run without a retained global installation:

```bash
npx --yes codex-unlock@latest list
```

### Update

```bash
codex-unlock check-update
npm install --global codex-unlock@latest
```

`check-update` checks the registry; it does not install anything.
Automatic notices are advisory only. See [update behavior](docs/cli-reference.md#updates).

<a id="windows-diagnostic-prerelease"></a>

## Windows 10 diagnostics

From a normal PowerShell terminal with a supported x64 Node.js version:

```powershell
npm install --global codex-unlock
codex-unlock capabilities --json
codex-unlock inspect --home 'C:\Users\you\.codex' --thread '<thread-id>' --json
```

Supply the exact absolute path to your Codex home. If PowerShell policy blocks
script shims, install with `npm.cmd install --global codex-unlock` and run
`codex-unlock.cmd`. The npm package includes the
Windows Rust executable. The [standalone ZIP](https://github.com/abruption/codex-unlock/releases/tag/windows-v0.5.0)
can also run without Node.js, Rust or `lsof`.

The npm inspection scope is **Windows 10 22H2 x64 on local NTFS**, with a verified
Medium-integrity, non-elevated, non-AppContainer token. Windows 11 and Windows
Server are outside this qualified scope. Security-product and Codex-mode
coverage is recorded in the platform guide; it does not cover every configuration.
There is no Windows unlock or recovery, a supplied
PID does not establish the lock holder, and `safeToUnlock` is always `false`.
See [Windows scope and download guidance](docs/platform-support.md#windows-diagnostic-prerelease).

## Docs

- [CLI reference](docs/cli-reference.md) — commands, safety, options, exit codes, and source installation
- [JSON v1 and TypeScript types](docs/json-v1.md) — the supported automation contract
- [Platform support](docs/platform-support.md) — verified OS, architecture, and Node combinations
- [Safety race coverage](docs/safety-race-matrix.md) and [update security](docs/update-security.md)
- [v0.2 migration](docs/v0.2-migration.md) — historical integration baseline
- [Contributing](CONTRIBUTING.md) and [maintainer releases](docs/maintainer-release.md)
- [Upstream handoff proposal](docs/upstream-handoff-proposal.md) — design only, not an implemented fallback
- [Multi-home inventory proposal](https://github.com/abruption/codex-unlock/blob/main/docs/multi-home-discovery-proposal.md) — design only; no discovery command is available

## License

[MIT](LICENSE).

## Support and security

For questions and non-sensitive bugs, use [GitHub Issues](https://github.com/abruption/codex-unlock/issues).
Report vulnerabilities privately using the [security policy](SECURITY.md).
Redact local paths, process arguments, thread IDs, transcripts, and credentials
before sharing diagnostics; never post unredacted JSON output.
