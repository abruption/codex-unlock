# Contributing

## Development

Use Node.js 22.23.4+ (22.x), 24.22.1+ (24.x), or 26.13.1+ (26.x) and install from the committed
lockfile:

```bash
npm ci
npm run check
npm run lint
npm test
npm run smoke:package
```

`npm ci` runs the `prepare` build, which keeps installation from a cloned Git
checkout usable. The build cleans `dist/` before compiling. `npm test` builds
once through `pretest`; package smoke builds once and packs with lifecycle
scripts disabled. Direct `npm pack` and publication build once through
`prepare`, so a stale `dist/` cannot enter the package. Direct Git dependency
installation is not a supported installation path.

Tests that exercise lock ownership require `lsof` and a host with POSIX advisory
locks (macOS or Linux).

GitHub Actions runs Linux and Windows jobs. For macOS compatibility, packaging
and research checks, follow the [local validation guide](docs/macos-local-validation.md)
and record evidence from the tested commit.

For dependency updates, follow the maintainer guide's
[development dependency policy](docs/maintainer-release.md#development-dependency-policy)
and [runtime pinning rules](docs/maintainer-release.md#runtime-dependency-pinning).
Development ranges do not override the committed lockfile used by `npm ci`;
published consumers receive only the separately pinned runtime tree.

## Implementation boundaries

`inspection` collects stable OS/transcript evidence; `policy` makes a pure
fail-closed authorization decision; `unlock` owns the operation lease,
complete revalidation, signaling, and post-signal verification. Only private
revalidated evidence can reach the narrow SIGTERM function. These are internal
review/test boundaries, not public JavaScript APIs. Automation uses CLI JSON v1
and its [type-only models](docs/json-v1.md#typescript-types).

Advisory update code stays outside those safety boundaries. The
[update security contract](docs/update-security.md) specifies cache, registry,
lease, privacy, CI/TTY, and failure isolation. It forbids synchronous network
access in normal diagnostic commands and forbids automatic self-update.

## Changes and pull requests

Commit and pull-request titles follow Conventional Commits. Common types are
`feat`, `fix`, `docs`, `test`, `refactor`, `ci`, and `chore`; scopes are optional.
Use `!` plus a `BREAKING CHANGE:` footer for an incompatible behavior or JSON
schema change.

Keep each change focused. Update help text and the README when flags, output, or
safety behavior change. Include a regression test for fixes. Diagnostics can
contain process arguments and local paths, so redact them before attaching
output to an issue.

Report suspected vulnerabilities through GitHub Private Vulnerability
Reporting as described in [`SECURITY.md`](SECURITY.md). Do not put sensitive
diagnostics in a public issue.

The lock-file deletion, force-unlock, and `SIGKILL` behaviors are intentionally
out of scope. A proposal to weaken an existing refusal condition must explain
how PID reuse, shared owners, and transcript mutation remain excluded.

The [owner-cooperative handoff proposal](docs/upstream-handoff-proposal.md) is
upstream design work, not a supported codex-unlock feature. Any future
integration requires a separate protocol and security review; a failed or
unsupported handoff must never automatically trigger process termination.

The [multi-home inventory proposal](https://github.com/abruption/codex-unlock/blob/main/docs/multi-home-discovery-proposal.md) is also
design only. It records the FD-relative traversal, permissions, budgets, output
contract, and native-platform fixture gates required before runtime adoption;
existing single-home listing must not be reused as an unbounded discovery walker.

## Releases

Do not bump versions or edit generated changelog entries in ordinary pull
requests. Release Please derives versions from Conventional Commits, opens a
release pull request, and publishes to npm only after that pull request creates
a GitHub release.
