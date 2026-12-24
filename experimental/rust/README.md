# Rust Windows-support experiment

Research for [#122](https://github.com/abruption/codex-unlock/issues/122).
This unpublished `codex-unlock-lab` executable measures file-lock behavior using
new synthetic fixtures. It is not a replacement for the production CLI and does
not inspect, repair, or terminate existing Codex sessions. The npm package and
its macOS/Linux support contract are unchanged.

## Run the experiment

Use Rust 1.90.0 (pinned in `rust-toolchain.toml`). From this directory:

```sh
cargo test --locked --offline
cargo run --locked --offline -- capabilities
cargo run --locked --offline -- self-test --scratch-root /path/to/scratch
```

Pass an existing scratch directory suitable for disposable fixtures. The
experiment creates its own unique child directory; do not pass a Codex home.
On Windows, use a scratch path such as `C:\Temp` that already exists. Tests can
use `CODEX_UNLOCK_LAB_SCRATCH_ROOT` to select the scratch parent; CI uses the
runner's temporary directory. This variable is exclusively a test/lab setting,
not a production CLI setting.

The laboratory has no `list`, `inspect`, or `unlock` command for real sessions.
Its experimental JSON is a separate contract, not production JSON schema v1.
`safeToUnlock` remains false even when a fixture lock is free: lock state alone
does not establish the owner's identity or authorize recovery.

## What this establishes

Rust's stable file-lock API uses `flock` on Unix and `LockFileEx` on Windows.
The experiment checks contention between independent processes, cooperative
release, and nonblocking coordination-before-thread probing. A missing or busy
fixture coordinator must yield unknown. No fallback probes the thread without
the coordinator. Fixture bytes are checked before and after the experiment.

The fixture owner cooperates through a bounded test protocol and exits itself;
this does not implement or prove graceful shutdown of Codex on Windows. The
fixture harness is intended for a private scratch directory, not hostile native
paths. There is no production-grade ACL/reparse-point/identity adapter yet.

Command-receive waits use a ten-second monotonic budget; the parent also bounds
its response/exit waits. This is not a hard wall-clock limit for blocking file
I/O, stdout writes, or a suspended process. A stalled fixture can retain its
fixture locks until it exits. Initialization failures before the child reports
its directory, or an unconfirmed child exit, can leave disposable files in the
scratch parent. Failure cleanup deliberately avoids guessing paths or deleting
unknown entries; inspect any remaining lab directory before removing it.

`Rust experiment` CI uses the `ubuntu-24.04` and `windows-2022`
runner labels with the pinned toolchain. See the
[macOS local Rust lab](../../docs/macos-local-validation.md#rust-lock-lab).
Passing these jobs is evidence for
these synthetic fixtures only, not support for native Windows Codex, every
Windows filesystem, network shares, WSL interoperation, or Windows arm64.

## Next decision gates

### Unix cross-implementation evidence

After `npm ci` and `npm run build` from the repository root and `cargo build
--locked --offline` here, run from the repository root:

```sh
CODEX_UNLOCK_LAB_SCRATCH_ROOT=/path/to/private/scratch node experimental/rust/interop.mjs
```

The harness starts a Rust child that creates fresh private fixture files. It
compares the production TypeScript `guardedProbeOnce` adapter with Rust standard
locks in both directions: Rust-held locks must appear held to TypeScript, and
Node addon-held locks must appear held to Rust. It also checks cooperative
release, busy/missing coordination as unknown, and unchanged bytes, inode,
owner, mode and modification time. Only the harness temporarily renames its
own coordinator for the missing-file case. No existing Codex files are opened.

After initialization, child command-receive waits share a ten-second budget;
the harness limits each response/exit wait to twelve seconds. These budgets do
not bound blocking I/O or suspended processes. EOF requests cooperative exit.
Initialization or cleanup errors can leave disposable scratch or obscure the
original error; cleanup is best effort after confirmed exit, not guaranteed
recovery. The harness sends no process signals. The lab-only
`__interop-fixture` command accepts a scratch parent, not an existing lock path.
The experiment workflow runs this comparison on Linux. Run the same
comparison locally on macOS. Windows retains the Rust-to-Rust fixture test.

This establishes primitive interoperability with the current TypeScript
adapter on those test hosts. It does not establish actual Codex process ownership,
Windows Codex lock-range/share-mode compatibility, or safe recovery. Upstream
Codex protocol compatibility and the remaining decision gates below stay open.

1. Match an explicitly pinned upstream Codex coordination protocol and Windows
   lock range/open/share flags, and test actual interoperability. A Rust-to-Rust
   fixture is not that test. Compare Unix evidence with the TypeScript adapter.
2. Validate file identity across path/handle observations, parent replacement,
   symlinks/reparse points, hard links, and same-user ownership (Windows SID/ACL).
3. Establish actual lock-holder attribution and complete owner lock sets; an
   open handle is not ownership proof. Track #100 rather than assuming Rust
   solves visibility limitations.
4. Establish PID/start-time identity, command-mode classification, process
   handle lifetimes, stable `task_complete` transcript evidence, and revalidation.
5. Design a cooperative Windows release/exit route. `TerminateProcess` or a
   forceful emulation of `SIGTERM` does not satisfy the current safety contract.
6. Test exit, reacquisition, concurrent recovery, and unchanged transcript
   after recovery before considering a production Windows unlock implementation.

Only then decide between a Rust helper, a full migration, or retaining the
existing implementation. This issue stays open during that evaluation. No
crates.io/npm publication, release assets, or new installation channel is
introduced by this prototype.

## References

- [Rust File::try_lock and platform behavior](https://doc.rust-lang.org/1.90.0/std/fs/struct.File.html#method.try_lock)
- [Windows LockFileEx](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-lockfileex)
- [Current platform contract](../../docs/platform-support.md)
- [Native coordination regression](https://github.com/abruption/codex-unlock/issues/55)

The manifest is `publish = false`, and the production npm `files` allowlist does
not include this directory. Rust has a separate lockfile and build directory.
