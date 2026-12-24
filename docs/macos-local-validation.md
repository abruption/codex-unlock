# Local macOS validation

GitHub Actions runs the Linux and Windows checks. Run macOS checks locally
on the maintainer's Mac mini. The GitHub check result contains no macOS
execution evidence. Use a clean, disposable checkout of reviewed code at the
exact PR head or release source commit being qualified. Run the research
commands for changes to the corresponding experiment directories, because
their former hosted workflow triggers are gone.

Run the setup and selected examples in the same dedicated Bash session
with an unprivileged test account. Set `MACOS_EXPECTED_SHA` to the full
commit SHA you intend to test. Set
`MACOS_VALIDATION_PARENT` to the approved, writable temporary directory on
the test volume. The commands create their own private scratch directory.
Use the system `lsof` and real advisory locks. Keep raw logs private, because
fixture output can include local paths and process arguments.

```bash
set -euo pipefail
test "$(uname -s)" = Darwin
test "$(id -u)" -ne 0
cd "$(git rev-parse --show-toplevel)"
test "$(git rev-parse HEAD)" = "${MACOS_EXPECTED_SHA:?Set the exact commit SHA}"
test -z "$(git status --porcelain)"
test ! -e node_modules
test ! -e dist
test -d "${MACOS_VALIDATION_PARENT:?Set the approved temporary directory}"
umask 077
macos_validation_root="$(mktemp -d "$MACOS_VALIDATION_PARENT/codex-macos-XXXXXXXX")"
export TMPDIR="$macos_validation_root"
git rev-parse HEAD
sw_vers -productVersion
uname -m
node -p 'process.arch + " " + process.version'
/usr/bin/clang --version
python3 -V
{ /usr/sbin/lsof -v 2>&1 || true; } | awk '/^ *revision:/'
if test -x /usr/bin/sandbox-exec; then
  printf 'sandbox-exec available\n'
else
  printf 'sandbox-exec unavailable\n'
fi

# Execute one command, retain its raw log, and report its real status.
macos_record() {
  local step="$1" rc=0
  shift
  "$@" > "$macos_validation_root/$step.log" 2>&1 || rc=$?
  printf '%s exit=%s\n' "$step" "$rc"
  return "$rc"
}
```

## Supported npm CLI

The former hosted matrix covered macOS 15 on arm64 and x64. On each
architecture being qualified, select the pinned Node.js security releases
and the latest release on each supported line described in
[Supported platform evidence](platform-support.md#verified-matrix).
For each row set `MACOS_EXPECTED_ARCH` to `arm64` or `x64`, and
`MACOS_EXPECTED_NODE` to the exact selected version or the intended major
for a latest-on-line run. Record the resolved version even when selecting a major.
Select the runtime before running the tests, and reinstall with `npm ci`
when switching Node installations or architectures.

```bash
npm ci
node -p 'process.arch + " " + process.version'
npm run check
npm run lint
npm test
CODEX_UNLOCK_EXPECTED_PLATFORM=darwin \
CODEX_UNLOCK_EXPECTED_ARCH="${MACOS_EXPECTED_ARCH:?Select arm64 or x64}" \
CODEX_UNLOCK_EXPECTED_NODE="${MACOS_EXPECTED_NODE:?Select the expected Node version}" \
  node scripts/platform-smoke.mjs
npm run smoke:package
```

The platform smoke must observe a real lock and a stable owner. Package smoke
tests the tarball built from this checkout in an isolated consumer. It
preserves the two former macOS arm64 package checks at the Node 22 and 26
pins, and can be run for the other compatibility rows as well.

Record the exact source SHA, macOS version, physical host architecture,
Node process architecture and version, and the result of each check. Record
failed, skipped and unexecuted rows separately. An Apple Silicon Mac mini's
native run supplies arm64 evidence. An x64 Node run under Rosetta is an
emulation result. Record native Intel coverage separately and leave it
unverified when a suitable host is unavailable.

## Additional fixtures and measurements

Use these on the same private test checkout when evaluating the corresponding
behavior. The optional privileged fixture is separate from routine local testing.

### Process identity, attribution and list benchmarking

Use Node 24.24.0 for identity and attribution. The repository's `npm ci`
runs the `prepare` build and produces `dist/cli.js`.

```bash
npm ci
node scripts/research-process-identity.mjs > "$macos_validation_root/process-identity.json"
python3 scripts/research-lock-attribution.py --self-test
python3 scripts/research-lock-attribution.py --cli dist/cli.js \
  > "$macos_validation_root/lock-attribution.json"
```

Run the list benchmark once with the latest Node 22 and once with the
latest Node 24, after switching runtimes and installing under each version.
Treat timings as measurements of the test host.

```bash
npm ci
node --version
node scripts/benchmark-list.mjs --quick
```

The routine attribution run covers same-user fixtures. The former hosted
job also requested `--privileged-fixtures`. Run that opt-in on an already
authorized disposable host only when cross-UID research is needed. Record
the cross-UID case as unverified if it cannot be executed. Keep the raw
attribution report private.

### Rust lock lab

With the existing Rust 1.90.0 toolchain, using Node 22.24.0 for the TypeScript
side, run the synthetic cross-process and interop fixtures.

```bash
(
  cd experimental/rust
  export CODEX_UNLOCK_LAB_SCRATCH_ROOT="$macos_validation_root"
  cargo +1.90.0 fmt --check
  cargo +1.90.0 clippy --locked --offline --all-targets -- -D warnings
  cargo +1.90.0 test --locked --offline
  cargo +1.90.0 run --locked --offline -- capabilities
  cargo +1.90.0 run --locked --offline -- self-test --scratch-root "$macos_validation_root"
)
npm ci
npm run build
CODEX_UNLOCK_LAB_SCRATCH_ROOT="$macos_validation_root" node experimental/rust/interop.mjs
```

### Recovery prerequisites and fileport visibility

Use Python 3, system clang and the existing Rust 1.90.0 and 1.95.0 toolchains.
Keep each raw measurement private. This block runs the independent
measurements and summaries even when one fails. The block exits nonzero
if any command failed. Run it once per architecture being qualified.

```bash
(
export RESEARCH_TMP_ROOT="$macos_validation_root"
macos_checks_failed=0
macos_launcher="$PWD/experimental/127-macos-prerequisites/rust-launcher"
macos_record launcher-tests python3 -B -m unittest discover \
  -s "$macos_launcher" -p 'test_*.py' || macos_checks_failed=1
macos_record exec-tests python3 -B -m unittest discover \
  -s experimental/127-macos-prerequisites/exec-identity -p 'test_*.py' || macos_checks_failed=1
for macos_toolchain in 1.90.0 1.95.0; do
  if (
    cd "$macos_launcher" &&
    rustc "+$macos_toolchain" --version --verbose &&
    cargo "+$macos_toolchain" clippy --locked --offline --all-targets -- -D warnings &&
    cargo "+$macos_toolchain" build --locked --offline
  ) > "$macos_validation_root/rust-build-$macos_toolchain.log" 2>&1; then
    macos_record "rust-inheritance-$macos_toolchain" python3 -B "$macos_launcher/run.py" \
      --binary "$macos_launcher/target/debug/macos-command-inheritance-lab" \
      --scratch-root "$macos_validation_root" \
      --result "$macos_validation_root/rust-inheritance-$macos_toolchain.json" || macos_checks_failed=1
  else
    printf 'Rust %s build failed\n' "$macos_toolchain"
    macos_checks_failed=1
  fi
done
macos_record exec-identity python3 -B experimental/127-macos-prerequisites/exec-identity/run.py \
  --tmp-root "$macos_validation_root" --result "$macos_validation_root/exec-identity.json" || macos_checks_failed=1

macos_record visibility-tests python3 -I -B -W error::ResourceWarning \
  experimental/127-macos-visibility/test_visibility.py || macos_checks_failed=1
macos_record inherit-tests python3 -I -B -W error::ResourceWarning \
  experimental/127-macos-contract/test_inherit.py || macos_checks_failed=1
macos_visibility_root="$(mktemp -d "$macos_validation_root/visibility-XXXXXXXX")"
macos_record visibility python3 -I -B experimental/127-macos-visibility/visibility.py \
  --scratch-root "$macos_visibility_root" --result "$macos_validation_root/visibility.json" \
  || macos_checks_failed=1
for macos_result in rust-inheritance-1.90.0 rust-inheritance-1.95.0 exec-identity visibility; do
  if test -f "$macos_validation_root/$macos_result.json"; then
    printf '%s SHA-256: ' "$macos_result"
    shasum -a 256 "$macos_validation_root/$macos_result.json" | cut -d ' ' -f 1
  else
    printf '%s result missing\n' "$macos_result"
    macos_checks_failed=1
  fi
done
python3 -B - "$macos_validation_root" <<'PY'
import json
import sys
from pathlib import Path

root = Path(sys.argv[1])
for name in ("rust-inheritance-1.90.0", "rust-inheritance-1.95.0", "exec-identity"):
    try:
        report = json.loads((root / f"{name}.json").read_bytes())
    except (OSError, ValueError):
        print(json.dumps({"measurement": name, "result_available": False}))
        continue
    ok = isinstance(report, dict) and report.get("ok") is True
    print(json.dumps({"measurement": name, "ok": ok}))
PY
if test -f "$macos_validation_root/visibility.json"; then
  python3 -I -B experimental/127-macos-visibility/visibility.py \
    --summarize "$macos_validation_root/visibility.json" || macos_checks_failed=1
fi
RUNNER_TEMP="$macos_validation_root" python3 -I -B experimental/127-macos-contract/ci_inherit.py || macos_checks_failed=1
exit "$macos_checks_failed"
)
```

Keep hashes and sanitized summaries with the tested commit, OS, architecture
and toolchain versions. For the launcher and exec reports, share the result
status, checks, compiler version and hashes. Leave paths, PIDs and raw error
text in the private scratch directory. Check for remaining fixture children
before cleaning up the scratch directory. Only completed runs supply evidence.
Follow the [maintainer release guide](maintainer-release.md) for release qualification.
