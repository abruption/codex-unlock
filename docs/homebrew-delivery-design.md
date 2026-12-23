# Homebrew delivery preparation (#42)

Status: design and installed-artifact smoke preparation, **not an available
installation channel**. npm remains supported. This document does not advertise
a tap, create one, or change the POSIX diagnostic trust boundary. Formula, bottle,
and tap CI implementation belong in a separately authorized maintainer-controlled
tap. Do not add a public installation command until that repository's ownership
and release gates have been verified. A failed repository lookup proves neither
absence nor ownership.

## Release inputs and reproducibility

The September baseline in [#42](https://github.com/abruption/codex-unlock/issues/42)
is historical. On 2026-12-23 the release checked here was **0.6.0**.
Its `bin` is `codex-unlock: dist/entry.js`, runtime dependency is exactly
`fs-ext-extra-prebuilt@2.2.17`, and engines are
`^22.23.4 || ^24.22.1 || ^26.13.1`. The Homebrew channel still deliberately
selects Node 24; it does not narrow npm's engine contract or add Windows support
to Homebrew.

Downloaded registry bytes matched the release's SHA-512 SRI. SHA-256 values
computed from those bytes are:

| Immutable registry tarball | SHA-256 |
|---|---|
| `https://registry.npmjs.org/codex-unlock/-/codex-unlock-0.6.0.tgz` | `d26d3b3a43e52076ac751c65048839ca012eb96e299de9c4235e11adb7cc80dc` |
| `https://registry.npmjs.org/fs-ext-extra-prebuilt/-/fs-ext-extra-prebuilt-2.2.17.tgz` | `643bcf882fd1a9c603f85a07fa379435a3cecfcf45d6ae23633a3c866e8d6bfd` |
| `https://registry.npmjs.org/nan/-/nan-2.29.0.tgz` | `038073cb41dbf5cd49df2cd98439dc7ee73f713801e9989426313420693e8af6` |

The root release SRI is
`sha512-MpzDQkzy3de+bLRBK2+2auLgwbTPA3MWxOvauLVwQwS9u/YNv6flt1ZSWbqr/CE4sHcE5rDwaboy03LSxvOfKA==`.
The tarball's runtime-only `npm-shrinkwrap.json` pins exactly those two runtime
packages with registry URLs and integrity values; the addon's `nan` range does
not permit a different installed version. Preserve this shrinkwrap, and compare
the actual installed tree with it. Do not copy the development lockfile into
the formula or use a fresh unconstrained `npm install`.

The [registry attestations](https://registry.npmjs.org/-/npm/v1/attestations/codex-unlock@0.6.0)
identify the tarball by its SHA-512 subject digest. The SLSA statement names
[`abruption/codex-unlock`](https://github.com/abruption/codex-unlock),
`.github/workflows/release-please.yml`, `refs/tags/v0.6.0` and
[commit 86e5b12](https://github.com/abruption/codex-unlock/commit/86e5b12e84f62f92f5520a12df5d57826f8cdeb3).
The resolved tag commit matched the statement.

The Linux arm64 preparation run used Node 24.24.0 and npm 11.21.3 with
a fresh private home and cache, empty user/global configuration files,
the public npm registry and no inherited credentials. It staged
`codex-unlock@0.6.0` with scripts disabled. The consumer lock contained
exactly three packages and matched each version, URL and SRI. Both
dependencies were nested below the installed CLI. `npm audit signatures`
verified all three registry signatures. Its JSON report with
`--include-attestations` identified two verified attested packages,
`codex-unlock` and `fs-ext-extra-prebuilt`, with no invalid or missing
signatures. The repository, workflow and tag comparison was a separate
check of the provenance claims. Retain the verification report and tag
comparison. Recompute
the pins from each new release tarball and repeat these checks for that
release. Never substitute the current checkout. This online staging run
does not qualify an offline formula build.

Use the release tarball as the formula source and declare the two dependency
tarballs as checksummed resources. Stage the complete runtime tree from those
resources under `libexec`, avoiding network dependency resolution during the
build. Native prebuilt payloads must be included and checked on each target;
`--ignore-scripts` is a candidate for using those shipped payloads, not permission
to assume they work. A source rebuild would additionally require pinned build
tools and Node headers and its own offline-build evidence. If an npm-based build
is chosen instead, explicitly stage and verify its complete offline cache and
prove that no lifecycle script or fallback fetch reaches the network.

## Runtime layout and executable resolution

Select `depends_on "node@24"` and make `bin/codex-unlock` execute
`Formula["node@24"].opt_bin/"node"` with the installed
`libexec/.../codex-unlock/dist/entry.js` and literal argument forwarding
`"$@"`. Do not use `/usr/bin/env node`. Unset `NODE_OPTIONS` and `NODE_PATH` in
the wrapper, quote all paths, and preserve normal CLI arguments and exit status.
This wrapper is a packaging boundary, not protection against a malicious local
user controlling the installed files.

The [Node 24 formula metadata](https://formulae.brew.sh/api/formula/node@24.json)
on 2026-12-23 reported 24.24.0, keg-only, enabled and undeprecated, with bottles for
`arm64_sequoia`, `arm64_tahoe`, `arm64_golden_gate`, `arm64_linux` and
`x86_64_linux`. It listed **no Intel macOS bottle**.
Node 24 satisfies this package's minimum 24.22.1. The formula dependency selects
the major line, not immutable Node patch bytes: retain the actual brew formula
revision, Node version, and bottle/source build identity with each qualification.
Recheck availability and lifecycle before releasing; absence of an Intel bottle
requires an explicitly qualified source build or an unresolved matrix gate.

| Tool | macOS | Linux | Current resolution and implication |
|---|---|---|---|
| Node | Homebrew `node@24` | Homebrew `node@24` | Absolute wrapper invocation; ambient Node must not win. |
| `lsof` | System `/usr/sbin/lsof`, falling back to `/usr/bin/lsof` | System `/usr/sbin/lsof`, falling back to `/usr/bin/lsof` | These are the only trusted paths in `src/process.ts`; `PATH` is ignored. |
| `ps` | `/bin/ps` or `/usr/bin/ps` | `/bin/ps` or `/usr/bin/ps` | Fixed paths and diagnostic environment remain unchanged. |
| advisory `flock` | Native addon | Native addon | No external `flock` executable or `util-linux` dependency is needed, including in the fixture. |

The [Homebrew lsof formula](https://github.com/Homebrew/homebrew-core/blob/49c42e1384d723df318a216dd24f0f0268c90247/Formula/l/lsof.rb)
installs into its `bin`, outside these fixed system locations. Its macOS
keg-only declaration reflects the system-supplied tool. On this Linux arm64
host, the actual system executable is `/usr/bin/lsof`; macOS paths have not been
measured here.

**Linux release blocker:** declaring a Homebrew `lsof` dependency or changing
wrapper `PATH` does not make the current CLI use it. Do not install symlinks into
`/usr`, override a test seam in production, or weaken the fixed-path boundary.
Before shipping the four-pair Homebrew channel, separately design and review a
trusted Homebrew diagnostic path mechanism, or explicitly resolve how the
system prerequisite satisfies #42's dependency acceptance criterion. Minimal
Linux with only Homebrew `lsof` must continue to fail closed today. Existing
system `lsof` on a CI runner must not hide this gap.

## Installed-artifact preparation smoke

`scripts/platform-smoke.mjs` verifies checkout imports and the full evidence
path. `scripts/homebrew-installed-smoke.mjs` fills a different gap: it invokes an
absolute **installed CLI wrapper** with a small system PATH and no inherited
Node injection variables, while a separate process loads the **installed**
native addon and holds a real exclusive lock. It reuses `test/fixtures/codex`,
substituting only the native module import with the installed dependency's
resolved absolute URL. The script requires no brew and does not install anything.

After independently staging a trusted release and wrapper in a `libexec`/`bin`
layout, run from this checkout:

```sh
node scripts/homebrew-installed-smoke.mjs \
  --cli /absolute/staged/bin/codex-unlock \
  --package-root /absolute/staged/libexec/node_modules/codex-unlock \
  --node /absolute/selected/node \
  --qualify-wrapper 0.6.0
```

The optional `--qualify-wrapper` argument pins the expected release independently
of the staged manifest. Use the actual executable file at the keg's
`bin/codex-unlock`, with the CLI under `libexec/node_modules/codex-unlock`.
The `renderHomebrewWrapper` helper in
[`scripts/homebrew-wrapper.mjs`](../scripts/homebrew-wrapper.mjs) takes the
absolute Node opt path as supplied and the canonical staged entry path.
It returns the exact shell text without writing files. The check requires
byte equality, an executable regular wrapper, the declared entry, matching
runtime platform and architecture with the runner, and a supported Node 24 release. An
engine-range change requires another review. The formula test must separately
confirm that the supplied Node path is the formula's opt path. The template
checks do not establish its package manager or scrub every Node variable.

The wrapper must return the pinned version even with a conflicting first
`node` on PATH, an invalid synthetic `NODE_OPTIONS` and an isolated
`NODE_PATH`. The template and stub tests check removal of both variables
and literal argument and exit-status forwarding. The real version command
alone cannot establish `NODE_PATH` removal. A separate test simulates PATH
precedence for two prefixes. Actual manager operations remain unverified.

On supported Node 24 releases the POSIX test suite stages the checkout build,
its local native addon and `nan` under a temporary prefix. The existing
four-platform CI matrix is configured to exercise the wrapper and the full
native inspection. Check each run for the actual outcome. This checks
integration of the staged tree. Run `npm test` to build `dist` first. As in
the other real-owner controls, incomplete system `lsof` evidence fails
this test. Registry and brew installations require their own qualification runs.

The wrapper phase writes a separate record with `nativePhase: "pending"`
to stderr. The final report includes `wrapperQualification`. Omitting the
flag keeps the generic installed CLI smoke available on other Node lines.
A wrapper-only pass cannot qualify a platform. The native phase runs with
a clean environment and asserts installed version, held probe, acquired
native coordinator, expected
owner PID, complete/stable owner identity, one owner lock, stable completed
transcript, and `safeToUnlock`. It never invokes `unlock`; cleanup signals only
its own fixture, waits up to five seconds for exit, and removes its private
temporary directory after confirmed exit. Success output
contains no fixture PID or local paths. Subprocess failures are diagnostic data
to redact before sharing. This is not a checksum verifier, a formula installer,
a test of Homebrew's sandbox, or a complete manager-collision test.

The tap's eventual `brew test` must exercise these assertions against the
installed formula, with the fixture and script included as separately pinned
test resources from a reviewed commit. Include the wrapper helper alongside
the smoke script. Pass the pinned fixture path with
`--fixture <absolute-path>`. The formula test must cover the real lock path.

## Qualification matrix and release gates

Use the existing POSIX matrix's explicit runner labels. A future tap workflow
`.github/workflows/tests.yml` must run the actual formula gates on all four rows;
this document does not create that workflow or claim runners are provisioned.
The [GitHub runner reference](https://docs.github.com/en/actions/reference/runners/github-hosted-runners)
documents these labels. Runner labels establish OS/architecture, not a working
Homebrew toolchain or bottle availability.

| OS | Architecture | Runner | Required Homebrew evidence |
|---|---|---|---|
| macOS 15 | arm64 | `macos-15` | Explicit Node 24, system lsof, installed native smoke |
| macOS 15 | x64 | `macos-15-intel` | Same, plus Node 24 source-build qualification if no bottle |
| Ubuntu 24.04 | x64 | `ubuntu-24.04` | Explicit Node 24, resolved lsof blocker, installed native smoke |
| Ubuntu 24.04 | arm64 | `ubuntu-24.04-arm` | Same; provision and verify brew on runner |

For each row retain the release/resource hashes, tap commit, `brew config`,
formula/dependency revisions, selected Node version, actual diagnostic tool
locations, and redacted smoke summary. Fail any missing row. Run from a clean
test environment:

1. Fetch checksummed source/resources, build the formula from source with
   `brew install --build-from-source <qualified-formula>`, and demonstrate no
   undeclared network use or host npm-global dependency.
2. Run `brew test <qualified-formula>` and the installed-artifact smoke, including
   a PATH-first incompatible Node and controlled `NODE_OPTIONS`/`NODE_PATH`
   contamination. Assert the intended absolute Node wins and arguments/exit
   codes survive the wrapper. Test spaces in the install prefix.
3. Run `brew audit --strict <qualified-formula>` and
   `brew audit --strict --online <qualified-formula>`, plus `brew style` for the
   formula. The [brew manual](https://docs.brew.sh/Manpage) defines these commands.
   Audit checks formula rules; it proves neither native correctness nor npm
   provenance, offline completeness, or matrix support. Record failures rather
   than disabling checks or claiming a core submission.
4. Exercise install, upgrade, uninstall and the manager scenarios below in
   isolated disposable prefixes. If distributing bottles, test bottle install
   and relocation separately; source success is not bottle qualification.

## Manager ownership and collision criteria

Homebrew and npm can expose the same command name. Before installation, document
`type -a codex-unlock` and each manager's explicit executable path. The user must
choose the active manager and arrange PATH themselves; installation must not
change shell configuration, npm's prefix, or the other manager's files.

Test npm-first and brew-first PATH orders with isolated npm-global and brew
prefixes. Record which executable a bare command selects and run each explicit
path: both must preserve their own version and dependency tree. Compare file
hashes and symlink targets before/after install, upgrade and removal. In the
same-prefix case, an existing npm-owned executable must cause a clear conflict
before replacement; never use `brew link --overwrite`, `--force`, or silently
replace it. A formula's `conflicts_with` cannot detect arbitrary npm files.
An explicit warning about PATH precedence is required for separate prefixes;
the formula alone cannot prevent a user's shell from selecting the earlier path.
The user-facing instructions must expose that decision before installation.

Upgrade and uninstall instructions must be manager-specific: npm's global
install/uninstall commands for npm, and `brew upgrade <qualified-formula>` /
`brew uninstall <qualified-formula>` for brew. These placeholders are design
notation, not released installation commands. Neither path touches Codex home,
native lock files, or the other installation.

## Remaining delivery work

This host has no brew and cannot qualify formula build/audit, bottles, manager
collisions or macOS. The proposed tap lookup was unresolved; maintainer ownership
and permissions remain unverified. Resolve these gaps,
the Linux lsof boundary and Intel Node availability before publishing any tap
or changing user-facing installation/platform documentation. #42 stays open
until its actual delivery acceptance criteria pass.

On 2026-12-23 the 0.6.0 wrapper passed the conflict check on Linux arm64
with Node 24.24.0 and a prefix containing a space and an apostrophe. The
installed native fixture started. The subsequent inspection returned
`unknown` with `lock_opener_lookup_failed` and `owner_lock_file_lookup_failed`.
System `lsof` reported inaccessible mounts on this host. Qualification failed.
The selected Node came from the existing local installation. This was a
staged-wrapper test and provides no brew installation evidence.

The earlier preparation smoke used the historical 0.5.0 release,
installed into a private temporary `libexec/node_modules` with lifecycle scripts
disabled, and an absolute-Node wrapper. The native addon loaded and the lock probe
returned `held`, but the installed inspection returned `unknown`: system `lsof`
emitted warnings about inaccessible Docker overlay/nsfs mounts. Owner identity
was complete and stable, while opener/owner-lock lookup remained unverified.
This is a failed qualification, not a passing platform result. Keep the refusal;
rerun in a host where diagnostics can establish complete evidence. Never hide
these warnings or inject a fake diagnostic executable to make the gate pass.
