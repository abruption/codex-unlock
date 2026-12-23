# Proposal: bounded, opt-in Codex home inventories

**Design only; no `list-homes` command, new flag, or aggregate JSON schema is
implemented.** This document advances [issue #119](https://github.com/abruption/codex-unlock/issues/119)
with an implementation contract and release gates. It does not complete the
issue's runtime acceptance criteria. Existing single-home commands and JSON v1
remain unchanged.

## Current boundary and decision

At repository commit `31bc978db7e3ecd89c3235a2a4580a0ae418da44`:

- [`defaultOptions`](../src/options.ts) resolves a nonempty `CODEX_HOME`, otherwise
  `~/.codex`. [`--codex-home`](../src/cli.ts) overrides that selection. Relative
  paths are resolved against the working directory, including environment paths.
- [`listThreads`](../src/inspection.ts) reads one `thread-writer-locks` directory,
  accepts case-insensitive UUID lock names, normalizes UUIDs, and inspects them
  with four workers. Inspection includes native lock probes and transcripts;
  this is not a bounded multi-home inventory primitive.
- [`lockFilesOpenedByProcess`](../src/process.ts) examines a candidate owner's
  descriptors across homes. That existing cross-home termination protection is
  separate from user-facing home discovery and must remain intact.
- The POSIX implementation uses TypeScript/Node filesystem operations with
  pathname arguments. Existing `O_NOFOLLOW` opens protect the final component;
  they do not provide component-by-component FD-relative traversal. The current
  native dependency supplies advisory locks, not a reviewed directory traversal
  interface. The Windows entry point delegates to a separate Rust implementation;
  a POSIX UID/inode design cannot qualify that path.

Do not implement this proposal by wrapping `listThreads` in a loop, by checking
`lstat`/`realpath` before `opendir(path)`, or by comparing pathname device/inode
values after enumeration. Ancestors can be substituted between those calls,
including an ABA swap restored before the final comparison. Post-read detection
cannot undo reading outside the approved tree. Portable Node filesystem APIs
alone do not expose the complete `openat`/`fdopendir`/`fstatat` interface required
below. A separately reviewed native boundary is a prerequisite, not an optional
hardening task. `/proc/self/fd`, shell `find`, and platform-specific pathname
aliases are not approved substitutes.

## First runtime slice and command contract

The proposed first slice is a **lock-name inventory**, not an aggregate session
inspection. It deliberately reads neither transcript contents nor process
metadata, takes no advisory locks, sends no process signals, and creates,
changes, or deletes no native files. A lock name proves neither liveness nor
recovery eligibility. Full session listing, transcript metadata, and Orca
integration remain follow-ups; this slice alone would not close #119.

Proposed syntax, not usable commands today:

```text
codex-unlock list-homes [--home <absolute-path>]... [--json] [--no-update-notice]
```

The inventory candidate order is fixed: default `homedir()/.codex`, nonempty
`CODEX_HOME`, then repeated `--home` values in input order. This is an explicit
union only for the new command; it does not change the existing command
precedence. Exactly empty `CODEX_HOME` contributes no candidate. Default and
environment candidates are included even when `--home` is supplied. No other
home directories, current working directory, account databases, or credentials
are searched. A later explicit-only mode requires its own documented contract.

Reject `--codex-home`, `--stability-ms`, `--timeout-ms`, thread IDs, and unknown
flags on this command rather than silently ignoring them. Reject `--home` on
existing commands. A relative explicit candidate is invalid usage before any
filesystem work. A relative nonempty environment candidate is a recorded
`invalid_path` result and makes the inventory partial; do not silently resolve
it or fall back. Use the POSIX Node `homedir()` result for the default
candidate. If that lookup fails or gives an empty or non-absolute result,
record `invalid_path` and return a partial inventory. This stricter rule is
isolated from existing commands.

Validate the decoded Node strings. Reject NUL, unpaired surrogates and U+FFFD
because Node can replace invalid POSIX argument or environment bytes with
U+FFFD before the command can inspect them. This rule also excludes a literal
U+FFFD in a candidate path.
Apply a 4,096 UTF-8-byte candidate limit and a 64-component traversal limit.
Accept no `.` or `..` components; a trailing separator may be removed. Reject
an over-limit or malformed explicit argument before traversal. Record equivalent
implicit-candidate failures in the envelope. Native byte names encountered during
enumeration must decode as strict UTF-8; otherwise stop that home with
`unsupported_name`, without replacing bytes or outputting the raw name.

## Threat model and filesystem boundary

Candidates are untrusted inputs, even when supplied through an environment
variable. Defend against another local user controlling a parent directory,
symlink redirection, concurrent rename/replacement by a normal Codex process,
and oversized or malformed directory inventories. Do not claim to defend
against a compromised kernel, privileged filesystem administrator, or arbitrary
code execution as the caller. A home inventory is an observation over an
interval, never an atomic snapshot of all Codex homes.

Qualify the first implementation on local macOS/Linux filesystems only. An
unqualified filesystem, unavailable effective UID, ACL policy, or required native
primitive produces `unsupported`; never fall back to path-based traversal.
Within the POSIX CLI, an unsupported profile produces a partial envelope.
The existing Windows dispatcher does not gain this command. Windows requires
a separate handle/reparse-point/security-descriptor design and its own tests.

The native helper must enforce all of the following:

1. Pin `/` and descend each path component using directory-relative opens with
   `O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC`, checking `fstat` on the opened FD.
   Use the pinned directory for subsequent opens and enumeration.
   Keep the root FD and representative home FDs until the invocation ends.
   Close temporary ancestor FDs as the traversal advances, retaining a
   verified parent until its child is opened and checked. Repeat the
   bounded walk from the pinned root for revalidation.
2. Ancestors must be owned by UID 0 or the effective UID, and must have neither
   group-write nor other-write bits (`mode & 0022 == 0`). The Codex home and its
   `thread-writer-locks` directory must be owned by the effective UID and satisfy
   that same write restriction. Permission denials and unverified ACL write
   grants fail closed. Merely checking POSIX mode bits is insufficient where
   ACLs can grant another principal write access; qualify a native ACL check or
   refuse that filesystem/profile.
3. No symlink exceptions are implicit. Reject symlink components, including
   macOS `/tmp` and `/var` aliases; a caller must use a qualifying physical path.
   Reject sticky, shared writable parents such as `/tmp` and `/private/tmp`.
   Fixture tests must use a private qualifying root (or inject a pinned fixture
   anchor below such a parent in tests only). This conservative profile may
   exclude otherwise legitimate custom homes; document refusals instead of
   weakening the rules. ACL/permission checks must not be changed for tests.
4. Enumerate only `thread-writer-locks`, at depth one, using the pinned directory
   FD and streaming bounded reads. Classify entries with
   `fstatat(..., AT_SYMLINK_NOFOLLOW)` relative to that same FD. Do not open lock
   contents, `.coordination.lock`, transcripts, authentication files, or any
   sibling directory. Never follow a symlink entry.
5. Require ordinary, same-effective-UID, single-link files for reported lock
   entries, with group and other write bits clear. File ACLs and contents
   remain unobserved. This result makes no claim about access to the file
   itself. Directory ACL qualification governs containment and entry
   replacement. An unsafe UUID-shaped lock entry produces
   an error and a partial home, not a reported thread or a successful empty
   inventory. Ignore unrelated names, including `.coordination.lock`, while
   charging them to the entry budget.
6. Revalidate pinned directory metadata and the path-to-FD relationship before
   publishing a successful home. A detected detach, permission change, identity
   mismatch, or replacement gives `raced`; discard that home's provisional rows.
   This supplemental check does not promise to detect every transient rename
   or concurrent addition/removal. FD pinning supplies containment; revalidation
   supplies only the explicitly checked stability evidence.

Do not assume the caller's home directory or a configured adapter root is a
trusted anchor without these checks. Return structured reasons without copying
raw OS error messages that can expose extra paths or terminal controls.

## Identity, aliases, and collision rules

Read device/inode values losslessly, as in the existing
[file identity contract](lossless-file-identity.md). Deduplicate accepted home
FDs by `(device, inode)`, not resolved strings. The first candidate in the fixed
order supplies the representative path and opaque invocation-local `homeId`;
merge all later candidate references into its `sources`. Keep separate candidate
results so a failed alias cannot disappear behind a successful one. Lexically
identical candidates can reuse a validated result within the same invocation;
that reuse is not a cache for later invocations. Identity deduplication across
paths must happen while the representative FD is pinned. If the descriptor
budget prevents that, report `budget`, rather than retaining only inode numbers
and risking inode reuse after closing the representative.

A row key is `(homeId, threadId)`. Equal UUIDs in two distinct homes produce two
rows. `homeId` is not a persistent identifier or an authorization token. Never
choose a home, merge rows, or dispatch `unlock` based only on a UUID, activity,
lock-file presence, or a prior `safeToUnlock` result. A later manual inspection
must specify the chosen home and collect fresh single-home evidence.

The first slice accepts only exactly lowercase canonical UUID filenames with
`.lock`. Do not normalize two directory entries into one row. A case-insensitive
UUID-shaped variant (for example an uppercase UUID) yields `name_conflict` and
makes that home partial, even when its lowercase counterpart is absent. Preserve
any valid distinct rows as provisional observations. Other filenames are ignored
and counted. This intentionally differs from existing `list` and does not
change its parser.

## Budgets and completion semantics

These are proposed fixed limits to test before shipping, not measured performance
claims. A future release may lower them after fixture evidence; increases require
review. Apply limits before allocation or dispatch, not after loading a directory.

| Resource | First-slice ceiling and accounting |
|---|---|
| Candidates | 32 total, counting default, environment, repetitions and aliases before deduplication; overflow is usage error before I/O |
| Traversal depth | 64 components per candidate; no recursive search |
| Concurrency | One home traversal/enumeration worker; no thread inspections or subprocess probes |
| Native descriptors | 40 maximum owned by inventory code: at most 32 pinned representative homes, one pinned root, and at most seven additional traversal or enumeration descriptors |
| Entries | 1,024 per distinct home and 32,768 globally; every returned directory entry counts, including unrelated or rejected names |
| Rows | At most 1,024 per home and 32,768 globally; bounded by observed entries |
| Time | 250 ms per home and 5,000 ms total, measured with a monotonic clock, including traversal and validation |

Entry and row limits reserve up to one home allowance per admitted candidate, so
an early large directory cannot consume every later home's entry budget. Continue
with later candidates after a per-home cap while the global time/FD budget
allows it. Time can still run out before later homes: include each undispatched
candidate as `not_scanned`, and set the aggregate to partial. Never drop it from
the response. At the exact entry ceiling, absence of a verified end-of-directory
means `budget`; do not perform an uncharged extra read to claim completeness.

A monotonic check between calls is a cooperative deadline, not cancellation of a
blocked filesystem syscall. Runtime adoption needs an isolated, cancellable
native worker with bounded startup/shutdown and no inherited sensitive FDs, or a
reviewed, explicitly weaker timing contract. Do not advertise a hard wall-clock
ceiling based on `Promise.race`. On `EMFILE`/`ENFILE`, close owned descriptors,
record `resource_limit`, and mark remaining work partial; do not change process
limits or retry unboundedly.

`complete` means every admitted candidate has a terminal, successful observation
under these bounds, not that every home on the machine or every live thread was
found. A missing default home is `absent` and may be complete. A missing nonempty
environment home or explicit home is `absent` and makes the aggregate partial.
For an accepted existing home, a missing `thread-writer-locks` directory is a
complete empty observation. A missing ancestor can establish `absent` only from
a validated pinned parent. Denied access, non-directories, symlinks, unsupported
profiles, collisions, races, budget exhaustion, resource limits, and other I/O
failures make the aggregate partial. An empty array alone never establishes
completeness.

## Proposed output and privacy contract

Use a separate aggregate schema, independently named and versioned, rather than
extending JSON v1 `ListResult` or changing its `sessions` array. Proposed top-level
fields are `schema: "codex-unlock.home-inventory"`, `schemaVersion: 1`,
`command: "list-homes"`, `observationMode: "lock_names_only"`, `complete`,
`limits`, `candidates`, `homes`, and `errors`. This is a design contract, not a
published schema or a type exported from `codex-unlock/types`.

Each candidate retains its source (`default`, `environment`, or `explicit`),
input index, requested path, outcome, and accepted `homeId` if any. Each home has
its representative path, merged source references, lossless identity strings,
status, `lockEntries`, and structured error codes. Each entry has `homeId`, a
canonical `threadId`, and `liveness: "unverified"`; omit `safeToUnlock`, PID,
activity guesses, and transcript metadata entirely. Preserve valid partial rows
only for non-race failures, label their home partial, and require consumers to
check both aggregate and home status. Partial results never become inputs to
recovery policy.

Exit 0 means complete; exit 2 means partial observation (including entirely
unsupported inventories); exit 64 means invalid usage; exit 3 means an internal
failure prevented producing the promised envelope. Expected filesystem refusals
must remain structured partial results. New exit semantics apply only to this
command. No discovery result triggers automatic retry, home switching, or unlock.

Paths and thread IDs are sensitive. Emit them locally only as requested; do not
persist, upload, log to telemetry, or include them in update requests. JSON uses
ordinary escaped strings; human output uses quoted reversible escaping for
control characters, backslashes, quotes, and bidirectional controls. Never
replace characters with a common placeholder, truncate to create ambiguous
labels, or print a raw name from an error. Include `homeId` in human rows so
similar-looking paths remain distinguishable. Error codes and counts suffice
when the relevant path cannot be safely represented.

## Orca and full session listing follow-ups

An Orca adapter would be an optional third-party layout adapter, not an upstream
Codex contract. A separate proposal must pin the supported layout/version,
require an explicit adapter root, apply the same anchor and byte/entry budgets,
and record adapter provenance. Do not read account credential files or traverse
arbitrary user directories to infer accounts. An Orca-shaped fixture does not
justify enabling an adapter in production.

Full aggregate session inspection also needs a bounded FD-relative transcript
walker, per-home and aggregate work budgets, and separately reviewed integration
with native coordination and existing evidence/policy boundaries. It cannot
inherit safety from this lock-name-only design. Multi-home `unlock`, automatic
selection, and cross-home signaling are outside both slices.

## Runtime adoption gates and fixture plan

Before implementing or advertising the command:

1. Select and review the native FD/ACL/cancellation boundary on the supported
   macOS/Linux architecture matrix. Specify filesystem qualification, deployment
   and packaging; prove that unsupported systems refuse without a fallback.
2. Add a standalone aggregate schema, output types, help, CLI validation, and
   documented exit contract. Assert byte-for-byte unchanged existing single-home
   JSON shape and behavior, including relative `CODEX_HOME` and precedence.
3. Test only synthetic homes below private fixture anchors. Cover default,
   custom and Orca-shaped layouts; alias identities; equal UUIDs across homes;
   uppercase/lowercase collisions; foreign ownership; ACL write grants; dangling
   links; non-directories; symlink ancestors and entries; and denied access under
   an ordinary user (root bypass is not a permission-denial test).
4. Inject deterministic swaps before opens, during enumeration, and before
   publication. Assert containment with an outside-tree canary and native syscall
   evidence: detecting a race after reading the canary is a failure. Include
   detach, restoration/ABA, and permission changes; document which transient
   changes the contract cannot detect.
5. Exercise all entry/candidate/path/depth/time caps, unrelated large directories,
   exact-ceiling EOF behavior, blocked worker shutdown, low-FD limits, FD cleanup,
   later-home progress, invalid UTF-8 names, terminal controls, and inode values
   above JavaScript's safe integer range. Assert bounded reads and allocations,
   not just the final row count.
6. Use real advisory-lock fixtures for held and unheld canonical lock files.
   Inventory must report only unverified names with identical behavior for both;
   verify native file names, identities, bytes and modification times are unchanged
   and no signals, transcript reads or credential reads occur. Access-time changes
   caused by directory enumeration are not promised absent. Fixture cleanup is
   separate from the command under test.
7. Run `npm ci`, `npm run check`, `npm run lint`, `npm test`, and
   `npm run smoke:package`, plus the native-platform fixture matrix. Publish only
   after reviewing source, syscall evidence and package contents.

The [Linux fixture experiment](../experimental/119-home-inventory/README.md)
exercises a subset of the native boundary with directory FDs, explicit budgets
and synthetic homes. It never selects a user home. Production traversal from
the system root, full Linux and macOS qualification, worker cancellation,
the public aggregate schema and CLI remain open.
