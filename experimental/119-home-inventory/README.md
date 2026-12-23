# Bounded home inventory experiment

This unpublished Linux experiment exercises the [first inventory proposal](../../docs/multi-home-discovery-proposal.md)
for [#119](https://github.com/abruption/codex-unlock/issues/119). The production
CLI still selects one home. The fixture has no user-facing command and accepts
only a caller-provided directory FD as the start of its synthetic namespace.
The tests supply every candidate. They do not discover a real home, query
Orca, inspect accounts, read transcripts or signal a process.

## Run the fixtures

Use an unprivileged Linux environment with Python 3.12.3, a C11
compiler, Linux headers for `openat2` and an existing local, case-sensitive
ext filesystem with POSIX ACL xattrs. The host must permit loading the
temporary shared object. The tests fail if the required profile is unavailable.
They never mount a filesystem, enable privileges or raise process limits.

```sh
python3 -I -B -W error::ResourceWarning experimental/119-home-inventory/test_inventory.py
```

The harness sets a private 077 umask for its synthetic inputs and restores
the previous mask after the suite. It compiles the bridge in a private directory under
`RESEARCH_TMP_ROOT` (default `/tmp`). The injected root is a private directory
inside that tree. The boundary duplicates the borrowed FD and closes every
owned FD on return. Paths such as `/.codex` are relative to that pinned test
root. A production traversal from the system root needs separate qualification.

## Evidence and limits

* The Linux bridge opens a single component at a time relative to a verified
  parent. It refuses symlinks, mount crossings and magic links while opening
  directories. A same-device bind mount of one entry cannot be distinguished
  by the entry metadata check. The profile
  refuses casefolded or encrypted directories, unfamiliar filesystem types,
  any extended access ACL and unreadable ACL state. Only `ENODATA` means no
  extended ACL. Home and lock directories must belong to the effective user.
  Only ancestors may also belong to root. Group or other write access refuses.
* The scanner streams a single directory through its FD. It charges every
  returned entry and checks only canonical lock names with no-follow stat.
  Candidate paths reject empty components, dot components, invalid Unicode,
  NUL and U+FFFD before traversal.
  Invalid UTF-8 stops that home. Case variants and unsafe UUID-shaped entries
  yield partial results. Other names count toward the limit and are ignored.
  The scanner never opens a lock file. The harness alone creates, holds,
  inspects for invariance and cleans up its synthetic files.
* The limits are 32 candidates, 64 path components, 4,096 bytes per path,
  40 owned descriptors including the iterator, 1,024 entries per home and
  32,768 entries total. At the exact entry cap it cannot claim EOF. A
  home's aliases share its cumulative 250 ms allowance including validation.
  Identical component sequences reuse one pinned observation and one
  revalidation even if several sources contribute the same candidate.
  A new spelling can only be identified as an alias after traversal.
  That walk initially uses a candidate budget. Its elapsed time is charged
  to the representative as soon as the alias is recognized.
  That deadline and the 5 s global deadline are cooperative. A blocked
  syscall cannot be interrupted by these checks.
* Separate homes retain distinct rows for the same UUID. Alias references
  keep their source indices. A candidate reopened onto a different object
  invalidates the provisional rows. The output uses decimal identity strings,
  omits candidate paths and reports only unverified lock names. It is a
  fixture result, separate from JSON v1 and the proposed public schema.
* Hooks observe directory open attempts, successful opens, enumeration
  and relative lock stats.
  The swap tests include an outside canary and a detach/restore case. A
  detached FD keeps referring to the previously pinned directory.
  Timestamps may miss changes within one clock tick. These observations
  cannot detect every transient replacement or prove a globally atomic
  inventory. They are limited to the instrumented calls.

The local Linux arm64 run used an existing ext filesystem, Python 3.12.3,
and an unprivileged account. The restrictive ACL and live flock are real
scratch fixtures. Foreign file ownership, oversized inode values, FD
exhaustion, close failure and clock changes are injected. Directory UID
branches use a pure predicate with synthetic IDs. A casefold-enabled volume,
cross-mount cases and an actual foreign-user home remain unmeasured.
Production work still needs a cancellable worker, macOS ACL and traversal
coverage, native syscall evidence and review of the aggregate interface.
