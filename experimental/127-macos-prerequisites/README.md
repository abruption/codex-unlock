# macOS recovery prerequisites

Research for [#127](https://github.com/abruption/codex-unlock/issues/127),
following the [owner contract](../../docs/macos-owner-contract.md).
This increment measures two prerequisites for evaluating option B, the
refusal-only `FWASLOCKED` filter. It does not implement that filter or choose
the final recovery policy.

- [Rust launcher](rust-launcher/README.md): compare default close-on-exec
  file descriptors with an explicitly inheritable control across
  `std::process::Command`. Observe real flock contention and per-description
  flags using the existing strict system-lsof observer.
- [Exec identity](exec-identity/README.md): replace a synthetic process image
  at the same PID while retaining its lock. Compare kernel start time,
  executable path and argv, then observe normal exit and lock release.

All inputs are newly created fixture files and cooperating children. The
programs do not operate on real Codex homes or signal owners. A passing
measurement does not prove production policy refusal, sole holder control,
complete process visibility or atomic sampling. The Rust experiment pins
1.90.0 by default; the Codex source audited in the owner contract uses Rust
1.95.0. The local qualification builds with both toolchains. No equivalence
of complete Codex launch paths follows from the fixture.

Use the [local macOS procedure](../../docs/macos-local-validation.md#recovery-prerequisites-and-fileport-visibility).
Rust inheritance uses both 1.90.0 and 1.95.0. The toolchain-independent exec
case runs once per OS architecture. Keep raw reports containing paths and PIDs
private and share bounded summaries with source, binary and result hashes.
The scripts send no termination signals.

The [2026-10-18 post-merge run](https://github.com/abruption/codex-unlock/actions/runs/39113286839)
at `9901416f48236bcacd6e06a55040d0c7813a5c6a` completed all four jobs.
The descriptor-inheritance measurement and bounded evidence summary passed
on both runner architectures with Rust 1.90.0 and 1.95.0. The same-PID
identity measurement passed on both runner architectures in the 1.95.0
jobs. Its step was skipped by design in the 1.90.0 jobs.

These are workflow step outcomes for the pinned experimental revision.
The run supplies no new evidence for actual Codex, cross-UID visibility,
or complete lock-holder attribution. The current macOS recovery contract
continues to require the evidence gates in the owner contract.

Remaining prerequisites include Mach fileport transfer, hidden shared
descriptions, permission-limited observers and targets, additional lsof
versions and filesystems, and actual Codex behavior. These remain explicit
gaps in the owner contract. The same-PID experiment records observable OS
fields; it does not exercise the production revalidation decision.
Kernel start timestamps are actor-reported; `ps lstart` is independently
observed. The fixture does not detect same-path, same-argv exec.
