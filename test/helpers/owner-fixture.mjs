import { once } from "node:events";
import { existsSync } from "node:fs";
import { chmod, mkdir, mkdtemp, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { performance } from "node:perf_hooks";
import process from "node:process";
import { setTimeout as delay } from "node:timers/promises";
import { spawn } from "node:child_process";

import { guardedProbeOnce } from "../../dist/native-coordination.js";
import { collectCliOutput } from "./cli-output.mjs";

export const THREAD_ID = "01a089e8-3731-7202-ba68-0f4b0a3b2711";
export const OTHER_THREAD_ID = "02b190f9-4842-8313-ca79-1f5c1b4c3822";
export const OWNER_FIXTURE = resolve("test/fixtures/codex");
export const DIAGNOSTIC_OVERRIDE = resolve("test/helpers/diagnostic-override.mjs");
export const POST_SIGNAL_FAULT = resolve("test/helpers/post-signal-fault.mjs");
export const SUCCESSOR_FIXTURE = resolve("test/fixtures/successor.mjs");
// The parent leaves its child unreaped throughout the observation. It owns
// the only write end of a separate pipe to the owner. Closing the controller
// input releases a surviving owner without sending anything to a numeric PID.
// Control error or lifetime exhaustion also closes the pipe and fails the run.
const UNREAPED_PARENT = String.raw`
  use strict;
  use Errno;
  use POSIX qw(WNOHANG);
  pipe(my $read, my $write) or die "pipe failed";
  my $pid = fork();
  die "fork failed" unless defined $pid;
  if ($pid == 0) {
    close $write;
    open(STDIN, "<&", $read) or die "stdin failed";
    close $read;
    exec { $ARGV[0] } @ARGV or die "exec failed";
  }
  close $read;
  close STDOUT;
  close STDERR;
  my $eof = 0;
  for (1..600) {
    my $in = "";
    vec($in, fileno(STDIN), 1) = 1;
    my $ready = select($in, undef, undef, 1);
    next if $ready == 0 || ($ready < 0 && $!{EINTR});
    last if $ready < 0;
    my $size = sysread(STDIN, my $byte, 1);
    next if !defined($size) && ($!{EINTR} || $!{EAGAIN});
    $eof = 1 if defined($size) && $size == 0;
    last;
  }
  close $write;
  for (1..250) {
    my $done = waitpid($pid, WNOHANG);
    exit($eof && $? == 0 ? 0 : 3) if $done == $pid;
    last if $done < 0 && !$!{EINTR};
    select(undef, undef, undef, 0.02);
  }
  exit 4;
`;

const unreapedStops = new WeakMap();

async function startUnreaped(child, lockPath) {
  let exit;
  let streamError = false;
  let stopping;
  const closed = new Promise((resolveClosed) => {
    child.once("exit", (code, signal) => { exit = { code, signal }; });
    child.once("close", (code, signal) => resolveClosed({ code, signal }));
  });
  async function stop() {
    if (child.pid === undefined) return; // spawn failed before creating a wrapper
    child.stdin.end();
    const result = await Promise.race([closed, delay(10_000, null, { ref: false })]);
    if (!result) {
      child.stdin.destroy();
      child.stdout.destroy();
      child.stderr.destroy();
      child.unref();
      throw new Error("unreaped fixture shutdown unconfirmed");
    }
    if (guardedProbeOnce(lockPath).status !== "free") throw new Error("fixture lock release unconfirmed");
    if (streamError || exit?.code !== 0 || exit.signal !== null || result.code !== 0 || result.signal !== null) {
      throw new Error(`unreaped fixture did not exit cleanly (code ${result.code}, signal ${result.signal})`);
    }
  }
  unreapedStops.set(child, () => (stopping ??= stop()));
  try {
    const ready = new Promise((resolveReady, reject) => {
      child.once("error", () => reject(new Error("unreaped fixture failed to start")));
      const failed = () => {
        streamError = true;
        reject(new Error("unreaped fixture stream failed"));
      };
      child.stdin.on("error", failed);
      child.stdout.on("error", failed);
      child.stderr.on("error", failed);
      child.stderr.resume();
      const onEnd = () => reject(new Error("owner ended before readiness"));
      child.stdout.once("end", onEnd);
      let text = "";
      const read = (chunk) => {
        text += chunk;
        if (text !== "ready\n" && "ready\n".startsWith(text)) return;
        child.stdout.off("data", read);
        child.stdout.off("end", onEnd);
        child.stdout.resume();
        if (text === "ready\n") resolveReady(true);
        else reject(new Error("unexpected fixture readiness record"));
      };
      child.stdout.on("data", read);
    });
    if (!await Promise.race([ready, delay(15_000, false, { ref: false })])) {
      throw new Error("unreaped fixture readiness timed out");
    }
  } catch (error) {
    try {
      await stopChild(child);
    } catch (cleanup) {
      throw new AggregateError([error, cleanup], "unreaped fixture setup and shutdown failed", { cause: cleanup });
    }
    throw error;
  }
}

export async function fixture(lastEvent = "task_complete", settings = {}) {
  const codexHome =
    settings.codexHome ?? await mkdtemp(join(tmpdir(), "codex-unlock-test-"));
  const lockDirectory = join(codexHome, "thread-writer-locks");
  const sessionDirectory = join(codexHome, "sessions", "2026", "09", "15");
  await mkdir(lockDirectory, { recursive: true });
  if (settings.coordination !== false) {
    await writeFile(join(lockDirectory, ".coordination.lock"), "", { mode: 0o644 });
  }
  await mkdir(sessionDirectory, { recursive: true });
  const lockPath = join(lockDirectory, `${THREAD_ID}.lock`);
  const transcriptPath = join(
    sessionDirectory,
    `rollout-2026-09-15T00-00-00-${THREAD_ID}.jsonl`,
  );
  await writeFile(lockPath, "");
  await writeFile(
    transcriptPath,
    `${JSON.stringify({
      timestamp: "2026-09-15T00:00:00.000Z",
      type: "event_msg",
      payload: { type: lastEvent },
    })}\n`,
  );
  await chmod(OWNER_FIXTURE, 0o755);
  // Locks are fixture inputs, not Codex positional operands. Keep argv valid
  // even when the fixture opens several locks or a non-ASCII home path.
  const ownerArgs = settings.ownerArgs ?? [];
  // The wrapper waits only after the test requests teardown.
  const [command, args] = settings.unreapedParent
    ? ["/usr/bin/perl", ["-e", UNREAPED_PARENT, OWNER_FIXTURE, ...ownerArgs]]
    : [OWNER_FIXTURE, ownerArgs];
  const child = spawn(command, args, {
    env: {
      ...process.env,
      CODEX_FIXTURE_LOCK_PATHS: JSON.stringify([
        lockPath, ...(settings.additionalLockPaths ?? []),
      ]),
      ...(settings.ownerEnv ?? {}),
      CODEX_FIXTURE_EOF_RELEASE: settings.unreapedParent ? "1" : "0",
    },
    ...(settings.cwd ? { cwd: settings.cwd } : {}),
    stdio: ["pipe", "pipe", "pipe"],
  });
  child.stdout.setEncoding("utf8");
  if (settings.unreapedParent) await startUnreaped(child, lockPath);
  else await new Promise((resolveReady, reject) => {
    child.stdout.once("data", (chunk) => {
      if (chunk.includes("ready")) resolveReady();
      else reject(new Error(`unexpected owner output: ${chunk}`));
    });
    child.once("error", reject);
    child.once("exit", (code) => reject(new Error(`owner exited early: ${code}`)));
  });
  return {
    codexHome,
    lockPath,
    transcriptPath,
    child,
    options: { codexHome, stabilityMs: 50, terminationTimeoutMs: 3_000 },
  };
}

let ownerCommandId = 0;
export async function commandOwner(child, command) {
  if (unreapedStops.has(child)) throw new Error("unreaped fixture accepts EOF only");
  ownerCommandId += 1;
  const id = ownerCommandId;
  const acknowledged = new Promise((resolveAcknowledged, reject) => {
    const onData = (chunk) => {
      if (chunk.includes(`ack:${id}`)) {
        child.stdout.off("data", onData);
        resolveAcknowledged();
      }
    };
    child.stdout.on("data", onData);
    child.once("exit", (code) => reject(new Error(`owner exited before command ${id}: ${code}`)));
  });
  child.stdin.write(`${JSON.stringify({ id, ...command })}\n`);
  await acknowledged;
}

export async function otherLockPath(root, label = "other") {
  const directory = join(root, label, "thread-writer-locks");
  await mkdir(directory, { recursive: true });
  await writeFile(join(directory, ".coordination.lock"), "", { mode: 0o644 });
  const path = join(directory, `${OTHER_THREAD_ID}.lock`);
  await writeFile(path, "");
  return path;
}

export async function stopChild(child) {
  if (unreapedStops.has(child)) return await unreapedStops.get(child)();
  if (child.exitCode === null && child.signalCode === null) {
    child.kill("SIGTERM");
    await once(child, "exit");
  }
}

export async function runCli(args, env = process.env, nodeArgs = [], timeout = 0) {
  const child = spawn(process.execPath, [...nodeArgs, resolve("dist/cli.js"), ...args], {
    env,
    timeout,
    stdio: ["ignore", "pipe", "pipe"],
  });
  return collectCliOutput(child);
}

// These diagnostics reach CI even if CLI output is malformed. Only report
// known codes and scalars, never command lines, paths or raw error details.
const LEASE_CODES = new Set([
  "classification_unknown", "concurrent_unlock_in_progress", "lock_opener_lookup_failed",
  "lock_owner_not_unique", "lock_owner_identity_not_stable", "lock_owner_identity_incomplete",
  "lock_owner_unavailable", "owner_lock_file_lookup_failed", "lock_probe_unknown",
  "transcript_last_event_not_task_complete", "transcript_not_stable",
]);

export function leaseEvidence({ code, signal, stdout }) {
  const exit = `code ${code}, signal ${signal}`;
  try {
    const { inspection, outcome, signalSent, changed, reasons } = JSON.parse(stdout);
    const codes = (values) => Array.isArray(values) ? values.map((value) => {
      if (LEASE_CODES.has(value)) return value;
      if (typeof value === "string" && value.startsWith("unlock_coordination_failed:")) {
        return "unlock_coordination_failed:<redacted>";
      }
      return "<redacted>";
    }) : null;
    return `(${exit}) ${JSON.stringify({
      classification: ["absent", "stale_residue", "live_owner", "unknown"].includes(inspection?.classification)
        ? inspection.classification : "<redacted>",
      blockers: codes(inspection?.blockers),
      outcome: ["unlocked", "refused", "not_locked", "failed"].includes(outcome) ? outcome : "<redacted>",
      signalSent: [null, "SIGTERM"].includes(signalSent) ? signalSent : "<redacted>",
      changed: typeof changed === "boolean" ? changed : null,
      reasons: codes(reasons),
    })}`;
  } catch {
    return `(${exit}) inspection unavailable`;
  }
}

export async function waitForUnlockLeaseReady(ready, first) {
  const deadline = performance.now() + 15_000;
  while (performance.now() < deadline) {
    if (existsSync(ready)) return;
    const exited = await Promise.race([first, delay(25, null)]);
    if (exited) {
      throw new Error("first unlock exited before lease readiness");
    }
  }
  if (!existsSync(ready)) throw new Error("timed out waiting for the first unlock lease");
}
