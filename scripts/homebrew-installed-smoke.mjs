// Preparation for #42: exercise an installed wrapper and its own native tree.
// This does not install packages or certify a Homebrew formula.
import assert from "node:assert/strict";
import { execFile, spawn } from "node:child_process";
import { mkdir, mkdtemp, readFile, realpath, rm, writeFile } from "node:fs/promises";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { basename, dirname, isAbsolute, join, relative, sep } from "node:path";
import process from "node:process";
import { clearTimeout, setTimeout } from "node:timers";
import { pathToFileURL, URL } from "node:url";
import { parseArgs, promisify } from "node:util";
import { assertHomebrewPath, qualifyHomebrewWrapper } from "./homebrew-wrapper.mjs";

const { values } = parseArgs({ options: {
  cli: { type: "string" },
  "package-root": { type: "string" },
  node: { type: "string" },
  fixture: { type: "string" },
  "qualify-wrapper": { type: "string" },
} });
for (const name of ["cli", "package-root", "node"]) {
  assert.ok(values[name] && isAbsolute(values[name]), `--${name} requires an absolute path`);
  if (values["qualify-wrapper"] !== undefined) assertHomebrewPath(values[name]);
}
assert.ok(["darwin", "linux"].includes(process.platform), "POSIX fixture only");
assert.ok(values.fixture === undefined || isAbsolute(values.fixture), "--fixture requires an absolute path");
const packageRoot = await realpath(values["package-root"]);
assert.equal(basename(dirname(packageRoot)), "node_modules", "expected a staged node_modules package");
const manifestPath = join(packageRoot, "package.json");
const manifest = JSON.parse(await readFile(manifestPath, "utf8"));
assert.equal(manifest.name, "codex-unlock");
const requireInstalled = createRequire(manifestPath);
const nativePath = await realpath(requireInstalled.resolve("fs-ext-extra-prebuilt"));
const expectedRoots = [
  join(dirname(packageRoot), "fs-ext-extra-prebuilt"),
  join(packageRoot, "node_modules", "fs-ext-extra-prebuilt"),
];
assert.ok(expectedRoots.some((directory) => {
  const location = relative(directory, nativePath);
  return location !== "" && location !== ".." && !location.startsWith(`..${sep}`) && !isAbsolute(location);
}), "native addon resolution escaped the installed runtime tree");
const nativeUrl = pathToFileURL(nativePath).href;
const root = await realpath(await mkdtemp(join(tmpdir(), "codex-homebrew-smoke-")));
const threadId = "01a089e8-3731-7202-ba68-0f4b0a3b2711";
const home = join(root, "home");
const lockDirectory = join(home, "thread-writer-locks");
const lockPath = join(lockDirectory, `${threadId}.lock`);
const transcriptDirectory = join(home, "sessions", "2026", "09", "15");
let child;
let evidence;
let wrapperQualification = "not_requested";
try {
  if (values["qualify-wrapper"] !== undefined) {
    wrapperQualification = await qualifyHomebrewWrapper({
      cli: values.cli, node: values.node, packageRoot: values["package-root"], expectedVersion: values["qualify-wrapper"], root,
    });
    // A successful wrapper check alone does not qualify native owner lookup.
    process.stderr.write(`${JSON.stringify({ phase: "wrapper", nativePhase: "pending", ...wrapperQualification })}\n`);
  }
  await mkdir(lockDirectory, { recursive: true });
  await mkdir(transcriptDirectory, { recursive: true });
  await writeFile(join(lockDirectory, ".coordination.lock"), "");
  await writeFile(lockPath, "");
  await writeFile(join(transcriptDirectory, `rollout-2026-09-15T00-00-00-${threadId}.jsonl`),
    `${JSON.stringify({ type: "event_msg", payload: { type: "task_complete" } })}\n`);

  // Keep the established real-lock fixture, resolving its addon exclusively
  // from the installed package rather than the checkout's node_modules.
  const owner = join(root, "codex");
  const fixture = await readFile(values.fixture ?? new URL("../test/fixtures/codex", import.meta.url), "utf8");
  assert.ok(fixture.includes('from "fs-ext-extra-prebuilt"'));
  await writeFile(join(root, "package.json"), '{"type":"module"}\n');
  await writeFile(owner, fixture.replace('from "fs-ext-extra-prebuilt"', () => `from ${JSON.stringify(nativeUrl)}`));
  const env = { PATH: "/usr/bin:/bin:/usr/sbin:/sbin", HOME: root, LC_ALL: "C", LANG: "C" };
  const run = promisify(execFile);
  const fixtureNode = (await run(values.node, ["--version"], { env, timeout: 15_000 })).stdout.trim();
  assert.match(fixtureNode, /^v\d+\.\d+\.\d+$/);
  child = spawn(values.node, [owner], {
    env: { ...env, CODEX_FIXTURE_LOCK_PATHS: JSON.stringify([lockPath]) },
    stdio: ["pipe", "pipe", "pipe"],
  });
  let diagnosticBytes = 0;
  child.stderr.on("data", (data) => { diagnosticBytes += data.length; });
  await new Promise((resolveReady, reject) => {
    let buffer = "";
    const timer = setTimeout(() => finish(new Error("fixture readiness timeout")), 10_000);
    const finish = (error) => {
      clearTimeout(timer);
      child.off("exit", exitBeforeReady);
      child.stdout.off("data", readReady);
      child.stdout.resume();
      if (error) reject(error);
      else resolveReady();
    };
    const exitBeforeReady = (code, signal) => finish(new Error(
      `fixture exited before readiness (exit ${code}, signal ${signal}, stderr bytes ${diagnosticBytes})`,
    ));
    const readReady = (data) => {
      buffer += data.toString();
      if (buffer.length > 64) finish(new Error("fixture readiness output is too long"));
      else if (buffer.includes("\n")) finish(buffer === "ready\n" ? null : new Error("unexpected fixture response"));
    };
    child.once("error", finish);
    child.once("exit", exitBeforeReady);
    child.stdout.on("data", readReady);
  });
  const version = await run(values.cli, ["--version"], { env, timeout: 15_000 });
  assert.equal(version.stdout.trim(), manifest.version);
  const result = await run(values.cli, ["inspect", threadId, "--json", "--codex-home", home,
    "--stability-ms", "250", "--no-update-notice"], { env, timeout: 15_000 });
  const inspection = JSON.parse(result.stdout);
  assert.equal(inspection.classification, "live_owner",
    `Installed inspection refused: ${JSON.stringify(inspection.blockers)}`);
  assert.equal(inspection.safeToUnlock, true);
  assert.equal(inspection.lock.probe.status, "held");
  assert.equal(inspection.lock.probe.guard?.status, "acquired");
  assert.equal(inspection.owner?.pid, child.pid);
  assert.equal(inspection.owner?.identityComplete, true);
  assert.equal(inspection.ownerIdentityStable, true);
  assert.deepEqual(inspection.owner?.errors, []);
  assert.deepEqual(inspection.ownerLockFiles, [lockPath]);
  assert.equal(inspection.transcript.stable, true);
  assert.equal(inspection.transcript.lastRecord?.eventType, "task_complete");
  evidence = { version: manifest.version, fixtureNode, runnerPlatform: process.platform,
    runnerArch: process.arch, installedCli: "invoked", wrapperQualification, nativeLock: "held",
    ownerCorrelation: "verified", unlockInvoked: false };
} finally {
  let stopped = true;
  if (child?.pid && child.exitCode === null && child.signalCode === null) {
    stopped = await new Promise((resolveStop) => {
      const timer = setTimeout(() => finish(false), 5_000);
      const onExit = () => finish(true);
      const finish = (success) => {
        clearTimeout(timer);
        child.off("exit", onExit);
        resolveStop(success);
      };
      child.once("exit", onExit);
      try {
        if (!child.kill("SIGTERM") && (child.exitCode !== null || child.signalCode !== null)) {
          finish(true);
        }
      } catch {
        finish(false);
      }
    });
  }
  if (stopped) {
    await rm(root, { recursive: true, force: true });
  } else {
    child.stdin.destroy();
    child.stdout.destroy();
    child.stderr.destroy();
    child.unref();
    process.stderr.write("Fixture exit remained unconfirmed. Its temporary directory was preserved.\n");
    process.exitCode = 1;
    evidence = undefined;
  }
}
if (evidence) process.stdout.write(`${JSON.stringify(evidence)}\n`);
