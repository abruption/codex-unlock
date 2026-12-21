import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { URL } from "node:url";

import { runWindows } from "../dist/windows-entry.js";
import { qualifiedArtifact } from "../scripts/verify-qualified-npm-artifact.mjs";
import { stageWindowsPayload, verifyWindowsPayload, windowsManifest } from "../scripts/windows-npm-payload.mjs";

test("Windows inspection requires the qualified OS build and x64 Node", () => {
  let launched = false;
  const spawn = () => { launched = true; };
  for (const [arch, osRelease] of [["arm64", "10.0.19045"], ["x64", "10.0.26100"], ["x64", ""], ["x64", "10.0.20348"]]) {
    assert.equal(runWindows(["inspect"], { arch, osRelease, spawn }), 2);
  }
  assert.equal(launched, false);
});

test("Windows launcher forwards intact args and fails closed on launch errors", () => {
  const inspect = ["inspect", "--home", "C:\\fixture home", "--thread", "11111111-2222-4333-8444-555555555555", "--json"];
  const context = { arch: "x64", osRelease: "10.0.19045" };
  const spawn = (file, args, options) => {
    assert.match(file, /windows[/\\]codex-unlock-windows\.exe$/);
    assert.deepEqual(args, inspect);
    assert.deepEqual(options, { shell: false, stdio: "inherit" });
    return { status: 64, signal: null };
  };
  assert.equal(runWindows(inspect, { ...context, spawn }), 64);
  for (const result of [{ error: new Error("missing"), status: null, signal: null }, { status: null, signal: "SIGTERM" }]) {
    assert.equal(runWindows(inspect, { ...context, spawn: () => result }), 2);
  }
});

test("Windows npm packaging rejects wrong archive and executable bytes", () => {
  const scratch = mkdtempSync(join(tmpdir(), "codex-npm-test-"));
  try {
    const archive = join(scratch, "unqualified.zip");
    writeFileSync(archive, "not a release archive");
    assert.throws(() => stageWindowsPayload(archive, scratch, join(scratch, "payload")), /ZIP size/);
    writeFileSync(join(scratch, "manifest.json"), JSON.stringify(windowsManifest));
    writeFileSync(join(scratch, windowsManifest.binary.name), "not the qualified executable");
    rmSync(archive);
    assert.throws(() => verifyWindowsPayload(scratch), /executable digest/);
  } finally {
    rmSync(scratch, { recursive: true, force: true });
  }
});

test("publication selects only the retained artifact of the exact successful candidate run", () => {
  const sourceSha = "a".repeat(40);
  const approvalSha = "b".repeat(64);
  const run = {
    id: 123, path: ".github/workflows/release-please.yml", head_repository: { full_name: "abruption/codex-unlock" },
    head_sha: sourceSha, head_branch: "main", event: "push", status: "completed", conclusion: "success",
  };
  const workflow = readFileSync(new URL("../.github/workflows/windows-npm-smoke.yml", import.meta.url), "utf8");
  const matrix = workflow.match(/^\s+node: (\[.*\])$/m);
  const jobName = workflow.match(/^\s+name: (.*\$\{\{ matrix\.node \}\}.*)$/m);
  assert.ok(matrix, "the Windows smoke matrix is required");
  assert.ok(jobName, "the Windows smoke job name must include the matrix version");
  const names = ["build-release", ...JSON.parse(matrix[1]).map((node) =>
    `windows-smoke / ${jobName[1].replace("${{ matrix.node }}", node)}`)];
  const jobs = {
    total_count: names.length,
    jobs: names.map((name) => ({ name, conclusion: "success" })),
  };
  const artifacts = { total_count: 1, artifacts: [{ id: 456, name: "npm-release", expired: false }] };
  const valid = { runId: "123", sourceSha, approvalSha, version: "0.5.0", run, jobs, artifacts };
  assert.deepEqual(qualifiedArtifact(valid), {
    run_id: "123", artifact_id: "456", filename: "codex-unlock-0.5.0.tgz", sha256: approvalSha,
  });
  assert.throws(() => qualifiedArtifact({ ...valid, approvalSha: "" }), /qualified Windows 10/);
  assert.throws(() => qualifiedArtifact({ ...valid, run: { ...run, head_sha: "c".repeat(40) } }), /exact npm tag/);
  assert.throws(() => qualifiedArtifact({ ...valid, jobs: { total_count: 1, jobs: jobs.jobs.slice(0, 1) } }), /verified candidate job/);
  assert.throws(() => qualifiedArtifact({ ...valid, jobs: { ...jobs, jobs: jobs.jobs.map((j, i) =>
    i === 1 ? { ...j, conclusion: "skipped" } : j) } }), /did not pass/);
  assert.throws(() => qualifiedArtifact({ ...valid, artifacts: { ...artifacts, total_count: 2 } }), /exactly one/);
  assert.doesNotThrow(() => qualifiedArtifact({ ...valid, run: { ...run, event: "workflow_dispatch", head_branch: "v0.5.0" } }));
  assert.throws(() => qualifiedArtifact({ ...valid, run: { ...run, event: "workflow_dispatch", head_branch: "v0.4.9" } }), /ref does not match/);
  assert.throws(() => qualifiedArtifact({ ...valid, artifacts: { ...artifacts, artifacts: [{ ...artifacts.artifacts[0], expired: true }] } }), /new candidate/);
});
