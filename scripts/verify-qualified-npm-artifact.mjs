import assert from "node:assert/strict";
import { appendFileSync, readFileSync } from "node:fs";
import { resolve } from "node:path";
import process from "node:process";

const repository = "abruption/codex-unlock";
const requiredJobs = [
  "build-release",
  ...["22.23.4", "24.22.1", "26.13.1"].map((node) => `Windows npm install (Node ${node})`),
];

export function qualifiedArtifact({ runId, sourceSha, approvalSha, version, run, jobs, artifacts }) {
  assert.match(runId ?? "", /^[1-9][0-9]{0,15}$/);
  assert.match(sourceSha ?? "", /^[0-9a-f]{40}$/);
  assert.match(approvalSha ?? "", /^[0-9a-f]{64}$/, "Provide the SHA-256 verified on the qualified Windows 10 host");
  assert.match(version ?? "", /^\d+\.\d+\.\d+$/);
  assert.equal(String(run.id), runId);
  assert.equal(run.path, ".github/workflows/release-please.yml");
  assert.equal(run.head_repository?.full_name, repository);
  assert.equal(run.head_sha, sourceSha, "Candidate must have been built from this exact npm tag");
  assert.ok(["push", "workflow_dispatch"].includes(run.event));
  const tag = `v${version}`;
  const candidateRefs = run.event === "push" ? ["main"] : [tag, `refs/tags/${tag}`];
  assert.ok(candidateRefs.includes(run.head_branch), "Candidate run ref does not match the npm release");
  assert.equal(run.status, "completed");
  assert.equal(run.conclusion, "success");
  assert.equal(jobs.total_count, jobs.jobs.length, "Incomplete candidate job response");
  for (const name of requiredJobs) {
    const matches = jobs.jobs.filter((job) => job.name === name || job.name.endsWith(` / ${name}`));
    assert.equal(matches.length, 1, `Expected one verified candidate job: ${name}`);
    assert.equal(matches[0].conclusion, "success", `Candidate verification did not pass: ${name}`);
  }
  assert.equal(artifacts.total_count, 1, "Expected exactly one npm release artifact");
  assert.equal(artifacts.artifacts.length, 1);
  const artifact = artifacts.artifacts[0];
  assert.equal(artifact.name, "npm-release");
  assert.equal(artifact.expired, false, "Prepare a new candidate and qualify that tarball");
  assert.match(String(artifact.id), /^[1-9][0-9]{0,15}$/);
  return {
    run_id: runId, artifact_id: String(artifact.id),
    filename: `codex-unlock-${version}.tgz`, sha256: approvalSha,
  };
}

async function api(path) {
  const response = await globalThis.fetch(`https://api.github.com/repos/${repository}/actions/${path}`, {
    headers: { Accept: "application/vnd.github+json", Authorization: `Bearer ${process.env.GH_TOKEN}`,
      "X-GitHub-Api-Version": "2022-11-28" },
    redirect: "error", signal: globalThis.AbortSignal.timeout(10_000),
  });
  assert.ok(response.ok, `Candidate lookup failed: HTTP ${response.status}`);
  return response.json();
}

if (process.argv[1] && resolve(process.argv[1]) === import.meta.filename) {
  assert.equal(process.env.GITHUB_EVENT_NAME, "workflow_dispatch");
  assert.match(process.env.GITHUB_REF ?? "", /^refs\/tags\/v\d+\.\d+\.\d+$/);
  const runId = process.env.QUALIFIED_RUN_ID;
  assert.match(runId ?? "", /^[1-9][0-9]{0,15}$/);
  const approvalSha = process.env.WINDOWS_QUALIFIED_SHA256;
  assert.match(approvalSha ?? "", /^[0-9a-f]{64}$/);
  const [run, jobs, artifacts] = await Promise.all([
    api(`runs/${runId}`), api(`runs/${runId}/jobs?filter=latest&per_page=100`),
    api(`runs/${runId}/artifacts?name=npm-release`),
  ]);
  const outputs = qualifiedArtifact({
    runId, sourceSha: process.env.GITHUB_SHA, approvalSha,
    version: JSON.parse(readFileSync("package.json", "utf8")).version, run, jobs, artifacts,
  });
  appendFileSync(process.env.GITHUB_OUTPUT, Object.entries(outputs).map(([key, value]) => `${key}=${value}\n`).join(""));
}
