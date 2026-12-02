import assert from "node:assert/strict";
import { execFile, execFileSync } from "node:child_process";
import { lstatSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { release, tmpdir } from "node:os";
import { join, resolve } from "node:path";
import process from "node:process";
import { fileURLToPath, URL } from "node:url";
import { promisify } from "node:util";

import { assertConsumerShrinkwrap } from "./consumer-shrinkwrap.mjs";
import { artifactRegistry, packageNpmEnvironment, runtimeMetadata } from "./package-registry.mjs";
import { fileSha256, verifyWindowsPayload, windowsManifest } from "./windows-npm-payload.mjs";

const [archive, expectedSha, mode, ...extra] = process.argv.slice(2);
assert.ok(archive && extra.length === 0 && (mode === undefined || mode === "--require-windows-10-medium"),
  "Usage: node scripts/windows-npm-smoke.mjs <tarball> <sha256> [--require-windows-10-medium]");
assert.match(expectedSha ?? "", /^[0-9a-f]{64}$/);
assert.equal(process.platform, "win32");
assert.equal(process.arch, "x64");
if (mode) assert.equal(release(), "10.0.19045", "Use the qualified Windows 10 22H2 host");

const stat = lstatSync(archive);
assert.ok(stat.isFile() && stat.size <= 8 * 1024 * 1024);
const bytes = readFileSync(archive);
assert.equal(fileSha256(bytes), expectedSha, "Candidate digest mismatch");
const dir = mkdtempSync(join(realpathSync.native(tmpdir()), "codex npm "));
let registry;
try {
  const localArchive = join(dir, "candidate.tgz");
  writeFileSync(localArchive, bytes, { flag: "wx" });
  const readMember = (name) => JSON.parse(execFileSync("tar.exe", ["-xOf", localArchive, name], {
    encoding: "utf8", timeout: 10_000, maxBuffer: 64 * 1024,
  }));
  const manifest = readMember("package/package.json");
  assert.equal(manifest.name, "codex-unlock");
  assert.deepEqual(manifest.os, ["darwin", "linux", "win32"]);
  assert.equal(manifest.bin?.["codex-unlock"], "dist/entry.js");
  const shrinkwrap = readMember("package/npm-shrinkwrap.json");
  assertConsumerShrinkwrap(shrinkwrap, manifest);
  assert.deepEqual(Object.keys(shrinkwrap.packages).sort(), ["", "node_modules/fs-ext-extra-prebuilt", "node_modules/nan"]);
  registry = await artifactRegistry([
    { manifest, tarball: bytes },
    ...await Promise.all(["fs-ext-extra-prebuilt", "nan"].map(runtimeMetadata)),
  ]);
  const script = fileURLToPath(new URL("./windows-npm-smoke.ps1", import.meta.url));
  const cwd = resolve(dir);
  const config = join(dir, "empty-npmrc");
  const globalConfig = join(dir, "empty-global-npmrc");
  writeFileSync(config, "", { flag: "wx" });
  writeFileSync(globalConfig, "", { flag: "wx" });
  // PowerShell comes from the runner/maintainer's toolchain. No execution-policy override.
  const { stdout } = await promisify(execFile)("pwsh.exe", ["-NoProfile", "-NonInteractive", "-File", script], {
    cwd, timeout: 300_000, maxBuffer: 512 * 1024, encoding: "utf8",
    env: {
      ...packageNpmEnvironment(process.env),
      CODEX_NPM_SMOKE_ROOT: cwd,
      CODEX_NPM_SMOKE_NODE: process.execPath,
      CODEX_NPM_SMOKE_CONFIG: config,
      CODEX_NPM_SMOKE_GLOBAL_CONFIG: globalConfig,
      CODEX_NPM_SMOKE_REGISTRY: registry.url,
      CODEX_NPM_SMOKE_VERSION: manifest.version,
      CODEX_NPM_SMOKE_BACKEND: windowsManifest.binary.version,
      CODEX_NPM_SMOKE_BINARY_SHA: windowsManifest.binary.sha256,
      CODEX_NPM_SMOKE_REQUIRE_MEDIUM: mode ? "1" : "0",
      CODEX_NPM_SMOKE_NATIVE_VERSION: shrinkwrap.packages["node_modules/fs-ext-extra-prebuilt"].version,
      CODEX_NPM_SMOKE_NAN_VERSION: shrinkwrap.packages["node_modules/nan"].version,
    },
  });
  const expectedRequest = `/codex-unlock/-/codex-unlock-${manifest.version}.tgz`;
  assert.ok(registry.requests.filter(({ method, path }) => method === "GET" && path === expectedRequest).length >= 2,
    "Both isolated global installs must fetch this candidate");
  for (const name of ["ordinary", "no scripts"]) {
    verifyWindowsPayload(join(dir, name, "node_modules", "codex-unlock", "dist", "windows"));
  }
  process.stdout.write(stdout);
  process.stdout.write(`Verified Windows npm tarball SHA-256 ${expectedSha}, Node ${process.versions.node}, backend ${windowsManifest.binary.version}\n`);
} finally {
  try {
    if (registry) await registry.close();
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}
