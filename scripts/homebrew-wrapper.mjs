// Unpublished preparation for a maintainer-controlled tap. Callers supply
// a trusted, already staged tree. This helper never installs or links it.
import assert from "node:assert/strict";
import { Buffer } from "node:buffer";
import { execFile } from "node:child_process";
import { constants } from "node:fs";
import { access, lstat, mkdtemp, readFile, realpath, rm, writeFile } from "node:fs/promises";
import { basename, delimiter, dirname, isAbsolute, join, normalize } from "node:path/posix";
import process from "node:process";
import { promisify } from "node:util";

const run = promisify(execFile);

export function assertHomebrewPath(path) {
  assert.ok(typeof path === "string" && isAbsolute(path) && normalize(path) === path &&
    !path.endsWith("/") && !/[\p{Cc}\p{Cs}\uFFFD]/u.test(path), "expected a normalized absolute file path");
}

function quote(path) {
  assertHomebrewPath(path);
  return "'" + path.replaceAll("'", "'\\''") + "'";
}

export function renderHomebrewWrapper(node, entry) {
  // Preserve the opt path across Cellar patch upgrades.
  return "#!/bin/sh\n# codex-unlock node@24 wrapper v1\nunset NODE_OPTIONS NODE_PATH\n" +
    `exec ${quote(node)} ${quote(entry)} "$@"\n`;
}

export function supportsHomebrewNode(version, engines) {
  // This channel has one reviewed engine range. A new range needs review.
  if (engines !== "^22.23.4 || ^24.22.1 || ^26.13.1" || typeof version !== "string") return false;
  const match = /^24\.(0|[1-9]\d*)\.(0|[1-9]\d*)$/.exec(version);
  if (!match) return false;
  const [minor, patch] = match.slice(1).map(Number);
  return Number.isSafeInteger(minor) && Number.isSafeInteger(patch) &&
    (minor > 22 || (minor === 22 && patch >= 1));
}

export async function qualifyHomebrewWrapper({ cli, node, packageRoot, expectedVersion, root }) {
  assert.ok(["darwin", "linux"].includes(process.platform), "POSIX staging only");
  for (const path of [cli, node, packageRoot, root]) assertHomebrewPath(path);
  assert.ok(!root.includes(delimiter), "temporary root contains a PATH separator");
  const pkg = await realpath(packageRoot);
  assert.equal(basename(pkg), "codex-unlock");
  const prefix = dirname(dirname(dirname(pkg)));
  assert.equal(pkg, join(prefix, "libexec", "node_modules", "codex-unlock"));
  assert.ok((await lstat(cli)).isFile(), "expected the actual keg wrapper");
  assert.equal(await realpath(cli), join(prefix, "bin", "codex-unlock"));
  await access(cli, constants.X_OK);
  const manifest = JSON.parse(await readFile(join(pkg, "package.json"), "utf8"));
  assert.equal(manifest.name, "codex-unlock");
  assert.match(expectedVersion, /^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$/);
  assert.equal(manifest.version, expectedVersion);
  assert.equal(manifest.bin?.["codex-unlock"], "dist/entry.js");
  const entry = join(pkg, manifest.bin["codex-unlock"]);
  assert.equal(await realpath(entry), entry);
  assert.ok((await lstat(entry)).isFile());
  const bytes = Buffer.from(renderHomebrewWrapper(node, entry));
  assert.ok((await readFile(cli)).equals(bytes), "staged wrapper differs from the approved template");

  const env = { HOME: root, PATH: "/usr/bin:/bin:/usr/sbin:/sbin", LANG: "C", LC_ALL: "C" };
  const options = { cwd: root, env, timeout: 15_000, maxBuffer: 8192 };
  const { stdout } = await run(node, ["-p",
    "JSON.stringify({version:process.versions.node,platform:process.platform,arch:process.arch,path:process.execPath})",
  ], options);
  const runtime = JSON.parse(stdout);
  assert.equal(await realpath(runtime.path), await realpath(node));
  assert.ok(supportsHomebrewNode(runtime.version, manifest.engines?.node), "unsupported tap Node version or range");
  assert.equal(runtime.platform, process.platform);
  assert.equal(runtime.arch, process.arch);

  const conflict = await mkdtemp(join(root, "ambient-"));
  try {
    await writeFile(join(conflict, "node"), "#!/bin/sh\necho unexpected-ambient-node >&2\nexit 93\n",
      { flag: "wx", mode: 0o700 });
    const conflicting = {
      ...options,
      env: { ...env, PATH: `${conflict}:${env.PATH}`, NODE_OPTIONS: "--invalid-wrapper-smoke-option", NODE_PATH: conflict },
    };
    await assert.rejects(run("node", ["--version"], conflicting), {
      code: 93, stderr: "unexpected-ambient-node\n",
    });
    const result = await run(cli, ["--version"], conflicting);
    assert.equal(result.stdout.trim(), expectedVersion);
    assert.equal(result.stderr, "");
  } finally {
    await rm(conflict, { recursive: true, force: true });
  }
  return { wrapper: "template-v1", version: expectedVersion, node: runtime.version,
    platform: runtime.platform, arch: runtime.arch, conflictingPath: "passed" };
}
