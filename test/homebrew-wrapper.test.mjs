import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { chmod, cp, mkdir, mkdtemp, readdir, readFile, realpath, rm, symlink, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import process from "node:process";
import test from "node:test";
import { promisify } from "node:util";
import { qualifyHomebrewWrapper, renderHomebrewWrapper, supportsHomebrewNode } from "../scripts/homebrew-wrapper.mjs";

const run = promisify(execFile);
const engines = "^22.23.4 || ^24.22.1 || ^26.13.1";
const posixTest = ["darwin", "linux"].includes(process.platform) ? test : test.skip;

test("tap runtime selection uses the reviewed Node 24 floor", () => {
  for (const version of ["24.22.1", "24.24.0", "24.100.0"]) {
    assert.equal(supportsHomebrewNode(version, engines), true);
  }
  for (const version of ["24.9.9", "24.22.0", "24.23.0-rc.1", "24.24", "024.24.0", "26.15.1", "22.24.0"]) {
    assert.equal(supportsHomebrewNode(version, engines), false);
  }
  assert.equal(supportsHomebrewNode("24.24.0", "^24.25.0"), false);
  assert.equal(supportsHomebrewNode("24.24.0", engines + " || ^24.0.0"), false);
  for (const range of [engines + " || >=24.0.0", "^24.22.1", engines.replace("26.13.1", "26.15.1")]) {
    assert.equal(supportsHomebrewNode("24.24.0", range), false);
  }
});

test("wrapper rendering refuses relative or ambiguous file paths", () => {
  for (const path of ["", "node", "/", "/x/", "/x/../bin", "/x/./bin", "//bin", "/x\n", "/x\0", "/x\u007f", "/x\ud800"]) {
    assert.throws(() => renderHomebrewWrapper(path, "/bin/entry.js"));
    assert.throws(() => renderHomebrewWrapper("/opt/node", path));
  }
});

async function staged(t) {
  const root = await realpath(await mkdtemp(join(tmpdir(), "codex-wrapper-test-")));
  t.after(async () => await rm(root, { recursive: true, force: true }));
  const prefix = join(root, "prefix '$ test;[glob]");
  const node = join(prefix, "opt", "node@24", "bin", "node");
  const cli = join(prefix, "bin", "codex-unlock");
  const packageRoot = join(prefix, "libexec", "node_modules", "codex-unlock");
  for (const dir of [join(prefix, "bin"), join(prefix, "opt/node@24/bin"), join(packageRoot, "dist")]) {
    await mkdir(dir, { recursive: true });
  }
  await symlink(process.execPath, node);
  const manifest = {
    name: "codex-unlock", version: "0.6.0", type: "module",
    engines: { node: engines }, bin: { "codex-unlock": "dist/entry.js" },
  };
  await writeFile(join(packageRoot, "package.json"), JSON.stringify(manifest));
  const entry = join(packageRoot, manifest.bin["codex-unlock"]);
  await writeFile(entry, `
    if (process.argv[2] === "--version") console.log("0.6.0");
    else {
      console.log(JSON.stringify({ args: process.argv.slice(2), node: process.execPath,
        options: process.env.NODE_OPTIONS, search: process.env.NODE_PATH }));
      process.exitCode = 37;
    }
  `);
  await writeFile(cli, renderHomebrewWrapper(node, entry), { mode: 0o700, flag: "wx" });
  return { root, prefix, cli, node, packageRoot, expectedVersion: manifest.version };
}

posixTest("the exact wrapper preserves argv and status and removes ambient Node settings", async (t) => {
  const stage = await staged(t);
  const args = ["", "two words", "a'b", "$HOME", "*", "line\nbreak", "--unknown"];
  const env = { HOME: stage.root, PATH: "/usr/bin:/bin", NODE_OPTIONS: "--invalid-wrapper-smoke-option", NODE_PATH: stage.root };
  await assert.rejects(run(stage.cli, args, { env, cwd: stage.root, timeout: 15_000 }), (error) => {
    assert.equal(error.code, 37);
    assert.equal(error.stderr, "");
    assert.deepEqual(JSON.parse(error.stdout), { args, node: process.execPath });
    return true;
  });
  if (supportsHomebrewNode(process.versions.node, engines)) {
    const result = await qualifyHomebrewWrapper(stage);
    assert.equal(result.conflictingPath, "passed");
    assert.equal(result.arch, process.arch);
    assert.equal(result.node, process.versions.node);
    assert.ok(!(await readdir(stage.root)).some((name) => name.startsWith("ambient-")));
  } else {
    await assert.rejects(qualifyHomebrewWrapper(stage), /unsupported tap Node/);
  }
});

posixTest("qualification rejects different releases, symlinked wrappers and unreviewed bytes", async (t) => {
  const stage = await staged(t);
  for (const key of ["node", "packageRoot", "cli"]) {
    for (const prefix of ["/.", "/", "/x/..", "/\n"]) {
      await assert.rejects(qualifyHomebrewWrapper({ ...stage, [key]: prefix + stage[key] }), /normalized absolute/);
    }
  }
  await assert.rejects(qualifyHomebrewWrapper({ ...stage, root: stage.root + ":extra" }), /PATH separator/);
  await assert.rejects(qualifyHomebrewWrapper({ ...stage, expectedVersion: "0.5.0" }), /0\.5\.0/);
  await assert.rejects(qualifyHomebrewWrapper({ ...stage, expectedVersion: "00.6.0" }), /match/);
  const alias = join(stage.root, "wrapper");
  await symlink(stage.cli, alias);
  await assert.rejects(qualifyHomebrewWrapper({ ...stage, cli: alias }), /actual keg wrapper/);
  await writeFile(stage.cli, "#!/bin/sh\nexit 0\n");
  await assert.rejects(qualifyHomebrewWrapper(stage), /differs from the approved template/);
  await chmod(stage.cli, 0o600);
  await assert.rejects(qualifyHomebrewWrapper(stage), { code: "EACCES" });
});

posixTest("separate synthetic prefixes follow PATH order without replacing either file", async (t) => {
  const { root, prefix, cli } = await staged(t);
  const other = join(root, "npm-bin");
  const brew = join(prefix, "bin");
  const npmFile = join(other, "codex-unlock");
  await mkdir(other);
  await writeFile(npmFile, "#!/bin/sh\nexit 7\n", { mode: 0o700, flag: "wx" });
  const before = await Promise.all([readFile(cli), readFile(npmFile)]);
  for (const [first, second] of [[brew, other], [other, brew]]) {
    const env = { HOME: root, PATH: [first, second, "/usr/bin", "/bin"].join(":") };
    const selected = await run("/bin/sh", ["-c", "command -v codex-unlock"], { cwd: root, env, timeout: 5000 });
    assert.equal(selected.stdout.trim(), join(first, "codex-unlock"));
  }
  assert.deepEqual(await Promise.all([readFile(cli), readFile(npmFile)]), before);
});

// The existing Node 24 platform matrix supplies the four POSIX combinations.
// This is the locally built tree, separate from registry and brew qualification.
if (supportsHomebrewNode(process.versions.node, engines)) {
  posixTest("staged Node 24 wrapper observes a real native lock with its own installed addon", async (t) => {
    const stage = await staged(t);
    const manifest = JSON.parse(await readFile("package.json", "utf8"));
    await cp("package.json", join(stage.packageRoot, "package.json"));
    await cp("dist", join(stage.packageRoot, "dist"), { recursive: true });
    for (const dependency of ["fs-ext-extra-prebuilt", "nan"]) {
      await cp(join("node_modules", dependency), join(stage.packageRoot, "node_modules", dependency),
        { recursive: true });
    }
    // Keep the smoke's own temporary directory outside the staged tree.
    // It retains that directory if it cannot confirm fixture shutdown.
    const env = { HOME: stage.root, PATH: "/usr/bin:/bin:/usr/sbin:/sbin", LC_ALL: "C", TMPDIR: tmpdir() };
    let output;
    try {
      const result = await run(process.execPath, [resolve("scripts/homebrew-installed-smoke.mjs"),
        "--cli", stage.cli, "--node", stage.node, "--package-root", stage.packageRoot,
        "--qualify-wrapper", manifest.version], { cwd: stage.root, env, timeout: 120_000 });
      output = result.stdout;
    } catch (error) {
      const phase = error.stderr?.includes('"nativePhase":"pending"') ? "native" : "pre-native";
      // Do not expose fixture PIDs, process arguments or temporary paths.
      assert.fail(`Staged CLI ${phase} verification failed (exit ${error.code ?? "unknown"}, signal ${error.signal ?? "none"})`);
    }
    let report;
    try {
      report = JSON.parse(output);
    } catch {
      assert.fail("Staged CLI smoke produced an invalid evidence record");
    }
    assert.equal(report.wrapperQualification?.node, process.versions.node);
    assert.equal(report.wrapperQualification?.conflictingPath, "passed");
    assert.equal(report.nativeLock, "held");
    assert.equal(report.ownerCorrelation, "verified");
    assert.equal(report.unlockInvoked, false);
  });
}
