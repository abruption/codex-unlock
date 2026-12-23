import assert from "node:assert/strict";
import { link, mkdir, mkdtemp, realpath, rm, stat, symlink, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";

import { lockFilesOpenedByProcess, overrideDiagnosticExecutableForTesting } from "../dist/process.js";
import { OTHER_THREAD_ID, THREAD_ID } from "./helpers/owner-fixture.mjs";

test("owner lock lookup preserves the target identity and refuses ambiguous additional records", async (t) => {
  const root = await mkdtemp(join(tmpdir(), "codex-lock-set-"));
  const dir = join(root, "thread-writer-locks");
  const target = join(dir, `${THREAD_ID}.lock`);
  const other = join(dir, `${OTHER_THREAD_ID}.lock`);
  const lsof = join(root, "lsof");
  t.after(async () => {
    overrideDiagnosticExecutableForTesting("lsof", null);
    await rm(root, { recursive: true });
  });
  await mkdir(dir);
  await writeFile(target, "");
  await writeFile(other, "");
  await writeFile(lsof, '#!/bin/sh\ncat "$0.records"\n', { mode: 0o700 });
  overrideDiagnosticExecutableForTesting("lsof", lsof);

  const fields = async (path) => {
    const info = await stat(path, { bigint: true });
    return `D0x${info.dev.toString(16)}\0i${info.ino}\0`;
  };
  const targetFields = await fields(target);
  const otherFields = await fields(other);
  const query = async (data, path = target) => {
    await writeFile(`${lsof}.records`, data);
    return await lockFilesOpenedByProcess(42, path);
  };
  const lookup = (...records) => query(`p42\0${records.join("")}`);
  const intended = `${targetFields}n/renamed/escaped-\\x88\0`;
  assert.deepEqual(await lookup(intended, intended, "n/tmp/unrelated (deleted)\0"), { paths: [target] });
  const secondary = `${otherFields}n${other}\0`;
  assert.deepEqual(await lookup("\nf4\0", intended, "\nf5\0", secondary, "\n"), {
    paths: [target, await realpath(other)].sort(),
  });
  const alias = join(root, "alias");
  await symlink(dir, alias);
  const requested = join(alias, `${THREAD_ID}.lock`);
  assert.deepEqual(await query(`p42\0${intended}`, requested), { paths: [requested] });
  for (const prefix of ["", "p41\0", "p42extra\0", "p42\0p42\0", "p42\0\np41\0"]) {
    assert.deepEqual(await query(prefix + intended), {
      paths: [], error: "unexpected process in descriptor list",
    });
  }
  for (const [error, records] of [
    ["intended lock missing from descriptor list", [secondary]],
    ["open lock path was deleted", [`${targetFields}n${target} (deleted)\0`]],
    ["unclassified additional thread lock", [intended, `${otherFields}n${root}/${OTHER_THREAD_ID}.lock\0`]],
    ["unclassified additional thread lock", [intended, `n${other}\0`]],
    ["unclassified additional thread lock", [intended, `${otherFields}n${other} (device /dev/test)\0`]],
    ["open lock identity could not be verified", [intended, `${otherFields}n${target}\0`]],
    ["open lock path is unresolved", [intended, `${otherFields}n${root}/missing/thread-writer-locks/${OTHER_THREAD_ID}.lock\0`]],
    ["intended lock missing from descriptor list", [intended, "\n\nf3\0", secondary]],
    ["intended lock missing from descriptor list", [intended, "xunknown\0"]],
    ["open lock path was deleted", [intended, `${otherFields}n${other} (deleted)\0`]],
    ["incomplete descriptor list", [intended, "f2"]],
  ]) {
    assert.deepEqual(await lookup(...records), { paths: [], error });
  }
  for (const incomplete of [otherFields, "D0x1\0", "i2\0", "Dbad\0", "i-1\0", "f7\0",
    "Dbad\0D0x2\0n/a\0", "i-1\0i3\0n/a\0", "f1\0\nf2\0n/a\0", "n\0n/a\0"]) {
    assert.deepEqual(await lookup(intended, incomplete), {
      paths: [], error: "open file identity has no name",
    });
  }
  await link(target, join(root, "link"));
  assert.deepEqual(await lookup(intended), {
    paths: [], error: "intended lock is not a single-link regular file",
  });
});
