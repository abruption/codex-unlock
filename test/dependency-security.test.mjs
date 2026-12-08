import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import test from "node:test";
import { URL } from "node:url";
import { minimatch } from "minimatch";

const readJson = async (path) => JSON.parse(await readFile(new URL(`../${path}`, import.meta.url), "utf8"));

test("the lockfile resolves the patched minimatch override", async () => {
  const [manifest, lock] = await Promise.all([
    readJson("package.json"),
    readJson("package-lock.json"),
  ]);

  assert.equal(manifest.overrides?.minimatch, "11.0.10");
  const minimatchEntries = Object.entries(lock.packages).filter(([path]) => (
    path === "node_modules/minimatch" || path.endsWith("/node_modules/minimatch")
  ));
  assert.ok(minimatchEntries.length > 0, "minimatch is missing from the lockfile");
  for (const [path, entry] of minimatchEntries) {
    assert.equal(entry.version, manifest.overrides.minimatch, path);
  }

  assert.equal(
    minimatch("src/process.ts", "src/**/*.ts", { optimizationLevel: 2 }),
    true,
    "a normal glob still matches with optimization level 2",
  );
});
