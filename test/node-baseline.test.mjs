import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { URL } from "node:url";
import test from "node:test";

const read = (path) => readFile(new URL(`../${path}`, import.meta.url), "utf8");

test("Node runtime minimums and CI security pins are tracked separately", async () => {
  const manifest = JSON.parse(await read("package.json"));
  const lock = JSON.parse(await read("package-lock.json"));
  assert.equal(manifest.engines.node, "^22.23.4 || ^24.22.1 || ^26.13.1");
  assert.equal(lock.packages[""].engines.node, manifest.engines.node);
  const ciPins = ["22.24.0", "24.24.0", "26.15.1"];
  const ci = await read(".github/workflows/ci.yml");
  const compatibility = ci.split("\n  compatibility:\n")[1]?.split("\n  supported-tests:\n")[0];
  assert.ok(compatibility, "the compatibility job is required");
  for (const version of [...ciPins, "22", "24", "26"]) {
    assert.equal(compatibility.split(`node: "${version}"`).length - 1, 4,
      `all four OS/architecture combinations must test Node ${version}`);
  }
  assert.doesNotMatch(ci, /22\.13\.0/);
  const release = await read(".github/workflows/release-please.yml");
  assert.equal(release.split("node-version: 24.24.0").length - 1, 3);
  const windowsSmoke = await read(".github/workflows/windows-npm-smoke.yml");
  const windowsMatrix = windowsSmoke.match(/^\s+node: (\[.*\])$/m);
  assert.ok(windowsMatrix, "the Windows npm matrix is required");
  assert.deepEqual(JSON.parse(windowsMatrix[1]), ciPins);
});
