import assert from "node:assert/strict";
import { createRequire } from "node:module";
import process from "node:process";

const [manifest, expectedNativeVersion, expectedNanVersion] = process.argv.slice(2);
assert.ok(manifest && expectedNativeVersion && expectedNanVersion);
const npmRequire = createRequire(manifest);
const nativeManifest = npmRequire.resolve("fs-ext-extra-prebuilt/package.json");
const nativeRequire = createRequire(nativeManifest);
assert.equal(nativeRequire("./package.json").version, expectedNativeVersion);
assert.equal(nativeRequire("nan/package.json").version, expectedNanVersion);
const prebuilt = nativeRequire("./load-prebuilt.js").getPrebuiltPath();
assert.equal(prebuilt?.name, `fs-ext-win32-x64-node-abi${process.versions.modules}.node`);
assert.equal(typeof nativeRequire(prebuilt.path).flock, "function");
