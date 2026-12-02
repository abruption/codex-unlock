import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, lstatSync, mkdirSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import process from "node:process";

const archiveSize = 192325;
const archiveSha256 = "b61fdb66d0226541ec91f4d7d4afdcc9b6be9707e0e5348d93c7b92ac607c3fd";
const archiveUrl = "https://github.com/abruption/codex-unlock/releases/download/windows-v0.5.0/windows-diagnostics-preview-windows-x86_64.zip";
const crate = "experimental/windows-rust-diagnostics";
const source = {
  [`${crate}/src`]: "10427ff052369f5c61d938c0c454ece0f23ec443",
  [`${crate}/Cargo.toml`]: "883334cd922fefe2091eef8ab93f1934d9775229",
  [`${crate}/Cargo.lock`]: "6ecbc236a5b310496d7305ae91b94a2e4d78ff21",
  [`${crate}/rust-toolchain.toml`]: "66f329f54a1f87bd30757316f1cd84298486f992",
  [`${crate}/scripts/package-preview.ps1`]: "52f6cbda65f225aa9cf86f62d15af4cb3cf934cd",
};

export const windowsManifest = Object.freeze({
  schemaVersion: 1,
  sourceSha: "73eacae7f5204d3825cf0284e51a80e0940866d4",
  target: "x86_64-pc-windows-msvc",
  binary: Object.freeze({
    name: "codex-unlock-windows.exe",
    version: "0.5.0",
    sha256: "1b9e7454780f9bb146dc43cce164bef5814434ce11ef04d4eb0421080bb5327c",
  }),
});

export const payloadFiles = [windowsManifest.binary.name, "manifest.json"];
export const fileSha256 = (bytes) => createHash("sha256").update(bytes).digest("hex");

function git(args) {
  return execFileSync("git", args, { encoding: "utf8", timeout: 10_000 }).trim();
}

export function verifyWindowsSource() {
  const paths = Object.keys(source);
  for (const [path, oid] of Object.entries(source)) {
    assert.equal(git(["rev-parse", "--verify", `HEAD:${path}`]), oid, `Requalify the Windows backend after changing ${path}`);
  }
  git(["diff", "--quiet", "HEAD", "--", ...paths]);
  assert.equal(git(["ls-files", "--others", "--", ...paths]), "", "Untracked Windows build inputs");
  for (const path of [
    "Cargo.toml", ".cargo", "experimental/Cargo.toml", "experimental/.cargo",
    `${crate}/.cargo`, `${crate}/build.rs`, `${crate}/rust-toolchain`,
  ]) {
    assert.ok(!existsSync(path), `Requalify the Windows backend with the new build input ${path}`);
  }
}

function readRegular(path, limit) {
  const stat = lstatSync(path);
  assert.ok(stat.isFile() && stat.size <= limit, `Expected a bounded regular file: ${path}`);
  const bytes = readFileSync(path);
  assert.ok(bytes.length <= limit, `File exceeds expected size: ${path}`);
  return bytes;
}

function verifyArchive(bytes) {
  assert.equal(bytes.length, archiveSize, "Unexpected Windows release ZIP size");
  assert.equal(fileSha256(bytes), archiveSha256, "Unexpected Windows release ZIP digest");
}

function verifyBinary(bytes) {
  assert.equal(fileSha256(bytes), windowsManifest.binary.sha256, "Unexpected Windows executable digest");
}

export function verifyWindowsPayload(directory) {
  assert.ok(lstatSync(directory).isDirectory(), "Expected a regular Windows payload directory");
  assert.deepEqual(readdirSync(directory).sort(), [...payloadFiles].sort(), "Unexpected Windows payload files");
  assert.deepEqual(JSON.parse(readRegular(join(directory, "manifest.json"), 4096)), windowsManifest);
  verifyBinary(readRegular(join(directory, windowsManifest.binary.name), 4 * 1024 * 1024));
}

export function stageWindowsPayload(archive, scratch, directory) {
  verifyWindowsSource();
  const bytes = readRegular(archive, archiveSize);
  verifyArchive(bytes);
  const copy = join(scratch, "verified-windows.zip");
  writeFileSync(copy, bytes, { flag: "wx" });
  const unzip = (args) => execFileSync("unzip", args, { timeout: 10_000, maxBuffer: 4 * 1024 * 1024 });
  assert.deepEqual(unzip(["-Z1", copy]).toString("utf8").trimEnd().split("\n").sort(),
    [...payloadFiles, "PREVIEW.md", "SHA256SUMS"].sort(), "Unexpected qualified ZIP members");
  const manifest = unzip(["-p", copy, "manifest.json"]);
  assert.deepEqual(JSON.parse(manifest), windowsManifest);
  const binary = unzip(["-p", copy, windowsManifest.binary.name]);
  verifyBinary(binary);
  mkdirSync(directory, { mode: 0o700 });
  try {
    writeFileSync(join(directory, "manifest.json"), manifest, { flag: "wx" });
    writeFileSync(join(directory, windowsManifest.binary.name), binary, { flag: "wx" });
    verifyWindowsPayload(directory);
  } catch (error) {
    rmSync(directory, { recursive: true });
    throw error;
  }
}

if (process.argv[1] && resolve(process.argv[1]) === import.meta.filename) {
  const [, , command, path] = process.argv;
  if (command === "--download" && path && process.argv.length === 4) {
    const bytes = execFileSync("curl", [
      "--fail", "--silent", "--show-error", "--location", "--proto", "=https", "--proto-redir", "=https",
      "--max-filesize", String(archiveSize), "--max-time", "60", archiveUrl,
    ], { timeout: 65_000, maxBuffer: archiveSize + 4096 });
    verifyArchive(bytes);
    writeFileSync(resolve(path), bytes, { flag: "wx" });
  } else if (command === "--check" && process.argv.length === 3) {
    verifyWindowsSource();
    verifyWindowsPayload("dist/windows");
  } else {
    throw new Error("Use --download <new ZIP path> or --check");
  }
}
