import { constants } from "node:fs";
import { access, lstat, open, realpath, stat } from "node:fs/promises";
import { basename, dirname, isAbsolute, join } from "node:path";
import { performance } from "node:perf_hooks";
import { fileURLToPath } from "node:url";
import { compareStableVersions, stableVersion } from "./update.js";
import type { CheckInstallResult, InstallCandidate } from "./types.js";

const MAX_COMPONENTS = 64;
const MAX_PATH_LENGTH = 1024;
const MAX_PATH_BYTES = MAX_COMPONENTS * MAX_PATH_LENGTH;
const MAX_MANIFEST = 64 * 1024;
const BUDGET_MS = 2000;
type Identity = { dev: bigint; ino: bigint };
const same = (a: Identity, b: Identity) => a.dev === b.dev && a.ino === b.ino;

// An inode comparison establishes only a local structural association, not
// package authenticity. Open untrusted metadata without following its final
// symlink or blocking on a FIFO, and bound both the size and the read.
async function identify(path: string, identity: Identity): Promise<string | null> {
  if (basename(path) !== "entry.js" || basename(dirname(path)) !== "dist") return null;
  const root = dirname(dirname(path));
  const manifest = join(root, "package.json");
  let handle;
  try {
    const named = await lstat(manifest, { bigint: true });
    if (!named.isFile() || named.size > BigInt(MAX_MANIFEST)) return null;
    handle = await open(manifest, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
    const before = await handle.stat({ bigint: true });
    if (!before.isFile() || !same(named, before) || before.size > BigInt(MAX_MANIFEST)) return null;
    const data = Buffer.alloc(MAX_MANIFEST + 1);
    const { bytesRead } = await handle.read(data, 0, data.length, 0);
    const after = await handle.stat({ bigint: true });
    if (bytesRead > MAX_MANIFEST || before.size !== BigInt(bytesRead) || before.size !== after.size || before.mtimeNs !== after.mtimeNs || before.ctimeNs !== after.ctimeNs) return null;
    const parsed: unknown = JSON.parse(data.subarray(0, bytesRead).toString("utf8"));
    if (!parsed || typeof parsed !== "object") return null;
    const pkg = parsed as { name?: unknown; version?: unknown; bin?: unknown };
    const bin = typeof pkg.bin === "string" ? pkg.bin : pkg.bin && typeof pkg.bin === "object" ? (pkg.bin as Record<string, unknown>)["codex-unlock"] : null;
    const version = stableVersion(pkg.version);
    if (pkg.name !== "codex-unlock" || !version || (bin !== "dist/entry.js" && bin !== "./dist/entry.js")) return null;
    const [entryStat, manifestStat] = await Promise.all([
      lstat(path, { bigint: true }),
      lstat(manifest, { bigint: true }),
    ]);
    if (!entryStat.isFile() || !same(identity, entryStat) || !same(before, manifestStat) || before.mtimeNs !== manifestStat.mtimeNs || before.ctimeNs !== manifestStat.ctimeNs) return null;
    return version;
  } catch {
    return null;
  } finally {
    await handle?.close();
  }
}

export async function checkInstall(): Promise<CheckInstallResult> {
  const currentPath = fileURLToPath(new URL("./entry.js", import.meta.url));
  const result: CheckInstallResult = {
    schemaVersion: 1, command: "check-install", status: "unknown",
    current: { path: currentPath, version: null }, candidates: [], incompleteReasons: [], truncated: false,
  };
  if (process.platform === "win32") {
    result.status = "unsupported";
    return result;
  }
  const start = performance.now();
  const reasons = new Set<string>();
  let currentIdentity: Identity | null = null;
  let currentCanonical: string | null = null;
  try {
    const canonical = await realpath(currentPath);
    const s = await stat(canonical, { bigint: true });
    if (s.isFile()) {
      currentIdentity = s;
      currentCanonical = canonical;
      result.current.path = canonical;
      result.current.version = await identify(canonical, s);
    }
  } catch { reasons.add("current entry unavailable"); }
  const pathValue = process.env.PATH ?? "";
  let offset = 0;
  let done = Buffer.byteLength(pathValue, "utf8") > MAX_PATH_BYTES;
  if (done) {
    result.truncated = true;
    reasons.add("PATH scan limit reached");
  }
  let gap = false;
  const pathsSeen = new Map<string, Identity>();
  const identitiesSeen = new Set<string>();
  let hasHardLinkAmbiguity = false;
  const observed: { path: string; canonical: string; identity: Identity; version: string | null }[] = [];
  for (let i = 0; !done; i++) {
    if (i >= MAX_COMPONENTS || performance.now() - start > BUDGET_MS) {
      result.truncated = true;
      reasons.add("PATH scan limit reached");
      break;
    }
    const separator = pathValue.indexOf(":", offset);
    const end = separator === -1 ? pathValue.length : separator;
    done = separator === -1;
    const length = end - offset;
    const directory = length <= MAX_PATH_LENGTH ? pathValue.slice(offset, end) : "";
    offset = end + 1;
    if (!isAbsolute(directory) || length > MAX_PATH_LENGTH || directory.includes("\uFFFD")) {
      gap = true;
      reasons.add("empty, relative, oversized, or undecodable PATH component skipped");
      continue;
    }
    // Preserve the component spelling. A symlink followed by ".." is
    // interpreted by the filesystem during executable lookup.
    const path = `${directory}${directory.endsWith("/") ? "" : "/"}codex-unlock`;
    let visible = false;
    try {
      if (Buffer.byteLength(path, "utf8") > MAX_PATH_LENGTH) throw new Error("path too long");
      const named = await lstat(path, { bigint: true });
      visible = true;
      if (!named.isFile() && !named.isSymbolicLink()) continue;
      const canonical = await realpath(path);
      if (Buffer.byteLength(canonical, "utf8") > MAX_PATH_LENGTH) throw new Error("path too long");
      const s = await stat(canonical, { bigint: true });
      if (!s.isFile()) continue;
      try { await access(path, constants.X_OK); } catch (error) {
        if ((error as NodeJS.ErrnoException).code === "EACCES") continue;
        throw error;
      }
      const previousIdentity = pathsSeen.get(canonical);
      if (previousIdentity) {
        if (!same(previousIdentity, s)) throw new Error("candidate changed");
        continue;
      }
      const version = await identify(canonical, s);
      const finalStat = await stat(path, { bigint: true });
      if (!same(s, finalStat)) throw new Error("candidate changed");
      pathsSeen.set(canonical, s);
      const key = `${s.dev}:${s.ino}`;
      hasHardLinkAmbiguity ||= identitiesSeen.has(key);
      identitiesSeen.add(key);
      observed.push({ path, canonical, identity: s, version });
      const candidate: InstallCandidate = { path, canonicalPath: canonical, version };
      result.candidates.push(candidate);
    } catch (error) {
      const code = (error as NodeJS.ErrnoException).code;
      const missing = code === "ENOENT" || code === "ENOTDIR";
      if (visible || !missing) {
        gap = true;
        reasons.add("PATH candidate unavailable or ambiguous");
      }
    }
  }
  // Recheck the actual PATH aliases before drawing a conclusion. This narrows,
  // but cannot eliminate, races with concurrent filesystem changes.
  for (const item of observed) {
    if (performance.now() - start > BUDGET_MS) {
      result.truncated = true;
      reasons.add("PATH scan limit reached");
      break;
    }
    try {
      const current = await stat(item.path, { bigint: true });
      await access(item.path, constants.X_OK);
      const after = await stat(item.path, { bigint: true });
      const version = await identify(item.canonical, item.identity);
      if (!current.isFile() || !same(current, item.identity) || !same(after, item.identity) || version !== item.version) throw new Error("candidate changed");
    } catch {
      gap = true;
      reasons.add("PATH candidate changed or became unavailable");
    }
  }
  // A direct source checkout or npx execution is not evidence of shell lookup.
  const transientPattern = /(?:^|\/)(?:_npx|\.bin)(?:\/|$)/;
  const transient = transientPattern.test(result.current.path) || transientPattern.test(process.argv[1] ?? "") ||
    (!result.truncated && performance.now() - start <= BUDGET_MS &&
      await lstat(join(dirname(dirname(result.current.path)), ".git")).then(() => true, (error: NodeJS.ErrnoException) =>
        error.code !== "ENOENT"));
  if (performance.now() - start > BUDGET_MS) {
    result.truncated = true;
    reasons.add("PATH scan limit reached");
  }
  const executingVersion = result.current.version;
  const [first] = observed;
  if (hasHardLinkAmbiguity) reasons.add("distinct installation paths share one executable inode");
  if (!gap && !result.truncated && !transient && currentIdentity && first &&
      !hasHardLinkAmbiguity && currentCanonical === first.canonical && same(currentIdentity, first.identity) &&
      executingVersion !== null && executingVersion === first.version) {
    const newer = result.candidates.some((candidate) => candidate.version !== null &&
      compareStableVersions(executingVersion, candidate.version) < 0);
    result.status = newer ? "shadowed" : result.candidates.some((candidate) => candidate.version === null) ? "unknown" : "ok";
    if (result.status === "unknown") reasons.add("candidate version unavailable");
  } else {
    reasons.add("execution and complete PATH lookup could not be established");
  }
  result.incompleteReasons = [...reasons];
  return result;
}
