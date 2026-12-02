import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { release } from "node:os";
import process from "node:process";
import { fileURLToPath, URL } from "node:url";

export function runWindows(
  args: string[],
  { arch = process.arch, osRelease = release(), spawn = spawnSync } = {},
): number {
  const fail = (message: string) => {
    process.stderr.write(`codex-unlock: ${message}\n`);
    return 2;
  };
  try {
    if (args.length === 1 && (args[0] === "--version" || args[0] === "-v")) {
      const manifest = JSON.parse(readFileSync(new URL("../package.json", import.meta.url), "utf8"));
      process.stdout.write(`${manifest.version}\n`);
      return 0;
    }
    if (arch !== "x64") return fail("The Windows diagnostic executable requires x64 Node.js.");
    // Windows 10 on Arm emulates x86 only. This OS build check prevents x64
    // emulation on Windows 11 from authorizing an inspection.
    if (args[0] === "inspect" && osRelease !== "10.0.19045") {
      return fail("Lock inspection requires Windows 10 22H2 x64.");
    }
    const exe = fileURLToPath(new URL("./windows/codex-unlock-windows.exe", import.meta.url));
    const result = spawn(exe, args, { shell: false, stdio: "inherit" });
    if (!result.error && result.signal === null && result.status !== null) return result.status;
  } catch {
    // A broken installation or launcher failure must not look like successful diagnostics.
  }
  return fail("The packaged Windows diagnostics executable could not complete. Reinstall the npm package.");
}
