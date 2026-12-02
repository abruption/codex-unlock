#!/usr/bin/env node

import process from "node:process";

if (process.platform === "win32") {
  const { runWindows } = await import("./windows-entry.js");
  process.exitCode = runWindows(process.argv.slice(2));
} else {
  await import("./cli.js");
}
