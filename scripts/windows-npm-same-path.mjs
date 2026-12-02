import { realpathSync } from "node:fs";
import process from "node:process";

const [left, right] = process.argv.slice(2);
const canonical = (path) => realpathSync.native(path).toLowerCase();
process.exitCode = left && right && canonical(left) === canonical(right) ? 0 : 1;
