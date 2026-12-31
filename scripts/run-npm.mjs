import path from "node:path";
import { execFileSync } from "node:child_process";

// On Windows npm is a .cmd shim, which execFileSync cannot start without a shell.
// Run npm's own CLI script with the current Node instead, so no argument needs shell quoting.
export function runNpm(args, options) {
  if (process.platform !== "win32") return execFileSync("npm", args, options);
  const cli = process.env.npm_execpath ??
    path.join(path.dirname(process.execPath), "node_modules/npm/bin/npm-cli.js");
  return execFileSync(process.execPath, [cli, ...args], options);
}
