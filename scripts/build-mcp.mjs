import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { createHash } from "node:crypto";
import { execFileSync } from "node:child_process";
import { build } from "esbuild";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
function runNpm(args, options) {
  // Windows cannot launch npm.cmd directly with execFileSync.
  if (process.platform === "win32" && process.env.npm_execpath) {
    return execFileSync(process.execPath, [process.env.npm_execpath, ...args], options);
  }
  return execFileSync("npm", args, options);
}

runNpm(["run", "check:engine-export"], { cwd: root, stdio: "inherit" });
const pkg = JSON.parse(fs.readFileSync(path.join(root, "packages/mcp/package.json"), "utf8"));
const app = JSON.parse(fs.readFileSync(path.join(root, "package.json"), "utf8"));
if (!["website", "npm"].includes(pkg.capolicyanalyzer.distribution)) throw new Error("Invalid MCP distribution mode.");
const data = path.join(root, "packages/mcp/data");
const publicDir = path.join(root, "public/mcp");
fs.mkdirSync(data, { recursive: true });
fs.mkdirSync(publicDir, { recursive: true });
const sources = [
  ["guidance.md", "docs/conditional-access-five-year-audit.md"],
  ["learn-coverage.md", "docs/conditional-access-learn-coverage.md"],
  ["engine.md", "docs/analyzer-engine-export.md"],
  ["history.md", "docs/conditional-access-timeline-source.md"],
];
const sourceHashes = {};
for (const [name, file] of sources) {
  const contents = fs.readFileSync(path.join(root, file));
  sourceHashes[file] = createHash("sha256").update(contents).digest("hex");
  fs.writeFileSync(path.join(data, name), contents);
}
const manifest = {
  name: pkg.name,
  version: pkg.version,
  engineVersion: app.version,
  knowledgeVersion: pkg.version,
  distribution: pkg.capolicyanalyzer.distribution,
  transport: "stdio",
  tenantAccess: "none",
  dataHandling: {
    analysis: "Local process; no tenant-export upload to the Policy Analyzer website or npm.",
    aiProvider: "Your AI client/model provider may receive supplied exports and returned results; its privacy and retention policies apply.",
    installation: "npm receives package-download requests, not analysis payloads.",
    persistence: "This MCP does not persist analysis exports; client/provider logs or history are separate.",
  },
  guidanceVerification: "High-impact guidance audited; historical claims and remaining limitations are labeled in the audit.",
  sourceHashes,
};
fs.writeFileSync(path.join(data, "manifest.json"), JSON.stringify(manifest, null, 2) + "\n");
const bundle = await build({
  absWorkingDir: root,
  entryPoints: ["packages/mcp/src/index.ts"],
  outfile: "packages/mcp/dist/index.js",
  bundle: true,
  platform: "node",
  target: "node22",
  format: "esm",
  external: ["@modelcontextprotocol/sdk/*", "zod"],
  tsconfig: "tsconfig.json",
  legalComments: "eof",
  metafile: true,
  banner: { js: "#!/usr/bin/env node\nimport { createRequire } from 'node:module'; const require = createRequire(import.meta.url);" },
});
const bundledPackages = new Map();
for (const output of Object.values(bundle.metafile.outputs)) {
  for (const [input, contribution] of Object.entries(output.inputs)) {
    if (!input.includes("node_modules/") || contribution.bytesInOutput === 0) continue;
    let directory = path.dirname(path.resolve(root, input));
    while (path.dirname(directory) !== directory) {
      const filename = path.join(directory, "package.json");
      if (fs.existsSync(filename)) {
        const dependency = JSON.parse(fs.readFileSync(filename, "utf8"));
        if (typeof dependency.name === "string") {
          bundledPackages.set(directory, dependency);
          break;
        }
      }
      directory = path.dirname(directory);
    }
  }
}
const notices = [];
for (const [directory, dependency] of [...bundledPackages.entries()].sort()) {
  const candidates = ["LICENSE", "LICENSE.md", "LICENSE.txt", "license", "license.md", "license.txt", "CopyrightNotice.txt"];
  const licenses = [...new Set(candidates.map((name) => path.join(directory, name))
    .filter((filename) => fs.existsSync(filename) && fs.statSync(filename).isFile())
    .map((filename) => fs.realpathSync(filename)))];
  if (!licenses.length) throw new Error(`Missing redistribution notice for bundled dependency ${dependency.name}.`);
  notices.push(`${dependency.name}@${dependency.version} (${dependency.license})`,
    ...licenses.map((filename) => fs.readFileSync(filename, "utf8")));
}
fs.writeFileSync(path.join(data, "THIRD_PARTY_NOTICES.txt"), notices.join("\n\n") + "\n");
fs.chmodSync(path.join(root, "packages/mcp/dist/index.js"), 0o755);
const packed = JSON.parse(runNpm([
  "pack", "--workspace", pkg.name, "--pack-destination", publicDir, "--json", "--ignore-scripts",
], { cwd: root, encoding: "utf8" }));
if (packed.length !== 1 || packed[0].filename !== `${pkg.name}-${pkg.version}.tgz`) {
  throw new Error("Unexpected package artifact returned by npm pack.");
}
fs.writeFileSync(path.join(publicDir, "manifest.json"), JSON.stringify({
  ...manifest,
  artifact: packed[0].filename,
  integrity: packed[0].integrity,
}, null, 2) + "\n");
fs.copyFileSync(path.join(data, "engine.md"), path.join(publicDir, "analyzer-engine-export.md"));
console.log(`Built ${pkg.name}@${pkg.version}: local stdio package and versioned website download.`);
