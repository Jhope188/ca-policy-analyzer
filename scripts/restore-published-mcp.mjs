import fs from "node:fs";
import { createHash } from "node:crypto";
import { execFileSync } from "node:child_process";

const release = JSON.parse(fs.readFileSync("src/data/mcp-publication.json", "utf8"));
const pkg = JSON.parse(fs.readFileSync("packages/mcp/package.json", "utf8"));
if (release.packageVersion !== pkg.version) throw new Error("Published MCP version does not match package configuration.");
const spec = `${pkg.name}@${release.packageVersion}`;
const [pack] = JSON.parse(execFileSync("npm", [
  "pack", spec, "--pack-destination", "out/mcp", "--json", "--ignore-scripts",
], { encoding: "utf8" }));
const file = `out/mcp/${pack.filename}`;
const integrity = `sha512-${createHash("sha512").update(fs.readFileSync(file)).digest("base64")}`;
const expected = execFileSync("npm", ["view", spec, "dist.integrity"], { encoding: "utf8" }).trim();
if (integrity !== expected) throw new Error("Downloaded MCP tarball integrity does not match npm.");
const read = (name) => execFileSync("tar", ["-xOf", file, name], { encoding: "utf8", maxBuffer: 8 * 1024 * 1024 });
const manifest = JSON.parse(read("package/data/manifest.json"));
if (manifest.name !== pkg.name || manifest.version !== release.packageVersion || manifest.engineVersion !== release.engineVersion) {
  throw new Error("Published MCP manifest does not match advertised versions.");
}
fs.writeFileSync("out/mcp/manifest.json", JSON.stringify({ ...manifest, artifact: pack.filename, integrity }, null, 2) + "\n");
fs.writeFileSync("out/mcp/analyzer-engine-export.md", read("package/data/engine.md"));
console.log(`Restored published ${spec} with engine ${manifest.engineVersion}.`);
