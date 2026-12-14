/**
 * "Show the script" on the start screen previews public/ca-offline-export.ps1 with highlighting.
 * People read that preview to decide whether to trust the download, so it must show
 * the script exactly: the tokens joined back together must equal the file.
 *
 * Run: npx tsx scripts/check-ps-highlight.ts
 */

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { highlightPowerShell } from "../src/components/highlight-ps";

const script = readFileSync("public/ca-offline-export.ps1", "utf8");
const kindOf = (src: string, text: string) => highlightPowerShell(src).find((t) => t.text === text)?.kind;

const checks: Array<[string, () => void]> = [
  ["the preview of the real script is the script, character for character", () => {
    assert.equal(highlightPowerShell(script).map((t) => t.text).join(""), script);
  }],
  ["a block comment stays one comment token", () => {
    assert.equal(kindOf("<# a\n'b' $c #>\n$d", "<# a\n'b' $c #>"), "comment");
  }],
  ["a # inside a string is not a comment", () => {
    assert.equal(kindOf(`$x = "a # b"`, `"a # b"`), "string");
  }],
  ["variables, cmdlets, parameters, keywords and types are told apart", () => {
    const src = "foreach ($p in $items) { Invoke-MgGraphRequest -Method GET [string]$p }";
    assert.equal(kindOf(src, "foreach"), "keyword");
    assert.equal(kindOf(src, "$items"), "variable");
    assert.equal(kindOf(src, "Invoke-MgGraphRequest"), "cmdlet");
    assert.equal(kindOf(src, "-Method"), "parameter");
    assert.equal(kindOf(src, "[string]"), "type");
  }],
  ["a backtick-escaped quote does not end a string", () => {
    assert.equal(kindOf('"a `" b" + 1', '"a `" b"'), "string");
  }],
];

let failed = 0;
for (const [name, fn] of checks) {
  try {
    fn();
    console.log(`  ok   ${name}`);
  } catch (e) {
    failed++;
    console.log(`  FAIL ${name}\n       ${(e as Error).message}`);
  }
}
console.log(`\n${checks.length - failed}/${checks.length} checks passed`);
if (failed) process.exit(1);
