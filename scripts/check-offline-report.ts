/**
 * Offline export -> scripts/offline-report.ts -> HTML. Checks the embedded data
 * survives the round trip (including Maps), matches a direct analysis run, and
 * cannot break out of its inline <script>.
 */

import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { TemplatesView } from "../src/components/templates-view";
import { calculateCompositeScore } from "../src/lib/analyzer";
import { analyzeBaselineGaps } from "../src/lib/baseline-gap";
import { buildTenantContextFromOfflineExport } from "../src/lib/offline-import";
import { runFullAnalysis } from "../src/lib/full-analysis";
import { deserializeReportData } from "../src/lib/report-serialization";
import { REPORT_DATA_ELEMENT_ID, type OfflineReportData } from "../src/report/report-data";

const hostile = "Evil </script><script>alert(1)</script> <!-- \u2028 policy";
const fixture = JSON.parse(fs.readFileSync("docs/fixtures/offline-export-powershell-v2-shape.json", "utf8"));
// PowerShell v2 shape: a single policy serializes as an object with PascalCase keys.
fixture.conditionalAccessPolicies.DisplayName = hostile;

function generate(args: string[], expectedError?: RegExp) {
  const run = spawnSync(process.execPath, ["--import", "tsx", "scripts/offline-report.ts", ...args], {
    encoding: "utf8",
  });
  if (run.error) throw run.error;
  assert.equal(run.status, expectedError ? 1 : 0, run.stderr);
  if (expectedError) assert.match(run.stderr, expectedError);
  return run.stdout;
}

async function main() {
  const secure = process.platform === "win32" ? "C:\\temp\\secure-output" : path.join(os.tmpdir(), "secure-output");
  fs.mkdirSync(secure, { recursive: true, mode: 0o700 });
  const dir = fs.mkdtempSync(path.join(secure, "ca-offline-report-"));
  const name = path.basename(dir);
  const out = path.join(secure, `${name}.report.html`);
  assert.ok(!fs.existsSync(out));
  try {
    const input = path.join(dir, `${name}.json`);
    const raw = JSON.stringify(fixture);
    fs.writeFileSync(input, raw);
    const alias = path.join(dir, "alias.html");
    fs.linkSync(input, alias);
    for (const destination of [input, alias]) {
      generate([input, "--out", destination, "--force"], /cannot replace the input export/);
      assert.equal(fs.readFileSync(destination, "utf8"), raw);
    }

    const worktree = path.join(dir, "worktree");
    fs.mkdirSync(worktree);
    fs.writeFileSync(path.join(worktree, ".git"), "gitdir: ../metadata");
    const forbidden = path.join(worktree, "nested", "report.html");
    generate([input, "--out", forbidden, "--force"], /outside Git working trees/);
    assert.ok(!fs.existsSync(forbidden));

    const summary = generate([input]);
    const html = fs.readFileSync(out, "utf8");
    const explicit = path.join(dir, "previous report.html");
    fs.writeFileSync(explicit, "previous");
    generate([input, "--out", explicit], /already exists.*--force/);
    assert.equal(fs.readFileSync(explicit, "utf8"), "previous");
    generate([input, "--out", explicit, "--force"]);
    assert.ok(fs.readFileSync(explicit, "utf8").startsWith("<!DOCTYPE html>"));

    // Only the theme, data and app scripts close; the policy name closed none early.
    assert.equal(html.match(/<\/script/gi)?.length, 3);
    assert.ok(!html.includes("alert(1)</script>"));
    assert.match(html, /http-equiv="Content-Security-Policy" content="default-src 'none';[^"]*connect-src 'none'/);

    const dataMatch = html.match(new RegExp(`<script type="application/json" id="${REPORT_DATA_ELEMENT_ID}">([\\s\\S]*?)</script>`));
    assert.ok(dataMatch);
    assert.ok(!/[<>\u2028\u2029]/.test(dataMatch[1]));
    const data = deserializeReportData<OfflineReportData>(dataMatch[1]);
    assert.equal(data.sourceFile, path.basename(input));
    assert.equal(data.analysis.context.policies[0].displayName, hostile);
    assert.ok(data.analysis.context.servicePrincipals instanceof Map);
    assert.ok(data.analysis.context.directoryObjects instanceof Map);

    const direct = await runFullAnalysis(buildTenantContextFromOfflineExport(fixture));
    const score = calculateCompositeScore(direct.result, direct.cisResult, direct.templateResult);
    assert.ok(summary.includes(`posture score ${score.overall}/100 (grade ${score.grade})`));
    assert.equal(data.analysis.result.overallScore, direct.result.overallScore);
    assert.deepEqual(
      data.analysis.result.findings.map((f) => [f.severity, f.title]),
      direct.result.findings.map((f) => [f.severity, f.title])
    );
    assert.equal(data.analysis.cisResult.passCount, direct.cisResult.passCount);
    assert.equal(data.analysis.templateResult.missingCount, direct.templateResult.missingCount);
    assert.deepEqual([...data.analysis.context.servicePrincipals.keys()], [...direct.context.servicePrincipals.keys()]);

    const { templateResult, context } = data.analysis;
    const templates = (customRepoDisplay: string | null) => renderToStaticMarkup(createElement(TemplatesView, {
      result: templateResult,
      customRepoDisplay,
      categoryFilter: customRepoDisplay ? null : "lewis-barry",
      onCategoryFilterChange: () => {},
    }));
    const builtIn = templates(null);
    const selected = templateResult.matches.filter((m) => m.template.category === "lewis-barry");
    assert.match(builtIn, /Lewis Barry - Baseline/);
    assert.ok(builtIn.includes(`Export missing (${selected.filter((m) => m.status === "missing").length})`));
    assert.equal(analyzeBaselineGaps(context, templateResult, "lewis-barry").baselineTemplateCount, selected.length);
    assert.doesNotMatch(templates("sample/templates"), /Use default templates|Built-in baseline|Compare custom repo/);
  } finally {
    fs.rmSync(out, { force: true });
    fs.rmSync(dir, { recursive: true, force: true });
  }
  console.log("offline report checks passed");
}

main().catch((e: unknown) => {
  console.error(e);
  process.exit(1);
});
