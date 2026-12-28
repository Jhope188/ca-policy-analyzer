/**
 * The dashboard model: license source, license lights and the fix-first plan.
 * Run: npx tsx scripts/check-dashboard-model.ts
 */

import assert from "node:assert/strict";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { runCISAlignment } from "../src/data/cis-benchmarks";
import { analyzeAllPolicies, calculateCompositeScore } from "../src/lib/analyzer";
import { analyzeBaselineGaps } from "../src/lib/baseline-gap";
import { buildTenantContextFromOfflineExport } from "../src/lib/offline-import";
import { analyzePersonaCoverage } from "../src/lib/persona-coverage";
import { analyzeTemplates } from "../src/lib/template-matcher";
import { buildZeroTrustScorecard } from "../src/lib/zero-trust-scorecard";
import { buildDashboard } from "../src/components/dashboard-model";
import { Dashboard } from "../src/components/dashboard";

const policies = [
  {
    id: "11111111-1111-1111-1111-111111111111",
    displayName: "Require MFA for all users",
    state: "enabled",
    conditions: { users: { includeUsers: ["All"] }, applications: { includeApplications: ["All"] }, clientAppTypes: ["all"] },
    grantControls: { operator: "OR", builtInControls: ["mfa"] },
  },
  {
    id: "22222222-2222-2222-2222-222222222222",
    displayName: "Block legacy authentication",
    state: "enabledForReportingButNotEnforced",
    conditions: {
      users: { includeUsers: ["All"] },
      applications: { includeApplications: ["All"] },
      clientAppTypes: ["exchangeActiveSync", "other"],
    },
    grantControls: { operator: "OR", builtInControls: ["block"] },
  },
  {
    id: "33333333-3333-3333-3333-333333333333",
    displayName: "Require compliant device",
    state: "disabled",
    conditions: { users: { includeUsers: ["All"] }, applications: { includeApplications: ["All"] } },
    grantControls: { operator: "OR", builtInControls: ["compliantDevice"] },
  },
];

function model(extra: Record<string, unknown>) {
  const context = buildTenantContextFromOfflineExport({ tenantId: "t", tenantDisplayName: "Fixture", policies, ...extra });
  const result = analyzeAllPolicies(context);
  const cis = runCISAlignment(context);
  const templates = analyzeTemplates(context);
  const personas = analyzePersonaCoverage(context);
  const composite = calculateCompositeScore(result, cis, templates);
  return {
    context,
    composite,
    m: buildDashboard({
      result,
      composite,
      cis,
      templates,
      personas,
      scorecard: buildZeroTrustScorecard(context, result, personas),
      baseline: analyzeBaselineGaps(context, templates),
      licenses: context.licenses,
      licenseSource: context.licenseSource,
    }),
  };
}

const flags = { hasEntraIdP1: true, hasEntraIdP2: false, hasIntunePlan1: true, hasWorkloadIdPremium: false };

// License source follows what the export carries.
assert.equal(model({ licenses: flags }).context.licenseSource, "exportFlags");
assert.equal(model({ subscribedSkus: [{ skuPartNumber: "AAD_PREMIUM", servicePlans: [] }] }).context.licenseSource, "subscribedSkus");
const inferred = model({});
assert.equal(inferred.context.licenseSource, "inferred");

// Inferred licenses are never shown as detected; P1 is always the first light.
assert.ok(inferred.m.licenses.every((l) => l.status !== "Detected"), "inferred license shown as Detected");
const fromFlags = model({ licenses: flags }).m;
assert.deepEqual(fromFlags.licenses.map((l) => l.status), ["Detected", "Not detected", "Detected", "Not detected", "Unverified"]);
assert.equal(fromFlags.licenses[0].rows[0][1], "Conditional Access");
const agentLight = model({ subscribedSkus: [{ skuPartNumber: "MICROSOFT_365_E7" }] }).m.licenses.find((l) => l.key === "hasAgent365")!;
assert.equal(agentLight.name, "Agent 365");
assert.equal(agentLight.on, true);
assert.equal(agentLight.status, "Detected");
assert.ok(agentLight.rows.some(([, value]) => value.includes("Microsoft 365 E7")));
assert.equal(model({ subscribedSkus: [] }).m.licenses.find((l) => l.key === "hasAgent365")?.status, "Unverified");

// Fix-first: greedy steps listed by criticality, each a positive gain on the running score, never above 100.
for (const { m, composite } of [inferred, model({ licenses: flags })]) {
  assert.ok(m.fix.length > 0, "fixture should leave something to fix");
  let score = composite.overall;
  for (const step of m.fix) {
    assert.ok(step.gain > 0, `step "${step.title}" has no gain`);
    assert.equal(step.score, score + step.gain, `step "${step.title}" does not add up`);
    score = step.score;
  }
  assert.ok(score <= 100);
  const sevOrder = ["critical", "high", "medium", "low"];
  const ranks = m.fix.map((st) => (st.kind === "severity" ? sevOrder.indexOf(st.key) : sevOrder.length));
  assert.deepEqual(ranks, [...ranks].sort((a, b) => a - b), "fix steps are not in criticality order");
  // Severity rows add up, and no value is NaN or undefined.
  assert.equal(m.sevRows.reduce((n, r) => n + r.n, 0), m.findingTotal);
  assert.ok(!/NaN|undefined|Infinity/.test(JSON.stringify(m)), "model holds NaN/undefined");
}

const renderDashboard = (m: typeof inferred.m) =>
  renderToStaticMarkup(createElement(Dashboard, { model: m, tenantName: "Fixture", onNavigate: () => {} }));
const dashboard = renderDashboard(inferred.m);
assert.match(dashboard, /Posture score/);
assert.match(dashboard, /Why this score/);
for (const part of inferred.m.parts) {
  assert.ok(dashboard.includes(part.label), `missing score component ${part.label}`);
}
assert.ok(dashboard.includes(inferred.m.fix[0].title), "missing prioritized next step");
assert.match(dashboard, /Next step/);
const summaries = [...dashboard.matchAll(/<details\b([^>]*)><summary\b[^>]*>([\s\S]*?)<\/summary>/g)];
for (const label of [
  `${inferred.m.total} policies`,
  `${inferred.m.findingTotal} findings`,
  "Persona coverage",
  "Baseline gap",
]) {
  const section = summaries.find(([, , summary]) => summary.includes(label));
  assert.ok(section, `missing expandable ${label} summary`);
  assert.doesNotMatch(section[1], /\bopen(?:=|\s|$)/, `${label} should start collapsed`);
}
const noFixes = renderDashboard({ ...inferred.m, fix: [] });
assert.match(noFixes, /No scored action raises the posture further/);
assert.doesNotMatch(noFixes, /Next step/);

console.log("dashboard model checks passed");
