import assert from "node:assert/strict";
import { runCISAlignment } from "../src/data/cis-benchmarks";
import { ADMIN_ROLE_IDS } from "../src/data/policy-templates";
import { buildAnalysisExport } from "../src/lib/analysis-export";
import { analyzeAllPolicies, calculateCompositeScore } from "../src/lib/analyzer";
import { analyzeBaselineGaps } from "../src/lib/baseline-gap";
import { buildTenantContextFromOfflineExport, isAnalysisResultsExport } from "../src/lib/offline-import";
import { analyzePersonaCoverage } from "../src/lib/persona-coverage";
import { analyzeTemplates } from "../src/lib/template-matcher";
import { buildZeroTrustScorecard } from "../src/lib/zero-trust-scorecard";

const group = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa";
const app = "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb";
const unresolved = "cccccccc-cccc-cccc-cccc-cccccccccccc";
const user = "ffffffff-ffff-ffff-ffff-ffffffffffff";
const context = buildTenantContextFromOfflineExport({
  tenantId: "offline-tenant",
  tenantDisplayName: "Offline fixture",
  policies: [{
    id: "dddddddd-dddd-dddd-dddd-dddddddddddd",
    displayName: "Fixture policy",
    state: "enabled",
    conditions: {
      users: {
        includeUsers: ["All", user],
        includeGroups: [group, unresolved],
        includeRoles: [ADMIN_ROLE_IDS.globalAdmin],
      },
      applications: { includeApplications: [app.toUpperCase()] },
    },
    grantControls: { operator: "OR", builtInControls: ["mfa"] },
  }],
  directoryObjects: [
    { id: group.toUpperCase(), displayName: "Fixture group", "@odata.type": "#microsoft.graph.group" },
    { id: user, displayName: "Fixture user", "@odata.type": "#microsoft.graph.user" },
  ],
  servicePrincipals: [{
    id: "eeeeeeee-eeee-eeee-eeee-eeeeeeeeeeee",
    appId: app, displayName: "Fixture app", servicePrincipalType: "Application",
  }],
});

const result = analyzeAllPolicies(context);
const cis = runCISAlignment(context);
const templates = analyzeTemplates(context);
const persona = analyzePersonaCoverage(context);
const scorecard = buildZeroTrustScorecard(context, result, persona);
const composite = calculateCompositeScore(result, cis, templates);
const baseline = analyzeBaselineGaps(context, templates);
const exported = JSON.parse(JSON.stringify(buildAnalysisExport(
  result, context, composite, cis, scorecard, persona, baseline,
)));

for (const [key, value] of Object.entries(JSON.parse(JSON.stringify(result)))) {
  assert.deepEqual(exported[key], value, `preserve original ${key}`);
}
assert.equal(exported.exportSchemaVersion, 2);
assert.ok(Number.isFinite(Date.parse(exported.exportedAt)));
assert.deepEqual(exported.tenant, { displayName: "Offline fixture", id: "offline-tenant" });
assert.deepEqual(exported.compositeScore, composite);
assert.equal(exported.cisResult.controls[0].control.id, cis.controls[0].control.id);
assert.deepEqual(exported.cisResult.controls[0].result, cis.controls[0].result);
assert.equal(exported.cisResult.controls[0].control.check, undefined);
assert.deepEqual(exported.scorecard, scorecard);
assert.deepEqual(exported.personaResult, persona);
assert.deepEqual(exported.baselineGap, baseline);
assert.equal(exported.guidNames[group], "Fixture group");
assert.equal(exported.guidNames[user], "Fixture user");
assert.equal(exported.guidNames[app], "Fixture app");
assert.equal(exported.guidNames[ADMIN_ROLE_IDS.globalAdmin.toLowerCase()], "Global Admin");
assert.equal(exported.guidNames[unresolved], undefined);
assert.equal(isAnalysisResultsExport(exported), true);
assert.equal(isAnalysisResultsExport({ policies: context.policies }), false);

const withoutOptional = JSON.parse(JSON.stringify(buildAnalysisExport(
  result, null, null, null, null, null, null,
)));
assert.deepEqual(withoutOptional.tenant, {});
for (const key of ["compositeScore", "cisResult", "scorecard", "personaResult", "baselineGap"]) {
  assert.equal(key in withoutOptional, false, `${key} should be omitted`);
}
assert.equal(withoutOptional.guidNames[group], undefined);
assert.equal(isAnalysisResultsExport(withoutOptional), true);
console.log("JSON analysis export checks passed");
