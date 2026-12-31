/**
 * The CIS view's counts match the engine: filter chips count the official controls the
 * score uses, and supplementary controls sit under their own "Not scored" heading.
 * Run: npx tsx scripts/check-cis-counts.tsx
 */

import assert from "node:assert/strict";
import React from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { CIS_CONTROLS, runCISAlignment, type CISStatus } from "../src/data/cis-benchmarks";
import { buildTenantContextFromOfflineExport } from "../src/lib/offline-import";
import { assessPhishingResistantStrength, policyUsesPhishingResistant } from "../src/lib/phishing-resistant";
import { CISView } from "../src/components/cis-view";

const all = { users: { includeUsers: ["All"] }, applications: { includeApplications: ["All"] } };
const context = buildTenantContextFromOfflineExport({
  tenantId: "t",
  tenantDisplayName: "Fixture",
  licenses: { hasEntraIdP1: true, hasEntraIdP2: false, hasIntunePlan1: true, hasWorkloadIdPremium: false },
  policies: [
    { id: "1", displayName: "MFA all users", state: "enabled", conditions: { ...all, clientAppTypes: ["all"] }, grantControls: { operator: "OR", builtInControls: ["mfa"] } },
    { id: "2", displayName: "Block legacy auth", state: "enabled", conditions: { ...all, clientAppTypes: ["exchangeActiveSync", "other"] }, grantControls: { operator: "OR", builtInControls: ["block"] } },
    { id: "3", displayName: "Compliant device (report-only)", state: "enabledForReportingButNotEnforced", conditions: all, grantControls: { operator: "OR", builtInControls: ["compliantDevice"] } },
    {
      id: "4",
      displayName: "Block unsupported platforms",
      state: "enabled",
      conditions: { ...all, platforms: { includePlatforms: ["all"], excludePlatforms: ["android", "iOS", "windows", "macOS"] } },
      grantControls: { operator: "OR", builtInControls: ["block"] },
    },
  ],
});
const result = runCISAlignment(context);
const strengthPolicy = {
  ...context.policies[0],
  conditions: { ...context.policies[0].conditions, users: {
    ...context.policies[0].conditions.users, includeRoles: ["admin-role"],
  } },
  grantControls: { operator: "AND" as const, builtInControls: [], customAuthenticationFactors: [],
    termsOfUse: [], authenticationStrength: { id: "custom-strength", displayName: "Phishing-resistant" } },
};
const strengthControl = CIS_CONTROLS.find((control) => control.id === "5.2.2.5")!;
const holder = (roleDefinitionId: string) => ({ roleDefinitionId, roleName: roleDefinitionId, isBuiltIn: true,
  directoryScopeId: "/", principalId: "user", principalType: "user" as const });
const adminContext: typeof context = { ...context, adminRoles: { eligibleCollected: true, assignments: [holder("admin-role")] } };
for (const [methods, phishingResistant, cisStatus] of [
  [["fido2", "windowsHelloForBusiness", "temporaryAccessPassMultiUse"], true, "pass"],
  [["fido2", "microsoftAuthenticatorPush", "softwareOath"], false, "fail"],
  [["temporaryAccessPassOneTime"], false, "fail"],
  [["fido2"], true, "pass"],
] as [string[], boolean, CISStatus][]) {
  const policy = { ...strengthPolicy, grantControls: { ...strengthPolicy.grantControls,
    authenticationStrength: { ...strengthPolicy.grantControls.authenticationStrength, allowedCombinations: methods } } };
  assert.equal(policyUsesPhishingResistant(policy, context), phishingResistant);
  const checked = strengthControl.check([policy], adminContext);
  assert.equal(checked.status, cisStatus);
  assert.equal(!!checked.warning, cisStatus === "pass" && methods.length > 1);
}
const builtIn = { ...strengthPolicy, grantControls: { ...strengthPolicy.grantControls,
  authenticationStrength: { id: "00000000-0000-0000-0000-000000000004", displayName: "Phishing-resistant MFA" } } };
assert.equal(policyUsesPhishingResistant(builtIn, context), true);
assert.equal(assessPhishingResistantStrength(builtIn, context).tapAllowed, false);
assert.equal(policyUsesPhishingResistant({ ...builtIn, grantControls: { ...builtIn.grantControls,
  operator: "OR", builtInControls: ["compliantDevice"] } }, context), false);
const status = (id: string, policy: Parameters<typeof policyUsesPhishingResistant>[0], ctx = adminContext) =>
  CIS_CONTROLS.find((control) => control.id === id)!.check([policy], ctx).status;

// Admin controls must reach every active and eligible role; unreadable data is never a pass.
const rolesOnly = { ...builtIn, conditions: { ...builtIn.conditions,
  users: { ...builtIn.conditions.users, includeUsers: [] } } };
const withRoles = (adminRoles: typeof context.adminRoles) => ({ ...adminContext, adminRoles });
assert.equal(status("5.2.2.5", rolesOnly), "pass");
assert.equal(status("5.2.2.5", rolesOnly,
  withRoles({ eligibleCollected: true, assignments: [holder("admin-role"), holder("other-role")] })), "fail");
assert.equal(status("5.2.2.5", rolesOnly,
  withRoles({ eligibleCollected: false, assignments: [holder("admin-role")] })), "manual");
assert.equal(status("5.2.2.5", rolesOnly, withRoles(undefined)), "manual");
const manyRoles = ["r1", "r2", "r3", "r4", "r5", "r6", "r7"];
assert.match(strengthControl.check([rolesOnly],
  withRoles({ eligibleCollected: true, assignments: manyRoles.map(holder) })).detail, /r1, r2, r3, r4, r5, r6, r7\./);

// A scoped assignment is already covered when its holder is in scope through an always-active role.
const scoped = { ...holder("scoped-role"), directoryScopeId: "/administrativeUnits/au" };
const adminAnd = (...extra: ReturnType<typeof holder>[]) =>
  withRoles({ eligibleCollected: true, assignments: [...extra, scoped] });
assert.equal(status("5.2.2.5", rolesOnly, adminAnd(holder("admin-role"))), "pass");
assert.equal(status("5.2.2.5", rolesOnly, adminAnd({ ...holder("admin-role"), eligible: true } as ReturnType<typeof holder>)), "fail");

// Policies that each meet the criteria cover roles together.
const second = { ...rolesOnly, id: "second", displayName: "second",
  conditions: { ...rolesOnly.conditions, users: { ...rolesOnly.conditions.users, includeRoles: ["other-role"] } } };
const twoRoles = withRoles({ eligibleCollected: true, assignments: [holder("admin-role"), holder("other-role")] });
assert.equal(strengthControl.check([rolesOnly, second], twoRoles).status, "pass");

// Separate policies can each supply part of a control, because Entra applies all of them.
const riskPolicy = (level: string, everyTime = true) => ({ ...builtIn, id: level, displayName: level,
  conditions: { ...builtIn.conditions, signInRiskLevels: [level] },
  sessionControls: everyTime ? { signInFrequency: { isEnabled: true, frequencyInterval: "everyTime" } } : undefined,
}) as typeof context.policies[number];
const signInRisk = (...policies: typeof context.policies) =>
  CIS_CONTROLS.find((control) => control.id === "5.2.2.7")!.check(policies, context);
assert.equal(signInRisk(riskPolicy("high"), riskPolicy("medium")).status, "pass");
assert.deepEqual(signInRisk(riskPolicy("high"), riskPolicy("medium")).matchingPolicies, ["high", "medium"]);
assert.equal(signInRisk(riskPolicy("high")).status, "fail");
const incomplete = signInRisk(riskPolicy("high"), riskPolicy("medium", false));
assert.equal(incomplete.status, "fail");
assert.match(incomplete.detail, /"medium" would complete it once fixed: Sign-in frequency is not set to Every time/);
const session = (id: string, sessionControls: object) =>
  ({ ...rolesOnly, id, displayName: id, grantControls: undefined, sessionControls }) as unknown as typeof context.policies[number];
assert.equal(CIS_CONTROLS.find((control) => control.id === "5.2.2.4")!.check([
  session("sif", { signInFrequency: { isEnabled: true, value: 4, type: "hours" } }),
  session("browser", { persistentBrowser: { isEnabled: true, mode: "never" } }),
], adminContext).status, "pass");

// Policy plan rules count: enforced rules pass, report-only full matches are called out.
const planContext = (state: "enabled" | "enabledForReportingButNotEnforced") => ({ ...adminContext, policies: [],
  policyPlans: [{ id: "plan", displayName: "Plan", sharedConditions: { users: rolesOnly.conditions.users },
    rules: [{ id: "rule", displayName: "Admin rule", state,
      conditions: { applications: { includeApplications: ["All"] } },
      controls: { grantControls: rolesOnly.grantControls } }] }],
}) as unknown as typeof context;
const planResult = (state: Parameters<typeof planContext>[0]) =>
  runCISAlignment(planContext(state)).controls.find((entry) => entry.control.id === "5.2.2.5")!.result;
assert.deepEqual(planResult("enabled").matchingPolicies, ["Admin rule (rule in Plan)"]);
const reportOnly = planResult("enabledForReportingButNotEnforced");
assert.equal(reportOnly.status, "fail");
assert.equal(reportOnly.nearMissPolicies?.[0].ready, true);
assert.match(reportOnly.detail, /100% match but is report-only/);

// Only an enforced policy counts.
assert.equal(status("5.2.2.2", builtIn), "pass");
assert.equal(status("5.2.2.2", { ...builtIn, state: "enabledForReportingButNotEnforced" }), "fail");

// Exclusions: common ones pass with a warning, unknown ones need review.
const excluding = (...excludeApplications: string[]) => CIS_CONTROLS.find((control) => control.id === "5.2.2.2")!
  .check([{ ...builtIn, conditions: { ...builtIn.conditions,
    applications: { ...builtIn.conditions.applications, excludeApplications } } }], adminContext);
const common = excluding("d4ebce55-015a-49b5-a083-c84d1797ae8c", "00000012-0000-0000-c000-000000000000");
assert.equal(common.status, "pass");
assert.match(common.warning!, /CIS v8 does not allow resource exclusions/);
assert.deepEqual(common.excludedResources?.map((r) => r.needsReview), [false, false]);
assert.equal(excluding("app-id").status, "manual");

// A custom MFA strength satisfies risk remediation just like the built-in ones.
const remediation: Parameters<typeof policyUsesPhishingResistant>[0] = { ...builtIn,
  conditions: { ...builtIn.conditions, userRiskLevels: ["high"] },
  grantControls: { ...builtIn.grantControls, builtInControls: ["riskRemediation"],
    authenticationStrength: { id: "custom", displayName: "Modern MFA + TAP",
      allowedCombinations: ["fido2", "temporaryAccessPassMultiUse"] } },
  sessionControls: { signInFrequency: { isEnabled: true, value: 0, type: "hours", frequencyInterval: "everyTime" } } };
assert.equal(status("5.2.2.6", remediation), "pass");
assert.equal(status("5.2.2.6", { ...remediation, grantControls: { ...remediation.grantControls,
  authenticationStrength: { id: "custom", displayName: "Password only",
    allowedCombinations: ["password"] } } as typeof remediation.grantControls }), "fail");

// The policy with the right scope is listed first, even with more gaps than narrower ones.
const named = (displayName: string, apps: string[], excludeApplications: string[] = []) => ({ ...builtIn,
  id: displayName, displayName,
  conditions: { ...builtIn.conditions,
    applications: { ...builtIn.conditions.applications, includeApplications: apps, excludeApplications } },
  grantControls: { ...builtIn.grantControls, builtInControls: ["mfa"], authenticationStrength: undefined } });
const nearMiss = CIS_CONTROLS.find((control) => control.id === "5.2.2.1")!.check(
  [named("one app", ["app-id"]), named("all users", ["All"], ["excluded-app"])] as typeof context.policies, context);
assert.equal(nearMiss.nearMissPolicies?.[0].policyName, "all users");

const guestReauth = (value: number) => ({ ...builtIn, sessionControls: { signInFrequency: {
  isEnabled: true, value, type: "hours", frequencyInterval: "timeBased" } } });
assert.equal(status("5.2.2.18", guestReauth(24)), "pass");
assert.equal(status("5.2.2.18", guestReauth(48)), "fail");
const trustedLocation = {
  id: "trusted-ip", displayName: "Corporate IPs", "@odata.type": "#microsoft.graph.ipNamedLocation",
  isTrusted: true, ipRanges: [{ cidrAddress: "192.0.2.0/24" }],
};
const locationResult = (namedLocations: typeof context.namedLocations) =>
  runCISAlignment({ ...context, namedLocations }).controls
    .find((entry) => entry.control.id === "5.2.2.14")!.result;
const trustedResult = locationResult([trustedLocation]);
assert.equal(trustedResult.status, "pass");
assert.deepEqual(trustedResult.matchingPolicies, []);
assert.match(trustedResult.detail, /Corporate IPs/);
assert.doesNotMatch(`${trustedResult.detail} ${trustedResult.remediation ?? ""}`, /report.only|switch to enabled/i);
assert.equal(locationResult([]).status, "fail");
assert.equal(locationResult([{ ...trustedLocation, isTrusted: false }]).status, "fail");
const supplementary = result.controls.filter((c) => c.control.supplementary);
assert.ok(supplementary.length > 0, "fixture needs supplementary controls");

const text = (html: string) => html.replace(/<[^>]+>/g, " ").replace(/\s+/g, " ").trim();
const render = (initialStatus: CISStatus | "all") => renderToStaticMarkup(<CISView result={result} initialStatus={initialStatus} />);

// Each chip shows the engine's official count, then "+N" for the supplementary controls it
// also opens, so the chip always adds up to the cards it shows.
const out = text(render("all"));
const expected: [string, CISStatus | "all", number][] = [
  ["All", "all", result.totalControls],
  ["Pass", "pass", result.passCount],
  ["Fail", "fail", result.failCount],
  ["Manual", "manual", result.manualCount],
  ["Not licensed", "not-applicable", result.notApplicableCount],
];
for (const [label, status, n] of expected) {
  const extra = supplementary.filter((c) => status === "all" || c.result.status === status).length;
  const chip = extra ? `${label} (${n}) +${extra} unscored` : `${label} (${n})`;
  assert.ok(out.includes(chip), `chip "${chip}" missing in: ${out.slice(0, 400)}`);
}

// Under each filter, the scored sections add up to the chip, and supplementary matches sit
// under their own Not scored heading with their own count.
for (const status of ["pass", "fail", "manual", "not-applicable"] as const) {
  const html = render(status);
  const headings = [...html.matchAll(/<h3[^>]*>([\s\S]*?)<\/h3>/g)].map((m) => text(m[1]));
  const count = (h: string) => Number(h.match(/ (\d+)(?: Not scored)?$/)?.[1] ?? NaN);
  const scored = headings.filter((h) => !h.endsWith("Not scored")).reduce((n, h) => n + count(h), 0);
  const official = result.controls.filter((c) => !c.control.supplementary && c.result.status === status).length;
  assert.equal(scored, official, `${status}: scored sections ${scored} vs official ${official}`);
  const extra = supplementary.filter((c) => c.result.status === status).length;
  const notScored = headings.find((h) => h.endsWith("Not scored"));
  if (extra) assert.equal(count(notScored ?? ""), extra, `${status}: Not scored heading should count ${extra}`);
  else assert.equal(notScored, undefined, `${status}: no supplementary matches, so no Not scored heading`);
}

console.log(`cis count checks passed (supplementary: ${supplementary.map((c) => c.result.status).join(", ")})`);
