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
for (const [methods, expected] of [
  [["fido2", "windowsHelloForBusiness", "temporaryAccessPassMultiUse"], true],
  [["fido2", "microsoftAuthenticatorPush", "softwareOath"], false],
  [["temporaryAccessPassOneTime"], false],
  [["fido2"], true],
] as [string[], boolean][]) {
  const policy = { ...strengthPolicy, grantControls: { ...strengthPolicy.grantControls,
    authenticationStrength: { ...strengthPolicy.grantControls.authenticationStrength, allowedCombinations: methods } } };
  assert.equal(policyUsesPhishingResistant(policy, context), expected);
  const cis = strengthControl.check([policy], context);
  assert.equal(cis.status, expected ? "pass" : "fail");
  if (methods.includes("temporaryAccessPassMultiUse")) assert.match(cis.detail, /TAP allowed for recovery/);
}
const builtIn = { ...strengthPolicy, grantControls: { ...strengthPolicy.grantControls,
  authenticationStrength: { id: "00000000-0000-0000-0000-000000000004", displayName: "Phishing-resistant MFA" } } };
assert.equal(policyUsesPhishingResistant(builtIn, context), true);
assert.equal(assessPhishingResistantStrength(builtIn, context).tapAllowed, false);
assert.equal(policyUsesPhishingResistant({ ...builtIn, grantControls: { ...builtIn.grantControls,
  operator: "OR", builtInControls: ["compliantDevice"] } }, context), false);
const riskPolicy = { ...builtIn, displayName: "Risk strength", conditions: {
  ...builtIn.conditions, signInRiskLevels: ["high"],
} };
const registrationPolicy = { ...builtIn, displayName: "Registration strength", conditions: {
  ...builtIn.conditions, applications: { ...builtIn.conditions.applications,
    includeUserActions: ["urn:user:registersecurityinfo"] },
} };
assert.match(CIS_CONTROLS.find((control) => control.id === "5.2.2.8")!.check([riskPolicy], context).detail,
  /Risk strength \(authentication strength\)/);
assert.match(CIS_CONTROLS.find((control) => control.id === "5.2.2.10")!.check([registrationPolicy], context).detail,
  /Registration strength \(authentication strength\)/);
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
  const chip = extra ? `${label} (${n}) +${extra} , ${extra} not scored` : `${label} (${n})`;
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
