/**
 * Offline export JSON -> context -> findings -> rendered HTML.
 * Run: npx tsx scripts/check-findings-render.tsx
 */

import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import React from "react";
import { renderToString } from "react-dom/server";
import { ExclusionsView } from "../src/components/exclusions-view";
import { IssueFix } from "../src/components/issue-fix";
import {
  buildTenantContextFromOfflineExport,
  type OfflineExportPayload,
} from "../src/lib/offline-import";
import {
  analyzeSignInAppGap,
  buildCreateServicePrincipalsScript,
  SIGNIN_APP_GAP_CATEGORY,
} from "../src/lib/signin-app-gap";
import {
  FindingsList,
  DiscoveredAppsBlock,
  blockingPolicies,
  summarizeObserved,
} from "../src/components/findings-list";
import {
  analyzeAllPolicies,
  checkBaselineEnforcement,
  withExtraFindings,
  type DiscoveredAppDetail,
  type Finding,
} from "../src/lib/analyzer";
import { summarizeConditionSet } from "../src/lib/policy-plan-visualizer";
import { PolicyList, PolicySignInMatchesSection } from "../src/components/policy-list";
import type { AuthenticationStrengthPolicy, ConditionalAccessPolicy, PolicySignInLogResult } from "../src/lib/graph-client";
import { checkPolicyExclusions } from "../src/data/known-exclusions";
import { ALL_INTERNET_GSA_APP_ID } from "../src/data/first-party-apps";
import { CIS_CONTROLS } from "../src/data/cis-benchmarks";
import { isFociApp } from "../src/data/foci-families";
import { analyzePersonaCoverage } from "../src/lib/persona-coverage";
import { buildZeroTrustScorecard } from "../src/lib/zero-trust-scorecard";

/** renderToString splits adjacent nodes with `<!-- -->` and escapes quotes. */
function text(html: string): string {
  return html
    .replace(/<!--\s*-->/g, "")
    .replace(/<[^>]+>/g, " ")
    .replace(/&quot;/g, '"')
    .replace(/&#x27;|&apos;/g, "'")
    .replace(/&amp;/g, "&")
    .replace(/\s+/g, " ");
}

const fixturePath = path.join(
  path.dirname(fileURLToPath(import.meta.url)),
  "../docs/fixtures/offline-export-with-signin-apps.json"
);
const payload = JSON.parse(
  fs.readFileSync(fixturePath, "utf8")
) as OfflineExportPayload;

const ctx = buildTenantContextFromOfflineExport(payload);
const gap = analyzeSignInAppGap(ctx);

function analyzeAppEvidence(
  fields: Record<string, unknown>,
  policies: ConditionalAccessPolicy[] = ctx.policies
) {
  return analyzeSignInAppGap(buildTenantContextFromOfflineExport({
    ...payload,
    conditionalAccessPolicies: policies,
    signInApps: [{
      appId: "99999999-1111-2222-3333-444444444444",
      signInCount: 1,
      createdDateTime: "2026-12-01T10:00:00Z",
      userPrincipalName: "fixture@example.com",
      clientAppUsed: "Browser",
      ...fields,
    }],
  }));
}

const findingsHtml = renderToString(
  React.createElement(FindingsList, {
    findings: gap.findings,
    title: "All Findings",
    tenantDisplayName: ctx.tenantDisplayName,
    tenantId: ctx.tenantId,
    // Info findings are hidden by default; this check renders them.
    initialSeverity: "all",
  })
);
const blockHtml = renderToString(
  React.createElement(DiscoveredAppsBlock, {
    apps: gap.apps,
    tenantDisplayName: ctx.tenantDisplayName,
    tenantId: ctx.tenantId,
  })
);
const blockText = text(blockHtml);

const manyApps: DiscoveredAppDetail[] = Array.from({ length: 30 }, (_, i) => ({
  ...gap.apps[i % gap.apps.length],
  appId: `aaaaaaaa-0000-0000-0000-${String(i).padStart(12, "0")}`,
  displayName: `Bulk app ${i}`,
}));
const bulkText = text(
  renderToString(React.createElement(DiscoveredAppsBlock, { apps: manyApps }))
);

/** An app the evidence override grades info: Conditional Access already reached it. */
const coveredApp: DiscoveredAppDetail = {
  ...gap.apps[0],
  appId: "bbbbbbbb-0000-0000-0000-000000000001",
  displayName: "Covered by All resources",
  conditionalAccessStatus: "success",
  severity: "info",
};
const coveredText = text(
  renderToString(
    React.createElement(DiscoveredAppsBlock, { apps: [coveredApp] })
  )
);

const script = buildCreateServicePrincipalsScript(gap.apps, {
  tenantDisplayName: ctx.tenantDisplayName,
  generatedAt: "2026-09-02T00:00:00.000Z",
});

/**
 * Issue #44: a named break-glass group (e.g. containing "Breakglass") must be
 * recognized by name, not just by being the single most-frequently-excluded
 * entity across "All users" policies - the latter alone can pick the wrong
 * group when some other group (e.g. a broad "GlobalExclusions" group) is
 * excluded from more policies than the tenant's actual, deliberately-named
 * break-glass group.
 */
const breakGlassFixturePath = path.join(
  path.dirname(fileURLToPath(import.meta.url)),
  "../docs/fixtures/breakglass-named-group-not-most-excluded.json"
);
const breakGlassPayload = JSON.parse(
  fs.readFileSync(breakGlassFixturePath, "utf8")
) as OfflineExportPayload;
const breakGlassCtx = buildTenantContextFromOfflineExport(breakGlassPayload);
const breakGlassResult = analyzeAllPolicies(breakGlassCtx);
const breakGlassFindings = breakGlassResult.findings.filter(
  (f) => f.category === "Break-Glass"
);

const platformPolicy: ConditionalAccessPolicy = {
  ...ctx.policies[0],
  id: "platform-specific-mfa",
  displayName: "Fixture - Windows MFA",
  conditions: {
    ...ctx.policies[0].conditions,
    platforms: { includePlatforms: ["windows"], excludePlatforms: [] },
  },
};
const unknownPlatformBlock: ConditionalAccessPolicy = {
  ...platformPolicy,
  id: "block-unknown-platforms",
  displayName: "Fixture - Block unsupported platforms",
  conditions: {
    ...platformPolicy.conditions,
    platforms: { includePlatforms: ["all"], excludePlatforms: ["windows", "iOS", "android", "macOS", "linux"] },
  },
  grantControls: { operator: "OR", builtInControls: ["block"], customAuthenticationFactors: [], termsOfUse: [] },
};

const termsPolicy: ConditionalAccessPolicy = {
  ...platformPolicy,
  id: "terms-fixture",
  state: "enabled",
  conditions: {
    ...platformPolicy.conditions,
    users: {
      includeUsers: ["All"], excludeUsers: [], includeGroups: [], excludeGroups: [],
      includeRoles: [], excludeRoles: [],
    },
    applications: {
      includeApplications: ["All"], excludeApplications: [], includeUserActions: [],
      includeAuthenticationContextClassReferences: [],
    },
    clientAppTypes: ["browser"],
  },
  grantControls: { operator: "AND", builtInControls: [], customAuthenticationFactors: [], termsOfUse: ["TERMS-ID"] },
};

function termsFindings(policy: ConditionalAccessPolicy, agreements?: unknown[]) {
  const context = buildTenantContextFromOfflineExport({
    ...payload, conditionalAccessPolicies: [policy], termsOfUseAgreements: agreements,
  });
  return checkPolicyExclusions(context.policies[0], undefined, undefined, context);
}

const checks: Array<[string, () => void]> = [
  [
    "policy navigation opens the exact policy even when Microsoft policies are hidden",
    () => {
      const analysis = analyzeAllPolicies(ctx);
      const first = analysis.policyResults[0];
      const managed = { ...first, policy: { ...first.policy, id: "MANAGED-TEST", displayName: "Microsoft-managed test", templateId: "template" } };
      const html = renderToString(React.createElement(PolicyList, {
        results: [first, managed], hideMicrosoft: true, onToggleHideMicrosoft: () => {},
        initialPolicyId: "managed-test",
      }));
      assert.match(html, /Microsoft-managed test/);
      assert.match(html, /aria-expanded="true"/);
      assert.match(html, /Show all policies/);
      assert.doesNotMatch(html, new RegExp(first.policy.displayName));
    },
  ],
  [
    "guest allow-list evaluates MFA companions and only reports additional apps",
    () => {
      const sharepoint = "00000003-0000-0ff1-ce00-000000000000";
      const directory = "00000002-0000-0000-c000-000000000000";
      const extra = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa";
      const guest: ConditionalAccessPolicy = {
        ...termsPolicy, id: "guest-block", displayName: "Guest allow-list",
        conditions: {
          ...termsPolicy.conditions,
          users: { ...termsPolicy.conditions.users, includeUsers: [], includeGuestsOrExternalUsers: {
            guestOrExternalUserTypes: "b2bCollaborationGuest",
            externalTenants: { membershipKind: "all" },
          } },
          clientAppTypes: ["all"], platforms: undefined, locations: undefined, devices: undefined,
          applications: { ...termsPolicy.conditions.applications, excludeApplications: [sharepoint, directory] },
        },
        grantControls: { operator: "OR", builtInControls: ["block"], customAuthenticationFactors: [], termsOfUse: [] },
      };
      const mfa: ConditionalAccessPolicy = {
        ...termsPolicy, id: "mfa-companion", displayName: "All users MFA",
        conditions: { ...termsPolicy.conditions, clientAppTypes: ["all"], platforms: undefined, locations: undefined, devices: undefined },
        grantControls: { operator: "OR", builtInControls: ["mfa"], customAuthenticationFactors: [], termsOfUse: [] },
      };
      const findings = (policies: ConditionalAccessPolicy[]) =>
        analyzeAllPolicies({ ...ctx, policies }).findings.filter((f) =>
          f.policyId === guest.id && f.category === "App Exclusion");
      const protectedFindings = findings([guest, mfa]);
      assert.equal(protectedFindings.find((f) => /recognised design/.test(f.title))?.severity, "info");
      assert.match(protectedFindings[0].description, /All users MFA/);
      assert.ok(protectedFindings.some((f) => /SharePoint excluded without Office 365/.test(f.title)));
      assert.equal(findings([guest])[0].severity, "high");
      assert.equal(findings([guest, { ...mfa, state: "enabledForReportingButNotEnforced" }])[0].severity, "high");
      const withExtra = { ...guest, conditions: { ...guest.conditions, applications: {
        ...guest.conditions.applications, excludeApplications: [sharepoint, directory, extra],
      } } };
      const extraFinding = findings([withExtra, mfa]).find((f) => /additional apps/.test(f.title));
      assert.equal(extraFinding?.severity, "medium");
      assert.deepEqual(extraFinding?.relatedIds, [extra]);
      const allUsers = { ...guest, conditions: { ...guest.conditions, users: {
        ...guest.conditions.users, includeUsers: ["All"], includeGuestsOrExternalUsers: undefined,
      } } };
      assert.equal(findings([allUsers, mfa]).some((f) => /recognised design/.test(f.title)), false);
      const scoped = { ...mfa, conditions: { ...mfa.conditions, locations: {
        includeLocations: ["All"], excludeLocations: [],
      } } };
      assert.equal(findings([guest, scoped])[0].severity, "high");
      const noUsers = { ...mfa, conditions: { ...mfa.conditions, users: {
        ...mfa.conditions.users, includeUsers: [],
      } } };
      assert.equal(findings([guest, noUsers])[0].severity, "high");
      const excludesGuest = { ...mfa, conditions: { ...mfa.conditions, users: {
        ...mfa.conditions.users, excludeUsers: ["GuestsOrExternalUsers"],
      } } };
      assert.equal(findings([guest, excludesGuest])[0].severity, "high");
      const excludesDirectory = { ...mfa, conditions: { ...mfa.conditions, applications: {
        ...mfa.conditions.applications, excludeApplications: [directory],
      } } };
      assert.deepEqual(findings([guest, excludesDirectory])[0].relatedIds, [directory]);
      const officeMfa = { ...mfa, conditions: { ...mfa.conditions, applications: {
        ...mfa.conditions.applications, includeApplications: ["Office365", directory],
      } } };
      assert.equal(findings([guest, officeMfa])[0].severity, "info");
      const conditionalMfa = { ...mfa, grantControls: { ...mfa.grantControls!,
        builtInControls: ["mfa", "compliantDevice"], operator: "OR" as const,
      } };
      assert.equal(findings([guest, conditionalMfa])[0].severity, "high");
    },
  ],
  [
    "credential registration exclusions are informational only on applicable policies",
    () => {
      const registration = "6aa00308-ea33-4caa-90d6-ae905d8cb51b";
      const other = "00000002-0000-0000-c000-000000000000";
      const policy: ConditionalAccessPolicy = {
        ...termsPolicy, id: "registration-exclusion",
        conditions: { ...termsPolicy.conditions, clientAppTypes: ["all"], platforms: undefined, locations: undefined, devices: undefined, applications: {
          ...termsPolicy.conditions.applications, excludeApplications: [registration],
        } },
        grantControls: { operator: "AND", builtInControls: [], customAuthenticationFactors: [],
          termsOfUse: [], authenticationStrength: { id: "00000000-0000-0000-0000-000000000004", displayName: "Phishing-resistant MFA" } },
      };
      const analyze = (p: ConditionalAccessPolicy) =>
        analyzeAllPolicies({ ...ctx, policies: [p] }).findings.filter((f) => f.policyId === p.id);
      const only = analyze(policy);
      assert.ok(only.some((f) => f.category === "App Exclusion" && f.severity === "info"));
      assert.ok(!only.some((f) => f.category === "App Exclusion" && f.severity !== "info"));
      assert.ok(!only.some((f) => f.title === "Broad policy with exclusions - review for gaps"));
      const mixed = analyze({ ...policy, conditions: { ...policy.conditions, applications: {
        ...policy.conditions.applications, excludeApplications: [registration, other],
      } } });
      assert.deepEqual(mixed.find((f) => f.category === "App Exclusion" && f.severity === "high")?.relatedIds, [other]);
      const missing = analyze({ ...policy, conditions: { ...policy.conditions, applications: {
        ...policy.conditions.applications, excludeApplications: [],
      } } });
      assert.match(missing.find((f) => /Review Authenticator passkey/.test(f.title))?.recommendation ?? "", /create it first if missing/);
      const appProtection = { ...policy, grantControls: { operator: "OR" as const,
        builtInControls: ["compliantApplication"], customAuthenticationFactors: [], termsOfUse: [] } };
      assert.ok(analyze(appProtection).some((f) => /credential registration exclusion/i.test(f.title) && f.severity === "info"));
      assert.ok(!analyze(appProtection).some((f) => f.category === "App Exclusion" && f.severity !== "info"));
      const ordinary = { ...policy, grantControls: { operator: "OR" as const,
        builtInControls: ["mfa"], customAuthenticationFactors: [], termsOfUse: [] } };
      assert.ok(analyze(ordinary).some((f) => f.category === "App Exclusion" && f.severity !== "info"));
    },
  ],
  [
    "confirmed blocks distinguish registration-related allow-lists from country blocks",
    () => {
      const client = "99999999-1111-2222-3333-444444444444";
      const base: ConditionalAccessPolicy = { ...termsPolicy, id: "recorded-policy",
        conditions: { ...termsPolicy.conditions, clientAppTypes: ["all"], platforms: undefined, locations: undefined, devices: undefined, applications: {
          ...termsPolicy.conditions.applications, excludeApplications: [client],
        } },
        grantControls: { operator: "OR", builtInControls: ["block"], customAuthenticationFactors: [], termsOfUse: [] },
      };
      const fields = { conditionalAccessStatus: "failure", status: { errorCode: 53003 },
        appliedConditionalAccessPolicies: [{ id: base.id, result: "failure" }] };
      const excluded = analyzeAppEvidence(fields, [base]);
      assert.equal(excluded.apps[0].severity, "high");
      assert.match(excluded.apps[0].evidenceNote ?? "", /not a confirmed cause/);
      const allowlist = { ...base, conditions: { ...base.conditions, applications: {
        ...base.conditions.applications, excludeApplications: ["some-other-app"],
      } } };
      assert.equal(analyzeAppEvidence(fields, [allowlist]).apps[0].severity, "high");
      const country = { ...base, conditions: { ...base.conditions, locations: {
        includeLocations: ["All"], excludeLocations: [],
      } } };
      assert.equal(analyzeAppEvidence(fields, [country]).apps[0].severity, "low");
      assert.equal(analyzeAppEvidence(fields, [{ ...base, state: "disabled" }]).apps[0].severity, "low");
      assert.match(excluded.findings[0].description, new RegExp(excluded.apps[0].displayName));
    },
  ],
  [
    "finding details preserve quoted names, abbreviations, uncertainty and numbered guidance",
    () => {
      const description = 'The policy "Prod. Teams" includes Linux. Unknown platforms may be affected, e.g. Android. No blocked sign-in is proven.';
      const recommendation = "Review version 2.2.0 and e.g. Teams Rooms. Instead: 1) Review the policy, 2) Test in report-only. Do not assume a block.";
      const html = renderToString(React.createElement(IssueFix, { description, recommendation }));
      const rendered = text(html);
      assert.match(rendered, /The policy "Prod\. Teams" includes Linux\./);
      assert.match(rendered, /Unknown platforms may be affected, e\.g\. Android\./);
      assert.match(rendered, /No blocked sign-in is proven\./);
      assert.match(rendered, /Review version 2\.2\.0 and e\.g\. Teams Rooms\./);
      assert.match(html, /<li>1\) Review the policy,<\/li>/);
      assert.match(html, /<li>2\) Test in report-only\.<\/li>/);
      assert.match(rendered, /Do not assume a block\./);
      assert.match(rendered, /What we found/);
      assert.match(rendered, /Recommended next steps/);
    },
  ],
  [
    "app exclusions only count targeted resources, including documented Admin Portals members",
    () => {
      const directory = "00000002-0000-0000-c000-000000000000";
      const appPanel = "0000000c-0000-0000-c000-000000000000";
      const reporting = "1b912ec3-a9dd-4c4d-a53e-76aa7adb28d7";
      const profile = "8c59ead7-d703-4a27-9e55-c96a0054c8d2";
      const portal = "c44b4083-3bb0-49c1-b47d-974e53cbdf3c";
      const base = {
        ...termsPolicy,
        grantControls: { operator: "OR", builtInControls: ["block"], customAuthenticationFactors: [], termsOfUse: [] },
      };
      const analyzeApps = (includeApplications: string[], excludeApplications: string[],
        applicationFilter?: { mode: string; rule: string }) => {
        const policy = { ...base, conditions: { ...base.conditions, applications: {
          ...base.conditions.applications, includeApplications, excludeApplications, applicationFilter,
        } } };
        return analyzeAllPolicies(buildTenantContextFromOfflineExport({
          ...payload, conditionalAccessPolicies: [policy],
        }));
      };
      const exclusions = [directory, appPanel, reporting, profile];
      const result = analyzeApps(["MicrosoftAdminPortals"], exclusions);
      const appFindings = result.findings.filter((f) => f.category === "App Exclusion");
      assert.equal(appFindings.length, 1);
      assert.equal(appFindings[0].severity, "info");
      assert.match(appFindings[0].title, /outside.*target scope/);
      assert.deepEqual(appFindings[0].relatedIds, exclusions);
      assert.ok(appFindings[0].excludedApps?.every((app) => app.risk === "info"));
      assert.equal(result.overallScore, analyzeApps(["MicrosoftAdminPortals"], []).overallScore);

      const mixed = analyzeApps(["microsoftadminportals"], [directory, portal.toUpperCase()])
        .findings.filter((f) => f.category === "App Exclusion");
      assert.equal(mixed.find((f) => f.relatedIds?.includes(directory))?.severity, "info");
      assert.equal(mixed.find((f) => f.relatedIds?.includes(portal.toUpperCase()))?.severity, "high");
      assert.equal(analyzeApps([directory.toUpperCase()], [directory])
        .findings.find((f) => f.category === "App Exclusion")?.severity, "high");
      assert.equal(analyzeApps([portal], [directory])
        .findings.find((f) => f.category === "App Exclusion")?.severity, "info");
      assert.equal(analyzeApps(["All"], [directory])
        .findings.find((f) => f.category === "App Exclusion")?.severity, "high");
      assert.equal(analyzeApps([portal], ["MicrosoftAdminPortals"])
        .findings.find((f) => f.category === "App Exclusion")?.severity, "medium");
      assert.equal(analyzeApps(["None"], [directory])
        .findings.find((f) => f.category === "App Exclusion")?.severity, "info");
      const foci = "1fec8e78-bce4-4aaf-ab1b-5451cc387264";
      const unrelatedFoci = analyzeApps(["MicrosoftAdminPortals"], [foci]);
      assert.equal(unrelatedFoci.findings.some((f) => f.category === "FOCI Token Sharing"), false);
      assert.equal(unrelatedFoci.findings.find((f) => f.category === "App Exclusion")?.severity, "info");
      const fociFinding = analyzeApps([foci], [foci.toUpperCase()])
        .findings.find((f) => f.category === "FOCI Token Sharing");
      assert.equal(fociFinding?.severity, "medium");
      assert.match(fociFinding.description, /does not establish that other family resources are excluded/);
      assert.deepEqual(fociFinding.relatedIds, [foci.toUpperCase()]);
      const scorecard = buildZeroTrustScorecard(ctx, analyzeAllPolicies(ctx), analyzePersonaCoverage(ctx));
      const fociSignal = scorecard.pillars.flatMap((pillar) => pillar.signals)
        .find((signal) => signal.id === "lp-foci");
      assert.equal(fociSignal?.status, "n/a");
      assert.match(fociSignal.evidence, /Not scored/);

      for (const id of [
        "57336123-6e14-4acc-8dcf-287b6088aa28",
        "598ab7bb-a59c-4d31-ba84-ded22c220dbd",
        "82864fa0-ed49-4711-8395-a0e6003dca1f",
        "ecd6b820-32c2-49b6-98a6-444530e5a77a",
      ]) {
        assert.equal(isFociApp(id.toUpperCase()), true);
        assert.equal(analyzeApps(["All"], [id]).findings
          .find((f) => f.category === "FOCI Token Sharing")?.severity, "medium");
      }
      const legacy = "872cd9fa-d31f-45e0-9eab-6e460a02d1f1";
      assert.equal(isFociApp(legacy), false);
      assert.equal(analyzeApps(["All"], [legacy]).findings
        .some((f) => f.category === "FOCI Token Sharing"), false);
      for (const id of [directory, foci]) {
        const disabled = { ...base, state: "disabled" as const, conditions: {
          ...base.conditions, applications: { ...base.conditions.applications, includeApplications: ["All"], excludeApplications: [id] },
        } };
        const disabledFindings = analyzeAllPolicies(buildTenantContextFromOfflineExport({
          ...payload, conditionalAccessPolicies: [disabled],
        })).policyResults[0].findings;
        assert.equal(disabledFindings.some((f) =>
          f.category === "App Exclusion" || f.category === "FOCI Token Sharing"), false);
      }
    },
  ],
  [
    "user risk remediation respects external-user scope and does not flag expected guest exclusions",
    () => {
      const users = termsPolicy.conditions.users;
      const riskPolicy: ConditionalAccessPolicy = {
        ...termsPolicy, id: "risk-remediation",
        conditions: { ...termsPolicy.conditions, userRiskLevels: ["high"] },
        grantControls: { operator: "AND", builtInControls: ["riskRemediation"], customAuthenticationFactors: [], termsOfUse: [] },
      };
      const analyzeRisk = (policy: ConditionalAccessPolicy) =>
        analyzeAllPolicies(buildTenantContextFromOfflineExport({ ...payload, conditionalAccessPolicies: [policy] }));
      const all = analyzeRisk(riskPolicy);
      const included = all.findings.find((finding) => finding.category === "Risk Remediation");
      assert.equal(included?.severity, "medium");
      assert.match(included.description, /not supported for external and guest users/);
      assert.match(included.description, /does not establish actual membership/);
      const reportOnly = analyzeRisk({ ...riskPolicy, state: "enabledForReportingButNotEnforced" });
      assert.equal(reportOnly.findings.find((f) => f.category === "Risk Remediation")?.severity, "info");
      assert.equal(analyzeRisk({ ...riskPolicy, state: "disabled" }).findings.some((f) =>
        f.category === "Risk Remediation"), false);

      const excluded = {
        ...riskPolicy, conditions: { ...riskPolicy.conditions, users: { ...users, excludeUsers: ["GuestsOrExternalUsers"] } },
      };
      const excludedResult = analyzeRisk(excluded);
      assert.equal(excludedResult.findings.some((f) =>
        ["Risk Remediation", "Guest/External User Exclusion", "Guest/External User Coverage"].includes(f.category)), false);
      const partial = { ...riskPolicy, conditions: { ...riskPolicy.conditions, users: {
        ...users, excludeGuestsOrExternalUsers: {
          guestOrExternalUserTypes: "b2bCollaborationGuest", externalTenants: { membershipKind: "all" },
        },
      } } };
      const partialResult = analyzeRisk(partial);
      assert.equal(partialResult.findings.some((f) => f.category === "Risk Remediation"), true);
      assert.equal(partialResult.findings.some((f) =>
        f.category === "Guest/External User Exclusion" || f.category === "Guest/External User Coverage"), false);

      const guestOnly = { ...riskPolicy, conditions: { ...riskPolicy.conditions, users: {
        ...users, includeUsers: [], includeGuestsOrExternalUsers: {
          guestOrExternalUserTypes: "b2bCollaborationGuest", externalTenants: { membershipKind: "all" },
        }, excludeGuestsOrExternalUsers: {
          guestOrExternalUserTypes: "b2bCollaborationGuest", externalTenants: { membershipKind: "all" },
        },
      } } };
      assert.equal(analyzeRisk(guestOnly).findings.some((f) => f.category === "Risk Remediation"), false);
      const someTenants = { ...guestOnly, conditions: { ...guestOnly.conditions, users: {
        ...guestOnly.conditions.users, excludeGuestsOrExternalUsers: {
          guestOrExternalUserTypes: "b2bCollaborationGuest", externalTenants: { membershipKind: "enumerated" },
        },
      } } };
      assert.equal(analyzeRisk(someTenants).findings.some((f) => f.category === "Risk Remediation"), true);
      const groupsOnly = { ...riskPolicy, conditions: { ...riskPolicy.conditions, users: {
        ...users, includeUsers: [], includeGroups: ["unknown-membership"],
      } } };
      assert.equal(analyzeRisk(groupsOnly).findings.some((f) => f.category === "Risk Remediation"), false);
      const mfaPolicy = { ...excluded, conditions: { ...excluded.conditions, userRiskLevels: [] },
        grantControls: { ...riskPolicy.grantControls!, builtInControls: ["mfa"] } };
      assert.equal(analyzeRisk(mfaPolicy).findings.some((f) => f.category === "Guest/External User Exclusion"), true);
    },
  ],
  [
    "historical BroCI matches are informational and limited to observed unregistered clients",
    () => {
      for (const id of [
        "74658136-14ec-4630-ad9b-26e160ff0fc6",
        "f52f5287-0be2-4052-83e8-e69620aa67cc",
        "5926fc8e-304e-4f59-8bed-58ca97cc39a4",
      ]) {
        const result = analyzeAppEvidence({ appId: id.toUpperCase() });
        const finding = result.findings.find((f) => f.category === "Nested App Authentication");
        assert.equal(finding?.severity, "info");
        assert.match(finding.description, /fixed the specific Microsoft Graph bypass/);
        assert.match(finding.description, /does not establish that nested authentication was used/);
        assert.match(finding.description, /only unregistered sign-in apps/);
        assert.equal(withExtraFindings(ctx, analyzeAllPolicies(ctx), [finding]).overallScore,
          analyzeAllPolicies(ctx).overallScore);
      }
      assert.equal(analyzeAppEvidence({}).findings.some((f) =>
        f.category === "Nested App Authentication"), false);
      const registered = "74658136-14ec-4630-ad9b-26e160ff0fc6";
      const registeredContext = buildTenantContextFromOfflineExport({
        ...payload,
        servicePrincipals: [{ id: "sp-1", appId: registered, displayName: "ADIbizaUX" }],
        signInApps: [{ appId: registered, signInCount: 1 }],
      });
      assert.equal(analyzeSignInAppGap(registeredContext).findings.some((f) =>
        f.category === "Nested App Authentication"), false);
      const missingScan = analyzeSignInAppGap({ ...ctx, unregisteredSignInApps: undefined });
      assert.equal(missingScan.findings.some((f) => f.category === "Nested App Authentication"), false);
    },
  ],
  [
    "unresolved application groups and filters remain informational, not presumed redundant",
    () => {
      const directory = "00000002-0000-0000-c000-000000000000";
      const foci = "1fec8e78-bce4-4aaf-ab1b-5451cc387264";
      for (const [includes, excludes, filter] of [
        [["Office365"], [directory, foci], undefined],
        [["797f4846-ba00-4fd7-ba43-dac1f8f63013"], [directory], undefined],
        [[
          "797f4846-ba00-4fd7-ba43-dac1f8f63013", "MicrosoftAdminPortals",
          "ba9ff945-a723-4ab5-a977-bd8c9044fe61", "de8bc8b5-d9f9-48b1-a8ad-b748da725064",
        ], [
          directory, "0000000c-0000-0000-c000-000000000000",
          "1b912ec3-a9dd-4c4d-a53e-76aa7adb28d7", "8c59ead7-d703-4a27-9e55-c96a0054c8d2",
        ], undefined],
        [["All"], [directory], { mode: "include", rule: "app.extensionAttribute1 -eq 'pilot'" }],
      ] as const) {
        const policy = { ...termsPolicy, conditions: { ...termsPolicy.conditions, applications: {
          ...termsPolicy.conditions.applications,
          includeApplications: [...includes], excludeApplications: [...excludes], applicationFilter: filter,
        } } };
        const result = analyzeAllPolicies(buildTenantContextFromOfflineExport({
          ...payload, conditionalAccessPolicies: [policy],
        }));
        const findings = result.findings.filter((f) => f.category === "App Exclusion");
        assert.equal(findings.length, 1);
        assert.equal(findings[0].severity, "info");
        assert.match(findings[0].title, /scope verification/);
        assert.match(findings[0].recommendation, /Do not assume.*redundant/);
        assert.equal(result.findings.some((f) => f.category === "FOCI Token Sharing"), false);
      }
    },
  ],
  [
    "ToU detects unsupported explicit non-human scope without human break-glass recommendations",
    () => {
      const riskOnlyPolicy = {
        ...termsPolicy,
        conditions: { ...termsPolicy.conditions, agentIdRiskLevels: "high" },
      };
      const riskOnlyFindings = termsFindings(riskOnlyPolicy);
      assert.equal(riskOnlyFindings.some((entry) =>
        entry.exclusion.id === "terms-of-use-unsupported-identities"), false);
      assert.ok(riskOnlyFindings.some((entry) =>
        entry.exclusion.id === "agent-risk-subject-unverified"));

      for (const conditions of [
        { ...termsPolicy.conditions, clientApplications: {
          includeServicePrincipals: [], excludeServicePrincipals: [], includeAgentIdServicePrincipals: ["All"],
        } },
        { ...termsPolicy.conditions, clientApplications: {
          includeServicePrincipals: ["All"], excludeServicePrincipals: [],
        } },
      ]) {
        const policy = { ...termsPolicy, conditions };
        const finding = termsFindings(policy).find((entry) => entry.exclusion.id === "terms-of-use-unsupported-identities");
        assert.ok(finding);
        assert.equal(finding.exclusion.severity, "high");
        assert.match(finding.result.detail, /no recorded sign-in denial/i);
        assert.doesNotMatch(finding.exclusion.remediation, /exclude.*break.glass/i);
        assert.equal(termsFindings(policy).some((entry) => entry.exclusion.id === "terms-of-use-acceptance-review"), false);
        assert.equal(termsFindings({ ...policy, state: "disabled" }).some((entry) =>
          entry.exclusion.id.startsWith("terms-of-use-")), false);
      }
      assert.equal(termsFindings(termsPolicy).some((entry) =>
        entry.exclusion.id === "terms-of-use-unsupported-identities"), false);
    },
  ],
  [
    "ToU legacy-only conflicts respect OR alternatives, report-only and empty scopes",
    () => {
      for (const clients of [["other"], ["exchangeActiveSync", "other"], ["all"], ["browser"], ["other", "browser"]]) {
        const policy = { ...termsPolicy, conditions: { ...termsPolicy.conditions, clientAppTypes: clients } };
        assert.equal(termsFindings(policy).some((entry) =>
          entry.exclusion.id === "terms-of-use-legacy-only-clients"), clients.every((client) =>
          client === "other" || client === "exchangeActiveSync"));
      }
      const alternative: ConditionalAccessPolicy = {
        ...termsPolicy, conditions: { ...termsPolicy.conditions, clientAppTypes: ["other"] },
        grantControls: { ...termsPolicy.grantControls!, operator: "OR", builtInControls: ["mfa"] },
      };
      const findings = termsFindings(alternative);
      assert.equal(findings.some((entry) => entry.exclusion.id === "terms-of-use-legacy-only-clients"), false);
      assert.equal(findings.find((entry) => entry.exclusion.id === "terms-of-use-or-grant-review")?.exclusion.severity, "info");
      const reporting = termsFindings({ ...termsPolicy, state: "enabledForReportingButNotEnforced" })
        .find((entry) => entry.exclusion.id === "terms-of-use-acceptance-review");
      assert.ok(reporting);
      assert.equal(reporting.exclusion.severity, "info");
      assert.match(reporting.result.detail, /Report-only does not prompt.*not proof/);
      assert.match(reporting.result.detail, /settings are unverified/);
      const emptyScope = { ...alternative, conditions: { ...alternative.conditions,
        users: { ...termsPolicy.conditions.users, includeUsers: ["None"] } } };
      assert.equal(termsFindings(emptyScope).some((entry) => entry.exclusion.id.startsWith("terms-of-use-")), false);
      const recovery = { ...termsPolicy, conditions: { ...termsPolicy.conditions, applications: {
        ...termsPolicy.conditions.applications, includeApplications: [], includeUserActions: ["urn:user:accountrecovery"],
      } } };
      const recoveryFindings = termsFindings(recovery);
      assert.equal(recoveryFindings.filter((entry) => entry.exclusion.id === "identity-verification-user-action-controls").length, 1);
      assert.equal(recoveryFindings.some((entry) => entry.exclusion.id.startsWith("terms-of-use-")), false);
    },
  ],
  [
    "ToU distinguishes explicit direct-connect and per-device B2B scopes from ordinary collaboration",
    () => {
      const direct: ConditionalAccessPolicy = { ...termsPolicy, conditions: { ...termsPolicy.conditions, users: {
        ...termsPolicy.conditions.users, includeUsers: [],
        includeGuestsOrExternalUsers: { guestOrExternalUserTypes: "b2bDirectConnectUser", externalTenants: { membershipKind: "all" } },
      } } };
      assert.equal(termsFindings(direct).find((entry) =>
        entry.exclusion.id === "terms-of-use-direct-connect")?.exclusion.severity, "high");
      for (const users of [
        { ...direct.conditions.users, excludeUsers: ["GuestsOrExternalUsers"] },
        { ...direct.conditions.users, excludeGuestsOrExternalUsers: {
          guestOrExternalUserTypes: "b2bDirectConnectUser", externalTenants: { membershipKind: "all" },
        } },
      ]) {
        assert.equal(termsFindings({ ...direct, conditions: { ...direct.conditions, users } }).some((entry) =>
          entry.exclusion.id === "terms-of-use-direct-connect"), false);
      }
      assert.equal(termsFindings(termsPolicy).some((entry) => entry.exclusion.id === "terms-of-use-direct-connect"), false);
      const collaboration = { ...direct, conditions: { ...direct.conditions, users: {
        ...direct.conditions.users, includeGuestsOrExternalUsers: {
          guestOrExternalUserTypes: "b2bCollaborationGuest,b2bCollaborationMember", externalTenants: { membershipKind: "all" },
        },
      } } };
      assert.equal(termsFindings(collaboration).some((entry) =>
        ["terms-of-use-direct-connect", "terms-of-use-per-device-b2b"].includes(entry.exclusion.id)), false);
      assert.equal(termsFindings(collaboration, [{ id: "terms-id", isPerDeviceAcceptanceRequired: true }])
        .find((entry) => entry.exclusion.id === "terms-of-use-per-device-b2b")?.exclusion.severity, "high");
      const excluded = { ...collaboration, conditions: { ...collaboration.conditions, users: {
        ...collaboration.conditions.users, excludeUsers: ["GuestsOrExternalUsers"],
      } } };
      assert.equal(termsFindings(excluded, [{ id: "terms-id", isPerDeviceAcceptanceRequired: true }]).some((entry) =>
        entry.exclusion.id === "terms-of-use-per-device-b2b"), false);
    },
  ],
  [
    "Per-device ToU enrollment requires verified mandatory agreement metadata and effective resource scope",
    () => {
      const agreements = [{ id: "terms-id", isPerDeviceAcceptanceRequired: true }];
      const hasEnrollmentFinding = (policy: ConditionalAccessPolicy, data?: unknown[]) =>
        termsFindings(policy, data).some((entry) => entry.exclusion.id === "terms-of-use-per-device-enrollment");
      assert.equal(hasEnrollmentFinding(termsPolicy, agreements), true);
      for (const data of [undefined, [], [{ id: "terms-id" }], [{ id: "terms-id", isPerDeviceAcceptanceRequired: false }]]) {
        assert.equal(hasEnrollmentFinding(termsPolicy, data), false);
      }
      for (const applications of [
        { ...termsPolicy.conditions.applications, excludeApplications: ["D4EBCE55-015A-49B5-A083-C84D1797AE8C"] },
        { ...termsPolicy.conditions.applications, includeApplications: ["Office365"] },
        { ...termsPolicy.conditions.applications, applicationFilter: { mode: "include", rule: "app.extensionAttribute1 -eq 'pilot'" } },
        { ...termsPolicy.conditions.applications, includeAuthenticationContextClassReferences: ["c1"] },
        { ...termsPolicy.conditions.applications, includeUserActions: ["urn:user:registersecurityinfo"] },
      ]) {
        assert.equal(hasEnrollmentFinding({ ...termsPolicy, conditions: { ...termsPolicy.conditions, applications } }, agreements), false);
      }
      const alternative = { ...termsPolicy, grantControls: {
        ...termsPolicy.grantControls!, operator: "OR" as const, termsOfUse: ["TERMS-ID", "ordinary"],
      } };
      assert.equal(hasEnrollmentFinding(alternative, [...agreements, { id: "ordinary", isPerDeviceAcceptanceRequired: false }]), false);
      assert.equal(hasEnrollmentFinding(alternative, agreements), false);
      assert.equal(hasEnrollmentFinding(alternative, [...agreements, { id: "ordinary", isPerDeviceAcceptanceRequired: true }]), true);
      assert.equal(termsFindings(alternative).find((entry) =>
        entry.exclusion.id === "terms-of-use-or-grant-review")?.exclusion.severity, "info");
      for (const data of [[{}], [{ id: "terms-id", isPerDeviceAcceptanceRequired: "false" }], [{ id: "terms-id" }, { id: "TERMS-ID" }]]) {
        assert.throws(() => termsFindings(termsPolicy, data), /terms-of-use/i);
      }
    },
  ],
  [
    "approved-client retirement is non-scoring read-only guidance and new recipes use app protection only",
    () => {
      for (const controls of [["approvedApplication"], ["approvedApplication", "compliantApplication"]]) {
        for (const operator of ["AND", "OR"] as const) {
          const policy = {
            ...platformPolicy,
            grantControls: { ...platformPolicy.grantControls!, operator, builtInControls: controls },
          };
          const finding = checkPolicyExclusions(policy).find((entry) =>
            entry.exclusion.id === "approved-client-app-retirement"
          );
          assert.ok(finding);
          assert.equal(finding.exclusion.severity, "info");
          assert.match(finding.result.detail, /June 30, 2026/);
          assert.match(finding.result.detail, /continue to enforce/);
          assert.doesNotMatch(finding.result.detail, /no longer enforce|March 2026|leaving them unprotected/);
          assert.equal(checkPolicyExclusions({ ...policy, state: "disabled" }).some((entry) =>
            entry.exclusion.id === "approved-client-app-retirement"), false);
        }
      }
      const control = CIS_CONTROLS.find((entry) =>
        entry.advisories?.some((advisory) => advisory.id === "APPROVED-CLIENT-APP-RETIREMENT")
      );
      assert.ok(control);
      const sample = JSON.stringify(control.policyGuidance?.sampleJson);
      assert.match(sample, /compliantApplication/);
      assert.doesNotMatch(sample, /approvedApplication/);
      assert.equal(control.check([{
        ...platformPolicy,
        grantControls: { ...platformPolicy.grantControls!, builtInControls: ["approvedApplication"] },
      }], ctx).status, "pass");
      const otp = CIS_CONTROLS.flatMap((entry) => entry.advisories ?? [])
        .find((advisory) => advisory.id === "MC1243549");
      assert.ok(otp);
      assert.equal(otp.effectiveDate, undefined);
      assert.doesNotMatch(otp.summary, /Aug 31|2026-07-01/);
    },
  ],
  [
    "custom control references are inventoried across states and scopes without confusing External MFA",
    () => {
      const policy = {
        ...platformPolicy,
        grantControls: { ...platformPolicy.grantControls!, customAuthenticationFactors: ["provider-id", "second-provider-id"] },
      };
      const finding = checkPolicyExclusions(policy).find((entry) => entry.exclusion.id === "custom-controls-retirement");
      assert.ok(finding);
      assert.equal(finding.exclusion.severity, "info");
      assert.match(finding.result.detail, /enabled.*provider-id, second-provider-id/);
      assert.match(finding.exclusion.remediation, /human-user.*External MFA/);
      const variants: ConditionalAccessPolicy[] = [
        { ...policy, state: "disabled" as const },
        { ...policy, state: "enabledForReportingButNotEnforced" as const },
        {
          ...policy,
          conditions: {
            ...policy.conditions,
            users: { ...policy.conditions.users, includeUsers: [] },
            clientApplications: { includeServicePrincipals: ["All"], excludeServicePrincipals: [] },
          },
        },
        {
          ...policy,
          conditions: {
            ...policy.conditions,
            users: { ...policy.conditions.users, includeUsers: ["None"] },
            clientApplications: {
              includeServicePrincipals: [], excludeServicePrincipals: [], includeAgentIdServicePrincipals: ["All"],
            },
          },
        },
      ];
      for (const [index, changed] of variants.entries()) {
        const review = checkPolicyExclusions(changed).find((entry) =>
          entry.exclusion.id === "custom-controls-retirement");
        assert.ok(review);
        assert.match(review.result.detail, index === 0 ? /disabled/ : index === 1 ? /report-only/ : /enabled/);
      }
      const empty = { ...policy, grantControls: { ...policy.grantControls, customAuthenticationFactors: [" "] } };
      assert.equal(checkPolicyExclusions(empty).some((entry) =>
        entry.exclusion.id === "custom-controls-retirement"), false);
      const result = analyzeAllPolicies(buildTenantContextFromOfflineExport({
        ...payload, conditionalAccessPolicies: [{ ...policy, state: "disabled" }],
      }));
      const promoted = result.findings.find((entry) => entry.title === finding.exclusion.title);
      assert.equal(promoted?.severity, "info");
      assert.match(promoted?.description ?? "", /disabled.*provider-id/);
      assert.ok(result.policyResults[0].findings.some((entry) => entry.id === promoted?.id));
      const noCustomControl = analyzeAllPolicies(buildTenantContextFromOfflineExport({
        ...payload, conditionalAccessPolicies: [{ ...empty, state: "disabled" }],
      }));
      assert.equal(result.overallScore, noCustomControl.overallScore);
    },
  ],
  [
    "SMS and voice retirement review requires a resolved custom strength and never asserts actual lockout",
    () => {
      const policy = {
        ...platformPolicy,
        grantControls: {
          ...platformPolicy.grantControls!,
          authenticationStrength: { id: "retirement-strength", displayName: "Custom strength" },
        },
      };
      const strength: AuthenticationStrengthPolicy = {
        id: "retirement-strength", displayName: "Custom strength", description: "",
        policyType: "custom", allowedCombinations: ["password,sms"], requirementsSatisfied: "mfa",
      };
      for (const method of ["password,sms", "password,voice"]) {
        const finding = checkPolicyExclusions(policy, new Map([[strength.id, {
          ...strength, allowedCombinations: [method],
        }]])).find((entry) => entry.exclusion.id === "sms-voice-retirement-strength-review");
        assert.ok(finding);
        assert.equal(finding.exclusion.severity, "info");
        assert.match(finding.result.detail, /not a confirmed lockout/);
      }
      for (const strengths of [
        undefined,
        new Map([[strength.id, { ...strength, policyType: "builtIn" as const }]]),
        new Map([[strength.id, { ...strength, allowedCombinations: ["password,sms", "fido2"] }]]),
        new Map([[strength.id, { ...strength, allowedCombinations: ["password,softwareOath"] }]]),
      ]) {
        assert.equal(checkPolicyExclusions(policy, strengths).some((entry) =>
          entry.exclusion.id === "sms-voice-retirement-strength-review"), false);
      }
    },
  ],
  [
    "enabled tenant-wide unknown-platform protection is labeled as coverage rather than an issue",
    () => {
      const result = analyzeAllPolicies({ ...ctx, policies: [platformPolicy, unknownPlatformBlock] });
      assert.deepEqual(result.findings.filter((finding) => finding.category === "User-Agent Bypass"), []);
      const coverage = result.findings.filter((finding) => finding.kind === "coverage");
      assert.equal(coverage.length, 1);
      assert.equal(coverage[0].severity, "info");
      assert.equal(coverage[0].category, "Platform Coverage");
      assert.match(coverage[0].description, /Fixture - Block unsupported platforms/);
      assert.match(coverage[0].recommendation, /No action required/);
      assert.match(coverage[0].recommendation, /app protection \/ MAM/);
      assert.equal(
        coverage[0].documentationUrl,
        "https://learn.microsoft.com/en-us/entra/identity/conditional-access/concept-conditional-access-conditions#device-platforms"
      );
      assert.deepEqual(
        result.policyResults.find((entry) => entry.policy.id === platformPolicy.id)?.findings
          .filter((finding) => finding.kind === "coverage"),
        coverage
      );
      const html = renderToString(React.createElement(FindingsList, { findings: coverage, title: "All Findings", initialSeverity: "all" }));
      assert.match(text(html), /Platform Coverage/);
      assert.match(text(html), /1 coverage confirmation/);
      assert.match(text(html), /1 covered policy/);
      assert.doesNotMatch(text(html), /issues?/);
      const details = renderToString(React.createElement(IssueFix, {
        description: coverage[0].description,
        recommendation: coverage[0].recommendation,
        isCoverage: true,
      }));
      assert.match(details, /aria-label="Coverage"/);
      assert.match(details, /aria-label="Guidance"/);
      assert.doesNotMatch(details, /aria-label="Issue"/);
      const mixed = renderToString(React.createElement(FindingsList, {
        findings: [coverage[0], {
          ...coverage[0], kind: "issue", category: "User-Agent Bypass", severity: "high", title: "Uncovered platform",
        }],
        title: "All Findings",
        initialSeverity: "all",
      }));
      assert.match(text(mixed), /2 findings in 1 issue · 1 coverage confirmation/);
      assert.doesNotMatch(text(mixed), /2 (?:unique )?issues/);
    },
  ],
  [
    "missing, inactive or narrowly scoped companion protection retains the platform bypass warning",
    () => {
      const companions: ConditionalAccessPolicy[][] = [
        [],
        [{ ...unknownPlatformBlock, state: "disabled" }],
        [{ ...unknownPlatformBlock, state: "enabledForReportingButNotEnforced" }],
        [{
          ...unknownPlatformBlock,
          conditions: {
            ...unknownPlatformBlock.conditions,
            users: { ...unknownPlatformBlock.conditions.users, includeUsers: ["some-user"] },
          },
        }],
        [{
          ...unknownPlatformBlock,
          conditions: {
            ...unknownPlatformBlock.conditions,
            applications: { ...unknownPlatformBlock.conditions.applications, includeApplications: ["some-resource"] },
          },
        }],
      ];
      for (const companion of companions) {
        const result = analyzeAllPolicies({ ...ctx, policies: [platformPolicy, ...companion] });
        const findings = result.findings.filter((finding) =>
          finding.policyId === platformPolicy.id && finding.category === "User-Agent Bypass"
        );
        assert.equal(findings.length, 1);
        assert.equal(findings[0].severity, "high");
        assert.match(findings[0].title, /user-agent spoofing risk/);
        assert.match(findings[0].documentationUrl ?? "", /#device-platforms$/);
        assert.doesNotMatch(findings[0].description, /Linux/);
      }
    },
  ],
  [
    "covered platform bypass does not suppress a separate modern client-app MFA gap",
    () => {
      const result = analyzeAllPolicies({
        ...ctx,
        policies: [{
          ...platformPolicy,
          conditions: { ...platformPolicy.conditions, clientAppTypes: ["browser"] },
        }, unknownPlatformBlock],
      });
      const findings = result.findings.filter((finding) =>
        finding.policyId === platformPolicy.id && finding.category === "User-Agent Bypass"
      );
      assert.equal(findings.length, 1);
      assert.equal(findings[0].severity, "medium");
      assert.match(findings[0].title, /mobileAppsAndDesktopClients/);
    },
  ],
  [
    "all-platform and unconfigured platform conditions do not create a platform bypass finding",
    () => {
      for (const platforms of [
        undefined,
        { includePlatforms: ["all"], excludePlatforms: [] },
      ]) {
        const result = analyzeAllPolicies({
          ...ctx,
          policies: [{ ...platformPolicy, conditions: { ...platformPolicy.conditions, platforms } }],
        });
        assert.deepEqual(result.findings.filter((finding) =>
          finding.category === "User-Agent Bypass" || finding.category === "Platform Coverage"
        ), []);
      }
    },
  ],
  [
    "successful notApplied sign-ins stay informational even for catalog matches and stale exclusions",
    () => {
      const result = analyzeAppEvidence({
        appId: "04b07795-8ddb-461a-bbee-02f9e1bf7b46",
        appDisplayName: "Tenant sign-in name",
        conditionalAccessStatus: "notApplied",
        status: { errorCode: 0 },
      });
      assert.equal(result.apps[0].severity, "info");
      assert.equal(result.apps[0].displayName, "Tenant sign-in name");
      assert.equal(result.apps[0].errorCode, 0);
      assert.equal(result.apps[0].observedBlocked, false);
      assert.match(result.apps[0].evidenceNote ?? "", /error code 0 \(successful\)/);
      assert.ok(result.apps[0].bypassNote);
      assert.ok(result.apps[0].phantomExclusionPolicies.length);
      assert.ok(result.findings.every((finding) => finding.severity === "info"));
    },
  ],
  [
    "recorded CA denial without a registration-related policy is Low",
    () => {
      const fields = {
        conditionalAccessStatus: "failure",
        status: { errorCode: 53003, failureReason: "Blocked by Conditional Access" },
        appliedConditionalAccessPolicies: [{ id: "recorded-policy", result: "failure" }],
      };
      const blocked = analyzeAppEvidence(fields, []);
      assert.equal(blocked.apps[0].severity, "low");
      assert.equal(blocked.summary.observedBlocked, 1);
      assert.equal(blocked.apps[0].failureReason, "Blocked by Conditional Access");
      assert.equal(blocked.apps[0].predictedImpact.length, 0);
      for (const changed of [
        { status: { errorCode: 0 } },
        { status: { errorCode: 50076 } },
        { status: {} },
        { conditionalAccessStatus: "notApplied" },
        { appliedConditionalAccessPolicies: undefined },
        { createdDateTime: undefined },
      ]) {
        const result = analyzeAppEvidence({ ...fields, ...changed }, []);
        assert.equal(result.apps[0].severity, "info");
        assert.equal(result.summary.observedBlocked, 0);
      }
    },
  ],
  [
    "report-only failure is Info without claiming an enforced denial",
    () => {
      const result = analyzeAppEvidence({
        conditionalAccessStatus: "notApplied",
        status: { errorCode: 0 },
        appliedConditionalAccessPolicies: [{ id: "recorded-policy", result: "reportOnlyFailure" }],
      }, []);
      assert.equal(result.apps[0].severity, "info");
      assert.equal(result.apps[0].observedBlocked, false);
      assert.match(result.apps[0].evidenceNote ?? "", /did not enforce/);
    },
  ],
  [
    "inactive block-policy scope and enabled predictions remain informational",
    () => {
      const blockPolicy = {
        ...ctx.policies[0],
        grantControls: { operator: "OR" as const, builtInControls: ["block"], customAuthenticationFactors: [], termsOfUse: [] },
      };
      for (const state of ["enabled", "disabled", "enabledForReportingButNotEnforced"] as const) {
        const result = analyzeAppEvidence({
          conditionalAccessStatus: "notApplied",
          status: { errorCode: 0 },
          resourceId: "00000003-0000-0000-c000-000000000000",
        }, [{ ...blockPolicy, state }]);
        assert.equal(result.apps[0].severity, "info");
        assert.equal(result.summary.observedBlocked, 0);
        assert.equal(blockingPolicies(result.apps[0].predictedImpact).length, 1);
      }
    },
  ],
  [
    "the scope preview targets the reached resource rather than conflating it with the client",
    () => {
      const resourceId = "00000003-0000-0000-c000-000000000000";
      const source = {
        ...ctx.policies[0],
        conditions: {
          ...ctx.policies[0].conditions,
          applications: { ...ctx.policies[0].conditions.applications, includeApplications: [resourceId] },
        },
      };
      const result = analyzeAppEvidence({
        resourceId,
        resourceDisplayName: "Microsoft Graph",
        conditionalAccessStatus: "success",
        status: { errorCode: 0 },
      }, [source]);
      assert.equal(result.apps[0].predictedImpact[0].verdict, "willApply");
      assert.equal(result.apps[0].resourceId, resourceId);
      assert.equal(result.apps[0].severity, "info");
    },
  ],
  [
    "missing detailed evidence remains explicitly unverified despite block predictions",
    () => {
      const result = analyzeAppEvidence({
        appId: "04b07795-8ddb-461a-bbee-02f9e1bf7b46",
        createdDateTime: undefined,
      });
      assert.equal(result.apps[0].severity, "info");
      assert.match(result.apps[0].evidenceNote ?? "", /Impact unverified/);
      const rendered = text(renderToString(React.createElement(DiscoveredAppsBlock, { apps: result.apps })));
      assert.ok(rendered.includes(result.apps[0].appId), "full IDs must be visible without expanding a row");
      assert.ok(rendered.includes("Impact unverified"));
      assert.ok(!rendered.includes("No action needed"));
    },
  ],
  [
    "MS Learn empty state limits its claim to implemented checks and available evidence",
    () => {
      const html = renderToString(<ExclusionsView findings={[]} />);
      assert.match(html, /not a complete compatibility assessment/);
      assert.match(html, /still require review/);
      assert.doesNotMatch(html, /All policies pass/);
    },
  ],
  [
    "authentication strength rejects MFA duplication and passkey reviews stay non-scoring",
    () => {
      const policy = structuredClone(ctx.policies[0]);
      policy.state = "enabled";
      policy.grantControls = {
        operator: "AND", builtInControls: ["mfa"], customAuthenticationFactors: [], termsOfUse: [],
        authenticationStrength: { id: "passkey-strength", displayName: "Passkey pilot" },
      };
      const strength: AuthenticationStrengthPolicy = {
        id: "passkey-strength", displayName: "Passkey pilot", description: "",
        policyType: "custom", allowedCombinations: ["fido2"], requirementsSatisfied: "mfa",
      };
      const strengths = new Map([[strength.id, strength]]);
      let results = checkPolicyExclusions(policy, strengths);
      assert.ok(results.some((f) => f.exclusion.id === "authentication-strength-mfa-combination"));
      const passkey = results.find((f) => f.exclusion.id === "passkey-profile-review")!;
      assert.equal(passkey.exclusion.severity, "info");
      assert.match(passkey.result.detail, /not collected/);
      policy.grantControls.builtInControls = [];
      results = checkPolicyExclusions(policy, strengths);
      assert.ok(!results.some((f) => f.exclusion.id === "authentication-strength-mfa-combination"));
      assert.ok(!checkPolicyExclusions(policy).some((f) => f.exclusion.id === "passkey-profile-review"));
      policy.sessionControls = { signInFrequency: { isEnabled: true, value: 1, type: "hours", frequencyInterval: "timeBased" } };
      assert.ok(checkPolicyExclusions(policy, strengths).some((f) => f.exclusion.id === "authentication-strength-signin-frequency"));
      policy.state = "disabled";
      assert.equal(checkPolicyExclusions(policy, strengths).length, 0);
    },
  ],
  [
    "user actions and Android identity verification report unverified compatibility without blocking supported Windows scope",
    () => {
      const policy = structuredClone(ctx.policies[0]);
      policy.state = "enabledForReportingButNotEnforced";
      policy.conditions.applications.includeUserActions = ["urn:user:accountrecovery"];
      policy.grantControls = { operator: "AND", builtInControls: ["verifiedID"], customAuthenticationFactors: [], termsOfUse: [] };
      const results = checkPolicyExclusions(policy);
      assert.ok(results.some((f) => f.exclusion.id === "user-action-report-only"));
      assert.ok(results.some((f) => f.exclusion.id === "identity-verification-eligibility"));
      policy.conditions.platforms = { includePlatforms: ["All"], excludePlatforms: ["android"] };
      assert.ok(!checkPolicyExclusions(policy).some((f) => f.exclusion.id === "identity-verification-android-work-profile"));
      policy.conditions.platforms = { includePlatforms: ["android"], excludePlatforms: [] };
      const android = checkPolicyExclusions(policy).find((f) => f.exclusion.id === "identity-verification-android-work-profile")!;
      assert.equal(android.exclusion.severity, "info");
      assert.match(android.result.detail, /TAP issuance/);
      policy.state = "enabled";
      assert.ok(!checkPolicyExclusions(policy).some((f) => f.exclusion.id === "user-action-report-only"));
    },
  ],
  [
    "token protection accepts Apple native and ARM browser policies while rejecting unsupported combinations",
    () => {
      const policy = structuredClone(ctx.policies[0]);
      policy.state = "enabled";
      policy.conditions.applications.includeApplications = ["00000002-0000-0ff1-ce00-000000000000"];
      policy.conditions.platforms = { includePlatforms: ["macOS", "iOS"], excludePlatforms: [] };
      policy.conditions.clientAppTypes = ["mobileAppsAndDesktopClients"];
      policy.sessionControls = { secureSignInSession: { isEnabled: true } };
      const tokenIssues = (p: ConditionalAccessPolicy) => checkPolicyExclusions(p).filter((f) =>
        f.exclusion.id === "token-prot-apps" || f.exclusion.id === "token-prot-platform");
      assert.equal(tokenIssues(policy).length, 0);
      assert.ok(!checkPolicyExclusions(policy).some((f) => f.exclusion.id === "token-prot-devices"));
      policy.conditions.applications.includeApplications = ["797f4846-ba00-4fd7-ba43-dac1f8f63013"];
      policy.conditions.platforms.includePlatforms = ["windows", "macOS"];
      policy.conditions.clientAppTypes = ["browser"];
      assert.equal(tokenIssues(policy).length, 0);
      policy.conditions.platforms.includePlatforms = ["iOS"];
      assert.ok(tokenIssues(policy).some((f) => f.exclusion.id === "token-prot-platform"));
      policy.conditions.platforms.includePlatforms = ["windows"];
      policy.conditions.clientAppTypes = ["browser", "mobileAppsAndDesktopClients"];
      assert.ok(tokenIssues(policy).some((f) => f.exclusion.id === "token-prot-platform"));
      policy.conditions.clientAppTypes = ["browser"];
      policy.conditions.applications.includeApplications = ["00000002-0000-0ff1-ce00-000000000000"];
      assert.ok(tokenIssues(policy).some((f) => f.exclusion.id === "token-prot-apps"));
    },
  ],
  [
    "GSA reviews distinguish traffic profiles and compliant networks from ordinary trusted locations",
    () => {
      const policy = structuredClone(ctx.policies[0]);
      policy.state = "enabled";
      policy.grantControls = { operator: "AND", builtInControls: ["compliantDevice"], customAuthenticationFactors: [], termsOfUse: [] };
      policy.conditions.applications.includeApplications = [ALL_INTERNET_GSA_APP_ID];
      policy.sessionControls = { globalSecureAccessFilteringProfile: { isEnabled: true, profileId: "profile" } };
      const results = checkPolicyExclusions(policy);
      assert.ok(results.some((f) => f.exclusion.id === "gsa-security-profile-review"));
      assert.ok(results.some((f) => f.exclusion.id === "gsa-tunnel-compliance-remediation"));
      policy.conditions.applications.includeApplications = ["All"];
      assert.ok(!checkPolicyExclusions(policy).some((f) => f.exclusion.id === "gsa-tunnel-compliance-remediation"));
      policy.grantControls.builtInControls = ["block"];
      policy.conditions.locations = { includeLocations: ["All"], excludeLocations: ["network"] };
      policy.conditions.applications.excludeApplications = [];
      const network = { id: "network", displayName: "Compliant", "@odata.type": "#microsoft.graph.compliantNetworkNamedLocation" };
      const source = { ...ctx, namedLocations: [network] };
      const check = () => checkPolicyExclusions(policy, undefined, undefined, source).find((f) => f.exclusion.id === "gsa-compliant-network-enrollment");
      assert.deepEqual(check()?.result.impactedResources, ["Microsoft Intune Enrollment", "Microsoft Intune"]);
      policy.conditions.applications.excludeApplications = ["D4EBCE55-015A-49B5-A083-C84D1797AE8C", "0000000a-0000-0000-c000-000000000000"];
      assert.equal(check(), undefined);
      policy.conditions.applications.excludeApplications = [];
      source.namedLocations[0] = { ...network, "@odata.type": "#microsoft.graph.ipNamedLocation" };
      assert.equal(check(), undefined);
    },
  ],
  [
    "missing baseline settings and a missing dedicated policy are not asserted as enforcement gaps",
    () => {
      const policy = structuredClone(ctx.policies[0]);
      policy.state = "enabled";
      policy.conditions.applications.includeApplications = ["All"];
      policy.conditions.applications.excludeApplications = ["excluded-app"];
      const source = { ...ctx, policies: [policy], conditionalAccessSettings: null, policySignInMatches: undefined };
      const finding = checkBaselineEnforcement(policy, source)[0];
      assert.equal(finding.severity, "info");
      assert.match(finding.description, /does not establish a coverage gap/);
      assert.doesNotMatch(finding.recommendation, /Deploy a separate/);
      const result = analyzeAllPolicies(source);
      assert.equal(withExtraFindings(source, result, [{ ...finding, id: "manual-baseline-review" }]).overallScore, result.overallScore);
      assert.ok(!result.findings.some((f) =>
        f.category === "Baseline Enforcement" && f.severity === "high"));
      const documented = checkPolicyExclusions(policy).find((f) => f.exclusion.id === "all-resources-exclusion-change")!;
      assert.equal(documented.exclusion.severity, "info");
      assert.doesNotMatch(documented.exclusion.remediation, /Create a dedicated/);
      policy.conditions.applications.excludeApplications = [];
      assert.equal(checkBaselineEnforcement(policy, source).length, 0);
    },
  ],
  [
    "same-name service principals are flagged only for different tenant-owned app IDs",
    () => {
      const tenantId = "tenant-1";
      const app = {
        appId: "new-id", displayName: "Contoso-Portal", signInCount: 1,
        isWorkloadIdentity: false, logQueryUrl: "https://example.com",
      };
      const principal = (appId: string, displayName: string, owner: string) => ({
        id: `object-${appId}`, appId, displayName, appOwnerOrganizationId: owner, servicePrincipalType: "Application",
      });
      const source = {
        ...ctx, tenantId,
        unregisteredSignInApps: { apps: [app], truncated: false, evidenceCapped: 0, windowStart: "2026-01-01T00:00:00Z" },
        servicePrincipals: new Map([
          ["old", principal("old-id", "  contoso_portal ", "TENANT-1")],
          ["same", principal("new-id", "Contoso Portal", tenantId)],
          ["foreign", principal("foreign-id", "Contoso Portal", "another-tenant")],
          ["prefix", principal("prefix-id", "Test Contoso Portal", tenantId)],
        ]),
      };
      const result = analyzeSignInAppGap(source);
      assert.deepEqual(result.apps[0].sameNameServicePrincipals?.map((sp) => sp.appId), ["old-id"]);
      assert.equal(result.apps.length, 1);
      assert.equal(result.apps[0].severity, analyzeSignInAppGap({ ...source, servicePrincipals: new Map() }).apps[0].severity);
      const rendered = text(renderToString(<DiscoveredAppsBlock apps={result.apps} />));
      assert.match(rendered, /Same name, different app ID/);
      assert.match(rendered, /new-id/);
      assert.match(rendered, /old-id/);
      assert.doesNotMatch(rendered, /foreign-id|prefix-id/);
      assert.equal(analyzeSignInAppGap({ ...source, tenantId: "" }).apps[0].sameNameServicePrincipals?.length ?? 0, 0);
      assert.equal(analyzeSignInAppGap({
        ...source, unregisteredSignInApps: { ...source.unregisteredSignInApps, apps: [{ ...app, displayName: undefined }] },
      }).apps[0].sameNameServicePrincipals?.length ?? 0, 0);
    },
  ],
  [
    "incomplete sign-in scans never present an unverified zero as a clean result",
    () => {
      const base: PolicySignInLogResult = {
        byPolicy: new Map(),
        windowStart: "2026-01-01T00:00:00Z",
        scanTruncated: false,
        rowsScanned: 0,
        rowsMissingCaData: 0,
        baselineAudienceEvidence: new Map(),
      };
      const render = (result: PolicySignInLogResult) => text(renderToString(
        <PolicySignInMatchesSection policyId="test" policyName="Test" result={result} />
      ));
      assert.match(render({ ...base, scanTruncated: true, scanError: "Request timed out" }), /Scan incomplete/);
      assert.doesNotMatch(render({ ...base, scanTruncated: true }), /0 in last 14 days/);
      assert.match(render({ ...base, rowsScanned: 1, rowsMissingCaData: 1 }), /Scan incomplete/);
      assert.match(render(base), /0 in last 14 days/);
      const withMatch: PolicySignInLogResult = {
        ...base,
        scanTruncated: true,
        byPolicy: new Map([["test", {
          matches: [{ id: "1", createdDateTime: "2026-01-01T00:00:00Z", status: "wouldBlock" }],
          truncated: false,
        }]]),
      };
      assert.match(render(withMatch), /scan is incomplete; these matches are only a sample/i);
    },
  ],
  [
    "missing-CA evidence remains explicitly unverified",
    () => {
      const policy = {
        ...ctx.policies[0],
        state: "enabled" as const,
        conditions: {
          ...ctx.policies[0].conditions,
          applications: {
            ...ctx.policies[0].conditions.applications,
            includeApplications: ["All"],
            excludeApplications: ["example-app"],
          },
        },
      };
      const result: PolicySignInLogResult = {
        byPolicy: new Map(),
        windowStart: "2026-01-01T00:00:00Z",
        scanTruncated: false,
        rowsScanned: 1,
        rowsMissingCaData: 1,
        baselineAudienceEvidence: new Map(),
      };
      const finding = checkBaselineEnforcement(policy, {
        ...ctx,
        conditionalAccessSettings: null,
        policySignInMatches: result,
      })[0];
      assert.match(finding.description, /scan is incomplete/);
      assert.doesNotMatch(finding.description, /NOT currently active/);
    },
  ],
  [
    "the supplied recovery template shape is assessed through the offline import",
    () => {
      const imported = buildTenantContextFromOfflineExport({
        policies: [{
          id: "fixture-recovery",
          displayName: "Secure account recovery with identity verification",
          state: "enabled",
          conditions: {
            clientAppTypes: ["all"],
            applications: { includeApplications: [], includeUserActions: ["urn:user:accountrecovery"] },
            users: {
              includeUsers: ["All"],
              excludeGuestsOrExternalUsers: {
                guestOrExternalUserTypes: "b2bCollaborationGuest",
                externalTenants: { membershipKind: "all" },
              },
            },
          },
          grantControls: { operator: "AND", builtInControls: ["verifiedID"], termsOfUse: [] },
        }],
      });
      const result = analyzeAllPolicies(imported);
      const ids = result.exclusionFindings.map((f) => f.exclusion.id);
      assert.ok(ids.includes("identity-verification-client-apps"));
      assert.ok(ids.includes("break-glass-missing"));
      assert.ok(ids.includes("identity-verification-user-action-review"));
      assert.ok(!ids.includes("account-recovery-identity-verification"));
      assert.match(result.exclusionFindings.find((f) =>
        f.exclusion.id === "identity-verification-user-action-review")!.result.detail, /could not be verified/);
    },
  ],
  [
    "identity verification checks client types and avoids an incompatible MFA recommendation for user actions",
    () => {
      const source = structuredClone(ctx.policies[0]);
      source.conditions.applications.includeApplications = [];
      source.conditions.applications.includeUserActions = ["urn:user:accountrecovery"];
      source.conditions.clientAppTypes = ["all"];
      source.grantControls!.builtInControls = ["verifiedID"];
      const result = analyzeAllPolicies({ ...ctx, policies: [source] });
      assert.ok(result.exclusionFindings.some((f) => f.exclusion.id === "identity-verification-client-apps"));
      assert.ok(result.exclusionFindings.some((f) => f.exclusion.id === "break-glass-missing"));
      assert.ok(!result.policyResults[0].findings.some((f) => f.title === "Policy does not require MFA"));
      assert.ok(result.policyResults[0].visualization.grantControls.some((c) => c.includes("Require identity verification")));
      assert.equal(result.policyResults[0].visualization.targetApps, "User actions: Account onboarding and recovery");
      assert.equal(
        summarizeConditionSet(source.conditions, ctx).targetApps,
        "User actions: Account onboarding and recovery"
      );

      source.conditions.clientAppTypes = ["browser", "mobileAppsAndDesktopClients"];
      assert.ok(!analyzeAllPolicies({ ...ctx, policies: [source] }).exclusionFindings
        .some((f) => f.exclusion.id === "identity-verification-client-apps"));
      source.conditions.clientAppTypes = [];
      assert.ok(analyzeAllPolicies({ ...ctx, policies: [source] }).exclusionFindings
        .some((f) => f.exclusion.id === "identity-verification-client-apps"));
      source.state = "disabled";
      assert.ok(!analyzeAllPolicies({ ...ctx, policies: [source] }).exclusionFindings
        .some((f) => f.exclusion.id.startsWith("identity-verification-")));
    },
  ],
  [
    "identity verification action review distinguishes recovery exclusion states and uncertainty",
    () => {
      const source = structuredClone(ctx.policies[0]);
      source.conditions.applications.includeApplications = [];
      source.conditions.applications.includeUserActions = ["urn:user:accountrecovery"];
      source.conditions.clientAppTypes = ["browser"];
      source.grantControls!.builtInControls = ["verifiedID"];
      source.grantControls!.termsOfUse = ["example"];
      const review = (state?: string) => {
        const exported = {
          policies: [source],
          ...(state ? { ConditionalAccessSettings: { Exclusions: { AllResourcesExclusions: {
            UserActionExclusions: [{ UserAction: "accountrecovery", State: state }],
          } } } } : {}),
        };
        const imported = buildTenantContextFromOfflineExport(exported);
        const result = analyzeAllPolicies(imported);
        assert.ok(!result.findings.some((f) => f.title.toLowerCase().includes("baseline enforcement status: unset")));
        const finding = result.exclusionFindings.find((f) => f.exclusion.id === "identity-verification-user-action-review");
        assert.ok(finding);
        assert.match(finding.result.detail, /targets Account onboarding and recovery/);
        assert.ok(result.exclusionFindings.some((f) =>
          f.exclusion.id === "identity-verification-user-action-controls"));
        return finding.result.detail;
      };
      assert.match(review("enabled"), /exclusion is enabled/);
      assert.match(review("disabled"), /exclusion is disabled/);
      assert.match(review("enabledForReportingButNotEnforced"), /report-only, not enforced/);
      assert.match(review(), /could not be verified/);
      assert.match(review("unknownFutureValue"), /could not be verified/);

      source.grantControls!.termsOfUse = [];
      assert.ok(!analyzeAllPolicies({ ...ctx, policies: [source] }).exclusionFindings
        .some((f) => f.exclusion.id === "identity-verification-user-action-controls"));
      source.conditions.applications.includeUserActions = [];
      source.conditions.applications.includeApplications = ["All"];
      assert.ok(!analyzeAllPolicies({ ...ctx, policies: [source] }).exclusionFindings
        .some((f) => f.exclusion.id === "identity-verification-user-action-review"));
    },
  ],
  [
    "account recovery checks distinguish missing, unknown, alternative and blocked grants",
    () => {
      const source = structuredClone(ctx.policies[0]);
      source.conditions.applications.includeApplications = [];
      source.conditions.applications.includeUserActions = ["urn:user:accountrecovery"];
      source.conditions.clientAppTypes = ["browser", "mobileAppsAndDesktopClients"];
      const ids = () => analyzeAllPolicies({ ...ctx, policies: [source] }).exclusionFindings.map((f) => f.exclusion.id);
      source.grantControls!.builtInControls = ["verifiedID"];
      source.grantControls!.operator = "OR";
      assert.ok(!ids().includes("account-recovery-verification-alternatives"));
      assert.ok(!ids().includes("account-recovery-identity-verification"));
      source.grantControls!.builtInControls = ["verifiedID", "compliantDevice"];
      assert.ok(ids().includes("account-recovery-verification-alternatives"));
      source.grantControls!.operator = "AND";
      assert.ok(!ids().includes("account-recovery-verification-alternatives"));
      source.grantControls!.builtInControls = ["compliantDevice"];
      assert.ok(ids().includes("account-recovery-identity-verification"));
      source.grantControls!.builtInControls = ["unknownFutureValue"];
      assert.ok(ids().includes("account-recovery-unknown-grant"));
      assert.ok(!ids().includes("account-recovery-identity-verification"));
      source.grantControls!.builtInControls = ["block"];
      assert.ok(ids().includes("account-recovery-block"));
      assert.ok(!ids().includes("account-recovery-identity-verification"));
      source.state = "disabled";
      assert.ok(!ids().some((id) => id.startsWith("account-recovery-") ||
        id.startsWith("identity-verification-user-action")));
      source.state = "enabled";
      source.conditions.applications.includeUserActions = ["fixture:unrelated-user-action"];
      assert.ok(!ids().some((id) => id.startsWith("account-recovery-") ||
        id.startsWith("identity-verification-user-action")));
    },
  ],
  [
    "account recovery flags GPS locations but not IP or unknown locations",
    () => {
      const source = structuredClone(ctx.policies[0]);
      source.conditions.applications.includeApplications = [];
      source.conditions.applications.includeUserActions = ["urn:user:accountrecovery"];
      source.conditions.locations = { includeLocations: [], excludeLocations: ["fixture-location"] };
      source.grantControls!.builtInControls = ["verifiedID"];
      const location = {
        id: "fixture-location",
        displayName: "Fixture location",
        "@odata.type": "#microsoft.graph.countryNamedLocation",
        countryLookupMethod: "authenticatorAppGps",
      };
      const hasFinding = () => analyzeAllPolicies({ ...ctx, policies: [source], namedLocations: [location] })
        .exclusionFindings.some((f) => f.exclusion.id === "account-recovery-gps-location");
      assert.ok(hasFinding());
      location.countryLookupMethod = "clientIpAddress";
      assert.ok(!hasFinding());
      location.countryLookupMethod = "";
      assert.ok(!hasFinding());
    },
  ],
  [
    "the info tier never claims no policy reaches apps the evidence says it does",
    () => {
      // The evidence override grades a covered app info, so the info tier now
      // holds both "already reached by policy" and "no policy would apply".
      // A label asserting either one states the inverse for the other half.
      assert.ok(
        !/no policy would reach/i.test(coveredText),
        "an app with conditionalAccessStatus success must not be grouped under a label denying coverage"
      );
    },
  ],
  [
    "an app that already has a service principal is filtered out",
    () => {
      assert.equal(gap.apps.length, 3);
      assert.ok(
        !gap.apps.some((a) => a.appId.startsWith("44444444")),
        "the fixture's existing service principal must not be reported as missing"
      );
    },
  ],
  [
    "legacy evidence without a confirmed denial is informational",
    () => {
      const byName = Object.fromEntries(gap.apps.map((a) => [a.displayName, a]));
      assert.equal(byName["Microsoft Azure CLI"].severity, "info");
      assert.equal(byName["Microsoft Office"].severity, "info");
      assert.equal(byName["Unknown app"].severity, "info");
      assert.equal(byName["Unknown app"].isWorkloadIdentity, true);
      assert.equal(byName["Unknown app"].seenIn, "Service principal");
    },
  ],
  [
    "unresolvable app IDs still get a label, never a bare GUID",
    () => {
      assert.equal(
        gap.apps.find((a) => a.appId.startsWith("99999999"))?.displayName,
        "Unknown app"
      );
      assert.equal(
        gap.apps.find((a) => a.appId.startsWith("d3590ed6"))?.displayName,
        "Microsoft Office"
      );
    },
  ],
  [
    "only one finding carries the app list - subsets reference it in text",
    () => {
      const withApps = gap.findings.filter((f) => f.discoveredApps?.length);
      assert.equal(withApps.length, 1);
      assert.equal(gap.findings.length, 3);
      const bypass = gap.findings.find((f) => f.title.includes("historical bypass research"));
      assert.ok(bypass?.description.includes("Microsoft Azure CLI"));
      const phantom = gap.findings.find((f) => f.title.includes("does not exist"));
      assert.ok(
        phantom?.description.includes("is excluded by Fixture - MFA except Azure CLI")
      );
    },
  ],
  [
    "the renamed category reaches the UI",
    () => {
      assert.ok(text(findingsHtml).includes(SIGNIN_APP_GAP_CATEGORY));
      assert.ok(!findingsHtml.includes("Enterprise apps bypassing"));
    },
  ],
  [
    "the decision summary renders before the app list",
    () => {
      assert.ok(
        blockHtml.indexOf("Before you create these") <
          blockHtml.indexOf("Apps without a service principal"),
        "the summary and buttons must come first - the list buries them otherwise"
      );
    },
  ],
  [
    "banner counts match the analyzer summary exactly",
    () => {
      assert.equal(gap.summary.wouldBlock, 1);
      assert.match(blockText, /1 potential block-policy matches/);
      assert.match(blockText, /0 apps with observed CA blocks/);
      assert.equal(gap.summary.stillUncovered, 1);
      assert.match(blockText, /1 without an enabled scope match in the preview/);
      assert.ok(!blockText.includes("controls enforced"));
    },
  ],
  [
    "both script actions are offered",
    () => {
      assert.ok(blockText.includes("Download PowerShell script"));
      assert.ok(blockText.includes("Copy script"));
    },
  ],
  [
    "worst severity tier open, lower tiers collapsed",
    () => {
      const tiered = text(renderToString(React.createElement(DiscoveredAppsBlock, {
        apps: [{ ...gap.apps[0], severity: "critical", observedBlocked: true }, gap.apps[2]],
      })));
      assert.ok(tiered.includes("Observed CA block"));
      assert.ok(tiered.includes("Microsoft Azure CLI"), "critical tier open");
      assert.ok(
        !tiered.includes("Unknown app"),
        "the info tier must start collapsed"
      );
    },
  ],
  [
    "a long list folds instead of dumping every row",
    () => {
      assert.match(bulkText, /Show \d+ more/);
      const rendered = (bulkText.match(/Bulk app \d+/g) ?? []).length;
      assert.ok(
        rendered <= 8,
        `expected at most 8 rows before the fold, rendered ${rendered}`
      );
    },
  ],
  [
    "the warning is stated once, not four times over",
    () => {
      const finding = gap.findings.find((f) => f.discoveredApps?.length)!;
      const words = (t: string) => t.split(/\s+/).length;
      assert.ok(
        words(finding.description) < 110,
        `description is ${words(finding.description)} words`
      );
      assert.ok(
        words(finding.recommendation) < 30,
        `recommendation is ${words(finding.recommendation)} words`
      );
      for (const text of [finding.description, finding.recommendation]) {
        assert.ok(!/in waves/.test(text));
        assert.ok(!/report-only first/.test(text));
      }
      assert.ok(blockText.includes("create in\n              waves") || /create in\s+waves/.test(blockText));
    },
  ],
  [
    "no -IncludeBlocked switch - the UI already made that decision visible",
    () => {
      assert.ok(!script.includes("IncludeBlocked"));
      assert.ok(!script.includes("$blockedAppIds"));
      assert.ok(!blockText.includes("IncludeBlocked"));

      const entries = script.match(/^\s+@\{ AppId = .*$/gm) ?? [];
      assert.equal(entries.length, gap.apps.length);
      assert.ok(!/continue\s*$/m.test(script.split("foreach")[0] ?? ""));

      const blockedEntry = entries.find((e) => e.includes("Azure CLI"));
      assert.match(blockedEntry ?? "", /# POTENTIAL BLOCK: Fixture - Block legacy auth/);
      assert.equal(
        entries.filter((e) => e.includes("POTENTIAL BLOCK")).length,
        gap.summary.wouldBlock
      );
      assert.ok(blockText.includes("POTENTIAL BLOCK"));
      assert.ok(script.includes("-WhatIf"));
    },
  ],
  [
    "per-app impact surfaces only blocking policies",
    () => {
      const byName = Object.fromEntries(gap.apps.map((a) => [a.displayName, a]));

      const cli = blockingPolicies(byName["Microsoft Azure CLI"].predictedImpact);
      assert.equal(cli.length, 1);
      assert.equal(cli[0].policyName, "Fixture - Block legacy auth");
      assert.ok(cli[0].blocks);

      assert.equal(
        blockingPolicies(byName["Microsoft Office"].predictedImpact).length,
        0
      );
      assert.ok(
        byName["Microsoft Office"].predictedImpact.some(
          (i) => i.state === "enabled" && i.verdict === "willApply"
        ),
        "…yet policies do apply - proving the filter is by blocking, not by applying"
      );

      for (const app of gap.apps) {
        for (const i of blockingPolicies(app.predictedImpact)) {
          assert.equal(i.state, "enabled");
          assert.ok(i.blocks);
          assert.notEqual(i.verdict, "willNotApply");
        }
      }
    },
  ],
  [
    "observed policies are condensed to a count plus the ones that fired",
    () => {
      const cli = gap.apps.find((a) => a.displayName === "Microsoft Azure CLI")!;
      const observed = summarizeObserved(cli.observedPolicies);
      assert.ok(observed);
      assert.equal(observed.total, 1);
      assert.equal(observed.outsideTargetResources, 1);
      assert.equal(observed.applied.length, 0);
      assert.equal(summarizeObserved(undefined), null);
      assert.equal(summarizeObserved([]), null);
    },
  ],
  [
    "the removed impact sections stay removed",
    () => {
      const source = fs.readFileSync(
        fileURLToPath(new URL("../src/components/findings-list.tsx", import.meta.url)),
        "utf8"
      );
      for (const gone of [
        "Would enforce controls",
        "Might apply",
        "No effect",
        "Conditions not satisfied",
      ]) {
        assert.ok(
          !source.includes(gone),
          `"${gone}" was cut as noise and should not return`
        );
      }
    },
  ],
  [
    "each app's evidence link matches the event type it was seen with",
    () => {
      const request = (app: DiscoveredAppDetail) =>
        decodeURIComponent(
          new URL(app.logQueryUrl).searchParams.get("request") ?? ""
        );
      const byName = Object.fromEntries(gap.apps.map((a) => [a.displayName, a]));

      assert.ok(
        !request(byName["Microsoft Azure CLI"]).includes("signInEventTypes")
      );
      // Without its clause the query returns an empty result for this app
      assert.ok(
        request(byName["Unknown app"]).includes(
          "signInEventTypes/any(t: t eq 'servicePrincipal')"
        )
      );
      for (const app of gap.apps) {
        assert.ok(
          request(app).includes(`appId eq '${app.appId}'`),
          `${app.displayName} link must filter on its own app ID`
        );
      }
    },
  ],
  [
    "script contains every app in one loopable array",
    () => {
      assert.ok(script.includes("$appsToCreate = @("));
      for (const app of gap.apps) {
        assert.ok(
          script.includes(`AppId = '${app.appId}'`),
          `${app.displayName} must be in the array, not commented out`
        );
      }
      const entries = script.match(/^\s+@\{ AppId = .*$/gm) ?? [];
      assert.equal(entries.length, gap.apps.length);
      for (const entry of entries) {
        assert.match(
          entry,
          /^\s+@\{ AppId = '[^']+'; Name = '.*' \}(   # POTENTIAL BLOCK: .+)?$/
        );
      }
      assert.match(script, /# POTENTIAL BLOCK: /);
    },
  ],
  [
    "script talks to Graph directly - Connect-MgGraph is the only cmdlet",
    () => {
      assert.ok(script.includes("Connect-MgGraph"));
      assert.ok(script.includes("Invoke-MgGraphRequest -Method GET"));
      assert.ok(script.includes("Invoke-MgGraphRequest -Method POST"));
      for (const cmdlet of [
        "Get-MgServicePrincipal",
        "New-MgServicePrincipal",
        "Microsoft.Graph.Applications",
      ]) {
        assert.ok(!script.includes(cmdlet), `${cmdlet} should no longer be used`);
      }
      assert.ok(script.includes("Import-Module Microsoft.Graph.Authentication"));
    },
  ],
  [
    "script defaults to a dry run and carries the warning",
    () => {
      assert.ok(script.includes("[CmdletBinding(SupportsShouldProcess)]"));
      assert.ok(script.includes("-WhatIf"));
      assert.ok(script.includes("READ THIS FIRST"));
    },
  ],
  [
    "generated script carries no author or organization attribution",
    () => {
      // The pattern, not bare words: "409 - created by a parallel run" is code
      const attribution = /^\s*#?\s*(created by|author|organization|company)\s*:/im;
      const match = script.match(attribution);
      assert.equal(
        match,
        null,
        `script must not carry attribution, found: ${match?.[0]?.trim()}`
      );
      assert.ok(script.includes("Generated by CA Policy Analyzer"));
    },
  ],
  [
    "an empty signInApps export means scanned-and-clean, not unavailable",
    () => {
      // Regression: an empty array used to read as "never scanned"
      const clean = buildTenantContextFromOfflineExport({
        ...payload,
        signInApps: [],
      });
      assert.ok(clean.unregisteredSignInApps, "empty export must still be a result");
      assert.equal(clean.unregisteredSignInApps!.apps.length, 0);

      const cleanGap = analyzeSignInAppGap(clean);
      assert.equal(cleanGap.scanUnavailable, false);
      assert.ok(!cleanGap.findings.some((f) => /not available/i.test(f.title)));

      const rest = { ...payload };
      delete (rest as { signInApps?: unknown }).signInApps;
      const absent = buildTenantContextFromOfflineExport(rest);
      assert.equal(absent.unregisteredSignInApps, undefined);
      assert.equal(analyzeSignInAppGap(absent).scanUnavailable, true);
    },
  ],
  [
    "merging tenant-wide findings re-derives the summary and score",
    () => {
      // Regression: summary and scores were built from the pre-merge list
      const base = analyzeAllPolicies(ctx);
      const extra: Finding[] = [
        {
          id: "X-1",
          policyId: "tenant-wide",
          policyName: "Tenant-Wide Analysis",
          severity: "critical",
          category: SIGNIN_APP_GAP_CATEGORY,
          title: "extra critical",
          description: "",
          recommendation: "",
        },
      ];
      const merged = withExtraFindings(ctx, base, extra);

      assert.equal(merged.findings.length, base.findings.length + 1);
      assert.equal(
        merged.tenantSummary.criticalFindings,
        base.tenantSummary.criticalFindings + 1
      );
      assert.equal(merged.tenantSummary.totalFindings, merged.findings.length);
      assert.ok(merged.overallScore <= base.overallScore);

      assert.equal(withExtraFindings(ctx, base, []), base);
    },
  ],
  [
    "device-code Teams account review distinguishes policy scope and incomplete metadata",
    () => {
      const rule = '(user.assignedPlans -any (assignedPlan.servicePlanId -eq "ecc74eae-eeb7-4ad5-9c88-e8b2bfca75b8" -and assignedPlan.capabilityStatus -eq "Enabled")) -or (user.assignedPlans -any (assignedPlan.servicePlanId -eq "c8529366-cffd-4415-ab8f-be0144a33ab1" -and assignedPlan.capabilityStatus -eq "Enabled"))';
      const device: ConditionalAccessPolicy = {
        ...ctx.policies[0], id: "device-flow", displayName: "Device flow", state: "enabled",
        conditions: {
          ...ctx.policies[0].conditions,
          users: { ...ctx.policies[0].conditions.users, includeUsers: ["All"], includeGroups: ["included"], excludeGroups: ["excluded"], excludeUsers: [] },
          authenticationFlows: { transferMethods: "authenticationTransfer, deviceCodeFlow" },
        },
        grantControls: { operator: "OR", builtInControls: ["block"], customAuthenticationFactors: [], termsOfUse: [] },
      };
      const platform: ConditionalAccessPolicy = {
        ...device, id: "platform-block", displayName: "Unsupported platforms", state: "enabledForReportingButNotEnforced",
        conditions: {
          ...device.conditions, authenticationFlows: undefined,
          users: { ...device.conditions.users, includeGroups: [], excludeGroups: ["other"] },
          applications: { ...device.conditions.applications, includeApplications: ["All"] },
          platforms: { includePlatforms: ["all"], excludePlatforms: ["android", "linux"] },
        },
      };
      const analyze = (policies: ConditionalAccessPolicy[], directoryObjects: unknown[]) =>
        analyzeAllPolicies(buildTenantContextFromOfflineExport({
          ...payload, conditionalAccessPolicies: policies, directoryObjects,
        })).findings.filter((finding) => finding.category === "Device Code and Teams");
      const objects = [
        { id: "included", displayName: "Included group", groupTypes: ["DynamicMembership"], membershipRule: rule, membershipRuleProcessingState: "On" },
        { id: "excluded", displayName: "Excluded group", groupTypes: ["DynamicMembership"], membershipRule: rule, membershipRuleProcessingState: "Paused" },
      ];
      const results = analyze([device, platform], objects);
      assert.equal(results.length, 2);
      assert.match(results[0].description, /Included group \(included, included\).*dynamic user/);
      assert.match(results[0].description, /Excluded group \(excluded, excluded\).*processing Paused/);
      assert.doesNotMatch(results[0].recommendation, /optional Teams Rooms dynamic USER-group/);
      assert.match(results[1].description, /report-only.*android, linux.*excluded/);
      assert.equal(results[1].severity, "info");
      assert.match(results[1].description, /No blocked sign-in is proven/);

      const matching = { ...platform, conditions: { ...platform.conditions, users: { ...platform.conditions.users, excludeGroups: ["EXCLUDED"] } } };
      assert.equal(analyze([device, matching], objects).length, 1);
      const scoped = { ...platform, conditions: { ...platform.conditions, users: { ...platform.conditions.users, includeUsers: [], includeGroups: ["scope"] }, applications: { ...platform.conditions.applications, includeApplications: ["some-app"] } } };
      assert.equal(analyze([device, scoped], objects).length, 2);
      const unknown = analyze([device], [{ id: "excluded", displayName: "Unknown" }])[0];
      assert.match(unknown.description, /dynamic membership not collected/);
      assert.equal(unknown.severity, "info");
      assert.match(unknown.recommendation, /Resolve the excluded groups/);
      const unrelated = analyze([device], [{ id: "excluded", groupTypes: ["DynamicMembership"], membershipRule: '(user.department -eq "Sales")' }])[0];
      assert.match(unrelated.description, /Teams membership not verified/);
      assert.match(unrelated.recommendation, /Review the excluded dynamic user group/);
      assert.doesNotMatch(unrelated.description, /Possible Teams account group/);

      const noExcluded = { ...device, conditions: { ...device.conditions, users: { ...device.conditions.users, excludeGroups: [] } } };
      const missing = analyze([noExcluded], objects)[0];
      assert.equal(missing.severity, "high");
      assert.match(missing.title, /no dynamic user group excluded/);
      assert.match(missing.recommendation, /service plans confirmed on your resource accounts/);
      assert.doesNotMatch(missing.recommendation, /servicePlanId -eq/);
      const missingReport = analyze([{ ...noExcluded, state: "enabledForReportingButNotEnforced" }], objects)[0];
      assert.equal(missingReport.severity, "medium");
      const staticGroups = analyze([device], [{ id: "excluded", displayName: "Static group", groupTypes: [] }])[0];
      assert.equal(staticGroups.severity, "high");

      const teamsObjects = [
        { id: "excluded", displayName: "SG-Entra-DUG-CAP-TeamsRoomDevices", groupTypes: ["DynamicMembership"], membershipRule: '(user.department -eq "Rooms")', membershipRuleProcessingState: "On" },
      ];
      const linuxBlock = { ...platform, state: "enabled" as const, conditions: { ...platform.conditions, platforms: { includePlatforms: ["all"], excludePlatforms: ["android", "iOS", "windows", "macOS"] } } };
      const [teamsReview, linuxReview] = analyze([device, linuxBlock], teamsObjects);
      assert.equal(teamsReview.severity, "info");
      assert.match(teamsReview.description, /Possible Teams account group.*SG-Entra-DUG-CAP-TeamsRoomDevices/);
      assert.doesNotMatch(teamsReview.recommendation, /optional Teams Rooms dynamic USER-group/);
      assert.equal(linuxReview.severity, "medium");
      assert.match(linuxReview.description, /Android is outside.*Linux is included/);
      assert.match(linuxReview.description, /Unknown platforms are also included/);
      assert.match(linuxReview.recommendation, /SG-Entra-DUG-CAP-TeamsRoomDevices \(excluded\).*Unsupported platforms/);
      assert.match(linuxReview.recommendation, /beyond device-code flow/);
      const renderedReview = text(renderToString(React.createElement(IssueFix, {
        description: linuxReview.description,
        recommendation: linuxReview.recommendation,
      })));
      assert.match(renderedReview, /SG-Entra-DUG-CAP-TeamsRoomDevices/);
      assert.match(renderedReview, /Linux is included/);
      const linuxDirect = { ...linuxBlock, conditions: { ...linuxBlock.conditions, platforms: { includePlatforms: ["linux"], excludePlatforms: [] } } };
      assert.match(analyze([device, linuxDirect], teamsObjects)[1].description, /Linux is included/);
      const excludedBoth = { ...linuxBlock, conditions: { ...linuxBlock.conditions, users: { ...linuxBlock.conditions.users, excludeGroups: ["excluded"] } } };
      assert.equal(analyze([device, excludedBoth], teamsObjects).length, 1);
      const additionalExclusions = { ...device, conditions: { ...device.conditions, users: { ...device.conditions.users, excludeGroups: ["excluded", "devops"], excludeUsers: ["other-user"] } } };
      const withAdditional = analyze([additionalExclusions, excludedBoth], [
        ...teamsObjects,
        { id: "devops", displayName: "Unrelated group", groupTypes: [] },
      ]);
      assert.equal(withAdditional.length, 1, "unrelated group or user exclusions must not keep the Teams platform finding open");
      const unmatchedTeams = analyze([additionalExclusions, linuxBlock], teamsObjects)[1];
      assert.equal(unmatchedTeams.severity, "medium");
      assert.match(unmatchedTeams.description, /SG-Entra-DUG-CAP-TeamsRoomDevices.*excluded/);
      assert.match(unmatchedTeams.description, /Unsupported platforms/);
      assert.doesNotMatch(unmatchedTeams.description, /devops|other-user/);
      assert.deepEqual(unmatchedTeams.relatedIds, ["platform-block", "excluded"]);
      const otherDynamic = analyze([device, linuxBlock], [{ id: "excluded", displayName: "Sales", groupTypes: ["DynamicMembership"], membershipRule: '(user.department -eq "Sales")' }]);
      assert.equal(otherDynamic.length, 1, "non-Teams groups must not trigger the Teams platform finding");

      const transferOnly = { ...device, conditions: { ...device.conditions, authenticationFlows: { transferMethods: "authenticationTransfer" } } };
      assert.equal(analyze([transferOnly, platform], objects).length, 0);
      assert.ok(!checkPolicyExclusions(transferOnly).some((finding) => finding.exclusion.id === "device-code-teams-android"));
      assert.equal(analyze([{ ...device, state: "disabled" }, platform], objects).length, 0);
      assert.equal(analyze([device, { ...platform, state: "disabled" }], objects).length, 1);
      const reportDevice = analyze([{ ...device, state: "enabledForReportingButNotEnforced" }], objects)[0];
      assert.match(reportDevice.description, /report-only/);
    },
  ],
  [
    "no placeholder values leak into the UI",
    () => {
      assert.ok(!/NaN|>undefined<|>null</.test(blockHtml + findingsHtml));
    },
  ],
  [
    "a named break-glass group is identified by name, not just exclusion frequency",
    () => {
      assert.ok(
        breakGlassFindings.length > 0,
        "expected at least one Break-Glass finding from the fixture"
      );
      const mentionsBreakglassGroup = breakGlassFindings.some((f) =>
        f.description.includes("SG-Entra-CAP-BreakglassAccounts")
      );
      const mentionsGlobalExclusionsAsBreakGlass = breakGlassFindings.some(
        (f) =>
          /\*\*Break-glass group:\*\* SG-Entra-CAP-GlobalExclusions/.test(
            f.description
          )
      );
      assert.ok(
        mentionsBreakglassGroup,
        "the named 'SG-Entra-CAP-BreakglassAccounts' group must be identified as break-glass even though it's excluded from fewer policies than 'SG-Entra-CAP-GlobalExclusions'"
      );
      assert.ok(
        !mentionsGlobalExclusionsAsBreakGlass,
        "the more-frequently-excluded but unnamed 'SG-Entra-CAP-GlobalExclusions' group must not be picked over the named break-glass group"
      );
    },
  ],
];

let failed = 0;
for (const [name, fn] of checks) {
  try {
    fn();
    console.log(`  ok   ${name}`);
  } catch (e) {
    failed += 1;
    console.error(`  FAIL ${name}`);
    console.error(`       ${e instanceof Error ? e.message : String(e)}`);
  }
}

console.log(`\n${checks.length - failed}/${checks.length} checks passed`);
if (failed > 0) process.exit(1);
