/** Run: npx tsx scripts/check-agent-breakglass.ts */

import assert from "node:assert/strict";
import { checkPolicyExclusions } from "../src/data/known-exclusions";
import { analyzeAllPolicies, applyConfirmations } from "../src/lib/analyzer";
import { inferLicensesFromSubscribedSkus, isLicensed } from "../src/lib/graph-client";
import { buildTenantContextFromOfflineExport } from "../src/lib/offline-import";
import { analyzePersonaCoverage } from "../src/lib/persona-coverage";
import { buildZeroTrustScorecard } from "../src/lib/zero-trust-scorecard";
import { policyTargetsUsers, targetsAgentIdentities } from "../src/lib/policy-scope";
import { searchConditionalAccessHistory } from "../src/data/conditional-access-history";
import { CIS_CONTROLS } from "../src/data/cis-benchmarks";
import { analyzeTemplates } from "../src/lib/template-matcher";
import type {
  ConditionalAccessPolicy,
  TenantContext,
} from "../src/lib/graph-client";

function policy(
  id: string,
  conditions: Partial<ConditionalAccessPolicy["conditions"]> = {}
): ConditionalAccessPolicy {
  return {
    id,
    displayName: `Policy ${id}`,
    state: "enabled",
    createdDateTime: "",
    modifiedDateTime: "",
    conditions: {
      users: {
        includeUsers: ["All"],
        excludeUsers: [],
        includeGroups: [],
        excludeGroups: [],
        includeRoles: [],
        excludeRoles: [],
      },
      applications: {
        includeApplications: ["All"],
        excludeApplications: [],
        includeUserActions: [],
        includeAuthenticationContextClassReferences: [],
      },
      clientAppTypes: ["all"],
      userRiskLevels: [],
      signInRiskLevels: [],
      ...conditions,
    },
    grantControls: {
      operator: "OR",
      builtInControls: ["mfa"],
      customAuthenticationFactors: [],
      termsOfUse: [],
    },
  };
}

function context(policies: ConditionalAccessPolicy[]): TenantContext {
  return {
    tenantDisplayName: "Contoso",
    tenantId: "tenant-1",
    policies,
    namedLocations: [],
    servicePrincipals: new Map(),
    directoryObjects: new Map([
      [
        "break-glass-group",
        {
          id: "break-glass-group",
          displayName: "Emergency Access",
          "@odata.type": "#microsoft.graph.group",
        },
      ],
    ]),
    licenses: {
      hasEntraIdP1: true,
      hasEntraIdP2: true,
      hasIntunePlan1: false,
      hasWorkloadIdPremium: false,
    },
    authStrengthPolicies: new Map(),
  };
}

const agentPolicy = policy("agent", {
  users: {
    includeUsers: ["None"],
    excludeUsers: [],
    includeGroups: [],
    excludeGroups: [],
    includeRoles: [],
    excludeRoles: [],
  },
  clientApplications: {
    includeServicePrincipals: [],
    excludeServicePrincipals: [],
    includeAgentIdServicePrincipals: ["agent-principal"],
    excludeAgentIdServicePrincipals: [],
  },
});

const userPolicy = policy("users", {
  users: {
    includeUsers: ["All"],
    excludeUsers: [],
    includeGroups: [],
    excludeGroups: ["break-glass-group"],
    includeRoles: [],
    excludeRoles: [],
  },
});

const checks: Array<[string, () => void]> = [
  [
    "persona coverage and templates read plan rules, without naming personas after the plan",
    () => {
      const source = context([]);
      source.policyPlans = [{
        id: "plan",
        displayName: "Plan - Admins",
        rules: [{
          id: "rule",
          displayName: "Require MFA for everyone",
          state: "enabled",
          conditions: { users: { includeUsers: ["All"] }, applications: { includeApplications: ["All"] } },
          controls: { grantControls: { operator: "OR", builtInControls: ["mfa"] } },
        }],
      }] as unknown as TenantContext["policyPlans"];
      const coverage = analyzePersonaCoverage(source);
      const internals = coverage.rows.find((row) => row.persona === "internals");
      assert.equal(internals?.controls.find((c) => c.control === "require-mfa")?.status, "present");
      assert.ok(analyzeTemplates(source).matches.some((match) =>
        match.matchingPolicies.some((candidate) => candidate.policy.id === "plan/rule")));
      source.policyPlans![0].displayName = "Plan - GuestAccess";
      const guests = analyzePersonaCoverage(source).rows.find((row) => row.persona === "externals");
      assert.equal(guests?.assignedPolicies.length, 0);
    },
  ],
  [
    "workload identity gaps don't count without Workload ID Premium",
    () => {
      const unlicensed = analyzePersonaCoverage(context([]));
      const row = unlicensed.rows.find((r) => r.persona === "workloadidentities");
      assert.equal(row?.status, "n/a");
      assert.ok(!unlicensed.findings.some((f) => f.title.startsWith("Workload")));
      const source = context([]);
      source.licenses.hasWorkloadIdPremium = true;
      const licensed = analyzePersonaCoverage(source);
      assert.ok(licensed.findings.some((f) => f.title.startsWith("Workload")));
      assert.equal(licensed.totalExpected - unlicensed.totalExpected, row?.controls.length);
    },
  ],
  [
    "agent-context user policies retain selectors without assuming coverage or workload scope",
    () => {
      const sourcePolicy = policy("assistive", {
        agentIdRiskLevels: "high",
        agentContext: { includeAgentContexts: ["allAgentAssistedFlows"], excludeAgentContexts: [] },
      });
      sourcePolicy.grantControls!.builtInControls = ["block"];
      const imported = buildTenantContextFromOfflineExport({
        policies: [sourcePolicy],
        licenses: { hasEntraIdP1: true, hasEntraIdP2: true, hasIntunePlan1: false, hasWorkloadIdPremium: false, hasAgent365: true },
      });
      const p = imported.policies[0];
      assert.deepEqual(p.conditions.agentContext, sourcePolicy.conditions.agentContext);
      assert.equal(policyTargetsUsers(p), true);
      assert.equal(targetsAgentIdentities(p), false);
      const result = analyzeAllPolicies(imported);
      const review = result.findings.find((finding) => finding.title === "Assistive agents: Review agent-context policy");
      assert.equal(review?.severity, "info");
      assert.match(review?.description ?? "", /enabled.*allAgentAssistedFlows.*high.*not proof/i);
      assert.match(review?.recommendation ?? "", /WAM.*browser SSO/i);
      assert.ok(!result.findings.some((finding) => finding.policyId === p.id && /break.glass|Agent 365 license requirement/i.test(finding.title)));
      const mfaCoverage = result.findings.find((finding) => finding.category === "MFA Coverage");
      assert.ok(mfaCoverage, "agent-context scope cannot prove broad user MFA coverage");
      const mfaPolicy = { ...p, grantControls: { ...p.grantControls!, builtInControls: ["mfa"] } };
      const mfaContext = { ...imported, policies: [mfaPolicy] };
      const cisMfa = CIS_CONTROLS.find((control) => control.id === "5.2.2.1");
      assert.equal(cisMfa?.check([mfaPolicy], mfaContext).status, "fail");
      const coverage = analyzePersonaCoverage(mfaContext);
      assert.ok(!coverage.rows.flatMap((persona) => persona.controls)
        .some((control) => control.control === "require-mfa" && control.status === "present"));
      assert.ok(!analyzeTemplates(mfaContext).matches.some((match) =>
        match.matchingPolicies.some((candidate) => candidate.policy.id === p.id)));
      const disabled = { ...p, state: "disabled" as const };
      assert.ok(!analyzeAllPolicies({ ...imported, policies: [disabled] }).findings.some((finding) => finding.title === review?.title));
      const report = { ...p, state: "enabledForReportingButNotEnforced" as const };
      assert.match(analyzeAllPolicies({ ...imported, policies: [report] }).findings.find((finding) => finding.title === review?.title)?.description ?? "", /report-only/);
      const explicitAgent = {
        ...p,
        conditions: {
          ...p.conditions,
          clientApplications: {
            includeServicePrincipals: [],
            excludeServicePrincipals: [],
            includeAgentIdServicePrincipals: ["agent-principal"],
            excludeAgentIdServicePrincipals: [],
          },
        },
      };
      assert.equal(targetsAgentIdentities(explicitAgent), true);
      assert.equal(policyTargetsUsers(explicitAgent), false);
      assert.equal(targetsAgentIdentities(p), false, "agent risk alone is not an agent-identity assignment");
      const noContext = { ...p, conditions: { ...p.conditions, agentContext: undefined } };
      const missing = analyzeAllPolicies({ ...imported, policies: [noContext] }).findings;
      assert.match(missing.find((finding) => finding.title === "Assistive-agent protection: coverage unverified")?.description ?? "", /does not prove.*absent/i);

      const riskOnly = policy("risk-only-agent-field", {
        users: { ...agentPolicy.conditions.users, includeUsers: ["None"] },
        agentIdRiskLevels: "high",
      });
      const riskOnlyChecks = checkPolicyExclusions(riskOnly);
      assert.ok(riskOnlyChecks.some((finding) => finding.exclusion.id === "agent-risk-subject-unverified"));
      assert.ok(!riskOnlyChecks.some((finding) => finding.exclusion.id === "agent365-license-missing"));

      const humanAgentRisk = policy("user-scoped-agent-risk", { agentIdRiskLevels: "high" });
      assert.equal(targetsAgentIdentities(humanAgentRisk), false);
      assert.equal(policyTargetsUsers(humanAgentRisk), true);
      assert.ok(checkPolicyExclusions(humanAgentRisk)
        .some((finding) => finding.exclusion.id === "agent-risk-subject-unverified"));

      const explicitlyTargetedRiskAgent = policy("explicit-risk-agent", {
        users: { ...agentPolicy.conditions.users },
        clientApplications: {
          includeServicePrincipals: [],
          excludeServicePrincipals: [],
          includeAgentIdServicePrincipals: ["All"],
          excludeAgentIdServicePrincipals: [],
        },
        agentIdRiskLevels: "high",
      });
      explicitlyTargetedRiskAgent.grantControls!.builtInControls = ["block"];
      humanAgentRisk.grantControls!.builtInControls = ["block"];
      const templateContext = context([explicitlyTargetedRiskAgent, humanAgentRisk]);
      templateContext.licenses.hasAgent365 = true;
      const agentTemplateMatch = analyzeTemplates(templateContext).matches
        .find((match) => match.template.id === "agent-block-high-risk");
      assert.equal(agentTemplateMatch?.status, "present");
      assert.deepEqual(agentTemplateMatch?.matchingPolicies.map((match) => match.policy.id), [explicitlyTargetedRiskAgent.id]);

      const mixedAssignment = policy("agent-with-user-fields", {
        users: { ...agentPolicy.conditions.users, includeUsers: ["All"] },
        clientApplications: agentPolicy.conditions.clientApplications,
      });
      assert.ok(checkPolicyExclusions(mixedAssignment)
        .some((finding) => finding.exclusion.id === "agent-identity-user-assignment-review"));
    },
  ],
  [
    "assistive-agent history records documentation evidence rather than inventing a launch date",
    () => {
      const entry = searchConditionalAccessHistory("assistive agent").entries[0];
      assert.equal(entry.evidenceDate, "2026-12-15");
      assert.match(entry.dateMeaning ?? "", /not a verified feature release date/i);
      assert.match(entry.sourceUrl ?? "", /learn\.microsoft\.com/);
    },
  ],
  [
    "all supported agent scopes skip break-glass recommendations and scorecard penalties",
    () => {
      for (const conditions of [
        agentPolicy.conditions,
        {
          users: { ...agentPolicy.conditions.users, includeUsers: ["None"] },
          agentIdRiskLevels: "high",
          clientApplications: agentPolicy.conditions.clientApplications,
        },
        { clientApplications: { includeServicePrincipals: [], excludeServicePrincipals: [], agentIdServicePrincipalFilter: { mode: "include", rule: "test" } } },
        { users: { ...agentPolicy.conditions.users, includeUsers: ["None"] }, clientApplications: { includeServicePrincipals: ["All"], excludeServicePrincipals: [] } },
        {
          ...agentPolicy.conditions,
          users: {
            ...agentPolicy.conditions.users,
            excludeGroups: ["irrelevant-human-group"],
            excludeRoles: ["62e90394-69f5-4237-9190-012177145e10"],
          },
          applications: {
            ...agentPolicy.conditions.applications,
            includeUserActions: ["microsoft.directory/conditionalAccessPolicies/manage"],
          },
        },
      ]) {
        const p = policy("non-human", conditions);
        const source = context([p]);
        const result = analyzeAllPolicies(source);
        assert.ok(!result.findings.some((f) =>
          f.policyId === p.id && /break.?glass|emergency access/i.test(`${f.title} ${f.recommendation}`)
        ));
        assert.ok(!checkPolicyExclusions(p).some((f) => f.exclusion.id === "break-glass-missing"));
        const persona = analyzePersonaCoverage(source);
        const scorecard = buildZeroTrustScorecard(source, result, persona);
        const signal = scorecard.pillars.flatMap((pillar) => pillar.signals)
          .find((s) => s.id === "lp-break-glass");
        assert.equal(signal?.status, "n/a");
        assert.match(signal?.evidence ?? "", /Not applicable/);
        const withEmergencyFinding = buildZeroTrustScorecard(source, {
          ...result,
          findings: [...result.findings, {
            id: "synthetic-emergency-evidence",
            policyId: "tenant-wide",
            policyName: "Tenant-Wide Analysis",
            severity: "info",
            category: "Break-Glass",
            title: "Emergency access account detected",
            description: "",
            recommendation: "",
          }],
        }, persona);
        assert.equal(scorecard.overall, withEmergencyFinding.overall);
        assert.equal(scorecard.pillars[1].score, withEmergencyFinding.pillars[1].score);
      }
    },
  ],
  [
    "mixed tenants retain human break-glass guidance without including agent policies",
    () => {
      const human = policy("human-missing-exclusion");
      const source = context([human, agentPolicy]);
      const result = analyzeAllPolicies(source);
      const scorecard = buildZeroTrustScorecard(source, result, analyzePersonaCoverage(source));
      assert.notEqual(scorecard.pillars[1].signals.find((s) => s.id === "lp-break-glass")?.status, "n/a");
      assert.ok(result.findings.some((f) => f.category === "Break-Glass"));
      assert.ok(checkPolicyExclusions(human).some((f) => f.exclusion.id === "break-glass-missing"));
      assert.ok(!result.findings.some((f) =>
        f.policyId === agentPolicy.id && /break.?glass|emergency access/i.test(`${f.title} ${f.recommendation}`)
      ));
      const protectedHuman = policy("human-protected", {
        users: { ...human.conditions.users, excludeRoles: ["62e90394-69f5-4237-9190-012177145e10"] },
        applications: { ...human.conditions.applications, includeUserActions: ["microsoft.directory/conditionalAccessPolicies/manage"] },
      });
      const humanFindings = analyzeAllPolicies(context([protectedHuman])).findings;
      assert.ok(humanFindings.some((f) => f.title === "Protected Actions policy has no user exclusions - ensure break-glass access"));
      assert.ok(humanFindings.some((f) => f.category === "Privileged Role Exclusion"));
    },
  ],
  [
    "Agent 365 entitlement comes from its SKU or plan and Microsoft 365 E7 includes the prerequisite",
    () => {
      const byName = inferLicensesFromSubscribedSkus([{ skuPartNumber: "microsoft_365_e7", servicePlans: [] }]);
      const byId = inferLicensesFromSubscribedSkus([{ skuId: "9A18296A-025F-4E37-9FFA-30BF8D1CE775" }]);
      assert.equal(isLicensed(byName, "agent365"), true);
      assert.equal(isLicensed(byId, "agent365"), true);
      for (const sku of [
        { skuPartNumber: "AGENT_365" },
        { skuId: "796a6fb4-740b-4d36-bf56-9c12ca7fa069" },
        { servicePlans: [{ servicePlanId: "D0CE5EBB-9DB0-491F-B780-8973A1D815FE" }] },
      ]) {
        const alone = inferLicensesFromSubscribedSkus([sku]);
        assert.equal(alone.hasAgent365, true);
        assert.equal(isLicensed(alone, "agent365"), false);
        for (const id of ["41781fb2-bc02-4b7c-bd55-b576c07bb09d", "eec0eb4f-6444-4f95-aba0-50c24d67f998"]) {
          const paired = inferLicensesFromSubscribedSkus([sku, { servicePlans: [{ servicePlanId: id }] }]);
          assert.equal(isLicensed(paired, "agent365"), true);
        }
      }
      const suspended = inferLicensesFromSubscribedSkus([{ skuPartNumber: "MICROSOFT_365_E7", capabilityStatus: "Suspended" }]);
      assert.equal(suspended.hasAgent365, false);
      assert.equal(isLicensed(suspended, "agent365"), false);
      const warning = inferLicensesFromSubscribedSkus([{ skuPartNumber: "MICROSOFT_365_E7", capabilityStatus: "Warning" }]);
      assert.equal(isLicensed(warning, "agent365"), true);
      const inactiveBase = inferLicensesFromSubscribedSkus([
        { skuPartNumber: "AGENT_365", capabilityStatus: "Enabled" },
        { capabilityStatus: "Suspended", servicePlans: [{ servicePlanId: "41781fb2-bc02-4b7c-bd55-b576c07bb09d" }] },
      ]);
      assert.equal(isLicensed(inactiveBase, "agent365"), false);
    },
  ],
  [
    "missing Agent 365 is flagged only for active agent policies, not human or ordinary workload policies",
    () => {
      const source = context([agentPolicy, userPolicy]);
      source.licenses.hasAgent365 = false;
      source.licenseSource = "subscribedSkus";
      const result = analyzeAllPolicies(source);
      assert.ok(result.findings.some((f) => f.policyId === agentPolicy.id && f.title.includes("Agent 365 license requirement")));
      assert.ok(!result.findings.some((f) => f.policyId === userPolicy.id && f.title.includes("Agent 365")));
      const ordinaryWorkload = policy("workload", {
        clientApplications: { includeServicePrincipals: ["All"], excludeServicePrincipals: [] },
      });
      const licenseFindings = (p: ConditionalAccessPolicy) => checkPolicyExclusions(p, undefined, undefined, source)
        .filter((f) => f.exclusion.id.startsWith("agent365-license"));
      assert.equal(licenseFindings(ordinaryWorkload).length, 0);
      assert.equal(licenseFindings({ ...agentPolicy, state: "disabled" }).length, 0);
      assert.ok(licenseFindings({ ...agentPolicy, state: "enabledForReportingButNotEnforced" }).some((f) => f.exclusion.severity === "high"));
      source.licenses.hasAgent365 = true;
      assert.equal(licenseFindings(agentPolicy).length, 0);
      source.licenses.hasEntraIdP1 = false;
      source.licenses.hasEntraIdP2 = false;
      assert.match(licenseFindings(agentPolicy)[0].result.detail, /Entra ID P1/);
    },
  ],
  [
    "agent risk and blueprint filters receive the same licensing requirement",
    () => {
      const source = context([]);
      source.licenses.hasAgent365 = false;
      for (const conditions of [
        {
          users: { ...agentPolicy.conditions.users, includeUsers: ["None"] },
          agentIdRiskLevels: "high",
          clientApplications: agentPolicy.conditions.clientApplications,
        },
        { clientApplications: { includeServicePrincipals: [], excludeServicePrincipals: [], agentIdServicePrincipalFilter: { mode: "include", rule: "test" } } },
      ]) {
        const findings = checkPolicyExclusions(policy("agent-scope", conditions), undefined, undefined, source);
        assert.ok(findings.some((f) => f.exclusion.id === "agent365-license-missing"));
      }
    },
  ],
  [
    "offline SKU data uses the live detector but empty exports cannot distinguish a failed collection",
    () => {
      const e7 = buildTenantContextFromOfflineExport({
        policies: [agentPolicy],
        subscribedSkus: [{ SkuPartNumber: "MICROSOFT_365_E7", ServicePlans: [] }],
      });
      assert.equal(isLicensed(e7.licenses, "agent365"), true);
      assert.equal(checkPolicyExclusions(e7.policies[0], undefined, undefined, e7)
        .filter((f) => f.exclusion.id.startsWith("agent365-license")).length, 0);
      const empty = buildTenantContextFromOfflineExport({ policies: [agentPolicy], subscribedSkus: [] });
      assert.equal(empty.licenseSource, "inferred");
      assert.equal(empty.licenses.hasAgent365, undefined);
      assert.ok(checkPolicyExclusions(empty.policies[0], undefined, undefined, empty)
        .some((f) => f.exclusion.id === "agent365-license-unverified"));
      const liveEmpty = { ...context([agentPolicy]), licenses: inferLicensesFromSubscribedSkus([]), licenseSource: "subscribedSkus" as const };
      assert.ok(checkPolicyExclusions(agentPolicy, undefined, undefined, liveEmpty)
        .some((f) => f.exclusion.id === "agent365-license-missing"));
    },
  ],
  [
    "older or inferred license data remains unverified instead of causing an agent license penalty",
    () => {
      for (const extra of [{}, { licenses: context([]).licenses }, { licenses: { hasAgent365: true } }]) {
        const source = buildTenantContextFromOfflineExport({ policies: [agentPolicy], ...extra });
        assert.equal(source.licenses.hasAgent365, undefined);
        const findings = checkPolicyExclusions(source.policies[0], undefined, undefined, source)
          .filter((f) => f.exclusion.id.startsWith("agent365-license"));
        assert.equal(findings.length, 1);
        assert.equal(findings[0].exclusion.severity, "info");
        assert.ok(!analyzeAllPolicies(source).findings.some((f) => f.title.includes("Agent 365 license requirement")));
      }
      const explicit = buildTenantContextFromOfflineExport({
        policies: [agentPolicy], licenses: { ...context([]).licenses, hasAgent365: true },
      });
      assert.equal(isLicensed(explicit.licenses, "agent365"), true);
      const p2 = buildTenantContextFromOfflineExport({
        policies: [agentPolicy], licenses: { hasAgent365: true, hasEntraIdP2: true },
      });
      assert.equal(isLicensed(p2.licenses, "agent365"), true);
    },
  ],
  [
    "agent policies do not receive per-policy break-glass findings",
    () => {
      const result = analyzeAllPolicies(context([userPolicy, agentPolicy]));
      assert.equal(
        result.findings.some(
          (finding) =>
            finding.policyId === agentPolicy.id &&
            finding.category === "Break-Glass"
        ),
        false
      );
    },
  ],
  [
    "agent policies are excluded from tenant-wide break-glass coverage",
    () => {
      const result = analyzeAllPolicies(context([userPolicy, agentPolicy]));
      const coverage = result.findings.find(
        (finding) =>
          finding.policyId === "tenant-wide" &&
          finding.category === "Break-Glass"
      );
      assert.match(
        coverage?.title ?? "",
        /all 1 user-targeting policies ✓ \(2 total in tenant\)/
      );
    },
  ],
  [
    "agent-only tenants do not receive a missing break-glass finding",
    () => {
      const result = analyzeAllPolicies(context([agentPolicy]));
      assert.equal(
        result.findings.some((finding) => finding.category === "Break-Glass"),
        false
      );
    },
  ],
  [
    "agent-only exclusions do not identify a break-glass account",
    () => {
      const agentWithIrrelevantGroupExclusion = policy("agent-with-exclusion", {
        clientApplications: {
          includeServicePrincipals: [],
          excludeServicePrincipals: [],
          includeAgentIdServicePrincipals: ["agent-principal"],
          excludeAgentIdServicePrincipals: [],
        },
        users: {
          includeUsers: ["All"],
          excludeUsers: [],
          includeGroups: [],
          excludeGroups: ["break-glass-group"],
          includeRoles: [],
          excludeRoles: [],
        },
      });
      const result = analyzeAllPolicies(context([agentWithIrrelevantGroupExclusion]));
      assert.equal(
        result.findings.some((finding) => finding.category === "Break-Glass"),
        false
      );
    },
  ],
  [
    "documented missing-break-glass check skips agent policies",
    () => {
      const findings = checkPolicyExclusions(agentPolicy);
      assert.equal(
        findings.some(
          (finding) => finding.exclusion.id === "break-glass-missing"
        ),
        false
      );
    },
  ],
  [
    "human all-user policies still receive missing-break-glass checks",
    () => {
      const findings = checkPolicyExclusions(policy("human"));
      assert.equal(
        findings.some(
          (finding) => finding.exclusion.id === "break-glass-missing"
        ),
        true
      );
    },
  ],
  [
    "break-glass included by a plan or policy is critical, and plan rules are analyzed without being counted as policies",
    () => {
      const includeBreakGlass = { ...userPolicy.conditions.users, includeUsers: [], includeGroups: ["break-glass-group"], excludeGroups: [] };
      const source = context([userPolicy]);
      source.policyPlans = [{
        id: "plan-1",
        displayName: "Insider risk plan",
        sharedConditions: { users: includeBreakGlass },
        rules: [{ id: "rule-1", displayName: "Terms of use", state: "enabledForReportingButNotEnforced", conditions: { users: { includeUsers: ["All"], excludeUsers: [], includeGroups: [], excludeGroups: [], includeRoles: [], excludeRoles: [] } }, controls: { grantControls: userPolicy.grantControls } }],
      }];
      const result = analyzeAllPolicies(source);
      const included = result.findings.filter((f) => f.category === "Break-Glass" && /INCLUDED/.test(f.title));
      assert.deepEqual(included.map((f) => [f.severity, f.policyId]), [["critical", "plan-1"]]);
      // Rule-level exclusions hide the effect, but the plan is still wrong.
      source.policyPlans![0].rules[0].conditions = { users: userPolicy.conditions.users, applications: userPolicy.conditions.applications };
      assert.equal(analyzeAllPolicies(source).findings.find((f) => f.policyId === "plan-1")?.severity, "high");
      assert.equal(result.policyResults.length, 1);
      assert.equal(result.tenantSummary.totalPolicies, 1);
      const blocking = policy("included", { users: includeBreakGlass });
      blocking.grantControls!.builtInControls = ["block"];
      const standalone = analyzeAllPolicies(context([blocking]));
      assert.ok(standalone.findings.some((f) => f.severity === "critical" && f.policyId === "included" && /INCLUDED/.test(f.title)));
    },
  ],
  [
    "dedicated break-glass and Global Admin protection policies ask for confirmation instead of failing",
    () => {
      const globalAdmin = "62e90394-69f5-4237-9190-012177145e10";
      const dedicated = (id: string, builtInControls: string[], includeRoles: string[] = []) => {
        const p = policy(id, { users: { ...userPolicy.conditions.users, includeUsers: [], includeGroups: ["bg"], excludeGroups: [], includeRoles } });
        p.grantControls!.builtInControls = builtInControls;
        return p;
      };
      const source = context([
        dedicated("auth", ["mfa"], [globalAdmin]),
        dedicated("device", ["compliantDevice"]),
        dedicated("lockout", ["block"]),
        policy("ga", { users: { ...userPolicy.conditions.users, includeUsers: [], excludeGroups: [], includeRoles: [globalAdmin] } }),
        policy("others", { users: { ...userPolicy.conditions.users, excludeGroups: ["bg"] } }),
      ]);
      source.directoryObjects.set("bg", { id: "bg", displayName: "Breakglass accounts" } as never);
      const before = analyzeAllPolicies(source);
      const of = (result: typeof before, id: string) =>
        result.findings.find((f) => f.policyId === id && f.category === "Break-Glass");
      assert.deepEqual(["auth", "device", "lockout", "ga"].map((id) => [of(before, id)?.severity, !!of(before, id)?.confirmKey]),
        [["low", true], ["medium", true], ["critical", false], ["low", true]]);

      const after = applyConfirmations(source, before, [of(before, "auth")!.confirmKey!, of(before, "device")!.confirmKey!]);
      assert.deepEqual(["auth", "device", "lockout"].map((id) => of(after, id)?.severity), ["info", "info", "critical"]);
      assert.ok(after.overallScore >= before.overallScore);
      assert.equal(after.tenantSummary.mediumFindings, before.tenantSummary.mediumFindings - 1);
      // Tightening a confirmed policy asks again.
      source.policies[0].grantControls!.builtInControls = ["compliantDevice"];
      assert.equal(of(applyConfirmations(source, analyzeAllPolicies(source), [of(before, "auth")!.confirmKey!]), "auth")?.severity, "medium");
    },
  ],
  [
    "Microsoft-managed plan rules are reported but not scored, except a missing break-glass exclusion that is On",
    () => {
      const open = { ...userPolicy.conditions.users, excludeGroups: [] };
      const rule = (id: string, state: "enabled" | "enabledForReportingButNotEnforced") => ({
        id, displayName: `Microsoft-managed: ${id}`, state,
        conditions: { users: open, applications: userPolicy.conditions.applications },
        controls: { grantControls: { operator: "OR" as const, builtInControls: ["block"] } },
      });
      const source = context([policy("others", { users: { ...userPolicy.conditions.users, excludeGroups: ["bg"] } })]);
      source.policyPlans = [{ id: "managed", displayName: "Security Defaults", templateId: "template",
        rules: [rule("on", "enabled"), rule("trial", "enabledForReportingButNotEnforced")] }] as never;
      const scored = analyzeAllPolicies(source).findings.filter((f) => f.severity !== "info");
      assert.ok(scored.every((f) => f.policyId !== "managed/trial"));
      assert.ok(scored.some((f) => f.policyId === "managed/on" && /break-glass/i.test(f.title)));
      assert.ok(scored.every((f) => f.policyId !== "managed/on" || /break-glass/i.test(`${f.category} ${f.title}`)));
    },
  ],
];

let failed = 0;
for (const [name, run] of checks) {
  try {
    run();
    console.log(`  ok   ${name}`);
  } catch (error) {
    failed += 1;
    console.error(`  FAIL ${name}`);
    console.error(`       ${error instanceof Error ? error.message : String(error)}`);
  }
}

console.log(`\n${checks.length - failed}/${checks.length} checks passed`);
if (failed > 0) process.exit(1);
