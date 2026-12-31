/** Run: npx tsx scripts/check-policy-plan-migration-recommender.ts */

import assert from "node:assert/strict";
import { buildDraftPlanGraphPayload, recommendPolicyPlanMigrations } from "../src/lib/policy-plan-migration-recommender";
import type { ConditionalAccessPolicy, ConditionalAccessPolicyPlanWithRules, ConditionalAccessPolicyRule, NamedLocation } from "../src/lib/graph-client";
import { buildTenantContextFromOfflineExport } from "../src/lib/offline-import";
import { summarizeConditionSet, summarizeControls } from "../src/lib/policy-plan-visualizer";
import { analyzeAllPolicies } from "../src/lib/analyzer";
import { detectPlanRulePolicyConflicts } from "../src/lib/policy-plan-conflict-detector";
import { collectPlanUserIds } from "../src/lib/graph-client";
import { buildUserConditionRows } from "../src/lib/policy-plan-visualizer";
import { resolveRoleName } from "../src/lib/role-names";
import React from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { PlanCard } from "../src/components/plan-card";

// ─── Fixtures ────────────────────────────────────────────────────────────────

type PolicyOverrides = Omit<Partial<ConditionalAccessPolicy>, "conditions" | "grantControls"> & {
  users?: Partial<ConditionalAccessPolicy["conditions"]["users"]>;
  applications?: Partial<ConditionalAccessPolicy["conditions"]["applications"]>;
  conditions?: Partial<ConditionalAccessPolicy["conditions"]>;
  grantControls?: Partial<NonNullable<ConditionalAccessPolicy["grantControls"]>>;
};

let nextId = 1;

function policy(displayName: string, overrides: PolicyOverrides = {}): ConditionalAccessPolicy {
  const { users, applications, conditions, grantControls, ...rest } = overrides;
  return {
    id: `p${nextId++}`,
    displayName,
    state: "enabled",
    createdDateTime: "2026-01-01T00:00:00Z",
    modifiedDateTime: "2026-01-01T00:00:00Z",
    conditions: {
      users: {
        includeUsers: [],
        excludeUsers: [],
        includeGroups: [],
        excludeGroups: [],
        includeRoles: [],
        excludeRoles: [],
        ...users,
      },
      applications: {
        includeApplications: ["All"],
        excludeApplications: [],
        includeUserActions: [],
        includeAuthenticationContextClassReferences: [],
        ...applications,
      },
      clientAppTypes: ["browser"],
      userRiskLevels: [],
      signInRiskLevels: [],
      ...conditions,
    },
    grantControls: {
      operator: "OR",
      builtInControls: [],
      customAuthenticationFactors: [],
      termsOfUse: [],
      ...grantControls,
    },
    ...rest,
  };
}

function membersOf(policies: ConditionalAccessPolicy[], archetypeId: string): ConditionalAccessPolicy[] {
  const report = recommendPolicyPlanMigrations(policies, "auto");
  const rec = report.recommendations.find((r) => r.archetype.id === archetypeId);
  return rec ? rec.members.map((m) => m.policy) : [];
}

type Recommendation = ReturnType<typeof recommendPolicyPlanMigrations>["recommendations"][number];

/** Draft rules carry suggested names, so find them by their source policy. */
function ruleFor(rec: Recommendation | undefined, source: ConditionalAccessPolicy) {
  return rec?.draftPlan.rules.find((r) => r.id === `draft:${source.id}`);
}

function requestFor(rec: Recommendation, source: ConditionalAccessPolicy) {
  const index = rec.draftPlan.rules.findIndex((r) => r.id === `draft:${source.id}`);
  return buildDraftPlanGraphPayload(rec).createRuleRequests[index];
}

// ─── Checks ──────────────────────────────────────────────────────────────────


const checks: Array<[string, () => void]> = [
  [
    "plan targeting distinguishes GSA internet traffic, all resources and user actions",
    () => {
      const context = { namedLocations: [], servicePrincipals: new Map() };
      const gsaId = "5dc48733-b5df-475c-a49b-fa307ef00853";
      const gsa = policy("Web traffic", {
        applications: { includeApplications: [gsaId.toUpperCase()] },
      });
      assert.equal(summarizeConditionSet(gsa.conditions, context).targetApps,
        "All internet resources with Global Secure Access");
      assert.deepEqual(membersOf([gsa], "gsa-network").map((p) => p.id), [gsa.id]);

      const scoped = policy("Mixed targets", {
        applications: {
          includeApplications: ["All"],
          excludeApplications: [gsaId],
          includeUserActions: [
            "urn:user:registersecurityinfo",
            "urn:user:registerdevice",
            "urn:user:accountrecovery",
            "urn:user:futureaction",
          ],
          includeAuthenticationContextClassReferences: ["c1"],
          applicationFilter: { mode: "include", rule: "CustomSecurityAttribute.Set -eq 'yes'" },
        },
      });
      const summary = summarizeConditionSet(scoped.conditions, context);
      assert.equal(summary.targetApps,
        "All resources (1 exclusions); User actions: Register security information, Register or join devices, Account onboarding and recovery, urn:user:futureaction; Authentication contexts: c1");
      assert.ok(summary.conditions.includes("Exclude resources: All internet resources with Global Secure Access"));
      assert.ok(summary.conditions.includes("Resource filter (include): CustomSecurityAttribute.Set -eq 'yes'"));
    },
  ],
  [
    "plan cards label owners and tags and retain unresolved owner IDs",
    () => {
      const plan: ConditionalAccessPolicyPlanWithRules = {
        id: "p", displayName: "Plan", owners: ["owner-1", "unknown-owner"],
        tags: ["Identity", "Pilot"], rules: [],
      };
      const context = { namedLocations: [], servicePrincipals: new Map() };
      const card = renderToStaticMarkup(React.createElement(PlanCard, {
        plan, context,
        resolverMaps: { directoryObjects: new Map([["owner-1", { id: "owner-1", displayName: "Security team" }]]) },
        conflictsByRuleId: new Map(),
      }));
      assert.match(card, /Owners/);
      assert.match(card, /Security team, unknown-owner/);
      assert.match(card, /Tags/);
      assert.match(card, /Identity/);
      assert.match(card, /Pilot/);
      const empty = renderToStaticMarkup(React.createElement(PlanCard, {
        plan: { ...plan, owners: [], tags: undefined }, context, conflictsByRuleId: new Map(),
      }));
      assert.match(empty, /None configured/);
      assert.match(empty, /Not provided/);
    },
  ],
  [
    "plan matching distinguishes authentication flows, client apps, platforms and risk",
    () => {
      const base = policy("Standalone legacy", {
        users: { includeUsers: ["All"] },
        conditions: { clientAppTypes: ["exchangeActiveSync", "other"] },
        grantControls: { builtInControls: ["block"] },
      });
      const device = policy("Standalone device code", {
        users: { includeUsers: ["All"] },
        conditions: { clientAppTypes: ["all"], authenticationFlows: { transferMethods: "deviceCodeFlow" } },
        grantControls: { builtInControls: ["block"] },
      });
      const unknown = policy("Standalone unknown platforms", {
        users: { includeUsers: ["All"] },
        conditions: { clientAppTypes: ["all"], platforms: { includePlatforms: ["unknown"], excludePlatforms: [] } },
        grantControls: { builtInControls: ["block"] },
      });
      const risky = policy("Standalone risky users", {
        users: { includeUsers: ["All"] },
        conditions: { clientAppTypes: ["all"], userRiskLevels: ["high"] },
        grantControls: { builtInControls: ["block"] },
      });
      const rule = (id: string, p: ConditionalAccessPolicy): ConditionalAccessPolicyRule => ({
        id, displayName: `Microsoft-managed ${id}`, state: "disabled", conditions: p.conditions,
        controls: { grantControls: p.grantControls },
      });
      const plan: ConditionalAccessPolicyPlanWithRules = {
        id: "plan", displayName: "Template", templateId: "template",
        rules: [rule("device", device), rule("legacy", base), rule("unknown", unknown), rule("risk", risky)],
      };
      const matches = detectPlanRulePolicyConflicts([plan], [base, device, unknown, risky]);
      assert.deepEqual(new Map(matches.map((m) => [m.ruleId, m.matchedPolicyId])),
        new Map([["device", device.id], ["legacy", base.id], ["unknown", unknown.id], ["risk", risky.id]]));
      assert.ok(matches.every((m) => /verify|verified/i.test(m.recommendation)));
      assert.ok(matches.every((m) => !/turn off|delete/i.test(m.recommendation)));
    },
  ],
  [
    "ambiguous structural matches are not attributed and a disabled exact match stays silent",
    () => {
      const first = policy("First block", { users: { includeUsers: ["All"] }, grantControls: { builtInControls: ["block"] } });
      const second = { ...first, id: "another", displayName: "Second block" };
      const rule: ConditionalAccessPolicyRule = {
        id: "rule", displayName: "Template block", state: "enabled",
        conditions: first.conditions, controls: { grantControls: first.grantControls },
      };
      const plan = { id: "plan", displayName: "Plan", rules: [rule] };
      assert.deepEqual(detectPlanRulePolicyConflicts([plan], [first, second]), []);
      assert.deepEqual(detectPlanRulePolicyConflicts([
        { ...plan, rules: [rule, { ...rule, id: "rule-2", displayName: "Another template block" }] },
      ], [first]), []);
      assert.deepEqual(detectPlanRulePolicyConflicts(
        [{ ...plan, rules: [{ ...rule, displayName: first.displayName }] }],
        [{ ...first, state: "disabled" }, second],
      ), []);
      assert.deepEqual(detectPlanRulePolicyConflicts(
        [{ ...plan, rules: [{ ...rule, displayName: first.displayName }] }],
        [first, { ...second, displayName: first.displayName }],
      ), []);
    },
  ],
  [
    "agent and assistive policies with the same risk and controls are not structurally equated",
    () => {
      const assistive = policy("User-scoped agent risk", {
        users: { includeUsers: ["All"] },
        conditions: {
          agentIdRiskLevels: "high",
          agentContext: { includeAgentContexts: ["allAgentAssistedFlows"], excludeAgentContexts: [] },
        },
        grantControls: { builtInControls: ["block"] },
      });
      const agentConditions: ConditionalAccessPolicy["conditions"] = {
        ...assistive.conditions,
        users: { ...assistive.conditions.users, includeUsers: ["None"] },
        agentContext: undefined,
        clientApplications: {
          includeServicePrincipals: [],
          excludeServicePrincipals: [],
          includeAgentIdServicePrincipals: ["All"],
          excludeAgentIdServicePrincipals: [],
        },
      };
      const agentRule: ConditionalAccessPolicyRule = {
        id: "agent-rule",
        displayName: "Agent risk rule",
        state: "enabled",
        conditions: agentConditions,
        controls: { grantControls: assistive.grantControls },
      };
      const plan: ConditionalAccessPolicyPlanWithRules = {
        id: "agent-plan",
        displayName: "Agent plan",
        rules: [agentRule],
      };
      assert.deepEqual(detectPlanRulePolicyConflicts([plan], [assistive]), []);
    },
  ],
  [
    "policy and plan displays show guest targets, flows, terms and resolved plan identities",
    () => {
      const guest = { guestOrExternalUserTypes: "b2bCollaborationGuest", externalTenants: { membershipKind: "all" } };
      const source = policy("Guest flow", {
        users: { includeGuestsOrExternalUsers: guest, excludeGroups: ["group-1"] },
        conditions: { authenticationFlows: { transferMethods: "deviceCodeFlow" } },
        grantControls: { termsOfUse: ["terms-1"] },
      });
      const context = buildTenantContextFromOfflineExport({ policies: [source] });
      const visual = analyzeAllPolicies(context).policyResults[0].visualization;
      const planVisual = summarizeConditionSet(source.conditions, context);
      assert.equal(visual.targetUsers, "B2B Collaboration guests");
      assert.equal(planVisual.targetUsers, visual.targetUsers);
      assert.ok(visual.conditions.includes("Authentication flows: Device code flow"));
      assert.ok(planVisual.conditions.includes("Authentication flows: Device code flow"));
      assert.deepEqual(visual.grantControls, ["📄 Accept terms of use"]);
      assert.deepEqual(summarizeControls({ grantControls: source.grantControls }).grantControls, visual.grantControls);
      const rows = buildUserConditionRows(source.conditions.users, {
        directoryObjects: new Map([["group-1", { id: "group-1", displayName: "Emergency Access" }]]),
      });
      assert.ok(rows.some(([label, value]) => label === "Exclude Groups" && value === "Emergency Access"));
      assert.ok(rows.some(([label, value]) => label === "Include Guests" && value.includes("B2B Collaboration")));
      const plan: ConditionalAccessPolicyPlanWithRules = {
        id: "p", displayName: "Plan", sharedConditions: { users: source.conditions.users },
        rules: [{ id: "r", displayName: "Rule", state: "enabled", conditions: { users: { ...source.conditions.users, excludeGroups: ["group-2"] } } }],
      };
      assert.ok(collectPlanUserIds([plan]).includes("group-1"));
      assert.ok(collectPlanUserIds([plan]).includes("group-2"));
      assert.equal(resolveRoleName("3a2c62db-5318-420d-8d74-23affee5d9d5"), "Intune Administrator");
      const card = renderToStaticMarkup(React.createElement(PlanCard, {
        plan: { ...plan, sharedConditions: source.conditions }, context,
        resolverMaps: { directoryObjects: new Map([["group-1", { id: "group-1", displayName: "Emergency Access" }]]) },
        conflictsByRuleId: new Map(),
      }));
      assert.match(card, /Emergency Access/);
      assert.match(card, /B2B Collaboration guests/);
      assert.match(card, /Authentication flows: Device code flow/);
      assert.equal(summarizeConditionSet({
        users: { ...source.conditions.users, includeUsers: ["GuestsOrExternalUsers"], includeGuestsOrExternalUsers: { guestOrExternalUserTypes: "all" } },
      }, context).targetUsers, "All guest / external user types");
    },
  ],
  [
    "enabled GSA filtering profiles are shown, grouped, and preserved in plan drafts",
    () => {
      const active = policy("Traffic controls", {
        sessionControls: { globalSecureAccessFilteringProfile: { isEnabled: true, profileId: "profile-1" } },
      });
      const disabled = policy("Other traffic controls", {
        sessionControls: { globalSecureAccessFilteringProfile: { isEnabled: false, profileId: "profile-2" } },
      });
      const missingId = policy("Another traffic control", {
        sessionControls: { globalSecureAccessFilteringProfile: { isEnabled: true } },
      });
      for (const mode of ["auto", "tier", "persona"] as const) {
        const recommendation = recommendPolicyPlanMigrations([active, disabled, missingId], mode)
          .recommendations.find((r) => r.archetype.id === "gsa-network");
        assert.deepEqual(new Set(recommendation?.members.map((m) => m.policy.id)), new Set([active.id, missingId.id]));
        const rule = ruleFor(recommendation, active);
        assert.deepEqual(rule?.controls?.sessionControls, active.sessionControls);
      }
      assert.deepEqual(summarizeControls({ sessionControls: active.sessionControls }).sessionControls,
        ["Global Secure Access filtering profile: profile-1"]);
      assert.deepEqual(summarizeControls({ sessionControls: disabled.sessionControls }).sessionControls, []);
      assert.deepEqual(summarizeControls({ sessionControls: missingId.sessionControls }).sessionControls,
        ["Global Secure Access filtering profile: profile ID unavailable"]);
      const context = buildTenantContextFromOfflineExport({ conditionalAccessPolicies: [active] });
      const visualization = analyzeAllPolicies(context).policyResults[0].visualization;
      assert.ok(visualization.sessionControls.includes("Global Secure Access filtering profile: profile-1"));
    },
  ],
  [
    "tier mode: All users + All apps lands in 'foundational'",
    () => {
      const p = policy("Contoso - Baseline MFA", {
        users: { includeUsers: ["All"] },
        grantControls: { builtInControls: ["mfa"] },
      });
      const report = recommendPolicyPlanMigrations([p], "tier");
      const rec = report.recommendations.find((r) => r.archetype.id === "foundational");
      assert.ok(rec, "expected a 'foundational' recommendation");
      assert.ok(rec!.members.some((m) => m.policy.id === p.id));
    },
  ],

  [
    "persona mode: non-foundation CA101-Admins naming lands in 'admins'",
    () => {
      const p = policy("CA101-Admins-Identity-MFA-AnyApp", {
        users: { includeGroups: ["admins-group"] },
        grantControls: { builtInControls: ["mfa"] },
      });
      const report = recommendPolicyPlanMigrations([p], "persona");
      const rec = report.recommendations.find((r) => r.archetype.id === "admins");
      assert.ok(rec, "expected an 'admins' persona recommendation");
      assert.ok(rec!.members.some((m) => m.policy.id === p.id));
    },
  ],

  [
    "auto mode: risk policies group together before persona and device signals",
    () => {
      const device = policy("CA101-Admins-RequireMFA", {
        users: { includeGroups: ["admins-group"] },
        grantControls: { builtInControls: ["mfa"] },
      });
      const risky = policy("CA201-Internals-Block-HighRiskUser", {
        users: { includeGroups: ["internal-group"] },
        conditions: { userRiskLevels: ["high"] },
        grantControls: { builtInControls: ["block"] },
      });
      const kenneth = policy("CAU008-All Grant Require Phishing Resistant MFA for Admins", {
        users: { includeGroups: ["admins-group"] },
        grantControls: { builtInControls: ["mfa"] },
      });
      const report = recommendPolicyPlanMigrations([device, risky, kenneth], "auto");
      const adminsRec = report.recommendations.find((r) => r.archetype.id === "admins");
      assert.ok(adminsRec);
      assert.deepEqual(new Set(adminsRec.members.map((m) => m.policy.id)), new Set([device.id, kenneth.id]));
      assert.equal(adminsRec.strategy, "persona");
      assert.ok(report.recommendations.find((r) => r.archetype.id === "risk-based")?.members.some((m) => m.policy.id === risky.id));
    },
  ],
  [
    "auto mode: baseline category and global policies use their intended structural groups",
    () => {
      const baseline = policy("IAC - Baseline - Require Compliant Device", {
        users: { includeUsers: ["All"] },
        grantControls: { builtInControls: ["compliantDevice"] },
      });
      const global = policy("IAC - Global - Require MFA", {
        users: { includeUsers: ["All"] },
        grantControls: { builtInControls: ["mfa"] },
      });
      assert.deepEqual(membersOf([baseline], "device-compliance").map((p) => p.id), [baseline.id]);
      assert.deepEqual(membersOf([global], "foundational").map((p) => p.id), [global.id]);
      const tierWithPersonaWord = policy("IAC - P2 - Block High Risk Agent", {
        users: { includeGroups: ["demo"] },
        conditions: { agentIdRiskLevels: "high" },
        grantControls: { builtInControls: ["block"] },
      });
      assert.deepEqual(membersOf([tierWithPersonaWord], "agent-identities").map((p) => p.id), []);
      assert.deepEqual(membersOf([tierWithPersonaWord], "risk-based").map((p) => p.id), [tierWithPersonaWord.id]);
      const kenneth = policy("CAD001-O365 Grant macOS access for All users when Compliant", {
        users: { includeUsers: ["All"] },
        grantControls: { builtInControls: ["compliantDevice"] },
      });
      const report = recommendPolicyPlanMigrations([kenneth], "auto", [], undefined, undefined, "Contoso");
      const [rec] = report.recommendations;
      assert.equal(rec.draftPlan.displayName, "Contoso - Plan - Intune - DeviceCompliance");
      assert.equal(ruleFor(rec, kenneth)?.displayName, "INTUNE - GRANT - ManagedDevice - AllUsers");
      // Device compliance as one of several alternatives doesn't make it an Intune rule.
      const either = policy("Contoso - MFA or compliant", {
        users: { includeUsers: ["All"] },
        grantControls: { builtInControls: ["mfa", "compliantDevice"] },
      });
      assert.deepEqual(membersOf([either], "device-compliance"), []);
    },
  ],
  [
    "agent, workload, network and user risk policies stay in separate plans in every mode",
    () => {
      const agentRisk = policy("IAC - AGENT - BLOCK - AgentRisk", {
        users: { includeUsers: ["None"], excludeGroups: ["agent-exclusion"] },
        conditions: {
          agentIdRiskLevels: "high",
          servicePrincipalRiskLevels: ["high"],
          clientApplications: {
            includeServicePrincipals: [],
            excludeServicePrincipals: [],
            includeAgentIdServicePrincipals: ["All"],
            excludeAgentIdServicePrincipals: [],
          },
        },
        grantControls: { builtInControls: ["block"] },
      });
      const agentPrincipal = policy("Contoso - GSA - Protect identity", {
        conditions: { clientApplications: {
          includeServicePrincipals: ["sp"], excludeServicePrincipals: [],
          includeAgentIdServicePrincipals: ["agent"], excludeAgentIdServicePrincipals: ["excluded-agent"],
        } },
        grantControls: { builtInControls: ["block"] },
      });
      const agentFilter = policy("IAC - P2 - Filtered identities", {
        conditions: { clientApplications: {
          includeServicePrincipals: [], excludeServicePrincipals: [],
          agentIdServicePrincipalFilter: { mode: "include", rule: 'agent.environment -eq "prod"' },
        } },
        grantControls: { builtInControls: ["block"] },
      });
      const copilotAgent = policy("CA501-CopilotAgents-Block", {
        conditions: { clientApplications: {
          includeServicePrincipals: [], excludeServicePrincipals: [],
          includeAgentIdServicePrincipals: ["All"], excludeAgentIdServicePrincipals: [],
        } },
        grantControls: { builtInControls: ["block"] },
      });
      const workloadRisk = policy("IAC - P2 - Block service principal risk", {
        conditions: { servicePrincipalRiskLevels: ["high"] }, grantControls: { builtInControls: ["block"] },
      });
      const workloadFilter = policy("IAC - WORKLOAD - Block", {
        conditions: { clientApplications: {
          includeServicePrincipals: [], excludeServicePrincipals: ["excluded-sp"],
          servicePrincipalFilter: { mode: "include", rule: 'servicePrincipal.appId -eq "app"' },
        } },
        grantControls: { builtInControls: ["block"] },
      });
      const namedNetwork = policy("IAC - GSA - Require MFA", {
        users: { includeUsers: ["All"] }, grantControls: { builtInControls: ["mfa"] },
      });
      const normalRisk = policy("IAC - P2 - User Risk", {
        users: { includeUsers: ["All"] }, conditions: { userRiskLevels: ["high"] },
        grantControls: { builtInControls: ["block"] },
      });
      const excludedAgentOnly = policy("IAC - GLOBAL - MFA", {
        users: { includeUsers: ["All"] },
        conditions: { clientApplications: {
          includeServicePrincipals: [], excludeServicePrincipals: [], excludeAgentIdServicePrincipals: ["agent"],
        } },
        grantControls: { builtInControls: ["mfa"] },
      });
      const expected = new Map([
        ["agent-identities", [agentRisk, agentPrincipal, agentFilter, copilotAgent]],
        ["workloadidentities", [workloadRisk, workloadFilter]],
        ["gsa-network", [namedNetwork]],
        ["risk-based", [normalRisk]],
        ["foundational", [excludedAgentOnly]],
      ]);
      const policies = [...expected.values()].flat();
      const plans: ConditionalAccessPolicyPlanWithRules[] = [
        { id: "agent-plan", displayName: "IAC - Plan - Agents", rules: [] },
        { id: "workload-plan", displayName: "IAC - Plan - Workload Identity", rules: [] },
        { id: "gsa-plan", displayName: "IAC - Plan - GSA", rules: [] },
        { id: "foundation-plan", displayName: "IAC - Plan - Foundation", rules: [{
          id: "old-agent", displayName: agentRisk.displayName, state: "enabledForReportingButNotEnforced",
        }] },
      ];
      for (const mode of ["auto", "tier", "persona"] as const) {
        const report = recommendPolicyPlanMigrations(policies, mode, plans);
        for (const [id, sources] of expected) {
          const rec = report.recommendations.find((r) => r.archetype.id === id);
          assert.ok(rec, `${mode}: missing ${id}`);
          assert.deepEqual(new Set(rec.members.map((m) => m.policy.id)), new Set(sources.map((p) => p.id)), `${mode}: ${id}`);
          for (const source of sources) {
            const rule: ConditionalAccessPolicyRule | undefined = ruleFor(rec, source);
            assert.deepEqual(rule?.conditions?.users, source.conditions.users);
            assert.deepEqual(rule?.conditions?.applications, source.conditions.applications);
            assert.deepEqual(rule?.controls?.grantControls, source.grantControls);
            for (const key of ["clientApplications", "agentIdRiskLevels", "servicePrincipalRiskLevels"] as const) {
              assert.deepEqual(rule?.conditions?.[key] ?? rec.draftPlan.sharedConditions?.[key], source.conditions[key], `${mode}: ${key}`);
            }
          }
        }
        const members = report.recommendations.flatMap((r) => r.members.map((m) => m.policy.id));
        assert.equal(new Set(members).size, policies.length, `${mode}: every policy must appear exactly once`);
        assert.equal(members.length, policies.length);
        assert.equal(report.recommendations.find((r) => r.archetype.id === "agent-identities")?.existingPlan?.id, "agent-plan");
        assert.equal(report.recommendations.find((r) => r.archetype.id === "workloadidentities")?.existingPlan?.id, "workload-plan");
        assert.equal(report.recommendations.find((r) => r.archetype.id === "gsa-network")?.existingPlan?.id, "gsa-plan");
      }
    },
  ],
  [
    "GSA grouping requires explicit names, GSA resources or compliant-network locations",
    () => {
      const locations: NamedLocation[] = [
        { id: "gsa-location", displayName: "Compliant network", "@odata.type": "#microsoft.graph.compliantNetworkNamedLocation" },
        { id: "office-ip", displayName: "Office IPs", "@odata.type": "#microsoft.graph.ipNamedLocation" },
        { id: "country", displayName: "Allowed countries", "@odata.type": "#microsoft.graph.countryNamedLocation" },
      ];
      const compliantNetwork = policy("Contoso - P2 - Block outside network", {
        conditions: { locations: { includeLocations: ["All"], excludeLocations: ["GSA-LOCATION"] }, signInRiskLevels: ["high"] },
        grantControls: { builtInControls: ["block"] },
      });
      const ipNetwork = policy("Contoso - Restrict access", {
        conditions: { locations: { includeLocations: ["office-ip"], excludeLocations: [] } },
        grantControls: { builtInControls: ["block"] },
      });
      const trusted = policy("Contoso - Block outside trusted", {
        conditions: { locations: { includeLocations: ["All"], excludeLocations: ["AllTrusted"] } },
        grantControls: { builtInControls: ["block"] },
      });
      const countries = policy("IAC - GLOBAL - BLOCK - Countries not Allowed", {
        users: { includeUsers: ["All"] },
        conditions: { locations: { includeLocations: ["All"], excludeLocations: ["country", "office-ip"] } },
        grantControls: { builtInControls: ["block"] },
      });
      const ztca = policy("IAC - ZTCA - INTUNE - BLOCK - ExcludeTrustedLocation", {
        users: { includeUsers: ["All"] },
        conditions: { locations: { includeLocations: ["All"], excludeLocations: ["AllTrusted"] } },
        grantControls: { builtInControls: ["block"] },
      });
      const intune = policy("IAC - INTUNE - GRANT - RequireCompliantDevice", {
        users: { includeUsers: ["All"] },
        conditions: { locations: { includeLocations: ["All"], excludeLocations: ["AllTrusted"] } },
        grantControls: { builtInControls: ["compliantDevice", "domainJoinedDevice"] },
      });
      const trustedNetworkName = policy("Contoso - Block outside trusted networks", {
        conditions: { locations: { includeLocations: ["All"], excludeLocations: ["AllTrusted"] } },
        grantControls: { builtInControls: ["block"] },
      });
      const mixedLocations = policy("Contoso - Country and network restriction", {
        conditions: { locations: { includeLocations: ["country"], excludeLocations: ["gsa-location"] } },
        grantControls: { builtInControls: ["block"] },
      });
      const namedGsa = policy("CATech - DEMO - GSA - Block - NonCompliantNetwork", {
        grantControls: { builtInControls: ["block"] },
      });
      const namedCompliantNetwork = policy("Contoso - Block - NonCompliantNetwork", {
        grantControls: { builtInControls: ["block"] },
      });
      const gsaResource = policy("Contoso - Secure traffic", {
        applications: { includeApplications: ["GSA-APP"] }, grantControls: { builtInControls: ["mfa"] },
      });
      const gsaResourceExcluded = policy("Contoso - Exclude internet access", {
        users: { includeUsers: ["All"] }, applications: { excludeApplications: ["gsa-app"] },
        grantControls: { builtInControls: ["mfa"] },
      });
      const maps = { servicePrincipals: new Map([["gsa-app", {
        id: "gsa-sp", displayName: "Internet resources with Global Secure Access",
      }]]) };
      const oldGsaPlan: ConditionalAccessPolicyPlanWithRules = {
        id: "gsa-plan", displayName: "IAC - Plan - GSA", rules: [
          { id: "intune-rule", displayName: intune.displayName, state: "enabledForReportingButNotEnforced" },
        ],
      };
      const genericNetworkPlan: ConditionalAccessPolicyPlanWithRules = {
        id: "network-plan", displayName: "IAC - Plan - Network", rules: [
          { id: "gsa-rule", displayName: namedGsa.displayName, state: "enabledForReportingButNotEnforced" },
        ],
      };
      const policies = [compliantNetwork, ipNetwork, trusted, countries, ztca, intune, trustedNetworkName, mixedLocations, namedGsa, namedCompliantNetwork, gsaResource, gsaResourceExcluded];
      for (const mode of ["auto", "tier", "persona"] as const) {
        const report = recommendPolicyPlanMigrations(policies, mode, [oldGsaPlan], maps, locations);
        const network = report.recommendations.find((r) => r.archetype.id === "gsa-network");
        assert.deepEqual(new Set(network?.members.map((m) => m.policy.id)), new Set([compliantNetwork.id, mixedLocations.id, namedGsa.id, namedCompliantNetwork.id, gsaResource.id]));
        assert.ok(report.recommendations.find((r) => r.archetype.id === "foundational")?.members.some((m) => m.policy.id === countries.id));
        assert.ok(report.recommendations.find((r) => r.archetype.id === "ztca")?.members.some((m) => m.policy.id === ztca.id));
        if (mode !== "persona") {
          assert.ok(report.recommendations.find((r) => r.archetype.id === "device-compliance")?.members.some((m) => m.policy.id === intune.id));
        }
        for (const source of [compliantNetwork, mixedLocations]) {
          const rule = ruleFor(network, source);
          assert.deepEqual(rule?.conditions?.locations ?? network?.draftPlan.sharedConditions?.locations, source.conditions.locations);
        }
        const genericPlanReport = recommendPolicyPlanMigrations([namedGsa], mode, [genericNetworkPlan]);
        assert.equal(genericPlanReport.recommendations.find((r) => r.archetype.id === "gsa-network")?.existingPlan, undefined);
      }
    },
  ],
  [
    "drafts and copied requests retain each policy's grant and session controls",
    () => {
      const session = { persistentBrowser: { isEnabled: true, mode: "never" } };
      const a = policy("CA101-Admins-MFA", { conditions: { userRiskLevels: ["high"] }, grantControls: { builtInControls: ["mfa"] }, sessionControls: session });
      const b = policy("CA102-Admins-MFA", { conditions: { userRiskLevels: ["high"] }, grantControls: { builtInControls: ["mfa"] }, sessionControls: session });
      const c = policy("CA103-Admins-Device", {
        conditions: { userRiskLevels: ["high"] },
        grantControls: { builtInControls: ["compliantDevice"] },
        sessionControls: { persistentBrowser: { isEnabled: true, mode: "always" } },
      });
      for (const policies of [[a], [a, b], [a, b, c]]) {
        const rec = recommendPolicyPlanMigrations(policies, "auto").recommendations[0];
        const payload = buildDraftPlanGraphPayload(rec);
        for (const source of policies) {
          const rule = ruleFor(rec, source);
          const body = requestFor(rec, source)?.body;
          assert.deepEqual(rule?.controls?.grantControls, source.grantControls);
          assert.deepEqual(rule?.controls?.sessionControls, source.sessionControls);
          assert.deepEqual(body?.controls, rule?.controls);
          assert.equal(body?.state, "enabledForReportingButNotEnforced");
        }
      }
    },
  ],
  [
    "foundation keeps tenant-wide controls; admin MFA and P2 have separate plans",
    () => {
      const all = { includeUsers: ["All"] };
      const legacy = policy("IAC - GLOBAL - BLOCK - Legacy Authentication", {
        users: all, conditions: { clientAppTypes: ["exchangeActiveSync", "other"] },
        grantControls: { builtInControls: ["block"] },
      });
      const deviceCode = policy("IAC - GLOBAL - BLOCK - Device Code Auth Flow", {
        users: all, conditions: { authenticationFlows: { transferMethods: "deviceCodeFlow" } },
        grantControls: { builtInControls: ["block"] },
      });
      const mfa = policy("IAC - GLOBAL - GRANT - MFA - AllUsers", {
        users: all, grantControls: { builtInControls: ["mfa"] },
      });
      const admins = policy("IAC - GLOBAL - GRANT - MFA - AllAdmins", {
        users: { includeRoles: ["admin-role"] },
        grantControls: { authenticationStrength: { id: "strength", displayName: "Phishing-resistant" } },
      });
      const adminMfa = policy("IAC - GLOBAL - GRANT - MFA - Admins", {
        users: { includeGroups: ["admins"] }, grantControls: { builtInControls: ["mfa"] },
      });
      const risk = policy("IAC - P2 - GLOBAL - GRANT - Risk", {
        users: all, conditions: { userRiskLevels: ["high"] }, grantControls: { builtInControls: ["mfa"] },
      });
      const namedP2 = policy("IAC - P2 - GLOBAL - BLOCK - Review", {
        users: all, grantControls: { builtInControls: ["block"] },
      });
      const riskyAdmin = policy("IAC - P2 - MFA - AllAdmins", {
        users: { includeRoles: ["admin-role"] }, conditions: { userRiskLevels: ["high"] },
        grantControls: { builtInControls: ["mfa"] },
      });
      const broadlyScopedAdminName = policy("IAC - GLOBAL - MFA - AllAdmins", {
        users: all, grantControls: { builtInControls: ["mfa"] },
      });
      for (const mode of ["auto", "tier", "persona"] as const) {
        const report = recommendPolicyPlanMigrations([legacy, deviceCode, mfa, admins, adminMfa, risk, namedP2, riskyAdmin, broadlyScopedAdminName], mode);
        const foundation = report.recommendations.find((r) => r.archetype.id === "foundational");
        const adminPlan = report.recommendations.find((r) => r.archetype.id === "admins");
        const p2 = report.recommendations.find((r) => r.archetype.id === "risk-based");
        assert.deepEqual(new Set(foundation?.members.map((m) => m.policy.id)), new Set([legacy.id, deviceCode.id, mfa.id, broadlyScopedAdminName.id]));
        assert.deepEqual(new Set(adminPlan?.members.map((m) => m.policy.id)), new Set([admins.id, adminMfa.id]));
        assert.deepEqual(new Set(p2?.members.map((m) => m.policy.id)), new Set([risk.id, namedP2.id, riskyAdmin.id]));
      }
    },
  ],
  [
    "special-purpose authentication strength and ZTCA policies are not treated as Foundation",
    () => {
      const sms = policy("CATech - DEMO - SMS Retirement", {
        users: { includeUsers: ["All"] },
        grantControls: { authenticationStrength: { id: "sms-strength", displayName: "SMS - Deprecation" } },
      });
      const ztca = policy("IAC - ZTCA - INTUNE - BLOCK - AllApps - ExcludeTrustedLocation", {
        users: { includeUsers: ["All"] },
        conditions: { locations: { includeLocations: ["All"], excludeLocations: ["AllTrusted"] } },
        grantControls: { builtInControls: ["block"] },
      });
      const locationMfa = policy("Contoso - MFA outside trusted networks", {
        users: { includeUsers: ["All"] },
        conditions: { locations: { includeLocations: ["All"], excludeLocations: ["AllTrusted"] } },
        grantControls: { builtInControls: ["mfa"] },
      });
      const report = recommendPolicyPlanMigrations([sms, ztca, locationMfa], "auto");
      assert.deepEqual(report.recommendations.find((r) => r.archetype.id === "auth-strength")?.members.map((m) => m.policy.id), [sms.id]);
      assert.deepEqual(report.recommendations.find((r) => r.archetype.id === "ztca")?.members.map((m) => m.policy.id), [ztca.id]);
      assert.ok(!report.recommendations.find((r) => r.archetype.id === "foundational")?.members.some((m) => m.policy.id === locationMfa.id));
      for (const mode of ["tier", "persona"] as const) {
        const other = recommendPolicyPlanMigrations([sms, ztca], mode);
        assert.ok(other.recommendations.find((r) => r.archetype.id === "ztca")?.members.some((m) => m.policy.id === ztca.id));
        assert.ok(!other.recommendations.find((r) => r.archetype.id === "foundational")?.members.some((m) => m.policy.id === sms.id));
      }
    },
  ],
  [
    "existing plans guide candidates without treating heuristic rule matches as certain",
    () => {
      const existing = policy("IAC - GLOBAL - GRANT - MFA - AllUsers", {
        users: { includeUsers: ["All"] }, grantControls: { builtInControls: ["mfa"] },
      });
      const admin = policy("IAC - GLOBAL - GRANT - MFA - AllAdmins", {
        users: { includeRoles: ["admin-role"] }, grantControls: { builtInControls: ["mfa"] },
      });
      const plan: ConditionalAccessPolicyPlanWithRules = {
        id: "existing-foundation", displayName: "CATech - Plan - Foundation", rules: [
          { id: "rule-1", displayName: existing.displayName, state: "enabledForReportingButNotEnforced",
            conditions: existing.conditions, controls: { grantControls: existing.grantControls } },
          { id: "rule-2", displayName: admin.displayName, state: "enabledForReportingButNotEnforced",
            conditions: admin.conditions, controls: { grantControls: admin.grantControls } },
        ],
      };
      const report = recommendPolicyPlanMigrations([existing, admin], "auto", [plan]);
      const rec = report.recommendations.find((r) => r.archetype.id === "foundational");
      assert.ok(rec);
      assert.equal(rec.existingPlan?.id, plan.id);
      assert.throws(() => buildDraftPlanGraphPayload(rec), /not a create-plan payload/);
      assert.equal(rec.existingRuleMatches.find((m) => m.matchedPolicyId === existing.id)?.matchType, "exact-name");
      const adminRec = report.recommendations.find((r) => r.archetype.id === "admins");
      assert.ok(adminRec?.members.some((m) => m.policy.id === admin.id));
      assert.ok(adminRec?.existingRuleMatches.some((m) => m.matchedPolicyId === admin.id && m.planId === plan.id));
      const adminPlan: ConditionalAccessPolicyPlanWithRules = {
        id: "existing-admins", displayName: "CATech - Plan - Admins", rules: [],
      };
      const withAdminPlan = recommendPolicyPlanMigrations([admin], "auto", [plan, adminPlan]);
      assert.equal(withAdminPlan.recommendations.find((r) => r.archetype.id === "admins")?.existingPlan?.id, adminPlan.id);
      const ambiguous = recommendPolicyPlanMigrations([existing], "auto", [plan, { ...plan, id: "second" }]).recommendations[0];
      assert.equal(ambiguous.existingPlan, undefined);
    },
  ],
  [
    "all-user and all-resource targeting stays on rules; only common resolved break-glass is shared",
    () => {
      const a = policy("IAC - GLOBAL - GRANT - MFA - AllUsers", {
        users: { includeUsers: ["All"], excludeGroups: ["BG", "only-a"] },
        grantControls: { builtInControls: ["mfa"] },
      });
      const b = policy("IAC - GLOBAL - BLOCK - Countries not Allowed", {
        users: { includeUsers: ["All"], excludeGroups: ["bg", "only-b"] },
        conditions: { locations: { includeLocations: ["All"], excludeLocations: ["AllTrusted"] } },
        grantControls: { builtInControls: ["block"] },
      });
      const maps = { directoryObjects: new Map([["bg", { id: "BG", displayName: "Emergency Access" }]]) };
      const rec = recommendPolicyPlanMigrations([a, b], "auto", [], maps).recommendations[0];
      assert.deepEqual(rec.draftPlan.sharedConditions?.users?.excludeGroups, ["BG"]);
      assert.deepEqual(rec.draftPlan.sharedConditions?.users?.includeUsers, []);
      assert.equal(rec.draftPlan.sharedConditions?.applications, undefined);
      for (const source of [a, b]) {
        const rule = ruleFor(rec, source);
        assert.deepEqual(rule?.conditions?.applications, source.conditions.applications);
        assert.deepEqual(rule?.conditions?.users?.includeUsers, source.conditions.users.includeUsers);
        assert.deepEqual(rule?.conditions?.users?.includeRoles, source.conditions.users.includeRoles);
        assert.deepEqual(rule?.conditions?.users?.excludeGroups, source.conditions.users.excludeGroups.filter((id) => id.toLowerCase() !== "bg"));
      }
      const missing = { ...b, conditions: { ...b.conditions, users: { ...b.conditions.users, excludeGroups: ["only-b"] } } };
      const noCommon = recommendPolicyPlanMigrations([a, missing], "auto", [], maps).recommendations[0];
      assert.equal(noCommon.draftPlan.sharedConditions?.users, undefined);
      assert.deepEqual(ruleFor(noCommon, a)?.conditions?.users?.excludeGroups, ["BG", "only-a"]);
      const unresolved = recommendPolicyPlanMigrations([a, b], "auto").recommendations[0];
      assert.equal(unresolved.draftPlan.sharedConditions?.users, undefined);
    },
  ],
  [
    "draft conditions keep workload targeting on rules and preserve authentication-flow scopes",
    () => {
      const workload = { includeServicePrincipals: ["sp-1"], excludeServicePrincipals: [], includeAgentIdServicePrincipals: ["agent-1"] };
      const a = policy("CA101-Admins-one", { conditions: { clientApplications: workload, authenticationFlows: { transferMethods: "deviceCodeFlow" } } });
      const b = policy("CA102-Admins-two", { conditions: { clientApplications: workload, authenticationFlows: { transferMethods: "authenticationTransfer" } } });
      const rec = recommendPolicyPlanMigrations([a, b], "auto").recommendations[0];
      const payload = buildDraftPlanGraphPayload(rec);
      assert.equal(payload.createPlanRequest.body.sharedConditions?.clientApplications, undefined);
      assert.equal(payload.createPlanRequest.body.sharedConditions?.authenticationFlows, undefined);
      for (const source of [a, b]) {
        const rule = requestFor(rec, source);
        assert.deepEqual(rule?.body.conditions?.clientApplications, workload);
        assert.deepEqual(rule?.body.conditions?.authenticationFlows, source.conditions.authenticationFlows);
      }
      const single = recommendPolicyPlanMigrations([a], "auto").recommendations[0];
      assert.deepEqual(single.draftPlan.sharedConditions?.authenticationFlows, a.conditions.authenticationFlows);
      const differingWorkload = policy("CA103-Admins-three", {
        conditions: { clientApplications: { ...workload, includeServicePrincipals: ["sp-2"] } },
      });
      const mixed = recommendPolicyPlanMigrations([a, differingWorkload], "auto").recommendations[0];
      assert.equal(mixed.draftPlan.sharedConditions?.clientApplications, undefined);
      assert.deepEqual(ruleFor(mixed, a)?.conditions?.clientApplications, workload);
    },
  ],
  [
    "offline import preserves agent identity targeting and risk",
    () => {
      const source = policy("CA501-Agents-Risk", {
        conditions: {
          clientApplications: {
            includeServicePrincipals: [], excludeServicePrincipals: [], includeAgentIdServicePrincipals: ["agent-1"],
            excludeAgentIdServicePrincipals: ["agent-2"],
            agentIdServicePrincipalFilter: { mode: "include", rule: 'agent.environment -eq "prod"' },
          },
          agentIdRiskLevels: "high",
        },
      });
      const imported = buildTenantContextFromOfflineExport({ policies: [source] }).policies[0];
      assert.deepEqual(imported.conditions.clientApplications?.includeAgentIdServicePrincipals, ["agent-1"]);
      assert.deepEqual(imported.conditions.clientApplications?.excludeAgentIdServicePrincipals, ["agent-2"]);
      assert.deepEqual(imported.conditions.clientApplications?.agentIdServicePrincipalFilter, source.conditions.clientApplications?.agentIdServicePrincipalFilter);
      assert.equal(imported.conditions.agentIdRiskLevels, "high");
    },
  ],
  [
    "plan preview displays workload and agent identity targeting and risk",
    () => {
      const conditions: ConditionalAccessPolicy["conditions"] = policy("Identity policy", {
        conditions: {
          clientApplications: {
            includeServicePrincipals: ["sp-1"], excludeServicePrincipals: ["sp-2"],
            includeAgentIdServicePrincipals: ["agent-1"], excludeAgentIdServicePrincipals: ["agent-2"],
            servicePrincipalFilter: { mode: "include", rule: "sp-rule" },
            agentIdServicePrincipalFilter: { mode: "exclude", rule: "agent-rule" },
          },
          servicePrincipalRiskLevels: ["high"], agentIdRiskLevels: "medium",
        },
      }).conditions;
      const summary = summarizeConditionSet(conditions, { namedLocations: [], servicePrincipals: new Map() });
      assert.match(summary.targetUsers ?? "", /Agent identities/);
      assert.match(summary.targetUsers ?? "", /Service principals/);
      for (const expected of [
        "Include agent identities: agent-1", "Exclude agent identities: agent-2",
        "Include service principals: sp-1", "Exclude service principals: sp-2",
        "Agent identity filter (exclude): agent-rule", "Service principal filter (include): sp-rule",
        "Service principal risk: high", "Agent risk: medium",
      ]) assert.ok(summary.conditions.includes(expected), expected);
    },
  ],

  [
    "auto mode fallback: broad 'All users' targeting a specific app lands in 'global-allusers'",
    () => {
      const p = policy("Contoso - Require MFA For App X", {
        users: { includeUsers: ["All"] },
        applications: { includeApplications: ["11111111-1111-1111-1111-111111111111"] },
        grantControls: { builtInControls: ["mfa"] },
      });
      const members = membersOf([p], "global-allusers");
      assert.ok(members.some((m) => m.id === p.id));
    },
  ],

  [
    "auto mode fallback: phishing-resistant auth strength lands in auth-strength, relabeled",
    () => {
      const p = policy("Contoso - Require Phishing-Resistant MFA", {
        users: { includeGroups: ["finance-group"] },
        grantControls: {
          authenticationStrength: {
            id: "00000000-0000-0000-0000-000000000004",
            displayName: "Phishing-resistant MFA",
          },
        },
      });
      const report = recommendPolicyPlanMigrations([p], "auto");
      const rec = report.recommendations.find((r) => r.archetype.id === "auth-strength");
      assert.ok(rec, "expected an 'auth-strength' recommendation");
      assert.ok(rec!.members.some((m) => m.policy.id === p.id));
      assert.equal(rec!.archetype.shortLabel, "Phishing-resistant MFA");
      assert.equal(rec!.strategy, "fallback");
    },
  ],

  [
    "auto mode fallback: plain Block with no other signal lands in 'block'",
    () => {
      const p = policy("Contoso - Block Unknown Platforms", {
        users: { includeGroups: ["everyone-else"] },
        grantControls: { builtInControls: ["block"] },
      });
      const members = membersOf([p], "block");
      assert.ok(members.some((m) => m.id === p.id));
    },
  ],

  [
    "auto mode fallback: last-resort grant groups split by distinct control signature",
    () => {
      const mfaOnly = policy("Contoso - Grant MFA Only", {
        users: { includeGroups: ["g1"] },
        grantControls: { builtInControls: ["mfa"] },
      });
      const passwordOnly = policy("Contoso - Grant Password Change Only", {
        users: { includeGroups: ["g1"] },
        grantControls: { builtInControls: ["passwordChange"] },
      });
      const report = recommendPolicyPlanMigrations([mfaOnly, passwordOnly], "auto");
      const mfaRec = report.recommendations.find((r) => r.archetype.id === "grant:Mfa");
      const passwordRec = report.recommendations.find((r) => r.archetype.id === "grant:PasswordChange");
      assert.ok(mfaRec, "expected a 'grant:Mfa' recommendation");
      assert.ok(passwordRec, "expected a 'grant:PasswordChange' recommendation");
      assert.equal(mfaRec!.members.length, 1);
      assert.equal(passwordRec!.members.length, 1);
      assert.ok(mfaRec!.members.some((m) => m.policy.id === mfaOnly.id));
      assert.ok(passwordRec!.members.some((m) => m.policy.id === passwordOnly.id));
    },
  ],

  [
    "Microsoft-managed policies are never folded into a recommended plan, in any mode",
    () => {
      const managed = policy("Multifactor authentication for all users", {
        users: { includeUsers: ["All"] },
        grantControls: { builtInControls: ["mfa"] },
      });
      const custom = policy("Contoso - Require MFA All Users", {
        users: { includeUsers: ["All"] },
        grantControls: { builtInControls: ["mfa"] },
      });

      for (const mode of ["tier", "persona", "auto"] as const) {
        const report = recommendPolicyPlanMigrations([managed, custom], mode);
        const everyMember = report.recommendations.flatMap((r) => r.members.map((m) => m.policy.id));
        assert.ok(!everyMember.includes(managed.id), `${mode}: managed policy must never be a plan member`);
        assert.ok(
          report.microsoftManaged.some((m) => m.policy.id === managed.id),
          `${mode}: managed policy must be reported separately`
        );
      }
    },
  ],

  [
    "Microsoft-managed policies are still cross-checked for duplicate enforcement",
    () => {
      const managed = policy("Multifactor authentication for all users", {
        users: { includeUsers: ["All"] },
        grantControls: { builtInControls: ["mfa"] },
      });
      const custom = policy("Contoso - Require MFA All Users", {
        users: { includeUsers: ["All"] },
        grantControls: { builtInControls: ["mfa"] },
      });
      const report = recommendPolicyPlanMigrations([managed, custom], "tier");
      const rec = report.recommendations.find((r) => r.archetype.id === "foundational");
      assert.ok(rec, "expected a 'foundational' recommendation containing the custom policy");
      assert.ok(
        rec!.duplicates.some((d) => d.policyAId === managed.id && d.policyAManaged === true && d.policyBId === custom.id),
        "expected the custom policy flagged as a likely duplicate of the managed one"
      );
    },
  ],

  [
    "disabled policies are excluded and counted",
    () => {
      const enabledPolicy = policy("Contoso - Enabled Policy", {
        users: { includeUsers: ["All"] },
        grantControls: { builtInControls: ["mfa"] },
      });
      const disabledPolicy = policy("Contoso - Disabled Policy", {
        state: "disabled",
        users: { includeUsers: ["All"] },
        grantControls: { builtInControls: ["mfa"] },
      });
      const report = recommendPolicyPlanMigrations([enabledPolicy, disabledPolicy], "tier");
      assert.equal(report.excludedDisabledCount, 1);
      const everyMember = report.recommendations.flatMap((r) => r.members.map((m) => m.policy.id));
      assert.ok(!everyMember.includes(disabledPolicy.id));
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
