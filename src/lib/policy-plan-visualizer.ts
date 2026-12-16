/**
 * Conditional Access Policy Plans (preview) - display-only summarizer.
 *
 * Plans and their rules reuse the same `conditions` / `grantControls` /
 * `sessionControls` shapes as a standalone policy (see
 * `ConditionalAccessConditionSet` in graph-client.ts), just with every field
 * optional since a plan's shared conditions and a rule's own conditions are
 * each allowed to specify only part of the picture.
 *
 * This intentionally mirrors `buildVisualization` in analyzer.ts rather than
 * reusing it directly - that function assumes every field on a full
 * `ConditionalAccessPolicy` is present, which shared conditions and rules
 * aren't guaranteed to be. Kept separate, and read-only (no findings/scoring)
 * since policy plans don't yet feed the analyzer - see the Policy Plans tab.
 */

import {
  ConditionalAccessConditionSet,
  ConditionalAccessPolicyRuleControls,
  NamedLocation,
  ServicePrincipal,
} from "./graph-client";
import { WELL_KNOWN_APP_MAP } from "@/data/ca-bypass-database";
import { getFirstPartyAppName } from "@/data/first-party-apps";
import { describeUserAction } from "./user-actions";
import { describeAuthenticationFlows, describeGuestsOrExternalUsers, describeTermsOfUse, summarizeGuestsOrExternalUsers } from "./condition-labels";
import { resolveGuidList, resolveRoleList, type GuidResolverMaps } from "./role-names";

export interface ConditionSetSummary {
  targetUsers: string | null;
  targetApps: string | null;
  conditions: string[];
}

export interface ControlsSummary {
  grantControls: string[];
  sessionControls: string[];
}

/** Minimal slice of TenantContext needed to resolve names - avoids pulling in the full type. */
export interface PlanVisualizerContext {
  namedLocations: NamedLocation[];
  servicePrincipals: Map<string, ServicePrincipal>;
}

export function summarizeConditionSet(
  conditions: ConditionalAccessConditionSet | undefined,
  context: PlanVisualizerContext
): ConditionSetSummary {
  if (!conditions) return { targetUsers: null, targetApps: null, conditions: [] };

  const { users, applications, clientApplications, locations, platforms } = conditions;

  let targetUsers: string | null = null;
  if (users) {
    if (users.includeUsers?.includes("All")) {
      const excCount =
        (users.excludeUsers?.length ?? 0) +
        (users.excludeGroups?.length ?? 0) +
        (users.excludeRoles?.length ?? 0);
      targetUsers = excCount > 0 ? `All users (${excCount} exclusions)` : "All users";
    } else if (users.includeUsers?.includes("GuestsOrExternalUsers")) {
      targetUsers = summarizeGuestsOrExternalUsers(users.includeGuestsOrExternalUsers) ?? "Guests / External users";
    } else {
      const count =
        (users.includeUsers?.filter((user) => user !== "None").length ?? 0) +
        (users.includeGroups?.length ?? 0) +
        (users.includeRoles?.length ?? 0);
      const guests = summarizeGuestsOrExternalUsers(users.includeGuestsOrExternalUsers);
      if (count > 0) targetUsers = `${count} specific user/group/role targets${guests ? ` + ${guests}` : ""}`;
      else if (guests) targetUsers = guests;
      else {
        const excluded = (users.excludeUsers?.length ?? 0) +
          (users.excludeGroups?.length ?? 0) + (users.excludeRoles?.length ?? 0) +
          (describeGuestsOrExternalUsers(users.excludeGuestsOrExternalUsers) ? 1 : 0);
        if (excluded > 0) targetUsers = `No shared identity targeting (${excluded} exclusions)`;
      }
    }
  }

  const identityTargets: string[] = [];
  if (clientApplications?.includeAgentIdServicePrincipals?.length) identityTargets.push("Agent identities");
  if (clientApplications?.agentIdServicePrincipalFilter) identityTargets.push("Agent identity filter");
  if (clientApplications?.includeServicePrincipals?.length) identityTargets.push("Service principals");
  if (clientApplications?.servicePrincipalFilter) identityTargets.push("Service principal filter");
  if (identityTargets.length > 0) targetUsers = [targetUsers, ...identityTargets].filter(Boolean).join("; ");

  const resolveResource = (id: string) => {
    const lower = id.toLowerCase();
    return WELL_KNOWN_APP_MAP.get(lower)?.displayName ??
      getFirstPartyAppName(id) ??
      context.servicePrincipals.get(lower)?.displayName ??
      id;
  };
  const resourceTargets: string[] = [];
  if (applications) {
    if (applications.includeApplications?.includes("All")) {
      const excCount = applications.excludeApplications?.length ?? 0;
      resourceTargets.push(excCount > 0 ? `All resources (${excCount} exclusions)` : "All resources");
    } else if ((applications.includeApplications?.length ?? 0) > 0) {
      resourceTargets.push(applications.includeApplications!.map(resolveResource).join(", "));
    }
    if (applications.includeUserActions?.length) {
      resourceTargets.push(`User actions: ${applications.includeUserActions.map(describeUserAction).join(", ")}`);
    }
    if (applications.includeAuthenticationContextClassReferences?.length) {
      resourceTargets.push(`Authentication contexts: ${applications.includeAuthenticationContextClassReferences.join(", ")}`);
    }
  }

  const conditionList: string[] = [];
  if (applications?.excludeApplications?.length) {
    conditionList.push(`Exclude resources: ${applications.excludeApplications.map(resolveResource).join(", ")}`);
  }
  if (applications?.applicationFilter) {
    const filter = applications.applicationFilter;
    conditionList.push(`Resource filter (${filter.mode}): ${filter.rule}`);
  }
  if (clientApplications) {
    const principalLists = [
      ["Include agent identities", clientApplications.includeAgentIdServicePrincipals],
      ["Exclude agent identities", clientApplications.excludeAgentIdServicePrincipals],
      ["Include service principals", clientApplications.includeServicePrincipals],
      ["Exclude service principals", clientApplications.excludeServicePrincipals],
    ] as const;
    for (const [label, ids] of principalLists) {
      if (ids?.length) conditionList.push(`${label}: ${ids.join(", ")}`);
    }
    if (clientApplications.agentIdServicePrincipalFilter) {
      const filter = clientApplications.agentIdServicePrincipalFilter;
      conditionList.push(`Agent identity filter (${filter.mode}): ${filter.rule}`);
    }
    if (clientApplications.servicePrincipalFilter) {
      const filter = clientApplications.servicePrincipalFilter;
      conditionList.push(`Service principal filter (${filter.mode}): ${filter.rule}`);
    }
  }
  if (locations?.includeLocations?.length) {
    const locNames = locations.includeLocations.map((id) => {
      if (id === "AllTrusted") return "All trusted locations";
      if (id === "All") return "All locations";
      const loc = context.namedLocations.find((l) => l.id === id);
      return loc ? loc.displayName : id;
    });
    conditionList.push(`Locations: ${locNames.join(", ")}`);
    if (locations.excludeLocations?.length) {
      const exclNames = locations.excludeLocations.map((id) => {
        if (id === "AllTrusted") return "All trusted locations";
        if (id === "All") return "All locations";
        const loc = context.namedLocations.find((l) => l.id === id);
        return loc ? loc.displayName : id;
      });
      conditionList.push(`Exclude locations: ${exclNames.join(", ")}`);
    }
  }
  if (platforms?.includePlatforms?.length) {
    let platText = `Platforms: ${platforms.includePlatforms.join(", ")}`;
    if (platforms.excludePlatforms?.length) {
      platText += ` (exclude: ${platforms.excludePlatforms.join(", ")})`;
    }
    conditionList.push(platText);
  }
  if (conditions.userRiskLevels?.length) {
    conditionList.push(`User risk: ${conditions.userRiskLevels.join(", ")}`);
  }
  if (conditions.signInRiskLevels?.length) {
    conditionList.push(`Sign-in risk: ${conditions.signInRiskLevels.join(", ")}`);
  }
  if (conditions.servicePrincipalRiskLevels?.length) {
    conditionList.push(`Service principal risk: ${conditions.servicePrincipalRiskLevels.join(", ")}`);
  }
  if (conditions.clientAppTypes?.length) {
    conditionList.push(`Client apps: ${conditions.clientAppTypes.join(", ")}`);
  }
  if (conditions.devices?.deviceFilter) {
    conditionList.push(`Device filter: ${conditions.devices.deviceFilter.rule}`);
  }
  if (conditions.insiderRiskLevels) {
    conditionList.push(`Insider risk: ${conditions.insiderRiskLevels}`);
  }
  if (conditions.agentIdRiskLevels) {
    conditionList.push(`Agent risk: ${conditions.agentIdRiskLevels}`);
  }
  if (conditions.agentContext?.includeAgentContexts?.length || conditions.agentContext?.excludeAgentContexts?.length) {
    conditionList.push(`Agent context: include ${conditions.agentContext.includeAgentContexts?.join(", ") || "none"}; exclude ${conditions.agentContext.excludeAgentContexts?.join(", ") || "none"} (preview values unverified)`);
  }
  const authFlows = describeAuthenticationFlows(conditions.authenticationFlows);
  if (authFlows) conditionList.push(authFlows);

  return { targetUsers, targetApps: resourceTargets.join("; ") || null, conditions: conditionList };
}

export function buildUserConditionRows(
  users: ConditionalAccessConditionSet["users"],
  maps?: GuidResolverMaps
): [string, string][] {
  if (!users) return [];
  const rows: [string, string][] = [];
  const included = (users.includeUsers ?? []).filter((id) => !["All", "None", "GuestsOrExternalUsers"].includes(id));
  if (users.includeUsers?.includes("All")) rows.push(["Include Users", "All users"]);
  if (included.length) rows.push(["Include Users", resolveGuidList(included, maps)]);
  if (users.includeUsers?.includes("GuestsOrExternalUsers") && !describeGuestsOrExternalUsers(users.includeGuestsOrExternalUsers)) rows.push(["Include Guests", "Guests / External users"]);
  if (users.excludeUsers?.length) rows.push(["Exclude Users", resolveGuidList(users.excludeUsers, maps)]);
  if (users.includeGroups?.length) rows.push(["Include Groups", resolveGuidList(users.includeGroups, maps)]);
  if (users.excludeGroups?.length) rows.push(["Exclude Groups", resolveGuidList(users.excludeGroups, maps)]);
  if (users.includeRoles?.length) rows.push(["Include Roles", resolveRoleList(users.includeRoles, maps)]);
  if (users.excludeRoles?.length) rows.push(["Exclude Roles", resolveRoleList(users.excludeRoles, maps)]);
  const includeGuests = describeGuestsOrExternalUsers(users.includeGuestsOrExternalUsers);
  const excludeGuests = describeGuestsOrExternalUsers(users.excludeGuestsOrExternalUsers);
  if (includeGuests) rows.push(["Include Guests", includeGuests]);
  if (excludeGuests) rows.push(["Exclude Guests", excludeGuests]);
  return rows;
}

export function summarizeControls(
  controls: ConditionalAccessPolicyRuleControls | undefined
): ControlsSummary {
  const grantControls: string[] = [];
  if (controls?.grantControls) {
    const g = controls.grantControls;
    if (g.builtInControls.includes("block")) {
      grantControls.push("🚫 Block access");
    } else {
      const names = g.builtInControls.map((c) => {
        switch (c) {
          case "mfa": return "✅ Require MFA";
          case "compliantDevice": return "📱 Require compliant device";
          case "domainJoinedDevice": return "💻 Require hybrid Azure AD joined";
          case "approvedApplication": return "✅ Require approved app";
          case "compliantApplication": return "✅ Require app protection policy";
          case "passwordChange": return "🔑 Require password change";
          case "verifiedID": return "Require identity verification";
          case "riskRemediation": return "Require risk remediation";
          default: return c;
        }
      });
      if (g.authenticationStrength) {
        names.push(`🛡️ Auth strength: ${g.authenticationStrength.displayName ?? g.authenticationStrength.id}`);
      }
      const termsOfUse = describeTermsOfUse(g.termsOfUse);
      if (termsOfUse) names.push(termsOfUse);
      if (names.length > 0) grantControls.push(names.join(` ${g.operator} `));
    }
  }

  const sessionControls: string[] = [];
  if (controls?.sessionControls) {
    const s = controls.sessionControls;
    if (s.signInFrequency?.isEnabled) {
      sessionControls.push(`Sign-in frequency: ${s.signInFrequency.value} ${s.signInFrequency.type}`);
    }
    if (s.persistentBrowser?.isEnabled) {
      sessionControls.push(`Persistent browser: ${s.persistentBrowser.mode}`);
    }
    if (s.cloudAppSecurity?.isEnabled) {
      sessionControls.push("Cloud App Security");
    }
    if (s.globalSecureAccessFilteringProfile?.isEnabled) {
      sessionControls.push(`Global Secure Access filtering profile: ${s.globalSecureAccessFilteringProfile.profileId || "profile ID unavailable"}`);
    }
    if (s.continuousAccessEvaluation) {
      sessionControls.push(`CAE: ${s.continuousAccessEvaluation.mode}`);
    }
    if (s.disableResilienceDefaults) {
      sessionControls.push("⚠️ Resilience defaults disabled");
    }
  }

  return { grantControls, sessionControls };
}

export const PLAN_RULE_STATE_LABEL: Record<string, string> = {
  enabled: "✅ Enabled",
  disabled: "⛔ Disabled",
  enabledForReportingButNotEnforced: "📊 Report-only",
};
