/**
 * Conditional Access policy plan and rule naming.
 *
 * Based on the convention documented at
 * https://conditionalaccess.tech/articles/conditional-access/catech-policy-plans-limits-and-naming.html :
 *
 *   Plan: [Prefix] - Plan - [Technology] - [Theme]
 *   Rule: [Technology] - [ACTION] - [Control] - [Scope]
 *
 *   Prefix      Optional company or team name, chosen by the user.
 *   Technology  The product whose signal the rule relies on: Entra, Intune
 *               (device compliance, app protection), Purview (insider risk) or GSA.
 *   Theme       The high-level objective, e.g. Foundation or DeviceCompliance.
 *   ACTION      BLOCK, GRANT or SESSION, taken from the rule's controls.
 *
 * The plan carries the objective; the four-part rule name carries the scenario.
 */

import { ConditionalAccessPolicy } from "@/lib/graph-client";
import { isMicrosoftManagedPolicy } from "@/data/microsoft-managed-policies";

export type PlanTechnology = "Entra" | "Intune" | "Purview" | "GSA";

const DEFAULT_PREFIX = "Org";

/** Separators a tenant's naming convention might use between its prefix and the rest of the name. */
const PREFIX_SPLIT = /\s*-\s*|\s*_\s*/;

/**
 * Infers the tenant's own policy-naming prefix (e.g. "IAC" from
 * "IAC - GLOBAL - GRANT - MFA - AllUsers") by taking the first token of
 * every hand-authored (non Microsoft-managed) policy name and picking
 * whichever token is most common. Falls back to a generic default when no
 * token clearly dominates - a single stray policy shouldn't dictate the
 * prefix for every recommended plan.
 */
export function detectTenantPrefix(policies: ConditionalAccessPolicy[]): string {
  const custom = policies.filter((p) => !isMicrosoftManagedPolicy(p) && p.displayName.trim().length > 0);
  if (custom.length === 0) return DEFAULT_PREFIX;

  const counts = new Map<string, number>();
  for (const policy of custom) {
    const first = policy.displayName.split(PREFIX_SPLIT)[0]?.trim();
    if (!first) continue;
    counts.set(first, (counts.get(first) ?? 0) + 1);
  }
  if (counts.size === 0) return DEFAULT_PREFIX;

  let best = DEFAULT_PREFIX;
  let bestCount = 0;
  for (const [token, count] of counts) {
    if (count > bestCount) {
      best = token;
      bestCount = count;
    }
  }
  // Require the winning prefix to actually be shared by more than one policy -
  // otherwise it's just that one policy's full name, not a convention.
  return bestCount >= 2 ? best : DEFAULT_PREFIX;
}

/** Strips whitespace/punctuation so a tier reads as one naming-convention-safe token, e.g. "Risk Based" -> "RiskBased". */
export function toTierToken(label: string): string {
  return label
    .split(/[^A-Za-z0-9]+/)
    .filter(Boolean)
    .map((word) => word[0].toUpperCase() + word.slice(1))
    .join("");
}

/** `[Prefix] - Plan - [Technology] - [Theme]`; the prefix is omitted when blank. */
export function buildPlanName(prefix: string, technology: PlanTechnology, theme: string): string {
  return [prefix.trim(), "Plan", technology, toTierToken(theme)].filter(Boolean).join(" - ");
}

const USER_ACTION_SCOPE: Record<string, string> = {
  "urn:user:registersecurityinfo": "RegisterSecurityInfo",
  "urn:user:registerdevice": "RegisterDevice",
};

function describeControl(policy: ConditionalAccessPolicy): string {
  const c = policy.conditions;
  const grant = policy.grantControls;
  const controls = grant?.builtInControls ?? [];
  if (controls.includes("block")) {
    const types = c.clientAppTypes ?? [];
    if (types.includes("exchangeActiveSync") || types.includes("other")) return "LegacyAuth";
    if (c.authenticationFlows?.transferMethods) return "AuthFlows";
    if (c.insiderRiskLevels) return "InsiderRisk";
    if (c.signInRiskLevels?.length) return "SignInRisk";
    if (c.userRiskLevels?.length) return "UserRisk";
    if (c.locations?.includeLocations?.length) return "Locations";
    if (c.platforms?.includePlatforms?.length) return "Platforms";
    return "Access";
  }
  if (controls.includes("passwordChange") || controls.includes("riskRemediation")) return "RiskRemediation";
  if (controls.includes("compliantDevice") || controls.includes("domainJoinedDevice")) return "ManagedDevice";
  if (controls.includes("compliantApplication") || controls.includes("approvedApplication")) return "AppProtection";
  if (grant?.authenticationStrength) {
    return /phishing[\s-]?resistant/i.test(grant.authenticationStrength.displayName ?? "")
      ? "PhishingResistantMFA" : "AuthStrength";
  }
  if (controls.includes("mfa")) return "MFA";
  if (grant?.termsOfUse?.length) return "TermsOfUse";
  const session = policy.sessionControls;
  if (session?.secureSignInSession?.isEnabled) return "TokenProtection";
  if (session?.signInFrequency?.isEnabled) return "SignInFrequency";
  if (session?.cloudAppSecurity?.isEnabled) return "AppControl";
  if (session?.persistentBrowser?.isEnabled) return "PersistentBrowser";
  return "Controls";
}

function describeScope(policy: ConditionalAccessPolicy): string {
  const { users, applications, clientApplications } = policy.conditions;
  const action = applications.includeUserActions?.map((a) => USER_ACTION_SCOPE[a]).find(Boolean);
  if (action) return action;
  if (clientApplications?.includeServicePrincipals?.length) return "WorkloadIdentities";
  if (users.includeRoles.length) return "Admins";
  if (users.includeGuestsOrExternalUsers || users.includeUsers.includes("GuestsOrExternalUsers")) return "Guests";
  if (users.includeUsers.includes("All")) {
    return applications.includeApplications.includes("All") ? "AllUsers" : "AllUsers-SelectedApps";
  }
  return users.includeGroups.length ? "SelectedGroups" : "SelectedUsers";
}

/**
 * Four-part rule name for a policy moving into a plan. Control and scope are kept from the policy's
 * own name when it already has a GRANT/BLOCK/SESSION segment, and derived from its settings otherwise.
 */
export function suggestRuleName(policy: ConditionalAccessPolicy, technology: PlanTechnology): string {
  const parts = policy.displayName.split(/\s+[-–—]\s+|\s*_\s*/).map((p) => p.trim()).filter(Boolean);
  const at = parts.findIndex((p) => /^(grant|block|session)$/i.test(p));
  const rest = at >= 0 ? parts.slice(at + 1) : [];
  const grant = policy.grantControls;
  const controls = grant?.builtInControls ?? [];
  const action = controls.includes("block") ? "BLOCK"
    : controls.length || grant?.authenticationStrength || grant?.termsOfUse?.length ? "GRANT"
    : "SESSION";
  const control = rest[0] ?? describeControl(policy);
  const scope = rest.length > 1 ? rest.slice(1).join("-") : describeScope(policy);
  return [technology.toUpperCase(), action, control, scope].join(" - ");
}

export interface GuidanceStep {
  tab: string;
  instructions: string[];
}

export interface PlanRuleGuidance {
  planName: string;
  ruleName: string;
  steps: GuidanceStep[];
}

/** The plan-rule wizard's section for each "new policy" walkthrough tab, in wizard order. */
const WIZARD_SECTIONS: [string, string[]][] = [
  ["Rule information", ["Name", "Enable policy"]],
  ["For the identities", ["Users"]],
  ["Accessing these resources", ["Target resources"]],
  ["Under these conditions", ["Conditions"]],
  ["Grant and session controls", ["Grant", "Session"]],
];

/**
 * Re-expresses a "new policy" walkthrough as "add a rule to a policy plan".
 * Returns null when the guidance does not create a policy (e.g. a named location).
 */
export function planRuleGuidance(
  guidance: { suggestedName: string; portalSteps: GuidanceStep[] },
  prefix: string
): PlanRuleGuidance | null {
  const parts = guidance.suggestedName.split(" - ").slice(1);
  const at = parts.findIndex((p) => /^(GRANT|BLOCK|SESSION)$/.test(p));
  if (at < 0) return null;
  const action = parts[at];
  const [control, ...rest] = parts.slice(at + 1);
  const name = guidance.suggestedName;

  const intune = parts.includes("INTUNE");
  const technology: PlanTechnology = intune ? "Intune" : "Entra";
  const theme = intune ? "DeviceCompliance"
    : parts.includes("P2") ? "RiskBased"
    : /guest/i.test(name) ? "GuestAccess"
    : /admin/i.test(name) ? "PrivilegedAccess"
    : action === "SESSION" ? "SessionControls"
    : "Foundation";

  const planName = buildPlanName(prefix, technology, theme);
  const scope = rest.join("-") || (/admin/i.test(control) ? "Admins" : "AllUsers");
  const ruleName = [technology.toUpperCase(), action, control, scope].join(" - ");

  const steps: GuidanceStep[] = [
    {
      tab: "Plan details",
      instructions: [
        "Conditional Access → Policy plans → + Create policy plan, or open the existing plan and add a rule",
        `Plan name: ${planName}`,
        "Shared conditions: exclude the break-glass group. Never add it under Include.",
      ],
    },
    ...WIZARD_SECTIONS.flatMap(([section, tabs]) => {
      const instructions = guidance.portalSteps
        .filter((step) => tabs.includes(step.tab))
        .flatMap((step) => step.tab === "Name" ? [`Rule name: ${ruleName}`] : step.instructions);
      return instructions.length ? [{ tab: section, instructions }] : [];
    }),
    { tab: "Review + create", instructions: ["Check the break-glass group is excluded and not included, then create"] },
  ];
  return { planName, ruleName, steps };
}

/** The prefix already used by the tenant's own plans, else by its policy names; "" when neither is clear. */
export function suggestPlanPrefix(
  policies: ConditionalAccessPolicy[],
  planNames: string[]
): string {
  for (const name of planNames) {
    const [first, second] = name.split(/\s+-\s+/);
    if (second?.toLowerCase() === "plan") return first;
  }
  const detected = detectTenantPrefix(policies);
  return detected === DEFAULT_PREFIX ? "" : detected;
}
