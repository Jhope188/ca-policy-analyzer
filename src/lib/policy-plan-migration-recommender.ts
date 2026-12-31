/**
 * Conditional Access policy plans (preview) - migration recommender.
 *
 * Policy plans group related rules under shared targeting/exclusions, but
 * Microsoft Graph has no "recommend a plan" endpoint - admins have to decide
 * for themselves which of their standalone policies belong together. This
 * module does that triage over active (non-disabled) standalone policies,
 * using one of three strategies (`GroupingMode`):
 *
 *   - `"tier"`    Agent, workload, GSA, risk and structural archetypes.
 *   - `"persona"` Identity and GSA categories, then risk and personas.
 *   - `"auto"`    Agents, workload identities and GSA first, then
 *                 risk/P2, ZTCA and core Foundation, then exact
 *                 existing-plan matches, named Baseline, recognizable
 *                 personas, structural archetypes and fallback groups.
 *
 * Whichever mode runs, it synthesizes a draft plan per group - computing the
 * shared conditions every member policy agrees on, and turning each member
 * into a draft rule that carries its own conditions and controls.
 *
 * Microsoft-managed policies (Security Defaults, "Baseline Security Mode",
 * and the other auto-created policies in `microsoft-managed-policies.ts`)
 * are never folded into a recommended plan in any mode - Microsoft owns
 * their lifecycle, and silently absorbing one into a hand-authored plan
 * would misrepresent it. They're always reported separately (`microsoftManaged`
 * on the result) and still cross-checked against every group's members for
 * likely duplicate enforcement, so they're surfaced, never ignored.
 *
 * Entirely client-side and read-only, consistent with the rest of this app:
 * nothing here calls Graph to create anything. The output is meant to be
 * reviewed, then (optionally) turned into real plans/rules by the admin via
 * Graph Explorer, Graph PowerShell, or the Entra portal - see
 * `buildDraftPlanGraphPayload` for advisory beta request bodies.
 */

import {
  ConditionalAccessConditionSet,
  ConditionalAccessPolicy,
  ConditionalAccessPolicyPlanWithRules,
  ConditionalAccessPolicyRule,
  ConditionalAccessPolicyRuleControls,
  NamedLocation,
} from "./graph-client";
import { Persona, PERSONA_META, PERSONA_ORDER, detectPersona } from "./personas";
import { isMicrosoftManagedPolicy } from "@/data/microsoft-managed-policies";
import { ALL_INTERNET_GSA_APP_ID } from "@/data/first-party-apps";
import { hasAgentContext, targetsAgentIdentities } from "./policy-scope";
import { buildPlanName, suggestPlanPrefix, suggestRuleName, toTierToken, type PlanTechnology } from "./policy-plan-naming";
import { DECOMMISSION_DOC_URL, detectPlanRulePolicyConflicts, type PlanRulePolicyConflict } from "./policy-plan-conflict-detector";
import type { GuidResolverMaps } from "./role-names";

/** Three lenses over the same standalone policies - see the module doc comment above and `recommendPolicyPlanMigrations`. */
export type GroupingMode = "tier" | "persona" | "auto";

/** Which pass in the `"auto"` cascade produced a given recommendation - see the module doc comment. Always `"tier"`/`"persona"` for those modes run directly. */
export type MigrationStrategy = "existing" | "tier" | "persona" | "fallback";

export type MigrationArchetypeId =
  | "foundational"
  | "baseline"
  | "ztca"
  | "agent-identities"
  | "gsa-network"
  | "insider-risk"
  | "risk-based"
  | "device-compliance"
  | "privileged-roles"
  | "guest-external"
  | "legacy-auth"
  | "global-allusers"
  | "auth-strength"
  | "block";

export interface MigrationArchetype {
  /**
   * Tier archetype id, a `Persona` id (from `PERSONA_GROUPS`), one of the
   * fixed fallback ids above, or a dynamically generated `grant:<ControlSignature>`
   * id for the final grant-control-signature catch-all - see `buildGrantArchetype`.
   */
  id: MigrationArchetypeId | Persona | string;
  /** Naming-convention-safe theme segment, e.g. "Foundation" - see `policy-plan-naming.ts`. */
  tierToken: string;
  /** Technology segment of the plan name; "Entra" when omitted. */
  technology?: PlanTechnology;
  shortLabel: string;
  rationale: string;
  /** Whether a given active policy's characteristics fit this archetype. */
  matches: (policy: ConditionalAccessPolicy) => boolean;
}

function includesAll(values: string[] | undefined): boolean {
  return !!values?.includes("All");
}

function isAgentPolicy(policy: ConditionalAccessPolicy): boolean {
  return targetsAgentIdentities(policy);
}

function isWorkloadPolicy(policy: ConditionalAccessPolicy): boolean {
  const c = policy.conditions;
  const mentionsAgent = /(?:^|[^a-z0-9])(?:ai[\s_-]*)?agents?(?=$|[^a-z0-9])/i.test(policy.displayName);
  return (c.servicePrincipalRiskLevels?.length ?? 0) > 0 ||
    (c.clientApplications?.includeServicePrincipals?.length ?? 0) > 0 ||
    !!c.clientApplications?.servicePrincipalFilter ||
    /(?:^|[^a-z0-9])workloads?(?:$|[^a-z0-9])/i.test(policy.displayName) ||
    (detectPersona(policy.displayName) === "workloadidentities" &&
      !isAgentPolicy(policy) && !hasAgentContext(policy) && !mentionsAgent);
}

function isGsaNetworkPolicy(
  policy: ConditionalAccessPolicy,
  namedLocations: NamedLocation[] = [],
  resolverMaps?: GuidResolverMaps
): boolean {
  if (policy.sessionControls?.globalSecureAccessFilteringProfile?.isEnabled) return true;
  const name = policy.displayName;
  if (/(?:^|[^a-z0-9])gsa(?:$|[^a-z0-9])|global[\s_-]*secure[\s_-]*access|(?:non[\s_-]*)?compliant[\s_-]*network/i.test(name)) return true;
  const gsaResource = /^(?:all\s+)?(?:internet resources|microsoft apps|private resources) with global secure access$/i;
  if (policy.conditions.applications.includeApplications.some((id) =>
    id.toLowerCase() === ALL_INTERNET_GSA_APP_ID ||
    gsaResource.test(id.trim()) || gsaResource.test(resolverMaps?.servicePrincipals?.get(id.toLowerCase())?.displayName.trim() ?? "")
  )) return true;
  const locations = policy.conditions.locations;
  const references = new Set([...(locations?.includeLocations ?? []), ...(locations?.excludeLocations ?? [])].map((id) => id.toLowerCase()));
  return namedLocations.some((location) =>
    references.has(location.id.toLowerCase()) &&
    location["@odata.type"] === "#microsoft.graph.compliantNetworkNamedLocation");
}

function hasRiskConditions(policy: ConditionalAccessPolicy): boolean {
  const c = policy.conditions;
  return (
    (c.userRiskLevels?.length ?? 0) > 0 ||
    (c.signInRiskLevels?.length ?? 0) > 0 ||
    (c.servicePrincipalRiskLevels?.length ?? 0) > 0 ||
    !!c.insiderRiskLevels ||
    !!c.agentIdRiskLevels
  );
}

function isP2Policy(policy: ConditionalAccessPolicy): boolean {
  return hasRiskConditions(policy) || /^[^-_]+[-_]\s*p2\s*(?:[-_]|$)/i.test(policy.displayName);
}

const DEVICE_CONTROLS = ["compliantDevice", "domainJoinedDevice", "compliantApplication", "approvedApplication"];

/** True only when a managed device or app is mandatory, not one alternative to MFA. */
function requiresManagedDevice(policy: ConditionalAccessPolicy): boolean {
  const grant = policy.grantControls;
  const controls = grant?.builtInControls ?? [];
  if (!controls.some((c) => DEVICE_CONTROLS.includes(c))) return false;
  return grant?.operator === "AND" ||
    (controls.every((c) => DEVICE_CONTROLS.includes(c)) && !grant?.authenticationStrength);
}

function isInsiderRiskPolicy(policy: ConditionalAccessPolicy): boolean {
  return !!policy.conditions.insiderRiskLevels || /insider[\s_-]*risk/i.test(policy.displayName);
}

function isRoleTargeted(policy: ConditionalAccessPolicy): boolean {
  const users = policy.conditions.users;
  return (users.includeRoles?.length ?? 0) > 0 && !includesAll(users.includeUsers);
}

function isGuestOrExternalTargeted(policy: ConditionalAccessPolicy): boolean {
  const users = policy.conditions.users;
  return (
    !!users.includeUsers?.includes("GuestsOrExternalUsers") ||
    !!users.includeGuestsOrExternalUsers ||
    !!users.excludeGuestsOrExternalUsers
  );
}

function isLegacyAuthBlock(policy: ConditionalAccessPolicy): boolean {
  const blocks = policy.grantControls?.builtInControls?.includes("block") ?? false;
  if (!blocks) return false;
  const clientAppTypes = policy.conditions.clientAppTypes ?? [];
  return clientAppTypes.includes("exchangeActiveSync") || clientAppTypes.includes("other");
}

function isFoundationalBaseline(policy: ConditionalAccessPolicy): boolean {
  return includesAll(policy.conditions.users.includeUsers) && includesAll(policy.conditions.applications.includeApplications);
}

function hasBaselineCategory(policy: ConditionalAccessPolicy): boolean {
  return /^[^-_]+[-_]\s*baseline\s*(?:[-_]|$)/i.test(policy.displayName);
}

function hasZtcaCategory(policy: ConditionalAccessPolicy): boolean {
  return /(?:^|[-_\s])ztca(?:$|[-_\s])/i.test(policy.displayName);
}

function isAdminMfaPolicy(policy: ConditionalAccessPolicy): boolean {
  const users = policy.conditions.users;
  const hasSpecificTargets = users.includeUsers.length + users.includeGroups.length + users.includeRoles.length > 0;
  const isAdmin = isRoleTargeted(policy) || detectPersona(policy.displayName) === "admins" ||
    /all[\s_-]*admins?\b/i.test(policy.displayName);
  return !includesAll(users.includeUsers) && hasSpecificTargets && isAdmin &&
    (!!policy.grantControls?.builtInControls?.includes("mfa") || hasAuthenticationStrengthControl(policy));
}

function isFoundationPolicy(policy: ConditionalAccessPolicy): boolean {
  const c = policy.conditions;
  if (!includesAll(c.applications.includeApplications)) return false;
  const targetsAll = includesAll(c.users.includeUsers);
  const isGeneralMfa = policy.grantControls?.builtInControls?.includes("mfa") ||
    (!!policy.grantControls?.authenticationStrength?.id &&
      /(?:^|[-_\s])mfa(?:$|[-_\s])/i.test(policy.displayName));
  const hasScenarioConditions = !!c.devices?.deviceFilter || !!c.platforms?.includePlatforms?.length ||
    !!c.platforms?.excludePlatforms?.length || !!c.locations?.includeLocations?.length ||
    !!c.locations?.excludeLocations?.length || !!c.authenticationFlows?.transferMethods ||
    !!c.applications.applicationFilter || (c.applications.includeUserActions?.length ?? 0) > 0 ||
    (c.applications.includeAuthenticationContextClassReferences?.length ?? 0) > 0;
  if (isGeneralMfa && !hasScenarioConditions && targetsAll) return true;
  if (!targetsAll) return false;
  if (isLegacyAuthBlock(policy)) return true;
  if (isBlockControl(policy) && c.authenticationFlows?.transferMethods) return true;
  if (isBlockControl(policy) && (c.locations?.includeLocations?.length ?? 0) > 0 &&
      /countr(?:y|ies)|geograph/i.test(policy.displayName)) return true;
  return /(?:^|[\s_-])foundation(?:s)?(?:$|[\s_-])/i.test(policy.displayName);
}

// ─── "Auto" cascade fallback predicates ─────────────────────────────────────
// Only consulted after persona naming and the `MIGRATION_ARCHETYPES` below.

/** Targets "All users" - regardless of app/resource scoping, unlike the stricter `isFoundationalBaseline` (which requires All users *and* All apps). */
function isAllUsersTargeted(policy: ConditionalAccessPolicy): boolean {
  return includesAll(policy.conditions.users.includeUsers);
}

/**
 * Microsoft's three built-in authentication strength policies - fixed, stable IDs
 * across every tenant. See https://learn.microsoft.com/entra/identity/authentication/concept-authentication-strengths.
 */
const PHISHING_RESISTANT_AUTH_STRENGTH_ID = "00000000-0000-0000-0000-000000000004";

/** Any "Require authentication strength" grant control - built-in (MFA / Passwordless MFA / Phishing-resistant MFA) or a custom combination. */
function hasAuthenticationStrengthControl(policy: ConditionalAccessPolicy): boolean {
  return !!policy.grantControls?.authenticationStrength?.id;
}

/** Narrower check used only for rationale wording - true for the built-in Phishing-resistant MFA strength, or a custom one named the same way. */
function isPhishingResistantAuthStrength(policy: ConditionalAccessPolicy): boolean {
  const strength = policy.grantControls?.authenticationStrength;
  if (!strength) return false;
  return strength.id === PHISHING_RESISTANT_AUTH_STRENGTH_ID || /phishing[\s-]?resistant/i.test(strength.displayName ?? "");
}

function isBlockControl(policy: ConditionalAccessPolicy): boolean {
  return policy.grantControls?.builtInControls?.includes("block") ?? false;
}

/** Grant (non-block) built-in controls on this policy, deduplicated and sorted for a stable signature. */
function grantControlCodes(policy: ConditionalAccessPolicy): string[] {
  const controls = policy.grantControls?.builtInControls ?? [];
  return [...new Set(controls.filter((c) => c !== "block"))].sort();
}

/** Friendly label for a Graph `builtInControls` code - falls back to a title-cased version of the raw code for anything not explicitly listed. */
function describeBuiltInControl(code: string): string {
  const labels: Record<string, string> = {
    mfa: "MFA",
    compliantDevice: "Compliant device",
    domainJoinedDevice: "Hybrid Azure AD joined device",
    approvedApplication: "Approved client app",
    compliantApplication: "App protection policy",
    passwordChange: "Password change",
  };
  return labels[code] ?? toTierToken(code);
}

/** Stable per-policy signature for its grant-control combination, e.g. `["mfa"]` -> `"Mfa"`, `["compliantDevice","mfa"]` -> `"CompliantDeviceAndMfa"`. */
function grantControlSignature(policy: ConditionalAccessPolicy): string {
  const codes = grantControlCodes(policy);
  return codes.length > 0 ? codes.map(toTierToken).join("And") : "Other";
}

/**
 * Checked in order - a policy is placed in the first archetype it matches,
 * from most to least specific. A policy that targets All users/All apps
 * *and* carries risk conditions (for example) is a risk-based candidate
 * first, since that's the more meaningful grouping signal.
 */
export const MIGRATION_ARCHETYPES: MigrationArchetype[] = [
  {
    id: "agent-identities",
    tierToken: "Agents",
    shortLabel: "Agents",
    rationale: "Policies with explicit agent-identity selectors are grouped separately. Agent risk or policy names alone do not prove agent targeting; review each identity and resource scope.",
    matches: isAgentPolicy,
  },
  {
    id: "workloadidentities",
    tierToken: "Workload",
    shortLabel: "Workload identities",
    rationale: "Policies targeting service principals or workload identities are grouped separately from agent and user policies. Review each identity and resource scope.",
    matches: isWorkloadPolicy,
  },
  {
    id: "gsa-network",
    tierToken: "Network",
    technology: "GSA",
    shortLabel: "Global Secure Access",
    rationale: "Policies with an enabled GSA filtering profile, explicit GSA or compliant-network names, recognized GSA resource targets, or compliant-network locations are grouped for review. Ordinary trusted and IP locations alone do not indicate GSA; name-based matches are heuristic.",
    matches: isGsaNetworkPolicy,
  },
  {
    id: "insider-risk",
    tierToken: "InsiderRisk",
    technology: "Purview",
    shortLabel: "Insider risk",
    rationale:
      "Policies driven by Microsoft Purview insider risk levels are kept together because Purview supplies the signal. Review Purview licensing and each rule's scope.",
    matches: isInsiderRiskPolicy,
  },
  {
    id: "risk-based",
    tierToken: "RiskBased",
    shortLabel: "Risk-based (P2)",
    rationale:
      "Groups P2-labelled policies and policies with user or sign-in risk conditions outside the dedicated identity and GSA groups. Review licensing and each rule's scope separately.",
    matches: isP2Policy,
  },
  {
    id: "device-compliance",
    tierToken: "DeviceCompliance",
    technology: "Intune",
    shortLabel: "Device compliance",
    rationale:
      "Policies that require a compliant or hybrid-joined device, or an app protection policy, depend on Intune and belong in one Intune plan.",
    matches: requiresManagedDevice,
  },
  {
    id: "ztca",
    tierToken: "ZTCA",
    shortLabel: "Zero Trust Conditional Access",
    rationale:
      "Policies explicitly identified as ZTCA are kept together for review rather than treated as general Foundation controls.",
    matches: hasZtcaCategory,
  },
  {
    id: "foundational",
    tierToken: "Foundation",
    shortLabel: "Foundation",
    rationale:
      "Core all-resource protections such as legacy authentication, authentication flows, location blocks and MFA for all users. Each rule retains its own targeting and exclusions.",
    matches: isFoundationPolicy,
  },
  {
    id: "legacy-auth",
    tierToken: "LegacyAuth",
    shortLabel: "Legacy auth",
    rationale:
      "Blocks legacy/basic authentication protocols (Exchange ActiveSync and other legacy clients) - these nearly always share the same intent and controls across a tenant, and are a common first plan to consolidate.",
    matches: isLegacyAuthBlock,
  },
  {
    id: "guest-external",
    tierToken: "GuestAccess",
    shortLabel: "Guest / external",
    rationale:
      "Targets guest or other external users specifically, separate from the main workforce - these policies tend to share exclusions and controls worth managing as one plan.",
    matches: isGuestOrExternalTargeted,
  },
  {
    id: "privileged-roles",
    tierToken: "PrivilegedAccess",
    shortLabel: "Privileged roles",
    rationale:
      "Scoped to specific admin/privileged directory roles rather than all users - a natural single plan for tightening and auditing admin access as a unit.",
    matches: isRoleTargeted,
  },
  {
    id: "baseline",
    tierToken: "Baseline",
    shortLabel: "Baseline",
    rationale:
      "Other policies targeting all users and all cloud apps that are not already classified as core Foundation, risk, or a more specific structural scenario.",
    matches: (policy) => hasBaselineCategory(policy) || isFoundationalBaseline(policy),
  },
];

const SPECIALIZED_ARCHETYPE_IDS = new Set(["agent-identities", "workloadidentities", "gsa-network"]);

/**
 * Single-persona classification for migration grouping (unlike
 * `persona-coverage.ts`'s `policyPersonas`, which intentionally assigns a
 * policy to *every* persona it covers for coverage scoring). A migration
 * draft rule can only live in one plan, so this picks exactly one best-fit
 * persona per policy: the tenant's own naming convention first (Joey
 * Verlinden's / Kenneth van Surksum's baselines, and others like them),
 * falling back to the same structural signals used by the Tier archetypes
 * above when the name doesn't say anything.
 */
function primaryPersonaFor(policy: ConditionalAccessPolicy): Persona | null {
  const named = detectPersona(policy.displayName);
  if (named !== "unknown") return named;
  if (isGuestOrExternalTargeted(policy)) return "externals";
  if (isRoleTargeted(policy)) return "admins";
  if (isFoundationalBaseline(policy)) return "global";
  return null;
}

/** Persona-based grouping definitions, built from the shared Zero Trust persona framework. */
const PERSONA_GROUPS: MigrationArchetype[] = PERSONA_ORDER.filter((p) => p !== "unknown").map((persona) => {
  const meta = PERSONA_META[persona];
  return {
    id: persona,
    tierToken: meta.shortLabel,
    shortLabel: meta.shortLabel,
    rationale: meta.description,
    matches: (policy: ConditionalAccessPolicy) => primaryPersonaFor(policy) === persona,
  };
});

function groupDefinitionsFor(mode: "tier" | "persona", namedLocations: NamedLocation[], resolverMaps?: GuidResolverMaps): MigrationArchetype[] {
  const adminMfaGroup = {
    ...PERSONA_GROUPS.find((g) => g.id === "admins")!,
    matches: isAdminMfaPolicy,
  };
  const priorityGroups = MIGRATION_ARCHETYPES.filter((group) => SPECIALIZED_ARCHETYPE_IDS.has(group.id)).map((group) =>
    group.id === "gsa-network" ? { ...group, matches: (policy: ConditionalAccessPolicy) => isGsaNetworkPolicy(policy, namedLocations, resolverMaps) } : group
  );
  // Insider risk, sign-in risk, device compliance and ZTCA, in that order, in every mode.
  const signalIds = ["insider-risk", "risk-based", "device-compliance", "ztca"];
  const signalGroups = MIGRATION_ARCHETYPES.filter((g) => signalIds.includes(g.id as string));
  return mode === "persona"
    ? [...priorityGroups, ...signalGroups,
      MIGRATION_ARCHETYPES.find((g) => g.id === "foundational")!,
      { ...MIGRATION_ARCHETYPES.find((g) => g.id === "baseline")!, matches: hasBaselineCategory },
      ...PERSONA_GROUPS.filter((g) => g.id !== "workloadidentities")]
    : [...priorityGroups,
      ...signalGroups,
      adminMfaGroup,
      ...MIGRATION_ARCHETYPES.filter((g) => !SPECIALIZED_ARCHETYPE_IDS.has(g.id) && !signalIds.includes(g.id as string))];
}

// ─── "Auto" cascade ──────────────────────────────────────────────────────────

/** Fixed archetype metadata for the three static fallback groups - see the module doc comment and `classifyForAuto`. */
const FALLBACK_ARCHETYPES: Record<"global-allusers" | "auth-strength" | "block", MigrationArchetype> = {
  "global-allusers": {
    id: "global-allusers",
    tierToken: "Global",
    shortLabel: "Global (all users)",
    rationale:
      "Targets All users (any app/resource scoping) with no persona naming, role, guest, device-compliance, or risk signal - the broadest tenant-wide reach left once every more specific grouping has been tried, worth reviewing as its own plan.",
    matches: isAllUsersTargeted,
  },
  "auth-strength": {
    id: "auth-strength",
    tierToken: "AuthStrength",
    shortLabel: "Auth strength / phishing-resistant",
    rationale:
      "Requires an authentication-strength grant control (MFA, Passwordless MFA, or Phishing-resistant MFA - built-in or custom) - these share the same Entra control type and licensing story, making them a natural single plan even when risk conditions, device compliance, or naming don't say so.",
    matches: hasAuthenticationStrengthControl,
  },
  block: {
    id: "block",
    tierToken: "Block",
    shortLabel: "Block (uncategorized)",
    rationale:
      "A plain Block grant control with no other distinguishing signal (not legacy auth specifically) - grouped together since these are usually simple deny rules worth reviewing as a set before consolidating.",
    matches: isBlockControl,
  },
};

/**
 * If every member of the "auth-strength" fallback group specifically requires
 * the Phishing-resistant MFA strength, relabel the group to say so - more
 * actionable than the generic "auth strength" label when that's literally
 * what every member has in common.
 */
function refineAuthStrengthArchetype(members: ConditionalAccessPolicy[]): MigrationArchetype {
  const base = FALLBACK_ARCHETYPES["auth-strength"];
  if (members.length === 0 || !members.every(isPhishingResistantAuthStrength)) return base;
  return {
    ...base,
    tierToken: "PhishingResistant",
    shortLabel: "Phishing-resistant MFA",
    rationale:
      "Every policy here requires the Phishing-resistant MFA authentication strength (built-in or an equivalently scoped custom strength) - these share the same Entra control and licensing story, making them a natural single plan even when risk conditions, device compliance, or naming don't say so.",
  };
}

/** Last-resort grouping for whatever has a grant control but matched nothing else - split by exactly which control(s) each policy requires. */
function buildGrantArchetype(signature: string, codes: string[]): MigrationArchetype {
  const label = codes.length > 0 ? codes.map(describeBuiltInControl).join(" + ") : "other grant controls";
  return {
    id: `grant:${signature}`,
    tierToken: `Grant${signature}`,
    shortLabel: `Grant: ${label}`,
    rationale: `Every policy here grants access the same way (${label}) with no other distinguishing naming, persona, targeting, device-compliance, or risk signal - the last-resort grouping before one-off review, split by exactly which grant control(s) each policy requires.`,
    matches: (p) => !isBlockControl(p) && grantControlSignature(p) === signature,
  };
}

/**
 * Per-policy classification for `mode === "auto"` - tries each lens in
 * priority order and keeps the first that fits. See the module doc comment
 * for the full rationale behind this exact order.
 */
function classifyForAuto(
  policy: ConditionalAccessPolicy,
  existingGroup?: string,
  namedLocations: NamedLocation[] = [],
  resolverMaps?: GuidResolverMaps
): { id: string; stage: MigrationStrategy } | null {
  if (isAgentPolicy(policy)) return { id: "agent-identities", stage: "tier" };
  if (isWorkloadPolicy(policy)) return { id: "workloadidentities", stage: "tier" };
  if (isGsaNetworkPolicy(policy, namedLocations, resolverMaps)) return { id: "gsa-network", stage: "tier" };
  if (isInsiderRiskPolicy(policy)) return { id: "insider-risk", stage: "tier" };
  if (isP2Policy(policy)) return { id: "risk-based", stage: "tier" };
  if (requiresManagedDevice(policy)) return { id: "device-compliance", stage: "tier" };
  if (hasZtcaCategory(policy)) return { id: "ztca", stage: "tier" };
  if (isAdminMfaPolicy(policy)) return { id: "admins", stage: "persona" };
  if (isFoundationPolicy(policy)) return { id: "foundational", stage: "tier" };
  if (existingGroup && existingGroup !== "gsa-network") return { id: existingGroup, stage: "existing" };
  if (hasBaselineCategory(policy)) return { id: "baseline", stage: "tier" };
  const named = detectPersona(policy.displayName);
  const isJoeyPrefix = /^[\s_-]*CA\d{1,4}(?:[\s_-]|$)/i.test(policy.displayName);
  const isKennethPrefix = /^[\s_-]*CA[DLPU]\d{1,4}(?:[\s_-]|$)/i.test(policy.displayName);
  const isTierNamed = /^[^-_]+[-_]\s*(?:foundations?|baseline|apps?|p2|global)\s*(?:[-_]|$)/i.test(policy.displayName);
  // Generic words like "baseline" or "all apps" alone are not evidence of
  // a persona convention. Category-prefixed all-user policies are more specific.
  if ((!isTierNamed || isJoeyPrefix || isKennethPrefix) &&
      named !== "unknown" && (named !== "global" || isJoeyPrefix || isKennethPrefix)) {
    return { id: named, stage: "persona" };
  }
  if (isKennethPrefix && isAllUsersTargeted(policy)) {
    return { id: "global", stage: "persona" };
  }

  const tier = MIGRATION_ARCHETYPES.find((a) => a.id !== "baseline" && a.matches(policy));
  if (tier) return { id: tier.id as string, stage: "tier" };

  if (hasAuthenticationStrengthControl(policy)) return { id: "auth-strength", stage: "fallback" };
  if (isFoundationalBaseline(policy)) return { id: "baseline", stage: "tier" };
  if (isAllUsersTargeted(policy)) return { id: "global-allusers", stage: "fallback" };
  if (isBlockControl(policy)) return { id: "block", stage: "fallback" };
  const grantCodes = grantControlCodes(policy);
  if (grantCodes.length > 0) return { id: `grant:${grantControlSignature(policy)}`, stage: "fallback" };

  return null;
}

export interface MigrationCandidatePolicy {
  policy: ConditionalAccessPolicy;
  /** True if a plan rule with the exact same (normalized) name already exists - likely already migrated. */
  alreadyInAPlan: boolean;
  /** True if this looks Microsoft auto-created (real `templateId`, or a fixed managed-policy name). */
  isMicrosoftManaged: boolean;
}

/**
 * Two member policies within the same group that look like the same control
 * enforced twice - most commonly a hand-authored policy alongside Microsoft's
 * own auto-created equivalent (Security Defaults / "Baseline Security Mode").
 * Surfaced so a migration doesn't blindly turn both into separate rules.
 */
export interface DuplicatePolicyPair {
  policyAId: string;
  policyADisplayName: string;
  policyAManaged: boolean;
  policyBId: string;
  policyBDisplayName: string;
  policyBManaged: boolean;
  /** 0-100 structural similarity between the two policies. */
  similarity: number;
  reason: string;
}

export interface RolloutPhase {
  title: string;
  description: string;
}

export interface PlanMigrationRecommendation {
  archetype: MigrationArchetype;
  /** Which cascade pass produced this group - always `"tier"`/`"persona"` in those modes, varies per-group in `"auto"`. */
  strategy: MigrationStrategy;
  /** Member policies, most-recently-modified first. */
  members: MigrationCandidatePolicy[];
  /** Synthetic plan+rules for reuse with the existing plan visualizer/UI. */
  draftPlan: ConditionalAccessPolicyPlanWithRules;
  /** Existing plan with a matching objective, if its identity is unambiguous. */
  existingPlan?: ConditionalAccessPolicyPlanWithRules;
  /** Heuristic matches to existing rules; these require manual verification. */
  existingRuleMatches: PlanRulePolicyConflict[];
  /** Likely duplicate-enforcement pairs within this group (including against Microsoft-managed policies) - see `DuplicatePolicyPair`. */
  duplicates: DuplicatePolicyPair[];
  /** A generic, phased path from "draft" to "originals decommissioned" for this group. */
  rollout: RolloutPhase[];
}

export interface UngroupedPolicy {
  policy: ConditionalAccessPolicy;
  alreadyInAPlan: boolean;
}

export interface PolicyPlanMigrationReport {
  mode: GroupingMode;
  recommendations: PlanMigrationRecommendation[];
  /** Active, non Microsoft-managed policies that didn't fit any archetype - still standalone candidates, reviewed individually. */
  ungrouped: UngroupedPolicy[];
  /**
   * Active Microsoft-managed policies (Security Defaults, "Baseline Security Mode",
   * etc.) - always reported, never folded into a recommended plan in any mode. See
   * the module doc comment.
   */
  microsoftManaged: MigrationCandidatePolicy[];
  /** Policies excluded entirely because they're disabled (inert, nothing to migrate). */
  excludedDisabledCount: number;
  /** Prefix the tenant already uses on plans or policies, offered to the user; "" when unclear. */
  suggestedPrefix: string;
}

function normalizeName(name: string): string {
  return name.trim().toLowerCase().replace(/\s+/g, " ");
}

function existingPlanObjective(plan: ConditionalAccessPolicyPlanWithRules): string | undefined {
  if (plan.templateId) return undefined;
  const segments = plan.displayName.split(/\s*[-–—]\s*/).map((part) => part.trim().toLowerCase());
  if (!segments.includes("plan")) return undefined;
  const objective = segments[segments.length - 1].replace(/[\s_]+/g, "");
  const objectives: Record<string, string> = {
    foundation: "foundational",
    foundations: "foundational",
    baseline: "baseline",
    ztca: "ztca",
    agents: "agent-identities",
    agent: "agent-identities",
    agentidentity: "agent-identities",
    agentidentities: "agent-identities",
    agentrisk: "agent-identities",
    workload: "workloadidentities",
    workloadidentity: "workloadidentities",
    workloadidentities: "workloadidentities",
    serviceprincipals: "workloadidentities",
    gsa: "gsa-network",
    gsanetwork: "gsa-network",
    globalsecureaccess: "gsa-network",
    p2: "risk-based",
    riskbased: "risk-based",
    insiderrisk: "insider-risk",
    devicecompliance: "device-compliance",
    compliance: "device-compliance",
    legacyauth: "legacy-auth",
    admins: "admins",
    privilegedaccess: "privileged-roles",
    guestaccess: "guest-external",
  };
  // "Network" on its own is too generic; our GSA plan names read "... - Plan - GSA - Network".
  if (objective === "network") return segments.includes("gsa") ? "gsa-network" : undefined;
  return objectives[objective];
}

/** Deep-equal via sorted JSON - good enough for the small arrays/objects conditions are made of. */
function sortedJson(value: unknown): string {
  if (Array.isArray(value)) {
    return JSON.stringify([...value].sort());
  }
  return JSON.stringify(value);
}

function allAgree<T>(values: T[], extract: (v: T) => unknown): boolean {
  if (values.length === 0) return false;
  const first = sortedJson(extract(values[0]));
  return values.every((v) => sortedJson(extract(v)) === first);
}

/**
 * The common denominator across every member policy's conditions - only
 * fields every member agrees on (by deep value) are promoted to the draft
 * plan's shared conditions. Everything else is left for each draft rule to
 * specify on its own, mirroring how a real plan's `sharedConditions` works.
 */
function computeSharedConditions(
  policies: ConditionalAccessPolicy[],
  resolverMaps?: GuidResolverMaps
): ConditionalAccessConditionSet {
  const shared: ConditionalAccessConditionSet = { ...policies[0].conditions };
  // Keep identity and resource assignments on rules, avoiding mixed identity
  // types in shared targeting and preserving each policy's exclusions.
  delete shared.users;
  delete shared.applications;
  delete shared.clientApplications;
  for (const key of Object.keys(shared) as (keyof ConditionalAccessConditionSet)[]) {
    if (shared[key] == null || !allAgree(policies, (p) => p.conditions[key])) delete shared[key];
  }
  if (policies.length > 1 && policies.every((p) => !p.conditions.clientApplications)) {
    const commonBreakGlass = policies[0].conditions.users.excludeGroups.filter((id) => {
      const name = resolverMaps?.directoryObjects?.get(id.toLowerCase())?.displayName ?? "";
      return /break[\s_-]*glass|emergency[\s_-]*access/i.test(name) &&
        policies.every((p) => p.conditions.users.excludeGroups.some((other) => other.toLowerCase() === id.toLowerCase()));
    });
    if (commonBreakGlass.length > 0) {
      shared.users = {
        includeUsers: [], excludeUsers: [], includeGroups: [], includeRoles: [], excludeRoles: [],
        excludeGroups: commonBreakGlass,
      };
    }
  }
  return shared;
}

/** Builds a draft rule with non-shared conditions and the source policy's controls. */
function buildDraftRule(
  policy: ConditionalAccessPolicy,
  sharedConditions: ConditionalAccessConditionSet,
  displayName: string
): ConditionalAccessPolicyRule {
  const ownConditions: ConditionalAccessConditionSet = { ...policy.conditions };
  for (const key of Object.keys(ownConditions) as (keyof ConditionalAccessConditionSet)[]) {
    if (ownConditions[key] == null || (key !== "users" && key in sharedConditions)) delete ownConditions[key];
  }
  if (ownConditions.users && sharedConditions.users?.excludeGroups.length) {
    const excluded = new Set(sharedConditions.users.excludeGroups.map((id) => id.toLowerCase()));
    ownConditions.users = {
      ...ownConditions.users,
      excludeGroups: ownConditions.users.excludeGroups.filter((id) => !excluded.has(id.toLowerCase())),
    };
  }

  const ownControls: ConditionalAccessPolicyRuleControls = {};
  if (policy.grantControls) ownControls.grantControls = policy.grantControls;
  if (policy.sessionControls) ownControls.sessionControls = policy.sessionControls;

  return {
    id: `draft:${policy.id}`,
    displayName,
    description: `Suggested name for policy "${policy.displayName}". Draft only - nothing was created in your tenant.`,
    state: policy.state,
    conditions: Object.keys(ownConditions).length > 0 ? ownConditions : undefined,
    controls: Object.keys(ownControls).length > 0 ? ownControls : undefined,
  };
}

// ─── Duplicate detection ────────────────────────────────────────────────────

function jaccard(a: Set<string>, b: Set<string>): number {
  if (a.size === 0 && b.size === 0) return 1;
  const intersection = [...a].filter((x) => b.has(x)).length;
  const union = new Set([...a, ...b]).size;
  return union === 0 ? 1 : intersection / union;
}

function usersKeySet(users: ConditionalAccessPolicy["conditions"]["users"]): Set<string> {
  const s = new Set<string>();
  users.includeUsers.forEach((u) => s.add(`iu:${u.toLowerCase()}`));
  users.includeGroups.forEach((g) => s.add(`ig:${g.toLowerCase()}`));
  users.includeRoles.forEach((r) => s.add(`ir:${r.toLowerCase()}`));
  users.excludeUsers.forEach((u) => s.add(`eu:${u.toLowerCase()}`));
  users.excludeGroups.forEach((g) => s.add(`eg:${g.toLowerCase()}`));
  users.excludeRoles.forEach((r) => s.add(`er:${r.toLowerCase()}`));
  return s;
}

function appsKeySet(apps: ConditionalAccessPolicy["conditions"]["applications"]): Set<string> {
  const s = new Set<string>();
  apps.includeApplications.forEach((a) => s.add(`i:${a.toLowerCase()}`));
  apps.excludeApplications.forEach((a) => s.add(`e:${a.toLowerCase()}`));
  return s;
}

function controlsKeySet(controls: ConditionalAccessPolicy["grantControls"]): Set<string> {
  const s = new Set<string>();
  controls?.builtInControls.forEach((c) => s.add(c.toLowerCase()));
  if (controls?.authenticationStrength?.id) s.add(`authstrength:${controls.authenticationStrength.id.toLowerCase()}`);
  return s;
}

/**
 * Structural similarity between two standalone policies (0-100) - same idea
 * as `policy-plan-conflict-detector.ts`'s rule/policy matcher, but comparing
 * two full policies against each other rather than a plan rule against a
 * policy. Users/apps/grant controls (including their *exclusions* - two
 * policies that only differ by who's excluded are not duplicates) are
 * always weighed; clientAppTypes/locations/risk only count when at least
 * one side actually has one - otherwise a bucket of many broad, narrowly-
 * unscoped policies would all look identical to each other purely because
 * none of them use that field, which isn't evidence of duplication.
 */
function policyPairSimilarity(a: ConditionalAccessPolicy, b: ConditionalAccessPolicy): number {
  let totalWeight = 0;
  let matchedWeight = 0;

  totalWeight += 25;
  matchedWeight += 25 * jaccard(usersKeySet(a.conditions.users), usersKeySet(b.conditions.users));

  totalWeight += 25;
  matchedWeight += 25 * jaccard(appsKeySet(a.conditions.applications), appsKeySet(b.conditions.applications));

  totalWeight += 20;
  matchedWeight += 20 * jaccard(controlsKeySet(a.grantControls), controlsKeySet(b.grantControls));

  const clientAppsA = new Set((a.conditions.clientAppTypes ?? []).map((t) => t.toLowerCase()));
  const clientAppsB = new Set((b.conditions.clientAppTypes ?? []).map((t) => t.toLowerCase()));
  if (clientAppsA.size > 0 || clientAppsB.size > 0) {
    totalWeight += 15;
    matchedWeight += 15 * jaccard(clientAppsA, clientAppsB);
  }

  const locationsA = new Set([
    ...(a.conditions.locations?.includeLocations ?? []).map((l) => `in:${l.toLowerCase()}`),
    ...(a.conditions.locations?.excludeLocations ?? []).map((l) => `ex:${l.toLowerCase()}`),
  ]);
  const locationsB = new Set([
    ...(b.conditions.locations?.includeLocations ?? []).map((l) => `in:${l.toLowerCase()}`),
    ...(b.conditions.locations?.excludeLocations ?? []).map((l) => `ex:${l.toLowerCase()}`),
  ]);
  if (locationsA.size > 0 || locationsB.size > 0) {
    totalWeight += 10;
    matchedWeight += 10 * jaccard(locationsA, locationsB);
  }

  const riskA = new Set<string>([
    ...(a.conditions.userRiskLevels ?? []).map((r) => `user:${r.toLowerCase()}`),
    ...(a.conditions.signInRiskLevels ?? []).map((r) => `signin:${r.toLowerCase()}`),
    ...(a.conditions.insiderRiskLevels ? [`insider:${a.conditions.insiderRiskLevels.toLowerCase()}`] : []),
  ]);
  const riskB = new Set<string>([
    ...(b.conditions.userRiskLevels ?? []).map((r) => `user:${r.toLowerCase()}`),
    ...(b.conditions.signInRiskLevels ?? []).map((r) => `signin:${r.toLowerCase()}`),
    ...(b.conditions.insiderRiskLevels ? [`insider:${b.conditions.insiderRiskLevels.toLowerCase()}`] : []),
  ]);
  if (riskA.size > 0 || riskB.size > 0) {
    totalWeight += 10;
    matchedWeight += 10 * jaccard(riskA, riskB);
  }

  const platformsA = new Set((a.conditions.platforms?.includePlatforms ?? []).map((p) => p.toLowerCase()));
  const platformsB = new Set((b.conditions.platforms?.includePlatforms ?? []).map((p) => p.toLowerCase()));
  if (platformsA.size > 0 || platformsB.size > 0) {
    totalWeight += 10;
    matchedWeight += 10 * jaccard(platformsA, platformsB);
  }

  const authFlowA = a.conditions.authenticationFlows?.transferMethods ?? "";
  const authFlowB = b.conditions.authenticationFlows?.transferMethods ?? "";
  if (authFlowA || authFlowB) {
    totalWeight += 10;
    matchedWeight += authFlowA === authFlowB ? 10 : 0;
  }

  if (totalWeight === 0) return 0;
  return Math.round((matchedWeight / totalWeight) * 100);
}

/**
 * Users/apps/grant controls alone (no clientAppTypes, locations, risk,
 * platforms or auth flow condition on either side) describe an extremely
 * common shape - "All users -> All cloud apps -> Block access" covers
 * everything from legacy auth to unsupported platforms to device code flow.
 * The managed threshold has to sit above what that shape alone can score,
 * or nearly every broad Block policy in a tenant looks like a duplicate of
 * Microsoft's managed legacy-auth-block policy.
 */
const DUPLICATE_THRESHOLD_MANAGED = 85;
const DUPLICATE_THRESHOLD_CUSTOM = 95;

/**
 * Finds pairs that look like the same enforcement duplicated - both among a
 * group's own custom members, and against the full Microsoft-managed pool
 * (which is never classified into a group itself - see the module doc
 * comment - so it's compared against every group's members instead of just
 * whichever group it would have matched).
 */
function findDuplicateCandidates(
  customMembers: ConditionalAccessPolicy[],
  managedPool: ConditionalAccessPolicy[]
): DuplicatePolicyPair[] {
  const pairs: DuplicatePolicyPair[] = [];

  // Custom-vs-custom - near-identical bar, since admins sometimes intentionally keep
  // similar-looking policies with a meaningfully different scope.
  for (let i = 0; i < customMembers.length; i++) {
    for (let j = i + 1; j < customMembers.length; j++) {
      const a = customMembers[i];
      const b = customMembers[j];
      const similarity = policyPairSimilarity(a, b);
      if (similarity < DUPLICATE_THRESHOLD_CUSTOM) continue;
      pairs.push({
        policyAId: a.id,
        policyADisplayName: a.displayName,
        policyAManaged: false,
        policyBId: b.id,
        policyBDisplayName: b.displayName,
        policyBManaged: false,
        similarity,
        reason: `These two custom policies target the same users/apps with the same grant control (${similarity}% structural match) - confirm they're not redundant before migrating both into this plan.`,
      });
    }
  }

  // Custom-vs-Microsoft-managed - lower bar, since this pairing (a hand-authored policy
  // alongside Microsoft's own auto-created equivalent) is the common case this is meant
  // to catch.
  for (const custom of customMembers) {
    for (const managed of managedPool) {
      const similarity = policyPairSimilarity(custom, managed);
      if (similarity < DUPLICATE_THRESHOLD_MANAGED) continue;
      pairs.push({
        policyAId: managed.id,
        policyADisplayName: managed.displayName,
        policyAManaged: true,
        policyBId: custom.id,
        policyBDisplayName: custom.displayName,
        policyBManaged: false,
        similarity,
        reason: `"${managed.displayName}" may be Microsoft-managed; "${custom.displayName}" has similar targeting and controls. Verify their ownership and effective scope before deciding whether either policy is redundant.`,
      });
    }
  }

  return pairs.sort((x, y) => y.similarity - x.similarity);
}

// ─── Suggested rollout ──────────────────────────────────────────────────────

/**
 * A generic, phased path from "draft" to "originals decommissioned" -
 * modeled on the report-only-before-every-wave, admins-first pattern
 * documented for staged Entra rollouts (e.g. the passkey migration guide at
 * https://conditionalaccess.tech/articles/entra/Passkey/conditionalaccess-passkey-migration-guide.html).
 * Not every migration needs every phase - duplicate resolution only applies
 * when duplicates were found, and the pilot phase is most useful when the
 * source policies haven't already been proven in production.
 */
function buildSuggestedRollout(
  planDisplayName: string,
  members: MigrationCandidatePolicy[],
  duplicates: DuplicatePolicyPair[],
  existingPlan?: ConditionalAccessPolicyPlanWithRules
): RolloutPhase[] {
  const phases: RolloutPhase[] = [
    {
      title: existingPlan ? "Review the existing plan" : "Stand up the plan in Report-only",
      description: existingPlan
        ? `Compare candidates with "${existingPlan.displayName}" and verify each existing rule and the plan's shared conditions before considering any additions. Add only approved, missing rules in Report-only.`
        : `Create "${planDisplayName}" with the shared conditions shown below, and add every rule in Report-only - ` +
          "regardless of what state its source policy is in today. Nothing changes for users yet: the original " +
          "policies keep enforcing exactly as they do now.",
    },
  ];

  if (duplicates.length > 0) {
    phases.push({
      title: "Resolve duplicates first",
      description:
        `${duplicates.length} ${duplicates.length === 1 ? "pair" : "pairs"} in this group look like the same ` +
        "control enforced twice (see below). Verify effective scope and ownership before deciding whether " +
        "anything is redundant. Do not disable existing or Microsoft-managed policies without a validated migration and approval.",
    });
  }

  const alreadyEnabled = members.filter((m) => m.policy.state === "enabled").length;
  phases.push({
    title: "Pilot",
    description:
      alreadyEnabled === members.length
        ? "Every source policy here is already Enabled in production, so the control itself is already proven - " +
          "a short pilot (a day or two in Report-only against the full scope) is mainly to confirm the plan's " +
          "rules fire the way you expect, not to re-validate the control."
        : "Add a temporary pilot scope (a small IT/security test group) to the Report-only rules above and watch " +
          "sign-in logs for at least one business cycle before expanding to the full population - the same " +
          "pattern as rolling out in admins-first, then broader waves.",
  });

  phases.push({
    title: "Enable",
    description:
      "After validation and approval, enable rules only where appropriate for their source policies; " +
      "keep report-only source policies in report-only unless an authorized change is intended.",
  });

  phases.push({
    title: "Decommission the originals",
    description:
      "After equivalent enforcement is validated and approved, turn off, then delete (per your retention policy), the standalone policies this plan replaced, so the " +
      `plan rule is the sole source of enforcement. See Microsoft Learn's guidance: ${DECOMMISSION_DOC_URL}`,
  });

  return phases;
}

/**
 * Buckets every active (non-disabled), non Microsoft-managed standalone CA
 * policy into a group for the requested `mode`:
 *
 *   - `"tier"`/`"persona"` - the first matching group from the fixed list
 *     for that mode (Tier archetypes, or Zero Trust personas).
 *   - `"auto"` - the cascade described in the module doc comment, run
 *     per-policy via `classifyForAuto`.
 *
 * Synthesizes a draft plan per group with shared conditions
 * factored out and a naming-convention-compliant display name, and
 * separately reports: policies that fit no group (`ungrouped`), active
 * Microsoft-managed policies (`microsoftManaged` - never put in a group in
 * any mode), and how many policies were skipped for being disabled.
 *
 * @param existingPlans Optional - existing plan objectives and possible rule
 *   matches inform recommendations. Structural matches require human review.
 */
export function recommendPolicyPlanMigrations(
  policies: ConditionalAccessPolicy[],
  mode: GroupingMode,
  existingPlans?: ConditionalAccessPolicyPlanWithRules[],
  resolverMaps?: GuidResolverMaps,
  namedLocations: NamedLocation[] = [],
  prefix = ""
): PolicyPlanMigrationReport {
  const existingRuleNames = new Set(
    (existingPlans ?? []).flatMap((plan) => plan.rules.map((r) => normalizeName(r.displayName)))
  );
  const suggestedPrefix = suggestPlanPrefix(
    policies,
    (existingPlans ?? []).filter((plan) => !plan.templateId).map((plan) => plan.displayName)
  );

  const active = policies.filter((p) => p.state !== "disabled");
  const excludedDisabledCount = policies.length - active.length;

  // Microsoft-managed policies are never classified into a group in any mode - see the
  // module doc comment ("never ignore, never regroup"). They're still fully reported, and
  // still cross-checked for duplicate enforcement against every group below.
  const managedActive = active.filter(isMicrosoftManagedPolicy);
  const customActive = active.filter((p) => !isMicrosoftManagedPolicy(p));
  const plansByObjective = new Map<string, ConditionalAccessPolicyPlanWithRules[]>();
  const objectivesByRuleName = new Map<string, Set<string>>();
  for (const plan of existingPlans ?? []) {
    const objective = existingPlanObjective(plan);
    if (!objective) continue;
    plansByObjective.set(objective, [...(plansByObjective.get(objective) ?? []), plan]);
    for (const rule of plan.rules) {
      const name = normalizeName(rule.displayName);
      const objectives = objectivesByRuleName.get(name) ?? new Set<string>();
      objectives.add(objective);
      objectivesByRuleName.set(name, objectives);
    }
  }
  const existingRuleMatches = detectPlanRulePolicyConflicts(existingPlans ?? [], customActive);

  const microsoftManaged: MigrationCandidatePolicy[] = [...managedActive]
    .sort((a, b) => b.modifiedDateTime.localeCompare(a.modifiedDateTime))
    .map((policy) => ({
      policy,
      alreadyInAPlan: existingRuleNames.has(normalizeName(policy.displayName)),
      isMicrosoftManaged: true,
    }));

  const buckets = new Map<string, ConditionalAccessPolicy[]>();
  const archetypeById = new Map<string, MigrationArchetype>();
  const strategyById = new Map<string, MigrationStrategy>();
  const ungrouped: UngroupedPolicy[] = [];
  let bucketOrder: string[];

  if (mode === "auto") {
    for (const policy of customActive) {
      const matchingObjectives = objectivesByRuleName.get(normalizeName(policy.displayName));
      const existingGroup = matchingObjectives?.size === 1 ? [...matchingObjectives][0] : undefined;
      const classified = classifyForAuto(policy, existingGroup, namedLocations, resolverMaps);
      if (!classified) {
        ungrouped.push({ policy, alreadyInAPlan: existingRuleNames.has(normalizeName(policy.displayName)) });
        continue;
      }
      const bucket = buckets.get(classified.id) ?? [];
      bucket.push(policy);
      buckets.set(classified.id, bucket);
      strategyById.set(classified.id, classified.stage);
    }
    // Deterministic display order: tier archetypes, then personas, then the fixed fallback
    // groups, then any dynamic grant-signature groups (alphabetical for stability).
    const fixedOrder = [
      ...MIGRATION_ARCHETYPES.map((a) => a.id as string),
      ...PERSONA_ORDER.filter((p) => p !== "unknown" && p !== "workloadidentities"),
      "global-allusers",
      "auth-strength",
      "block",
    ];
    const dynamicGrantIds = [...buckets.keys()].filter((id) => id.startsWith("grant:")).sort();
    bucketOrder = [...fixedOrder, ...dynamicGrantIds];
  } else {
    const groups = groupDefinitionsFor(mode, namedLocations, resolverMaps);
    for (const policy of customActive) {
      const priorityGroup = groups.find((g) => SPECIALIZED_ARCHETYPE_IDS.has(g.id) && g.matches(policy));
      const group = priorityGroup ?? (!isInsiderRiskPolicy(policy) && !isP2Policy(policy) &&
        !requiresManagedDevice(policy) && !hasZtcaCategory(policy) && isAdminMfaPolicy(policy)
        ? groups.find((g) => g.id === "admins")
        : mode === "tier" && hasBaselineCategory(policy) && !requiresManagedDevice(policy) &&
          !isP2Policy(policy) && !hasZtcaCategory(policy) && !isFoundationPolicy(policy)
        ? MIGRATION_ARCHETYPES.find((g) => g.id === "baseline")
        : groups.find((g) => g.matches(policy)));
      if (!group) {
        ungrouped.push({ policy, alreadyInAPlan: existingRuleNames.has(normalizeName(policy.displayName)) });
        continue;
      }
      const bucket = buckets.get(group.id as string) ?? [];
      bucket.push(policy);
      buckets.set(group.id as string, bucket);
      archetypeById.set(group.id as string, group);
      strategyById.set(group.id as string, mode);
    }
    bucketOrder = groups.map((g) => g.id as string);
  }

  const recommendations: PlanMigrationRecommendation[] = [];
  for (const groupId of bucketOrder) {
    const members = buckets.get(groupId);
    if (!members || members.length === 0) continue;

    const sorted = [...members].sort((a, b) => b.modifiedDateTime.localeCompare(a.modifiedDateTime));

    // Tier/persona archetypes are known up front; auto's fallback groups are resolved here,
    // once full group membership is known (e.g. `refineAuthStrengthArchetype` needs every member).
    const archetype =
      archetypeById.get(groupId) ??
      (groupId === "global-allusers"
        ? FALLBACK_ARCHETYPES["global-allusers"]
        : groupId === "auth-strength"
        ? refineAuthStrengthArchetype(sorted)
        : groupId === "block"
        ? FALLBACK_ARCHETYPES.block
        : groupId.startsWith("grant:")
        ? buildGrantArchetype(groupId.slice("grant:".length), grantControlCodes(sorted[0]))
        : (MIGRATION_ARCHETYPES.find((a) => a.id === groupId) ??
          PERSONA_GROUPS.find((g) => g.id === groupId))!);

    const sharedConditions = computeSharedConditions(sorted, resolverMaps);
    const candidateMembers = sorted.map((policy) => ({
      policy,
      alreadyInAPlan: existingRuleNames.has(normalizeName(policy.displayName)),
      isMicrosoftManaged: false,
    }));
    const duplicates = findDuplicateCandidates(sorted, managedActive);
    const technology = archetype.technology ?? "Entra";
    const planDisplayName = buildPlanName(prefix, technology, archetype.tierToken);
    const ruleNames = new Map<string, number>();
    const uniqueRuleName = (policy: ConditionalAccessPolicy) => {
      const name = suggestRuleName(policy, technology);
      const count = (ruleNames.get(name) ?? 0) + 1;
      ruleNames.set(name, count);
      return count > 1 ? `${name} (${count})` : name;
    };
    const existingPlan = plansByObjective.get(groupId)?.length === 1 ? plansByObjective.get(groupId)?.[0] : undefined;

    recommendations.push({
      archetype,
      strategy: strategyById.get(groupId) ?? (mode === "auto" ? "fallback" : mode),
      members: candidateMembers,
      duplicates,
      rollout: buildSuggestedRollout(planDisplayName, candidateMembers, duplicates, existingPlan),
      existingPlan,
      existingRuleMatches: existingRuleMatches.filter((match) => members.some((p) => p.id === match.matchedPolicyId)),
      draftPlan: {
        id: `draft:${mode}:${groupId}`,
        displayName: existingPlan ? `${existingPlan.displayName} (candidate rules)` : planDisplayName,
        description: archetype.rationale,
        sharedConditions,
        rules: sorted.map((policy) => buildDraftRule(policy, sharedConditions, uniqueRuleName(policy))),
      },
    });
  }

  ungrouped.sort((a, b) => b.policy.modifiedDateTime.localeCompare(a.policy.modifiedDateTime));

  return { mode, recommendations, ungrouped, microsoftManaged, excludedDisabledCount, suggestedPrefix };
}

/**
 * Draft Graph API request bodies for creating the recommended plan, ready to
 * paste into Graph Explorer or `Invoke-MgGraphRequest`. This app never calls
 * these endpoints itself - see module doc comment.
 */
export interface DraftPlanGraphPayload {
  createPlanRequest: {
    method: "POST";
    url: "/identity/conditionalAccess/plans";
    body: {
      displayName: string;
      description?: string;
      sharedConditions?: ConditionalAccessConditionSet;
    };
  };
  createRuleRequests: {
    method: "POST";
    url: string;
    body: {
      displayName: string;
      state: ConditionalAccessPolicyRule["state"];
      conditions?: ConditionalAccessConditionSet;
      controls?: ConditionalAccessPolicyRuleControls;
    };
  }[];
}

export function buildDraftPlanGraphPayload(recommendation: PlanMigrationRecommendation): DraftPlanGraphPayload {
  if (recommendation.existingPlan) {
    throw new Error("Existing-plan candidates require review of the plan's shared conditions; they are not a create-plan payload.");
  }
  const { draftPlan } = recommendation;
  return {
    createPlanRequest: {
      method: "POST",
      url: "/identity/conditionalAccess/plans",
      body: {
        displayName: draftPlan.displayName,
        description: draftPlan.description ?? undefined,
        sharedConditions:
          draftPlan.sharedConditions && Object.keys(draftPlan.sharedConditions).length > 0
            ? draftPlan.sharedConditions
            : undefined,
      },
    },
    createRuleRequests: draftPlan.rules.map((rule) => ({
      method: "POST",
      url: "/identity/conditionalAccess/plans/{planId}/rules",
      body: {
        displayName: rule.displayName,
        // New rules should always start disabled or report-only - never copy an "enabled" source
        // policy's state verbatim into a rule the admin hasn't validated yet.
        state: rule.state === "enabled" ? "enabledForReportingButNotEnforced" : rule.state,
        conditions: rule.conditions,
        controls: rule.controls,
      },
    })),
  };
}
