/**
 * Building blocks for the CIS v8 Conditional Access checks: policy predicates
 * plus evaluators that report which criterion a near-miss policy lacks.
 *
 * A policy only satisfies a control when it is On. Report-only and disabled
 * policies surface as near misses.
 */

import type { AdminRoleAssignment, ConditionalAccessPolicy, TenantContext } from "@/lib/graph-client";
import { hasAgentContext } from "@/lib/policy-scope";
import { assessPhishingResistantStrength } from "@/lib/phishing-resistant";
import type { CISCheckResult, ExcludedResource, NearMissPolicy } from "@/data/cis-benchmarks";
import { APP_DESCRIPTION_MAP } from "@/data/app-descriptions";
import { splitPlanRuleName } from "@/lib/plan-rules";

type Policy = ConditionalAccessPolicy;

export interface Criterion {
  met: string;
  gap: string | ((p: Policy) => string);
  ok: (p: Policy) => boolean;
  /** Decides who or what the policy covers, so it outweighs other gaps when ranking near misses */
  scope?: boolean;
  /** Something to call out on a policy that meets the criterion */
  warn?: (p: Policy) => string | undefined;
  /** Pieces of this criterion that different policies may each supply */
  parts?: Criterion[];
}

const criterion = (met: string, gap: Criterion["gap"], ok: (p: Policy) => boolean): Criterion => ({ met, gap, ok });
const scoping = (met: string, gap: Criterion["gap"], ok: (p: Policy) => boolean): Criterion =>
  ({ met, gap, ok, scope: true });

const DIRECTORY_SYNC_ROLE = "d29b2b05-8046-44ba-8758-1e26182fcf32";
const MFA_STRENGTH_IDS = [2, 3, 4].map((n) => `00000000-0000-0000-0000-00000000000${n}`);
const SINGLE_METHOD_MFA = new Set([
  "windowshelloforbusiness", "fido2", "x509certificatemultifactor", "devicebasedpush",
  "temporaryaccesspassonetime", "temporaryaccesspassmultiuse", "federatedmultifactor",
]);
const GUEST_TYPES = ["b2bCollaborationGuest", "internalGuest", "otherExternalUser"];

// ─── Predicates ──────────────────────────────────────────────────────────────

const lower = (values: string[] | undefined) => (values ?? []).map((v) => v.toLowerCase());
const builtIn = (p: Policy) => p.grantControls?.builtInControls ?? [];
export const blocks = (p: Policy) => builtIn(p).includes("block");
const allUsers = (p: Policy) => p.conditions.users.includeUsers.includes("All");
const allApps = (p: Policy) => p.conditions.applications.includeApplications.includes("All");
const noAppExclusions = (p: Policy) =>
  p.conditions.applications.excludeApplications.length === 0 &&
  p.conditions.applications.applicationFilter == null;
const noRisk = (p: Policy) =>
  !p.conditions.userRiskLevels?.length && !p.conditions.signInRiskLevels?.length;

function allClientApps(p: Policy): boolean {
  const types = p.conditions.clientAppTypes ?? [];
  return types.length === 0 || types.includes("all") ||
    ["browser", "mobileAppsAndDesktopClients", "exchangeActiveSync", "other"].every((t) => types.includes(t));
}

/** Names of the conditions that narrow when the policy applies. */
function narrowingConditions(p: Policy): string[] {
  const { platforms, locations, devices, ...c } = p.conditions;
  const narrowed: [string, unknown][] = [
    ["client apps", !allClientApps(p)],
    ["risk", !noRisk(p) || c.insiderRiskLevels || c.servicePrincipalRiskLevels?.length],
    ["device platforms", platforms &&
      (!lower(platforms.includePlatforms).includes("all") || platforms.excludePlatforms?.length)],
    ["locations", locations &&
      (!locations.includeLocations?.includes("All") || locations.excludeLocations?.length)],
    ["device filter", devices &&
      (devices.deviceFilter || devices.includeDevices?.length || devices.excludeDevices?.length)],
    ["authentication flows", c.authenticationFlows?.transferMethods],
  ];
  return narrowed.filter(([, applies]) => applies).map(([name]) => name);
}

/** The grant cannot be satisfied by some other control instead. */
function cannotBeBypassed(p: Policy, primaryControls: number): boolean {
  const grant = p.grantControls;
  if (!grant) return false;
  const total = grant.builtInControls.length + (grant.customAuthenticationFactors?.length ?? 0) +
    (grant.termsOfUse?.length ?? 0) + (grant.authenticationStrength ? 1 : 0);
  return total <= primaryControls || grant.operator === "AND";
}

function strengthCombinations(p: Policy, context: TenantContext): string[] {
  const strength = p.grantControls?.authenticationStrength;
  if (!strength) return [];
  const catalog = context.authStrengthPolicies?.get(strength.id)?.allowedCombinations;
  return lower(catalog?.length ? catalog : strength.allowedCombinations);
}

/** An authentication strength that always requires MFA, and is enforced. */
function mfaStrength(p: Policy, context: TenantContext): boolean {
  const strength = p.grantControls?.authenticationStrength;
  if (!strength || !cannotBeBypassed(p, 1)) return false;
  if (MFA_STRENGTH_IDS.includes(strength.id.toLowerCase())) return true;
  const combos = strengthCombinations(p, context);
  return combos.length > 0 && combos.every((c) => c.includes(",") || SINGLE_METHOD_MFA.has(c));
}

/**
 * CIS v8 lists only WHfB, FIDO2 and certificate MFA. We also accept Temporary
 * Access Pass, with a warning, because users need it to register their first passkey.
 */
function phishingResistant(p: Policy, context: TenantContext): boolean {
  return assessPhishingResistantStrength(p, context).phishingResistant && cannotBeBypassed(p, 1);
}

const TAP_WARNING =
  "The strength also allows Temporary Access Pass. CIS v8 does not list it; it is accepted here so users can " +
  "register their first passkey. Keep passes short-lived and tightly issued.";

/** "Require multifactor authentication" or an authentication strength, enforced. */
const requiresMfa = (p: Policy) =>
  (builtIn(p).includes("mfa") || p.grantControls?.authenticationStrength != null) && cannotBeBypassed(p, 1);

function sifHours(p: Policy): number | undefined {
  const sif = p.sessionControls?.signInFrequency;
  if (!sif?.isEnabled || sif.frequencyInterval === "everyTime" || sif.value == null) return undefined;
  return sif.type === "days" ? sif.value * 24 : sif.type === "hours" ? sif.value : undefined;
}

const sifWithin = (p: Policy, hours: number) => {
  const actual = sifHours(p);
  return actual !== undefined && actual <= hours;
};

const sifEveryTime = (p: Policy) => {
  const sif = p.sessionControls?.signInFrequency;
  return sif?.isEnabled === true && sif.frequencyInterval === "everyTime";
};

const flows = (p: Policy) => (p.conditions.authenticationFlows?.transferMethods ?? "").toLowerCase();

// ─── Shared criteria ─────────────────────────────────────────────────────────

export const is = {
  allUsers: scoping("Targets all users", "Does not target All users", allUsers),
  allApps: scoping("Targets all resources", "Does not target All resources", allApps),
  noAppExclusions: criterion("No resource exclusions", "Excludes one or more resources", noAppExclusions),
  unscoped: scoping("No limiting conditions",
    (p) => `Conditions narrow the policy: ${narrowingConditions(p).join(", ")}`,
    (p) => narrowingConditions(p).length === 0),
  noRisk: criterion("No risk conditions", "Only applies when a risk condition matches", noRisk),
  block: criterion("Blocks access", "Grant control is not Block access", blocks),
  sifEveryTime: criterion("Sign-in frequency: every time", "Sign-in frequency is not set to Every time", sifEveryTime),
  mfaStrength: (context: TenantContext) => criterion("Requires an MFA authentication strength",
    "Needs 'Require authentication strength' (plain 'Require MFA' no longer qualifies), combined with AND",
    (p) => mfaStrength(p, context)),
  phishingResistant: (context: TenantContext): Criterion => ({
    ...criterion("Requires phishing-resistant MFA strength",
      "Needs a strength limited to Windows Hello, FIDO2 or certificate MFA, combined with AND",
      (p) => phishingResistant(p, context)),
    warn: (p) => assessPhishingResistantStrength(p, context).tapAllowed ? TAP_WARNING : undefined,
  }),
  mfa: criterion("Requires MFA", "MFA is not required, or another grant control can replace it", requiresMfa),
  sifWithin: (hours: number, label: string) => criterion(`Sign-in frequency ${label} or less`,
    `Sign-in frequency is not periodic reauthentication of ${label} or less`, (p) => sifWithin(p, hours)),
  neverPersistent: criterion("Browser sessions are never persistent", "Persistent browser session is not 'Never persistent'",
    (p) => p.sessionControls?.persistentBrowser?.isEnabled === true &&
      p.sessionControls.persistentBrowser.mode === "never"),
  signInRisk: {
    ...scoping("Covers high and medium sign-in risk", "Sign-in risk must cover High and Medium, here or in a second policy",
      (p) => ["high", "medium"].every((level) => p.conditions.signInRiskLevels?.includes(level))),
    parts: ["high", "medium"].map((level) => criterion(`Covers ${level} sign-in risk`,
      `Does not cover ${level} sign-in risk`, (p) => p.conditions.signInRiskLevels?.includes(level) === true)),
  },
  noUserRisk: criterion("No user risk condition", "Also requires a user risk level",
    (p) => !p.conditions.userRiskLevels?.length),
  noSignInRisk: criterion("No sign-in risk condition", "Also requires a sign-in risk level",
    (p) => !p.conditions.signInRiskLevels?.length),
  blockOrMfa: criterion("Requires MFA or blocks", "Does not require MFA or block access",
    (p) => blocks(p) || requiresMfa(p)),
  blockOrEveryTime: criterion("Reauthenticates every time (or blocks)", "Sign-in frequency is not set to Every time",
    (p) => blocks(p) || sifEveryTime(p)),
  highUserRisk: scoping("Covers high user risk", "User risk does not include High",
    (p) => p.conditions.userRiskLevels?.includes("high") === true),
  riskRemediation: criterion("Requires risk remediation",
    "Needs 'Require risk remediation' (password change or plain MFA does not qualify)",
    (p) => builtIn(p).includes("riskRemediation")),
  managedDeviceOnly: criterion("Requires a compliant device",
    "Must require a compliant device, with hybrid join as the only other option (OR)",
    (p) => {
      const grant = p.grantControls;
      return grant != null && grant.builtInControls.includes("compliantDevice") &&
        grant.builtInControls.every((c) => c === "compliantDevice" || c === "domainJoinedDevice") &&
        (grant.builtInControls.length === 1 || grant.operator === "OR") &&
        !grant.authenticationStrength && !grant.termsOfUse?.length && !grant.customAuthenticationFactors?.length;
    }),
  registerSecurityInfo: scoping("Targets the 'Register security information' action",
    "Must target only the 'Register security information' user action",
    (p) => {
      const actions = p.conditions.applications.includeUserActions;
      return actions.length === 1 && actions[0] === "urn:user:registersecurityinfo";
    }),
  intuneEnrollment: criterion("Targets Microsoft Intune Enrollment", "Does not target Microsoft Intune Enrollment",
    (p) => lower(p.conditions.applications.includeApplications).includes("d4ebce55-015a-49b5-a083-c84d1797ae8c")),
  deviceCodeFlow: criterion("Targets the device code flow", "Authentication flows do not include Device code flow",
    (p) => flows(p).includes("devicecodeflow")),
  authTransfer: criterion("Targets authentication transfer", "Authentication flows do not include Authentication transfer",
    (p) => flows(p).includes("authenticationtransfer")),
  geoInclude: criterion("Blocks Any location or selected locations", "No blocked locations are included",
    (p) => p.conditions.locations?.includeLocations?.some((l) => l !== "AllTrusted") === true),
  geoExclude: criterion("Excludes permitted locations", "No permitted location is excluded from the block",
    (p) => (p.conditions.locations?.excludeLocations?.length ?? 0) > 0),
  someUsers: criterion("Has users assigned", "No users are assigned",
    (p) => {
      const u = p.conditions.users;
      return u.includeUsers.some((id) => id !== "None") || u.includeGroups.length > 0 || u.includeRoles.length > 0;
    }),
  tokenApps: criterion("Covers Exchange, SharePoint and Teams Services",
    "Must include Exchange Online, SharePoint Online and Microsoft Teams Services",
    (p) => ["00000002-0000-0ff1-ce00-000000000000", "00000003-0000-0ff1-ce00-000000000000",
      "cc15fd57-2c6c-4117-a88c-83b1d56b4bbe"].every((id) =>
      lower(p.conditions.applications.includeApplications).includes(id))),
  windows: criterion("Targets Windows", "Device platforms do not include Windows",
    (p) => lower(p.conditions.platforms?.includePlatforms).includes("windows")),
  desktopClientsOnly: criterion("Client apps: mobile and desktop only",
    "Client apps must be 'Mobile apps and desktop clients' only",
    (p) => p.conditions.clientAppTypes?.length === 1 && p.conditions.clientAppTypes[0] === "mobileAppsAndDesktopClients"),
  tokenProtection: criterion("Token protection is on", "Token protection session control is not enabled",
    (p) => {
      const session = p.sessionControls as {
        secureSignInSession?: { isEnabled?: boolean };
        tokenProtection?: { signInSessionTokenProtection?: { isEnabled?: boolean } };
      } | undefined;
      return session?.secureSignInSession?.isEnabled === true ||
        session?.tokenProtection?.signInSessionTokenProtection?.isEnabled === true;
    }),
  legacyClients: {
    ...criterion("Covers both legacy client types", "Client apps must include Exchange ActiveSync AND Other clients",
      (p) => ["exchangeActiveSync", "other"].every((t) => p.conditions.clientAppTypes?.includes(t))),
    parts: ["exchangeActiveSync", "other"].map((type) => criterion(`Covers ${type} clients`,
      `Does not cover ${type} clients`, (p) => p.conditions.clientAppTypes?.includes(type) === true)),
  },
  coversGuests: criterion("Applies to guest users", "Does not apply to all guest user types",
    (p) => {
      const users = p.conditions.users;
      const guests = (value: unknown) => value as
        { guestOrExternalUserTypes?: string; externalTenants?: { membershipKind?: string } } | undefined | null;
      const included = guests(users.includeGuestsOrExternalUsers);
      const excluded = guests(users.excludeGuestsOrExternalUsers)?.guestOrExternalUserTypes?.split(",") ?? [];
      const targeted = allUsers(p) || users.includeUsers.includes("GuestsOrExternalUsers") ||
        (GUEST_TYPES.every((t) => included?.guestOrExternalUserTypes?.split(",").includes(t)) &&
          included?.externalTenants?.membershipKind === "all");
      return targeted && !users.excludeUsers.includes("GuestsOrExternalUsers") &&
        !GUEST_TYPES.some((t) => excluded.includes(t));
    }),
  idleTimeout: [
    criterion("Targets Office 365 only", "Target resources must be Office 365 only",
      (p) => {
        const apps = lower(p.conditions.applications.includeApplications);
        return apps.length === 1 && apps[0] === "office365";
      }),
    criterion("Client apps: browser only", "Client apps must be Browser only",
      (p) => p.conditions.clientAppTypes?.length === 1 && p.conditions.clientAppTypes[0] === "browser"),
    criterion("Uses app enforced restrictions", "'Use app enforced restrictions' is not enabled",
      (p) => p.sessionControls?.applicationEnforcedRestrictions?.isEnabled === true),
  ],
};

// ─── Evaluators ──────────────────────────────────────────────────────────────

interface Evaluation {
  criteria: Criterion[];
  /** Which policies are worth reporting as near misses */
  relevant: (p: Policy) => boolean;
  /** Completes "Found N enabled policies ..." */
  passes: string;
  fails: string;
  remediation: string;
  /** Criteria that different policies may satisfy, because Entra applies every matching policy */
  separable?: Criterion[];
}

function stateGap(p: Policy): string | undefined {
  if (p.state === "disabled") return "Policy is disabled - turn it on";
  if (p.state === "enabledForReportingButNotEnforced") return "Policy is report-only - it is not enforced until it is On";
  return undefined;
}

function nearMisses(
  policies: Policy[],
  { criteria, relevant }: Pick<Evaluation, "criteria" | "relevant">,
  extraGaps: (p: Policy) => string[] = () => []
): NearMissPolicy[] {
  return policies
    .filter((p) => !hasAgentContext(p) && relevant(p))
    .map((p) => {
      const unmet = criteria.filter((c) => !c.ok(p));
      const state = stateGap(p);
      const gaps = [
        ...unmet.map((c) => typeof c.gap === "function" ? c.gap(p) : c.gap),
        ...extraGaps(p),
      ];
      const near: NearMissPolicy = {
        policyName: p.displayName,
        state: p.state as NearMissPolicy["state"],
        met: criteria.filter((c) => c.ok(p)).map((c) => c.met),
        gaps: state ? [...gaps, state] : gaps,
        ready: !!state && gaps.length === 0,
      };
      return { near, scopeGaps: unmet.filter((c) => c.scope).length };
    })
    .filter(({ near }) => near.gaps.length > 0)
    .sort((a, b) =>
      Number(b.near.ready) - Number(a.near.ready) ||
      a.scopeGaps - b.scopeGaps ||
      Number(a.near.state !== "enabled") - Number(b.near.state !== "enabled") ||
      a.near.gaps.length - b.near.gaps.length)
    .slice(0, 5)
    .map(({ near }) => near);
}

const enforced = (policies: Policy[], criteria: Criterion[]) =>
  policies.filter((p) => p.state === "enabled" && !hasAgentContext(p) && criteria.every((c) => c.ok(p)));

/** A caveat that holds only when no passing policy avoids it (all of them apply together). */
function warningFor(passing: Policy[], criteria: Criterion[]): { warning?: string } {
  for (const c of criteria) {
    const warnings = passing.map((p) => c.warn?.(p));
    if (warnings.every(Boolean)) return { warning: warnings[0] };
  }
  return {};
}

/** Calls out a policy that would pass if it were On. */
function readyDetail(near: NearMissPolicy[]): string | undefined {
  const ready = near.find((n) => n.ready);
  if (!ready) return undefined;
  const state = ready.state === "disabled" ? "disabled" : "report-only";
  return `"${ready.policyName}" is a 100% match but is ${state}. Turn it On to pass this control.`;
}

function countEnabled(policies: Policy[]): string {
  const rules = policies.filter((p) => splitPlanRuleName(p.displayName)).length;
  const plain = policies.length - rules;
  return [
    plain && `${plain} enabled ${plain === 1 ? "policy" : "policies"}`,
    rules && `${rules} enabled policy plan ${rules === 1 ? "rule" : "rules"}`,
  ].filter(Boolean).join(" and ");
}

/** Enforced policies that miss the criteria only because they exclude resources. */
function passingButForExclusions(policies: Policy[], criteria: Criterion[]): Policy[] {
  if (!criteria.includes(is.noAppExclusions)) return [];
  return enforced(policies, criteria.filter((c) => c !== is.noAppExclusions))
    .filter((p) => !noAppExclusions(p));
}

/** Why each resource is probably excluded. Unknown and high-risk ones need a person to look. */
function explainExclusions(policies: Policy[]): ExcludedResource[] {
  const ids = [...new Set(policies.flatMap((p) => p.conditions.applications.excludeApplications))];
  const resources = ids.map((id): ExcludedResource => {
    const known = APP_DESCRIPTION_MAP.get(id.toLowerCase());
    return {
      name: known?.displayName ?? id,
      reason: known?.commonExclusionReason ?? "No common reason on record. Confirm why it is excluded.",
      needsReview: !known || known.exclusionRisk === "high",
    };
  });
  if (policies.some((p) => p.conditions.applications.applicationFilter != null)) {
    resources.push({
      name: "Application filter",
      reason: "Resources are excluded by a filter. Confirm which apps it matches.",
      needsReview: true,
    });
  }
  return resources;
}

/**
 * CIS v8 allows no resource exclusions, but most tenants need a few. Explained
 * ones pass with a warning; anything else is left for review.
 */
function withExclusions(
  passing: Policy[],
  criteria: Criterion[],
  meets: string
): CISCheckResult {
  const excludedResources = explainExclusions(passing);
  const review = excludedResources.filter((r) => r.needsReview).map((r) => r.name);
  const names = passing.map((p) => p.displayName);
  const caveat = warningFor(passing, criteria).warning;
  return {
    status: review.length ? "manual" : "pass",
    detail: `Found ${countEnabled(passing)} ${meets}, apart from excluded resources: ${names.join(", ")}.`,
    warning: [
      "CIS v8 does not allow resource exclusions for this control. " + (review.length
        ? `Confirm these are intended: ${review.join(", ")}.`
        : "These are common ones, so it is counted as a pass. Check each is still needed."),
      caveat,
    ].filter(Boolean).join(" "),
    excludedResources,
    matchingPolicies: names,
  };
}

/** What every policy in a combination must meet, and the pieces they can share out. */
function splitCriteria({ criteria, separable = [] }: Evaluation) {
  // Matched by name: parameterised criteria are new objects on every call.
  const shared = new Set(separable.map((c) => c.met));
  return {
    base: criteria.filter((c) => !shared.has(c.met)),
    pieces: separable.flatMap((c) => c.parts ?? [c]),
  };
}

/** For each piece, the enforced policies that supply it. Empty when nothing can be split. */
function pieceGroups(policies: Policy[], evaluation: Evaluation, ignoreExclusions = false): Policy[][] {
  const { base, pieces } = splitCriteria(evaluation);
  const required = ignoreExclusions ? base.filter((c) => c !== is.noAppExclusions) : base;
  return pieces.map((piece) => enforced(policies, [...required, piece]));
}

/** The fewest named policies that supply every piece, or nothing if a piece is missing. */
function combination(groups: Policy[][]): Policy[] {
  if (!groups.length || groups.some((g) => !g.length)) return [];
  return groups.reduce<Policy[]>((set, g) => (g.some((p) => set.includes(p)) ? set : [...set, g[0]]), []);
}

/** When policies already cover part of a control, names what would complete it. */
function combinedGap(policies: Policy[], evaluation: Evaluation): string | undefined {
  const { base, pieces } = splitCriteria(evaluation);
  const groups = pieceGroups(policies, evaluation);
  const covered = groups.find((g) => g.length)?.[0];
  const missing = pieces.find((_, i) => !groups[i].length);
  if (!covered || !missing) return undefined;
  const [best] = policies
    .filter((p) => !hasAgentContext(p) && evaluation.relevant(p) && missing.ok(p))
    .map((p) => {
      const gaps = base.filter((c) => !c.ok(p)).map((c) => typeof c.gap === "function" ? c.gap(p) : c.gap);
      const state = stateGap(p);
      return { name: p.displayName, gaps: state ? [...gaps, state] : gaps };
    })
    .sort((a, b) => a.gaps.length - b.gaps.length);
  if (!best) return undefined;
  return `"${covered.displayName}" covers part of this. "${best.name}" would complete it once fixed: ` +
    `${best.gaps.join("; ")}.`;
}

const quoted = (policies: Policy[]) => policies.map((p) => `"${p.displayName}"`).join(" and ");

export function evaluate(policies: Policy[], evaluation: Evaluation): CISCheckResult {
  const matching = enforced(policies, evaluation.criteria);
  const names = matching.map((p) => p.displayName);
  if (matching.length > 0) {
    return {
      status: "pass",
      detail: `Found ${countEnabled(matching)} ${evaluation.passes}: ${names.join(", ")}.`,
      matchingPolicies: names,
      ...warningFor(matching, evaluation.criteria),
    };
  }
  const together = combination(pieceGroups(policies, evaluation));
  if (together.length > 0) {
    return {
      status: "pass",
      detail: `${quoted(together)} together meet this control, ${evaluation.passes}.`,
      matchingPolicies: together.map((p) => p.displayName),
      ...warningFor(together, evaluation.criteria),
    };
  }
  const excluding = passingButForExclusions(policies, evaluation.criteria);
  const combinedExcluding = excluding.length ? [] : combination(pieceGroups(policies, evaluation, true));
  if (combinedExcluding.length && evaluation.criteria.includes(is.noAppExclusions)) {
    return withExclusions(combinedExcluding, evaluation.criteria, `together ${evaluation.passes}`);
  }
  if (excluding.length > 0) {
    // One is enough; take the policy with the fewest things to justify.
    const [best] = [...excluding].sort((a, b) =>
      explainExclusions([a]).filter((r) => r.needsReview).length -
        explainExclusions([b]).filter((r) => r.needsReview).length ||
      a.conditions.applications.excludeApplications.length - b.conditions.applications.excludeApplications.length);
    return withExclusions([best], evaluation.criteria, evaluation.passes);
  }
  const near = nearMisses(policies, evaluation);
  return {
    status: "fail",
    detail: readyDetail(near) ?? combinedGap(policies, evaluation) ?? evaluation.fails,
    matchingPolicies: [],
    nearMissPolicies: near.length ? near : undefined,
    remediation: evaluation.remediation,
  };
}

/** Which assigned admin roles (or their holders) a policy does not reach. */
/**
 * Which assigned admin roles (or their holders) a set of policies does not reach.
 * A holder is covered when any one of the policies applies to them.
 */
function roleCoverage(policies: Policy[], context: TenantContext) {
  const assignments = context.adminRoles?.assignments ?? [];
  const key = (a: AdminRoleAssignment) => `${a.principalId}/${a.roleDefinitionId}`;
  const eligible = new Set(assignments.filter((a) => a.eligible).map(key));
  const tenantWide = (a: AdminRoleAssignment) => a.isBuiltIn && a.directoryScopeId === "/";
  // Roles held all the time (not through a PIM activation) put the holder in scope on every sign-in.
  const standing = assignments.filter((a) => tenantWide(a) && !a.eligible && !eligible.has(key(a)));

  const coverage = (p: Policy, a: AdminRoleAssignment): "covered" | "unverified" | "missing" => {
    const users = p.conditions.users;
    if (users.excludeRoles.includes(a.roleDefinitionId)) return "missing";
    if (allUsers(p)) return "covered";
    // Conditional Access role targeting only covers built-in roles at tenant scope.
    if (tenantWide(a)) return users.includeRoles.includes(a.roleDefinitionId) ? "covered" : "missing";
    if (users.includeUsers.includes(a.principalId) || users.includeGroups.includes(a.principalId)) return "covered";
    const held = standing.filter((s) => s.principalId === a.principalId);
    if (held.some((s) => users.includeRoles.includes(s.roleDefinitionId)) &&
      !held.some((s) => users.excludeRoles.includes(s.roleDefinitionId))) return "covered";
    return a.principalType !== "group" && users.includeGroups.length > 0 ? "unverified" : "missing";
  };

  const missing = new Set<string>();
  let unverifiedMembers = false;
  for (const a of assignments) {
    if (a.roleDefinitionId === DIRECTORY_SYNC_ROLE || a.principalType === "servicePrincipal") continue;
    const results = policies.map((p) => coverage(p, a));
    if (results.includes("covered")) continue;
    if (results.includes("unverified")) unverifiedMembers = true;
    else missing.add(tenantWide(a) ? a.roleName : `${a.roleName} (custom or scoped assignment)`);
  }
  return { missing: [...missing], unverifiedMembers };
}

/** A control that must reach every active and eligible admin role holder. */
export function evaluateAdminRoles(
  policies: Policy[],
  context: TenantContext,
  evaluation: Evaluation
): CISCheckResult {
  const targetsAdmins = (p: Policy) => allUsers(p) || p.conditions.users.includeRoles.length > 0;
  const candidates = enforced(policies, evaluation.criteria).filter(targetsAdmins);
  const roles = context.adminRoles;
  const known = !!roles?.assignments.length;
  const complete = (set: Policy[]) => {
    const { missing, unverifiedMembers } = roleCoverage(set, context);
    return set.length > 0 && !missing.length && !unverifiedMembers;
  };

  if (known && roles.eligibleCollected && complete(candidates)) {
    // Prefer naming one policy that does it alone over the whole set.
    const single = candidates.find((p) => complete([p]));
    const passing = single ? [single] : candidates;
    const names = passing.map((p) => p.displayName);
    return {
      status: "pass",
      detail: single
        ? `"${names[0]}" ${evaluation.passes} and reaches every assigned admin role.`
        : `${names.map((n) => `"${n}"`).join(" and ")} each meet the criteria and together reach every assigned admin role.`,
      matchingPolicies: names,
      ...warningFor(passing, evaluation.criteria),
    };
  }

  if (known && roles.eligibleCollected) {
    // Each piece has to reach every role on its own set of policies.
    const groups = pieceGroups(policies, evaluation).map((g) => g.filter(targetsAdmins));
    if (groups.length && groups.every(complete)) {
      const together = [...new Set(groups.flat())];
      return {
        status: "pass",
        detail: `${quoted(together)} together ${evaluation.passes} and reach every assigned admin role.`,
        matchingPolicies: together.map((p) => p.displayName),
        ...warningFor(together, evaluation.criteria),
      };
    }

    const excluding = passingButForExclusions(policies, evaluation.criteria).filter(targetsAdmins);
    const set = [...candidates, ...excluding];
    if (excluding.length && complete(set)) {
      const single = excluding.find((p) => complete([p]));
      return withExclusions(single ? [single] : set, evaluation.criteria,
        `${evaluation.passes} and ${single || set.length === 1 ? "reaches" : "together reach"} every assigned admin role`);
    }
  }

  const covered = !known || !roleCoverage(candidates, context).missing.length;
  if (candidates.length > 0 && covered) {
    const reason = !known
      ? "admin role assignments were not collected"
      : !roles.eligibleCollected
        ? "PIM-eligible role assignments could not be read"
        : "group membership of custom or scoped role holders cannot be verified";
    return {
      status: "manual",
      detail: `${candidates.length} policy(ies) meet the policy criteria, but ${reason}.`,
      matchingPolicies: candidates.map((p) => p.displayName),
      remediation: "Confirm every role with an active or eligible assignment is included in the policy.",
    };
  }

  const near = nearMisses(
    policies,
    evaluation,
    (p) => {
      if (!known || !roles.eligibleCollected) return ["Admin role coverage could not be verified"];
      // Only list roles that no enforced policy already reaches.
      const { missing } = roleCoverage([p, ...candidates], context);
      return missing.length ? [`Admin roles not covered: ${missing.join(", ")}`] : [];
    }
  );
  return {
    status: "fail",
    detail: readyDetail(near) ?? (candidates.length
      ? `Assigned admin roles are not covered: ${roleCoverage(candidates, context).missing.join(", ")}.`
      : evaluation.fails),
    matchingPolicies: [],
    nearMissPolicies: near.length ? near : undefined,
    remediation: evaluation.remediation,
  };
}
