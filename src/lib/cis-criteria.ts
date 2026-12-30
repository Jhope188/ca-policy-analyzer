/**
 * Building blocks for the CIS v8 Conditional Access checks: policy predicates
 * plus evaluators that report which criterion a near-miss policy lacks.
 *
 * A policy only satisfies a control when it is On. Report-only and disabled
 * policies surface as near misses.
 */

import type { ConditionalAccessPolicy, TenantContext } from "@/lib/graph-client";
import { hasAgentContext } from "@/lib/policy-scope";
import { assessPhishingResistantStrength } from "@/lib/phishing-resistant";
import type { CISCheckResult, NearMissPolicy } from "@/data/cis-benchmarks";

type Policy = ConditionalAccessPolicy;

export interface Criterion {
  met: string;
  gap: string;
  ok: (p: Policy) => boolean;
}

const criterion = (met: string, gap: string, ok: (p: Policy) => boolean): Criterion => ({ met, gap, ok });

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

/** No condition narrows when the policy applies. */
function unscoped(p: Policy): boolean {
  const c = p.conditions;
  const platforms = c.platforms;
  const locations = c.locations;
  const devices = c.devices;
  return (
    allClientApps(p) && noRisk(p) &&
    (!platforms || (lower(platforms.includePlatforms).includes("all") && !platforms.excludePlatforms?.length)) &&
    (!locations || (locations.includeLocations?.includes("All") === true && !locations.excludeLocations?.length)) &&
    (!devices || (!devices.deviceFilter && !devices.includeDevices?.length && !devices.excludeDevices?.length)) &&
    !c.authenticationFlows?.transferMethods &&
    !c.insiderRiskLevels &&
    !c.servicePrincipalRiskLevels?.length
  );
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

/** CIS v8 allows WHfB, FIDO2 and certificate MFA only - no Temporary Access Pass. */
function phishingResistant(p: Policy, context: TenantContext): boolean {
  const assessment = assessPhishingResistantStrength(p, context);
  return assessment.phishingResistant && !assessment.tapAllowed && cannotBeBypassed(p, 1);
}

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
  allUsers: criterion("Targets all users", "Does not target All users", allUsers),
  allApps: criterion("Targets all resources", "Does not target All resources", allApps),
  noAppExclusions: criterion("No resource exclusions", "Excludes one or more resources", noAppExclusions),
  unscoped: criterion("No limiting conditions",
    "Conditions (client apps, platforms, locations, devices, risk or authentication flows) narrow the policy", unscoped),
  noRisk: criterion("No risk conditions", "Only applies when a risk condition matches", noRisk),
  block: criterion("Blocks access", "Grant control is not Block access", blocks),
  sifEveryTime: criterion("Sign-in frequency: every time", "Sign-in frequency is not set to Every time", sifEveryTime),
  mfaStrength: (context: TenantContext) => criterion("Requires an MFA authentication strength",
    "Needs 'Require authentication strength' (plain 'Require MFA' no longer qualifies), combined with AND",
    (p) => mfaStrength(p, context)),
  phishingResistant: (context: TenantContext) => criterion("Requires phishing-resistant MFA strength",
    "Needs a strength limited to Windows Hello, FIDO2 or certificate MFA (no Temporary Access Pass), combined with AND",
    (p) => phishingResistant(p, context)),
  mfa: criterion("Requires MFA", "MFA is not required, or another grant control can replace it", requiresMfa),
  sifWithin: (hours: number, label: string) => criterion(`Sign-in frequency ${label} or less`,
    `Sign-in frequency is not periodic reauthentication of ${label} or less`, (p) => sifWithin(p, hours)),
  neverPersistent: criterion("Browser sessions are never persistent", "Persistent browser session is not 'Never persistent'",
    (p) => p.sessionControls?.persistentBrowser?.isEnabled === true &&
      p.sessionControls.persistentBrowser.mode === "never"),
  signInRisk: criterion("Covers high and medium sign-in risk", "Sign-in risk must include both High and Medium",
    (p) => ["high", "medium"].every((level) => p.conditions.signInRiskLevels?.includes(level))),
  noUserRisk: criterion("No user risk condition", "Also requires a user risk level",
    (p) => !p.conditions.userRiskLevels?.length),
  noSignInRisk: criterion("No sign-in risk condition", "Also requires a sign-in risk level",
    (p) => !p.conditions.signInRiskLevels?.length),
  blockOrMfa: criterion("Requires MFA or blocks", "Does not require MFA or block access",
    (p) => blocks(p) || requiresMfa(p)),
  blockOrEveryTime: criterion("Reauthenticates every time (or blocks)", "Sign-in frequency is not set to Every time",
    (p) => blocks(p) || sifEveryTime(p)),
  highUserRisk: criterion("Covers high user risk", "User risk does not include High",
    (p) => p.conditions.userRiskLevels?.includes("high") === true),
  riskRemediation: criterion("Requires risk remediation with an authentication strength",
    "Needs 'Require risk remediation' plus an authentication strength (password change alone no longer qualifies)",
    (p) => builtIn(p).includes("riskRemediation") && p.grantControls?.operator === "AND" &&
      MFA_STRENGTH_IDS.includes(p.grantControls.authenticationStrength?.id.toLowerCase() ?? "")),
  managedDeviceOnly: criterion("Requires a compliant device",
    "Must require a compliant device, with hybrid join as the only other option (OR)",
    (p) => {
      const grant = p.grantControls;
      return grant != null && grant.builtInControls.includes("compliantDevice") &&
        grant.builtInControls.every((c) => c === "compliantDevice" || c === "domainJoinedDevice") &&
        (grant.builtInControls.length === 1 || grant.operator === "OR") &&
        !grant.authenticationStrength && !grant.termsOfUse?.length && !grant.customAuthenticationFactors?.length;
    }),
  registerSecurityInfo: criterion("Targets the 'Register security information' action",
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
  legacyClients: criterion("Covers both legacy client types", "Client apps must include Exchange ActiveSync AND Other clients",
    (p) => ["exchangeActiveSync", "other"].every((t) => p.conditions.clientAppTypes?.includes(t))),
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
  /** Completes "Found N enabled policy(ies) ..." */
  passes: string;
  fails: string;
  remediation: string;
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
      const failed = criteria.filter((c) => !c.ok(p)).map((c) => c.gap);
      const state = stateGap(p);
      return {
        policyName: p.displayName,
        state: p.state as NearMissPolicy["state"],
        met: criteria.filter((c) => c.ok(p)).map((c) => c.met),
        gaps: [...failed, ...extraGaps(p), ...(state ? [state] : [])],
      };
    })
    .filter((n) => n.gaps.length > 0)
    .sort((a, b) => a.gaps.length - b.gaps.length)
    .slice(0, 5);
}

const enforced = (policies: Policy[], criteria: Criterion[]) =>
  policies.filter((p) => p.state === "enabled" && !hasAgentContext(p) && criteria.every((c) => c.ok(p)));

export function evaluate(policies: Policy[], evaluation: Evaluation): CISCheckResult {
  const matching = enforced(policies, evaluation.criteria);
  const names = matching.map((p) => p.displayName);
  if (matching.length > 0) {
    return {
      status: "pass",
      detail: `Found ${matching.length} enabled policy(ies) ${evaluation.passes}: ${names.join(", ")}.`,
      matchingPolicies: names,
    };
  }
  const near = nearMisses(policies, evaluation);
  return {
    status: "fail",
    detail: evaluation.fails,
    matchingPolicies: [],
    nearMissPolicies: near.length ? near : undefined,
    remediation: evaluation.remediation,
  };
}

/** Which assigned admin roles (or their holders) a policy does not reach. */
function roleCoverage(p: Policy, context: TenantContext) {
  const users = p.conditions.users;
  const missing = new Set<string>();
  let unverifiedMembers = false;
  for (const a of context.adminRoles?.assignments ?? []) {
    if (a.roleDefinitionId === DIRECTORY_SYNC_ROLE || a.principalType === "servicePrincipal") continue;
    if (users.excludeRoles.includes(a.roleDefinitionId)) {
      missing.add(a.roleName);
      continue;
    }
    if (allUsers(p)) continue;
    // Conditional Access role targeting only covers built-in roles at tenant scope.
    if (a.isBuiltIn && a.directoryScopeId === "/") {
      if (!users.includeRoles.includes(a.roleDefinitionId)) missing.add(a.roleName);
    } else if (!users.includeUsers.includes(a.principalId) && !users.includeGroups.includes(a.principalId)) {
      if (a.principalType !== "group" && users.includeGroups.length > 0) unverifiedMembers = true;
      else missing.add(`${a.roleName} (custom or scoped assignment)`);
    }
  }
  return { missing: [...missing], unverifiedMembers };
}

const summarize = (names: string[]) =>
  names.slice(0, 5).join(", ") + (names.length > 5 ? ` and ${names.length - 5} more` : "");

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
  const covering = candidates.filter((p) => !roleCoverage(p, context).missing.length);
  const complete = covering.find((p) => !roleCoverage(p, context).unverifiedMembers);

  if (known && roles.eligibleCollected && complete) {
    return {
      status: "pass",
      detail: `"${complete.displayName}" ${evaluation.passes} and reaches every assigned admin role.`,
      matchingPolicies: [complete.displayName],
    };
  }

  const review = known ? covering : candidates;
  if (review.length > 0) {
    const reason = !known
      ? "admin role assignments were not collected"
      : !roles.eligibleCollected
        ? "PIM-eligible role assignments could not be read"
        : "group membership of custom or scoped role holders cannot be verified";
    return {
      status: "manual",
      detail: `${review.length} policy(ies) meet the policy criteria, but ${reason}.`,
      matchingPolicies: review.map((p) => p.displayName),
      remediation: "Confirm every role with an active or eligible assignment is included in the policy.",
    };
  }

  const near = nearMisses(
    policies,
    evaluation,
    (p) => {
      const { missing } = roleCoverage(p, context);
      return missing.length ? [`Admin roles not covered: ${summarize(missing)}`] : [];
    }
  );
  return {
    status: "fail",
    detail: candidates.length
      ? `Assigned admin roles are not covered: ${summarize(roleCoverage(candidates[0], context).missing)}.`
      : evaluation.fails,
    matchingPolicies: [],
    nearMissPolicies: near.length ? near : undefined,
    remediation: evaluation.remediation,
  };
}
