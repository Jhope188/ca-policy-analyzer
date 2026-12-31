/**
 * Recognizes policies built on purpose to protect emergency access
 * (break-glass) or Global Administrator sign-ins, so they can be confirmed
 * instead of being scored as a lockout mistake.
 */

import type { ConditionalAccessPolicy, DirectoryObject } from "@/lib/graph-client";
import { EMERGENCY_ACCESS_NAME, includedEmergencyAccess } from "@/lib/plan-rules";

const GLOBAL_ADMIN_ROLE = "62e90394-69f5-4237-9190-012177145e10";

/**
 * auth: only asks for strong sign-in. restricts: adds limits that could get in
 * the way of recovery. lockout: unconditionally blocks every app.
 */
export type ProtectionIntent = "auth" | "restricts" | "lockout";

export function blocksEverything(policy: ConditionalAccessPolicy): boolean {
  const c = policy.conditions;
  const narrowed =
    !c.applications.includeApplications.includes("All") ||
    !!c.locations?.excludeLocations?.length ||
    !!c.locations?.includeLocations?.some((l) => l !== "All") ||
    !!c.platforms ||
    !!c.devices?.deviceFilter ||
    !!c.authenticationFlows ||
    c.signInRiskLevels.length > 0 ||
    c.userRiskLevels.length > 0 ||
    (c.clientAppTypes.length > 0 && !c.clientAppTypes.includes("all"));
  return !!policy.grantControls?.builtInControls.includes("block") && !narrowed;
}

export function targetsOnlyGlobalAdmins(policy: ConditionalAccessPolicy): boolean {
  const { includeUsers, includeGroups, includeRoles } = policy.conditions.users;
  return includeRoles.length === 1 && includeRoles[0] === GLOBAL_ADMIN_ROLE &&
    includeGroups.length === 0 && includeUsers.every((u) => u === "None");
}

/**
 * Non-null when the policy is dedicated to emergency access: it targets only
 * emergency accounts, or is named for them, with no broader scope than Global
 * Administrator.
 */
export function dedicatedProtectionIntent(
  policy: ConditionalAccessPolicy,
  directoryObjects: Map<string, DirectoryObject> | undefined,
  breakGlassId?: string
): ProtectionIntent | null {
  const users = policy.conditions.users;
  const targets = [...users.includeUsers, ...users.includeGroups].filter((id) => id !== "None");
  if (targets.includes("All") || targets.includes("GuestsOrExternalUsers") || users.includeGuestsOrExternalUsers) return null;
  if (users.includeRoles.some((role) => role !== GLOBAL_ADMIN_ROLE)) return null;
  if (targets.length === 0 && users.includeRoles.length === 0) return null;
  const excluded = [...users.excludeUsers, ...users.excludeGroups];
  if (targets.length > 0 && targets.every((id) => excluded.includes(id))) return null;

  const onlyEmergency = targets.length > 0 &&
    includedEmergencyAccess(users, directoryObjects, breakGlassId).length === targets.length;
  const named = EMERGENCY_ACCESS_NAME.test(policy.displayName) && !/exclud/i.test(policy.displayName);
  if (!onlyEmergency && !named) return null;

  if (blocksEverything(policy)) return "lockout";
  const grant = policy.grantControls;
  const strongSignInOnly = !!grant && (!!grant.authenticationStrength || grant.builtInControls.includes("mfa")) &&
    grant.builtInControls.every((c) => c === "mfa");
  return strongSignInOnly ? "auth" : "restricts";
}
