import type { ConditionalAccessPolicy } from "./graph-client";

export function hasAgentContext(policy: ConditionalAccessPolicy): boolean {
  const context = policy.conditions.agentContext;
  return Boolean(context && (context.includeAgentContexts?.length || context.excludeAgentContexts?.length));
}

export function targetsAgentIdentities(policy: ConditionalAccessPolicy): boolean {
  const conditions = policy.conditions;
  const clientApplications = conditions.clientApplications;

  return Boolean(
    (conditions.agentIdRiskLevels && !hasAgentContext(policy)) ||
      clientApplications?.includeAgentIdServicePrincipals?.length ||
      clientApplications?.agentIdServicePrincipalFilter
  );
}

export function policyTargetsUsers(policy: ConditionalAccessPolicy): boolean {
  if (targetsAgentIdentities(policy)) return false;

  // "None" targets no users; guest-only object targeting is not human emergency-access scope.
  const users = policy.conditions.users;
  return (
    users.includeUsers.some((id) => id !== "None") ||
    users.includeGroups.length > 0 ||
    users.includeRoles.length > 0
  );
}
