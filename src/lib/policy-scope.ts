import type { ConditionalAccessPolicy } from "./graph-client";

export function targetsAgentIdentities(policy: ConditionalAccessPolicy): boolean {
  const conditions = policy.conditions;
  const clientApplications = conditions.clientApplications;

  return Boolean(
    conditions.agentIdRiskLevels ||
      clientApplications?.includeAgentIdServicePrincipals?.length ||
      clientApplications?.agentIdServicePrincipalFilter
  );
}
