/**
 * Turns Conditional Access policy plan rules (preview) into policy-shaped
 * objects, so checks written for policies can evaluate them too.
 */

import type {
  ConditionalAccessPolicy,
  ConditionalAccessPolicyPlanWithRules,
  DirectoryObject,
  TenantContext,
} from "@/lib/graph-client";

type Raw = Record<string, unknown>;

const planRuleName = (rule: string, plan: string) => `${rule} (rule in ${plan})`;

/** Recovers the rule and plan from a converted rule's display name; null for a regular policy. */
export function splitPlanRuleName(name: string): { rule: string; plan: string } | null {
  const match = /^(.*) \(rule in (.*)\)$/.exec(name);
  return match ? { rule: match[1], plan: match[2] } : null;
}

export const EMERGENCY_ACCESS_NAME = /break[\s_-]*glass|emergency[\s_-]*access/i;

/**
 * Emergency access (break-glass) accounts or groups that are *included* by a
 * targeting block. They should only ever be excluded.
 */
export function includedEmergencyAccess(
  users: { includeUsers?: string[]; includeGroups?: string[] } | undefined,
  directoryObjects: Map<string, DirectoryObject> | undefined,
  knownId?: string
): { id: string; name: string }[] {
  return [...(users?.includeUsers ?? []), ...(users?.includeGroups ?? [])].flatMap((id) => {
    const name = (directoryObjects?.get(id) ?? directoryObjects?.get(id.toLowerCase()))?.displayName;
    const known = id.toLowerCase() === knownId?.toLowerCase();
    return known || EMERGENCY_ACCESS_NAME.test(name ?? "") ? [{ id, name: name ?? id }] : [];
  });
}

/** Graph returns unconfigured condition fields as null or []. */
function configured(value: object | null | undefined): Raw {
  return Object.fromEntries(
    Object.entries(value ?? {}).filter(([, v]) => v != null && !(Array.isArray(v) && v.length === 0))
  );
}

/** A plan's shared conditions apply to every rule, on top of the rule's own. */
function merge(shared: object | null | undefined, own: object | null | undefined): Raw {
  const result = configured(shared);
  for (const [key, value] of Object.entries(configured(own))) {
    const base = result[key];
    result[key] = Array.isArray(base) && Array.isArray(value) ? [...new Set([...base, ...value])] : value;
  }
  return result;
}

/** The tenant context with plan rules alongside policies, since both are enforced. */
export function withPlanRules<T extends Pick<TenantContext, "policies" | "policyPlans">>(context: T): T {
  return { ...context, policies: [...context.policies, ...planRulesAsPolicies(context.policyPlans)] };
}

export function planRulesAsPolicies(
  plans: ConditionalAccessPolicyPlanWithRules[] | undefined
): ConditionalAccessPolicy[] {
  return (plans ?? []).flatMap((plan) =>
    plan.rules.map((rule) => {
      const shared = plan.sharedConditions;
      const own = rule.conditions;
      const grant = rule.controls?.grantControls;
      return {
        id: `${plan.id}/${rule.id}`,
        displayName: planRuleName(rule.displayName, plan.displayName),
        state: rule.state,
        templateId: plan.templateId ?? null,
        conditions: {
          userRiskLevels: [],
          signInRiskLevels: [],
          clientAppTypes: ["all"],
          ...merge(shared, own),
          users: {
            includeUsers: [], excludeUsers: [], includeGroups: [], excludeGroups: [],
            includeRoles: [], excludeRoles: [],
            ...merge(shared?.users, own?.users),
          },
          applications: {
            includeApplications: [], excludeApplications: [], includeUserActions: [],
            ...merge(shared?.applications, own?.applications),
          },
        },
        grantControls: grant
          ? {
              ...grant,
              operator: grant.operator ?? "OR",
              builtInControls: grant.builtInControls ?? [],
              customAuthenticationFactors: grant.customAuthenticationFactors ?? [],
              termsOfUse: grant.termsOfUse ?? [],
            }
          : null,
        sessionControls: rule.controls?.sessionControls ?? null,
      } as unknown as ConditionalAccessPolicy;
    })
  );
}
