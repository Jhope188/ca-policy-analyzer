/**
 * Turns Conditional Access policy plan rules (preview) into policy-shaped
 * objects, so checks written for policies can evaluate them too.
 */

import type {
  ConditionalAccessPolicy,
  ConditionalAccessPolicyPlanWithRules,
} from "@/lib/graph-client";

type Raw = Record<string, unknown>;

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
        displayName: `${rule.displayName} (rule in ${plan.displayName})`,
        state: rule.state,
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
          ? { ...grant, operator: grant.operator ?? "OR", builtInControls: grant.builtInControls ?? [] }
          : null,
        sessionControls: rule.controls?.sessionControls ?? null,
      } as unknown as ConditionalAccessPolicy;
    })
  );
}
