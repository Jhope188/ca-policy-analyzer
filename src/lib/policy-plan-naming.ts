/**
 * Conditional Access policy *plan* naming convention.
 *
 * Based on the convention documented at
 * https://conditionalaccess.tech/articles/conditional-access/catech-policy-plans-limits-and-naming.html :
 *
 *   [Prefix] - Plan - [Domain] - [Tier]
 *
 *   Prefix  Who owns/deploys the plan - the same prefix a tenant already
 *           uses on its standalone policies (e.g. "IAC").
 *   Plan    A fixed literal, so plans are never confused with classic
 *           policies in exports or logs.
 *   Domain  The product area the rules protect - this app only reads
 *           Conditional Access policies, so that's always "Entra" here.
 *   Tier    The objective/audience inside that domain (e.g. "Foundation",
 *           "Compliance", "Admins").
 *
 * Rule names are left as the source policy's own name, matching the
 * article's guidance that a rule keeps the existing policy naming schema -
 * the plan name carries the objective, the rule name carries the scenario.
 */

import { ConditionalAccessPolicy } from "@/lib/graph-client";
import { isMicrosoftManagedPolicy } from "@/data/microsoft-managed-policies";

/** This app only ever reads Conditional Access policies/plans, never Intune/Purview/GSA/DFCA resources. */
export const PLAN_DOMAIN = "Entra";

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

/** Builds a draft plan display name following the `[Prefix] - Plan - [Domain] - [Tier]` convention. */
export function buildPlanName(prefix: string, tier: string): string {
  return `${prefix} - Plan - ${PLAN_DOMAIN} - ${toTierToken(tier)}`;
}
