/**
 * Microsoft-managed Conditional Access policy detection.
 *
 * Microsoft auto-creates certain CA policies for a tenant (Security Defaults
 * migration, "Baseline Security Mode" / BSM, the original "Secure baseline"
 * MFA-for-admins-style rollout, etc.). These carry a non-null `templateId` -
 * see https://learn.microsoft.com/entra/identity/conditional-access/managed-policies -
 * but `templateId` has historically been inconsistently populated across
 * tenants/API versions, so this also matches the fixed display names
 * Microsoft uses for these policies as a fallback signal.
 *
 * Shared between `analyzer.ts` (tenant-wide "Microsoft-managed policies
 * detected" finding) and `policy-plan-migration-recommender.ts` (flagging a
 * Microsoft-managed policy as a likely duplicate of a hand-authored one with
 * the same intent, e.g. a custom "Block legacy auth" policy alongside
 * Microsoft's own "Block legacy authentication").
 */

import { ConditionalAccessPolicy } from "@/lib/graph-client";

export interface ManagedPolicyNamePattern {
  keyword: string;
  category: string;
}

/** Exact (lowercased, substring) display names Microsoft uses for its auto-created policies. */
export const MANAGED_POLICY_NAME_PATTERNS: ManagedPolicyNamePattern[] = [
  { keyword: "block legacy authentication", category: "Legacy Auth Blocking" },
  { keyword: "block device code flow", category: "Device Code Flow" },
  { keyword: "multifactor authentication for admins", category: "Admin MFA" },
  { keyword: "multifactor authentication for all users", category: "MFA for All" },
  { keyword: "multifactor authentication for per-user", category: "Per-User MFA Migration" },
  { keyword: "reauthentication for risky sign-ins", category: "Risky Sign-In MFA" },
  { keyword: "block access for high-risk users", category: "High-Risk User Blocking" },
  { keyword: "block all high risk agents", category: "Agent Risk Blocking" },
];

/** True if `templateId` is a real (non-placeholder) GUID. */
function hasRealTemplateId(policy: ConditionalAccessPolicy): boolean {
  return !!policy.templateId && policy.templateId !== "00000000-0000-0000-0000-000000000000";
}

/** True if the display name matches one of Microsoft's fixed managed-policy names. */
export function matchesManagedPolicyName(displayName: string): ManagedPolicyNamePattern | undefined {
  const name = displayName.toLowerCase();
  return MANAGED_POLICY_NAME_PATTERNS.find((pattern) => name.includes(pattern.keyword));
}

/**
 * Whether this policy was (most likely) auto-created by Microsoft rather
 * than hand-authored - via a real `templateId`, the "Microsoft managed"
 * naming convention, or one of the fixed managed-policy display names.
 */
export function isMicrosoftManagedPolicy(policy: ConditionalAccessPolicy): boolean {
  return (
    hasRealTemplateId(policy) ||
    policy.displayName.toLowerCase().includes("microsoft managed") ||
    !!matchesManagedPolicyName(policy.displayName)
  );
}
