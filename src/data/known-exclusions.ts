/**
 * Microsoft Learn – Documented CA Policy Exclusions & Requirements
 *
 * This database maps specific CA policy patterns to known exclusions,
 * limitations, and configuration requirements sourced from official
 * Microsoft documentation (learn.microsoft.com).
 *
 * When a tenant policy matches a pattern but is missing a documented
 * exclusion or misconfigured, the analyzer flags it as a potential impact.
 */

import { isLicensed, targetsDeviceCodeFlow, type ConditionalAccessPolicy, type AuthenticationStrengthPolicy, type EamTenantState, type TenantContext } from "@/lib/graph-client";
import { targetsAccountRecovery } from "@/lib/user-actions";
import { hasAgentContext, policyTargetsUsers, targetsAgentIdentities } from "@/lib/policy-scope";
import { ALL_INTERNET_GSA_APP_ID } from "./first-party-apps";

// ─── Types ───────────────────────────────────────────────────────────────────

export type ImpactSeverity = "critical" | "high" | "medium" | "info";

export interface DocumentedExclusion {
  /** Unique slug for this check */
  id: string;
  /** Short title for display */
  title: string;
  /** What policy pattern triggers this check */
  appliesWhen: string;
  /** What is documented as required */
  requirement: string;
  /** How to detect the issue */
  detect: (
    policy: ConditionalAccessPolicy,
    authStrengthPolicies?: Map<string, AuthenticationStrengthPolicy>,
    eamState?: EamTenantState,
    context?: TenantContext
  ) => ExclusionCheckResult | null;
  /** Severity when the exclusion is missing */
  severity: ImpactSeverity;
  /** Official MS Learn documentation URL */
  docUrl: string;
  /** Brief remediation guidance */
  remediation: string;
}

export interface ExclusionCheckResult {
  /** What exactly is wrong */
  detail: string;
  /** Impacted resources/services/users */
  impactedResources?: string[];
}

// ─── Well-known app IDs ──────────────────────────────────────────────────────

const EXCHANGE_ONLINE = "00000002-0000-0ff1-ce00-000000000000";
const SHAREPOINT_ONLINE = "00000003-0000-0ff1-ce00-000000000000";
const TEAMS_SERVICE = "cc15fd57-2c6c-4117-a88c-83b1d56b4bbe";
const OFFICE_365 = "Office365";
const AZURE_VIRTUAL_DESKTOP = "9cdead84-a844-4324-93f2-b2e6bb768d07";
const WINDOWS_365 = "0af06dc6-e4b5-4f28-818e-e78e62d137a5";
const DEFENDER_ATP_XPLAT = "a0e84e36-b067-4d5c-ab4a-3db38e598ae2";
const DEFENDER_TVM = "e724aa31-0f56-4018-b8be-f8cb82ca1196";
const WINDOWS_CLOUD_LOGIN = "372140e0-b3b7-4226-8ef9-d57986796201";
const AZURE_RESOURCE_MANAGER = "797f4846-ba00-4fd7-ba43-dac1f8f63013";

const TOKEN_PROTECTION_SUPPORTED_APPS = new Set([
  EXCHANGE_ONLINE,
  SHAREPOINT_ONLINE,
  TEAMS_SERVICE,
  AZURE_VIRTUAL_DESKTOP,
  WINDOWS_365,
  WINDOWS_CLOUD_LOGIN,
]);

// ─── Helper: detect token protection session control ─────────────────────────

function hasTokenProtection(policy: ConditionalAccessPolicy): boolean {
  const session = policy.sessionControls as Record<string, unknown> | undefined;
  if (!session) return false;
  // Check secureSignInSession or tokenProtection
  const ssis = session.secureSignInSession as
    | { isEnabled?: boolean }
    | undefined;
  if (ssis?.isEnabled) return true;
  // Graph v1.0 sometimes returns this as "tokenProtection"
  const tp = session.tokenProtection as
    | { signInSessionTokenProtection?: { isEnabled?: boolean } }
    | undefined;
  if (tp?.signInSessionTokenProtection?.isEnabled) return true;
  return false;
}

function hasDeviceComplianceGrant(policy: ConditionalAccessPolicy): boolean {
  return (
    policy.grantControls?.builtInControls.includes("compliantDevice") ?? false
  );
}

function hasMfaGrant(policy: ConditionalAccessPolicy): boolean {
  return (
    (policy.grantControls?.builtInControls.includes("mfa") ||
      policy.grantControls?.authenticationStrength != null) ??
    false
  );
}

function hasBlockGrant(policy: ConditionalAccessPolicy): boolean {
  return policy.grantControls?.builtInControls.includes("block") ?? false;
}

function targetsAllUsers(policy: ConditionalAccessPolicy): boolean {
  return policy.conditions.users.includeUsers.includes("All");
}

function hasExplicitUserAssignment(policy: ConditionalAccessPolicy): boolean {
  const users = policy.conditions.users;
  return users.includeUsers.some((id) => id.trim().toLowerCase() !== "none") ||
    users.excludeUsers.length > 0 ||
    users.includeGroups.length > 0 ||
    users.excludeGroups.length > 0 ||
    users.includeRoles.length > 0 ||
    users.excludeRoles.length > 0 ||
    users.includeGuestsOrExternalUsers !== undefined ||
    users.excludeGuestsOrExternalUsers !== undefined;
}

function targetsAllApps(policy: ConditionalAccessPolicy): boolean {
  return policy.conditions.applications.includeApplications.includes("All");
}

function isActivePolicy(policy: ConditionalAccessPolicy): boolean {
  return (
    policy.state === "enabled" ||
    policy.state === "enabledForReportingButNotEnforced"
  );
}

function hasNoUserExclusions(policy: ConditionalAccessPolicy): boolean {
  const u = policy.conditions.users;
  return (
    u.excludeUsers.length === 0 &&
    u.excludeGroups.length === 0 &&
    u.excludeRoles.length === 0
  );
}

function hasAdminRoles(policy: ConditionalAccessPolicy): boolean {
  return policy.conditions.users.includeRoles.length > 0;
}

function effectivePlatforms(policy: ConditionalAccessPolicy): string[] {
  const platforms = policy.conditions.platforms;
  const included = platforms?.includePlatforms.map((p) => p.toLowerCase()) ?? ["all"];
  const excluded = platforms?.excludePlatforms.map((p) => p.toLowerCase()) ?? [];
  return included.filter((p) => !excluded.includes(p));
}

const TERMS_OF_USE_DOC = "https://learn.microsoft.com/en-us/entra/identity/conditional-access/terms-of-use";
const INTUNE_ENROLLMENT = "d4ebce55-015a-49b5-a083-c84d1797ae8c";

function hasTermsOfUse(policy: ConditionalAccessPolicy): boolean {
  return Boolean(policy.grantControls?.termsOfUse?.some((id) => id.trim()));
}

function requiresTermsOfUse(policy: ConditionalAccessPolicy): boolean {
  const grant = policy.grantControls;
  if (!hasTermsOfUse(policy) || !grant || hasBlockGrant(policy)) return false;
  return grant.operator === "AND" || (
    grant.builtInControls.length === 0 && !grant.authenticationStrength &&
    grant.customAuthenticationFactors.length === 0
  );
}

function targetsWorkloadIdentity(policy: ConditionalAccessPolicy): boolean {
  const clients = policy.conditions.clientApplications;
  return Boolean(clients?.includeServicePrincipals.some((id) => id !== "None") || clients?.servicePrincipalFilter);
}

function guestTypes(value: unknown): string[] {
  if (!value || typeof value !== "object" || !("guestOrExternalUserTypes" in value) ||
      typeof value.guestOrExternalUserTypes !== "string") return [];
  return value.guestOrExternalUserTypes.split(",").map((type) => type.trim().toLowerCase());
}

function hasHumanTermsScope(policy: ConditionalAccessPolicy): boolean {
  return !targetsAgentIdentities(policy) && !targetsWorkloadIdentity(policy) &&
    (policyTargetsUsers(policy) || guestTypes(policy.conditions.users.includeGuestsOrExternalUsers).length > 0);
}

function targetsGuestTypes(policy: ConditionalAccessPolicy, types: string[]): boolean {
  const users = policy.conditions.users;
  const included = guestTypes(users.includeGuestsOrExternalUsers).filter((type) => types.includes(type));
  if (users.excludeUsers.includes("GuestsOrExternalUsers") || !included.length) return false;
  const excluded = users.excludeGuestsOrExternalUsers;
  if (!excluded || typeof excluded !== "object" || !("externalTenants" in excluded)) return true;
  const tenants = excluded.externalTenants;
  const excludesAllTenants = tenants && typeof tenants === "object" && "membershipKind" in tenants &&
    tenants.membershipKind === "all";
  return included.some((type) => !excludesAllTenants || !guestTypes(excluded).includes(type));
}

function requiresPerDeviceTerms(policy: ConditionalAccessPolicy, context?: TenantContext): boolean {
  if (!requiresTermsOfUse(policy) || !policy.grantControls) return false;
  const isPerDevice = (id: string) =>
    context?.termsOfUseAgreements?.get(id.toLowerCase())?.isPerDeviceAcceptanceRequired === true;
  return policy.grantControls.operator === "AND"
    ? policy.grantControls.termsOfUse.some(isPerDevice)
    : policy.grantControls.termsOfUse.every(isPerDevice);
}

// ─── Documented Exclusions Database ──────────────────────────────────────────

export const DOCUMENTED_EXCLUSIONS: DocumentedExclusion[] = [
  {
    id: "terms-of-use-unsupported-identities",
    title: "Terms of use: Unsupported agent or workload identity scope",
    appliesWhen: "An active agent/workload policy configures a terms of use grant",
    requirement: "Terms of use require human interaction and are not supported for agent/workload identities.",
    detect: (policy) => {
      if (!isActivePolicy(policy) || !hasTermsOfUse(policy) ||
          (!targetsAgentIdentities(policy) && !targetsWorkloadIdentity(policy))) return null;
      return { detail: "This policy configures terms of use for agent/workload identity scope. " +
        "The interactive acceptance control is unsupported; no recorded sign-in denial is inferred." };
    },
    severity: "high",
    docUrl: "https://learn.microsoft.com/en-us/entra/agent-id/how-to-plan-agent-identity-architecture",
    remediation: "Remove the unsupported terms-of-use requirement from identity policies and use supported controls. " +
      "Keep human acceptance requirements in separate human-user policies; do not suggest human break-glass exclusions for agent/workload scope.",
  },
  {
    id: "terms-of-use-legacy-only-clients",
    title: "Terms of use: Legacy-only clients cannot complete acceptance",
    appliesWhen: "An active policy requires ToU and explicitly targets only legacy authentication client types",
    requirement: "Basic/legacy authentication cannot satisfy interactive terms-of-use acceptance.",
    detect: (policy) => {
      const clients = policy.conditions.clientAppTypes;
      if (!isActivePolicy(policy) || !requiresTermsOfUse(policy) || !hasHumanTermsScope(policy) ||
          !clients.length || !clients.every((client) => ["exchangeActiveSync", "other"].includes(client))) return null;
      return { detail: "This policy requires terms of use but targets only legacy client types. " +
        "Those clients cannot complete acceptance. This is a configured compatibility conflict, not a confirmed sign-in block." };
    },
    severity: "high",
    docUrl: "https://learn.microsoft.com/en-us/entra/identity/conditional-access/concept-conditional-access-conditions",
    remediation: "Use interactive modern authentication for acceptance and retain deliberate legacy-authentication blocking. " +
      "Do not broadly exclude users or enable legacy authentication to work around the requirement.",
  },
  {
    id: "terms-of-use-direct-connect",
    title: "Terms of use: B2B direct connect is unsupported",
    appliesWhen: "An active policy explicitly includes B2B direct connect users and requires ToU",
    requirement: "ToU is supported for B2B collaboration, not B2B direct connect.",
    detect: (policy) => {
      if (!isActivePolicy(policy) || !requiresTermsOfUse(policy) ||
          !targetsGuestTypes(policy, ["b2bdirectconnectuser"])) return null;
      return { detail: "This policy explicitly includes B2B direct connect users and requires terms of use. " +
        "Direct connect cannot satisfy this control. Review effective tenant/user exclusions; no actual denial is asserted." };
    },
    severity: "high",
    docUrl: "https://learn.microsoft.com/en-us/entra/external-id/authentication-conditional-access",
    remediation: "Separate B2B collaboration acceptance requirements from direct-connect scope and use controls supported for direct connect.",
  },
  {
    id: "terms-of-use-per-device-b2b",
    title: "Per-device terms of use: B2B collaboration is unsupported",
    appliesWhen: "An active policy requires a resolved per-device agreement for explicitly included B2B collaboration users",
    requirement: "Per-device ToU does not support B2B users, even though ordinary ToU supports B2B collaboration.",
    detect: (policy, _strengths, _eam, context) => {
      if (!isActivePolicy(policy) || !hasHumanTermsScope(policy) || !requiresPerDeviceTerms(policy, context) ||
          !targetsGuestTypes(policy, ["b2bcollaborationguest", "b2bcollaborationmember"])) return null;
      return { detail: "A supplied agreement explicitly requires per-device acceptance and this policy explicitly includes B2B collaboration users. " +
        "Per-device ToU is unsupported for them. Ordinary ToU remains supported; no recorded denial is inferred." };
    },
    severity: "high",
    docUrl: TERMS_OF_USE_DOC,
    remediation: "Separate B2B collaboration into a supported ordinary ToU policy and review targeted exclusions from the per-device policy.",
  },
  {
    id: "terms-of-use-per-device-enrollment",
    title: "Per-device terms of use: Intune Enrollment is not excluded",
    appliesWhen: "A resolved per-device agreement is required for All resources or Intune Enrollment",
    requirement: "Per-device ToU does not support Intune Enrollment; ordinary non-per-device ToU can target enrollment.",
    detect: (policy, _strengths, _eam, context) => {
      if (!isActivePolicy(policy) || !requiresPerDeviceTerms(policy, context) || !hasHumanTermsScope(policy)) return null;
      const apps = policy.conditions.applications;
      if (apps.applicationFilter || apps.includeUserActions.length ||
          apps.includeAuthenticationContextClassReferences.length ||
          apps.excludeApplications.some((id) => id.toLowerCase() === INTUNE_ENROLLMENT || id === "All") ||
          !apps.includeApplications.some((id) => id === "All" || id.toLowerCase() === INTUNE_ENROLLMENT)) return null;
      return { detail: "A supplied agreement explicitly requires per-device acceptance, but this policy includes Intune Enrollment. " +
        "Enrollment cannot satisfy per-device ToU. This does not apply to ordinary ToU or prove a recorded denial." };
    },
    severity: "high",
    docUrl: TERMS_OF_USE_DOC,
    remediation: "Exclude only Microsoft Intune Enrollment from the per-device ToU policy, preserving other enrollment protection. " +
      "Review B2B scope separately; per-device ToU also does not support B2B users.",
  },
  {
    id: "terms-of-use-or-grant-review",
    title: "Terms of use: OR makes acceptance an alternative",
    appliesWhen: "An active human-user policy allows ToU OR another grant",
    requirement: "Require all selected controls enforces both; Require one makes ToU an alternative.",
    detect: (policy) => {
      if (!isActivePolicy(policy) || !hasTermsOfUse(policy) || policy.grantControls?.operator !== "OR" ||
          (requiresTermsOfUse(policy) && policy.grantControls.termsOfUse.length < 2) ||
          hasBlockGrant(policy) || !hasHumanTermsScope(policy)) return null;
      return { detail: "Terms of use are an alternative to another selected grant or agreement in this policy. " +
        "This policy alone does not guarantee every selected agreement plus MFA/device controls. " +
        "Other applicable policies may supply the companion requirement; the OR configuration can be intentional." };
    },
    severity: "info",
    docUrl: "https://learn.microsoft.com/en-us/entra/identity/conditional-access/concept-conditional-access-grant",
    remediation: "Confirm the intended logic. Use AND only if both controls are required and supported; do not silently change a deliberate OR policy.",
  },
  {
    id: "terms-of-use-acceptance-review",
    title: "Terms of use: Interactive acceptance and unverified tenant settings",
    appliesWhen: "An active human ToU policy requires review of acceptance and agreement configuration",
    requirement: "Acceptance requires an interactive sign-in. Report-only does not prompt, and agreement/session/cross-tenant settings affect acceptance.",
    detect: (policy, _strengths, _eam, context) => {
      if (!isActivePolicy(policy) || !hasTermsOfUse(policy) || hasBlockGrant(policy) || !hasHumanTermsScope(policy) ||
          targetsAccountRecovery(policy.conditions.applications.includeUserActions)) return null;
      const unresolved = policy.grantControls?.termsOfUse.some((id) =>
        context?.termsOfUseAgreements?.get(id.toLowerCase())?.isPerDeviceAcceptanceRequired === undefined);
      return { detail: "Terms of use must be accepted interactively; non-interactive PowerShell/script sign-ins can fail. " +
        (policy.state === "enabledForReportingButNotEnforced"
          ? "Report-only does not prompt for acceptance: User action required is not proof users can complete it. "
          : "A ToU interruption followed by success with the same correlation ID is expected, not automatically a denial. ") +
        (unresolved ? "Referenced per-device agreement settings are unverified; do not assume enrollment needs exclusion. " : "") +
        "Consent expiry waits for session expiry. Acceptance records, service-account inventory, " +
        "cross-tenant app allowances, registration campaigns and network allow lists are not evaluated here." };
    },
    severity: "info",
    docUrl: TERMS_OF_USE_DOC,
    remediation: "Review agreement settings, effective scope and interactive acceptance with an approved pilot. " +
      "Keep service-account and per-device/B2B exclusions targeted and evidence-based. " +
      "Do not delete/recreate agreements automatically: deletion removes acceptance records. Refer to the ToU guide for operational limits.",
  },
  {
    id: "assistive-agent-context-review",
    title: "Assistive agents: Review agent-context policy",
    appliesWhen: "An active user policy contains a beta agent-context selector",
    requirement: "Assistive agents use a human user's delegated identity. Agent-context values and effective coverage require verification.",
    detect: (policy) => {
      if (!isActivePolicy(policy) || !hasAgentContext(policy) || !policyTargetsUsers(policy)) return null;
      const agent = policy.conditions.agentContext;
      const risk = policy.conditions.agentIdRiskLevels;
      return {
        detail:
          `This ${policy.state === "enabled" ? "enabled" : "report-only"} user policy contains agent-context selectors ` +
          `(include: ${agent?.includeAgentContexts?.join(", ") || "none"}; exclude: ${agent?.excludeAgentContexts?.join(", ") || "none"}). ` +
          `Agent identity risk: ${risk || "not present in collected policy"}; block grant: ${hasBlockGrant(policy) ? "configured" : "not configured"}. ` +
          "The beta schema does not document these selector values; this is not proof of assistive-agent targeting, licensing, or effective coverage.",
      };
    },
    severity: "info",
    docUrl: "https://learn.microsoft.com/en-us/entra/identity/conditional-access/policy-assistive-agents",
    remediation:
      "Confirm the assistive-agent setting and intended human users and resources in Entra. Microsoft's example blocks high agent risk; " +
      "test in report-only, verify Agent 365/P1 and risk-based P2 prerequisites, and retain user policies. " +
      "For local Windows agents, verify Agent ID, process association and WAM. Device-code and browser SSO lack agent context; " +
      "blocking device code is separate and does not resolve browser SSO.",
  },
  {
    id: "agent-risk-subject-unverified",
    title: "Agent risk: Policy subject or scope needs verification",
    appliesWhen: "An active policy has an agent-risk condition but no recognized agent-identity assignment",
    requirement: "Agent risk is a condition, not proof that the policy targets an agent identity or supported assistive-agent flow.",
    detect: (policy) => {
      if (!isActivePolicy(policy) || !policy.conditions.agentIdRiskLevels ||
          targetsAgentIdentities(policy) || (hasAgentContext(policy) && policyTargetsUsers(policy))) return null;
      return {
        detail:
          `This policy has agent risk set to ${policy.conditions.agentIdRiskLevels}, but the export has no recognized ` +
          "agent-identity assignment. The policy may be user-scoped, or its agent assignment/context may be missing from " +
          "the export. Agent risk alone does not establish agent-identity coverage or assistive-agent filtering.",
      };
    },
    severity: "info",
    docUrl: "https://learn.microsoft.com/en-us/entra/identity/conditional-access/agent-id",
    remediation:
      "Verify the policy's identity assignment and assistive-agent protection setting in Entra and inspect a current beta export. " +
      "Do not classify agent risk as an agent-identity assignment or claim assistive-agent coverage from the risk field alone.",
  },
  {
    id: "agent-identity-user-assignment-review",
    title: "Agent identity policy: Review user assignment fields",
    appliesWhen: "An active agent-identity policy also contains user assignment or exclusion fields",
    requirement: "Agent identity and agent-user access patterns need explicit, separate targeting; human user fields are not a substitute for agent-user targeting.",
    detect: (policy) => {
      if (!isActivePolicy(policy) || !targetsAgentIdentities(policy) || !hasExplicitUserAssignment(policy)) return null;
      return {
        detail:
          "The policy has an explicit agent-identity selector and non-empty user assignment or exclusion fields. " +
          "This does not prove a human-access leak, but the effective subject is ambiguous from this export; All users " +
          "does not cover agent-user accounts.",
      };
    },
    severity: "info",
    docUrl: "https://learn.microsoft.com/en-us/entra/identity/conditional-access/howto-target-agent-identities",
    remediation:
      "Review the policy's serialized assignment in Entra. For an agent-identity-only policy, use the agent assignment " +
      "and remove unintended user fields; create a separate agent-user policy when the token subject is an agent user.",
  },
  {
    id: "agent365-license-missing",
    title: "Agent Conditional Access: Agent 365 license requirement",
    appliesWhen: "An active policy targets agent identities and license inventory is available",
    requirement: "Agent Conditional Access requires Microsoft 365 E7 or Agent 365 paired with at least Entra ID P1 (included in Microsoft 365 E3).",
    detect: (policy, _strengths, _eam, context) => {
      if (!isActivePolicy(policy) || !targetsAgentIdentities(policy) || !context ||
          context.licenseSource === "inferred" || context.licenses.hasAgent365 === undefined ||
          isLicensed(context.licenses, "agent365")) return null;
      return {
        detail: context.licenses.hasAgent365
          ? "Agent 365 is detected, but the required Entra ID P1 or higher entitlement was not detected. Agent 365 alone does not satisfy the documented license requirement."
          : "Agent 365 was not detected in the available tenant license inventory. Microsoft 365 E7 includes Agent 365 and satisfies the prerequisite; Entra P1/P2 or Workload ID Premium alone does not substitute for Agent 365.",
      };
    },
    severity: "high",
    docUrl: "https://learn.microsoft.com/en-us/entra/identity/conditional-access/agent-id#requirements-and-licensing",
    remediation: "Verify Microsoft 365 E7 or Agent 365 plus Entra ID P1/Microsoft 365 E3 in the tenant, and confirm required assignments and subscription status with your licensing administrator. This checks tenant inventory, not per-agent assignments. Do not remove the policy as a licensing workaround.",
  },
  {
    id: "agent365-license-unverified",
    title: "Agent Conditional Access: License inventory unverified",
    appliesWhen: "An active agent-identity policy has no collected Agent 365 license evidence",
    requirement: "Agent licensing cannot be inferred from existing policies or older license flags.",
    detect: (policy, _strengths, _eam, context) => isActivePolicy(policy) && targetsAgentIdentities(policy) &&
      (!context || context.licenseSource === "inferred" || context.licenses.hasAgent365 === undefined)
      ? { detail: "Agent 365 licensing evidence is unavailable or incomplete. Existing agent policies do not prove entitlement, and missing data does not establish that a license is absent. No licensing penalty is applied for this uncertainty." }
      : null,
    severity: "info",
    docUrl: "https://learn.microsoft.com/en-us/entra/identity/conditional-access/agent-id#requirements-and-licensing",
    remediation: "Read subscribed SKUs or provide current offline license data. Verify Microsoft 365 E7 (includes Agent 365) or standalone Agent 365 plus Entra ID P1/Microsoft 365 E3, including required assignments.",
  },
  {
    id: "authentication-strength-mfa-combination",
    title: "Authentication strength: Unsupported MFA grant combination",
    appliesWhen: "An active policy combines Require MFA with Require authentication strength",
    requirement: "Require MFA and Require authentication strength cannot be combined in the same policy.",
    detect: (policy) => isActivePolicy(policy) &&
      policy.grantControls?.authenticationStrength &&
      policy.grantControls.builtInControls.includes("mfa")
      ? { detail: "This policy configures both MFA and authentication strength, an unsupported grant-control combination." }
      : null,
    severity: "high",
    docUrl: "https://learn.microsoft.com/en-us/entra/identity/authentication/concept-authentication-strengths#limitations",
    remediation: "Use the authentication strength appropriate for the policy instead of combining it with the MFA checkbox. Preserve the intended MFA requirement and test before enforcement.",
  },
  {
    id: "authentication-strength-signin-frequency",
    title: "Authentication strength: Sign-in frequency is not method freshness",
    appliesWhen: "A policy combines authentication strength with sign-in frequency",
    requirement: "Authentication strength and sign-in frequency can be satisfied at different times.",
    detect: (policy) => isActivePolicy(policy) && policy.grantControls?.authenticationStrength &&
      policy.sessionControls?.signInFrequency?.isEnabled
      ? { detail: "A fresh sign-in or device unlock does not prove that the required authentication method was used again. Review authentication details rather than treating sign-in frequency as passkey freshness." }
      : null,
    severity: "info",
    docUrl: "https://learn.microsoft.com/en-us/entra/identity/authentication/concept-authentication-strengths#known-issues",
    remediation: "Validate the authentication strength and freshness requirements separately in sign-in logs. Do not remove either control solely because this review notice appears.",
  },
  {
    id: "passkey-profile-review",
    title: "Passkeys: Profile, attestation and client compatibility review",
    appliesWhen: "A policy uses a resolved authentication strength that allows FIDO2",
    requirement: "Passkey usability depends on Authentication methods profiles and client support, not just the Conditional Access strength.",
    detect: (policy, strengths) => {
      if (!isActivePolicy(policy)) return null;
      const ref = policy.grantControls?.authenticationStrength;
      const strength = ref?.id ? strengths?.get(ref.id) : undefined;
      if (!strength?.allowedCombinations.some((c) => c.toLowerCase().split(",").some((m) => m.trim() === "fido2"))) return null;
      return {
        detail: "This strength permits passkeys but does not prove that only device-bound or attested passkeys can satisfy it. " +
          "Synced passkeys are phishing-resistant and do not support attestation. Profile targeting, exclusions, allowed AAGUIDs, broker versions and registration paths are not collected by this analyzer. " +
          "Credential assurance/provenance reporting is separate and does not provide Conditional Access provenance enforcement.",
      };
    },
    severity: "info",
    docUrl: "https://learn.microsoft.com/en-us/entra/identity/authentication/how-to-authentication-passkeys-fido2",
    remediation: "Review effective passkey profiles and authentication-strength advanced options. Attestation applies at registration; enabling it later does not invalidate previously unattested credentials. Test supported clients and bootstrap paths without weakening unrelated protections.",
  },
  {
    id: "user-action-report-only",
    title: "User actions: Report-only does not evaluate the action",
    appliesWhen: "A report-only policy targets a user action",
    requirement: "Report-only evaluation does not support the User Actions scope.",
    detect: (policy) => policy.state === "enabledForReportingButNotEnforced" &&
      policy.conditions.applications.includeUserActions.length > 0
      ? { detail: "This user-action policy is report-only. Missing report-only matches do not validate the action or establish that onboarding, recovery or registration can complete." }
      : null,
    severity: "info",
    docUrl: "https://learn.microsoft.com/en-us/entra/identity/conditional-access/concept-conditional-access-report-only",
    remediation: "Use an approved isolated pilot and rollback plan to test action enforcement and the complete journey. Do not enable the policy tenant-wide just to collect results.",
  },
  {
    id: "identity-verification-eligibility",
    title: "Identity verification: User and profile eligibility review",
    appliesWhen: "A policy requires identity verification or targets onboarding and recovery",
    requirement: "Preview journeys do not support invited/external guests or federated authentication; profiles and credentials are scenario-specific.",
    detect: (policy) => isActivePolicy(policy) &&
      (policy.grantControls?.builtInControls.includes("verifiedID") ||
        targetsAccountRecovery(policy.conditions.applications.includeUserActions))
      ? { detail: "The analyzer does not collect federation status, verification profiles, credential eligibility or journey assignments. Confirm eligible users; an All users assignment or a guest exclusion alone cannot establish eligibility. " +
          "For recovery, separately enable the tenant Account recovery policy, which is disabled by default in the new experience. Existing profiles and default TAP issuance do not enable recovery." }
      : null,
    severity: "info",
    docUrl: "https://learn.microsoft.com/en-us/entra/identity/conditional-access/policy-require-identity-verification#prerequisites",
    remediation: "Use eligible pilot users and a profile purpose supported for the scenario. For risk-based resource verification, use All or Verification, not Onboarding or Recovery. " +
      "Test replacement registration as well as verification. Attested iOS recovery still issues TAP when TAP issuance is off; review stale-credential cleanup separately. " +
      "Keep ordinary resource protections for unsupported users.",
  },
  {
    id: "identity-verification-android-work-profile",
    title: "Identity verification: Android work-profile compatibility review",
    appliesWhen: "An identity verification policy can apply to Android",
    requirement: "Resource step-up with device compliance is unsupported during AM API work-profile setup; onboarding/recovery should issue TAP for AM API users.",
    detect: (policy) => {
      if (!isActivePolicy(policy) ||
          (!policy.grantControls?.builtInControls.includes("verifiedID") &&
           !targetsAccountRecovery(policy.conditions.applications.includeUserActions))) return null;
      const platforms = effectivePlatforms(policy);
      if (!platforms.includes("android") &&
          !(platforms.includes("all") && !policy.conditions.platforms?.excludePlatforms.some((p) => p.toLowerCase() === "android"))) return null;
      return { detail: "Review the Android enrollment API and work-profile app readiness. AM API setup cannot complete resource identity-verification step-up when device compliance also applies. " +
        "For AM API onboarding/recovery, use TAP issuance instead of requiring passkey setup; a personal-profile passkey is not usable from the work profile. Enrollment API, broker versions and other applicable policies are not verified." };
    },
    severity: "info",
    docUrl: "https://learn.microsoft.com/en-us/entra/identity/conditional-access/policy-require-identity-verification#android-work-profile-compatibility-during-preview",
    remediation: "Confirm AM API versus EMM API enrollment. For supported EMM flows, deploy Authenticator and a supported browser into the work profile before enforcement. Review Link to Windows compatibility separately; preserve device protection.",
  },
  {
    id: "gsa-security-profile-review",
    title: "Global Secure Access: Security profile enforcement review",
    appliesWhen: "A policy enables a Global Secure Access filtering profile",
    requirement: "A security profile requires correct Internet Access targeting, traffic acquisition and profile assignment.",
    detect: (policy) => isActivePolicy(policy) && policy.sessionControls?.globalSecureAccessFilteringProfile?.isEnabled
      ? { detail: "The policy links a GSA security profile, but profile contents, priority, traffic forwarding, client installation and TLS inspection are not collected. " +
        "All internet resources does not include Explicit Forward Proxy preview. Remote-network traffic uses the baseline profile rather than user Conditional Access; source-traffic-type rules require the client." }
      : null,
    severity: "info",
    docUrl: "https://learn.microsoft.com/en-us/entra/global-secure-access/how-to-configure-web-content-filtering",
    remediation: "Verify the intended Internet Access resource, linked profile and acquired traffic. Configure Explicit Forward Proxy separately where used. For HTTPS HTTP-method/source-type filtering, validate TLS inspection. Test actual traffic and logs, not only the saved CA rule.",
  },
  {
    id: "gsa-tunnel-compliance-remediation",
    title: "Global Secure Access: Review tunnel compliance recovery",
    appliesWhen: "A GSA internet traffic policy requires a compliant device",
    requirement: "A denied Internet Access tunnel can prevent a device from reaching compliance remediation endpoints.",
    detect: (policy) => isActivePolicy(policy) && hasDeviceComplianceGrant(policy) &&
      policy.conditions.applications.includeApplications.some((id) => id.toLowerCase() === ALL_INTERNET_GSA_APP_ID)
      ? { detail: "This policy can require device compliance for a GSA traffic tunnel. If the tunnel is denied, Intune and custom compliance endpoints may be unreachable. An OR alternative may provide access; actual device state and forwarding bypasses are not verified." }
      : null,
    severity: "info",
    docUrl: "https://learn.microsoft.com/en-us/entra/global-secure-access/concept-universal-conditional-access#known-tunnel-authorization-limitations",
    remediation: "Validate recovery from a noncompliant device. Review Intune and custom compliance destinations in forwarding-profile bypasses; do not remove the compliance control indiscriminately.",
  },
  {
    id: "gsa-compliant-network-enrollment",
    title: "Compliant network: Review Intune enrollment exclusions",
    appliesWhen: "An All resources block policy excludes a compliant network",
    requirement: "If Intune enrollment is used, exclude Microsoft Intune Enrollment and Microsoft Intune to avoid a circular dependency.",
    detect: (policy, _strengths, _eam, context) => {
      if (!isActivePolicy(policy) || !hasBlockGrant(policy) || !targetsAllApps(policy)) return null;
      const excludedLocations = policy.conditions.locations?.excludeLocations ?? [];
      const usesCompliantNetwork = context?.namedLocations.some((location) =>
        location["@odata.type"].toLowerCase() === "#microsoft.graph.compliantnetworknamedlocation" &&
        excludedLocations.some((id) => id.toLowerCase() === location.id.toLowerCase()));
      if (!usesCompliantNetwork) return null;
      const excludedApps = policy.conditions.applications.excludeApplications.map((id) => id.toLowerCase());
      const missing = [
        ["d4ebce55-015a-49b5-a083-c84d1797ae8c", "Microsoft Intune Enrollment"],
        ["0000000a-0000-0000-c000-000000000000", "Microsoft Intune"],
      ].filter(([id]) => !excludedApps.includes(id)).map(([, name]) => name);
      return missing.length ? {
        detail: "This compliant-network block policy does not explicitly exclude " + missing.join(" and ") +
          ". If users enroll through Intune, this can create an enrollment circular dependency. Intune enrollment usage and GSA signaling are not verified.",
        impactedResources: missing,
      } : null;
    },
    severity: "info",
    docUrl: "https://learn.microsoft.com/en-us/entra/global-secure-access/how-to-compliant-network#protect-your-resources-behind-the-compliant-network",
    remediation: "Confirm whether Intune enrollment applies and review the documented exclusions with the policy owner. GSA signaling must remain enabled; GSA service resources are automatically excluded and need no extra resource exclusions.",
  },
  {
    id: "identity-verification-client-apps",
    title: "Identity verification: Review client app types",
    appliesWhen: "An active or report-only policy uses identity verification or targets account onboarding and recovery",
    requirement:
      "Identity verification policies should explicitly target Browser and Mobile apps and desktop clients. " +
      "Legacy clients are not supported for verification step-up; Account recovery policies support only these client types.",
    detect: (policy) => {
      if (!isActivePolicy(policy) ||
          (!policy.grantControls?.builtInControls.includes("verifiedID") &&
           !targetsAccountRecovery(policy.conditions.applications.includeUserActions))) return null;
      const clients = policy.conditions.clientAppTypes;
      if (clients.length > 0 && clients.every((c) => c === "browser" || c === "mobileAppsAndDesktopClients")) return null;
      return {
        detail:
          "The policy has an unconfigured, all-client, or unsupported client app selection. " +
          "This can prevent the verification flow from completing or the recovery policy from being saved.",
        impactedResources: ["Identity verification", "Onboarding or recovery, if targeted"],
      };
    },
    severity: "high",
    docUrl: "https://learn.microsoft.com/en-us/entra/identity/conditional-access/policy-require-identity-verification",
    remediation:
      "Review the policy's client apps and explicitly select Browser and Mobile apps and desktop clients as appropriate. " +
      "Test the policy and verification journey with an approved pilot before enforcement.",
  },
  {
    id: "identity-verification-user-action-review",
    title: "Account onboarding and recovery: Review exclusions",
    appliesWhen: "An active or report-only policy targets account onboarding and recovery",
    requirement:
      "For Account onboarding and recovery, use an eligible identity verification profile and review emergency access. " +
      "Authentication strength and terms of use are not supported for this action. The optional global exclusion " +
      "affects All resources policies only; policies targeting the user action still apply.",
    detect: (policy, _strengths, _eam, context) => {
      if (!isActivePolicy(policy) ||
          !targetsAccountRecovery(policy.conditions.applications.includeUserActions)) return null;

      const entries = context?.conditionalAccessSettings?.exclusions?.allResourcesExclusions?.userActionExclusions;
      const recoveryEntries = Array.isArray(entries)
        ? entries.filter((entry) => typeof entry?.userAction === "string" && entry.userAction.toLowerCase() === "accountrecovery")
        : undefined;
      const state = recoveryEntries?.length === 1 ? recoveryEntries[0].state : undefined;
      const status = state === "enabled"
        ? "The global onboarding and recovery exclusion is enabled for All resources policies."
        : state === "disabled"
          ? "The global onboarding and recovery exclusion is disabled."
          : state === "enabledForReportingButNotEnforced"
            ? "The global onboarding and recovery exclusion is report-only, not enforced."
            : "The global onboarding and recovery exclusion state could not be verified.";
      return {
        detail:
          "This policy targets Account onboarding and recovery. " +
          status +
          " The analyzer cannot verify profile eligibility, journey setup, effective user scope, or emergency-account membership.",
        impactedResources: ["Account onboarding and recovery"],
      };
    },
    severity: "info",
    docUrl: "https://learn.microsoft.com/en-us/entra/identity/conditional-access/policy-require-identity-verification",
    remediation:
      "Confirm the eligible profile, journey setup, client types, and emergency access exclusions. " +
      "Review all applicable All resources policies and test onboarding and recovery with a small approved pilot. " +
      "If considering the global exclusion, approve its tenant-wide impact first and verify the action policy still applies. " +
      "Do not broadly exclude users or application resources to make the journey work. " +
      "Report-only may not evaluate user-action policies; use an approved isolated enforcement test where needed.",
  },
  {
    id: "identity-verification-user-action-controls",
    title: "Account onboarding and recovery: Unsupported controls",
    appliesWhen: "An account onboarding and recovery policy has authentication strength or terms of use",
    requirement:
      "Authentication strength and terms of use are not supported for the Account onboarding and recovery user action.",
    detect: (policy) => {
      if (!isActivePolicy(policy) ||
          !targetsAccountRecovery(policy.conditions.applications.includeUserActions) ||
          !policy.grantControls ||
          (!policy.grantControls.authenticationStrength && policy.grantControls.termsOfUse.length === 0)) return null;
      return {
        detail:
          "This policy targets Account onboarding and recovery and configures authentication strength " +
          "or terms of use. These controls are not supported for this user action.",
        impactedResources: ["Account onboarding and recovery"],
      };
    },
    severity: "high",
    docUrl: "https://learn.microsoft.com/en-us/entra/identity/conditional-access/policy-require-identity-verification#review-control-limitations",
    remediation:
      "Review the action's supported controls. Test the intended journey and effective policy " +
      "requirements with an approved pilot before enforcement.",
  },
  {
    id: "account-recovery-identity-verification",
    title: "Account onboarding and recovery: Identity verification grant missing",
    appliesWhen: "An account onboarding and recovery grant policy lacks identity verification",
    requirement:
      "The Account onboarding and recovery action requires an identity verification grant and an eligible profile.",
    detect: (policy) => {
      if (!isActivePolicy(policy) ||
          !targetsAccountRecovery(policy.conditions.applications.includeUserActions)) return null;
      const grant = policy.grantControls;
      if (grant?.builtInControls.some((control) =>
        control === "verifiedID" || control === "block" || control === "unknownFutureValue")) return null;
      return {
        detail: "This policy targets the action but does not contain a recognizable identity verification grant. " +
          "This does not establish whether the onboarding or recovery journey itself requires verification.",
      };
    },
    severity: "high",
    docUrl: "https://learn.microsoft.com/en-us/entra/identity/conditional-access/policy-require-identity-verification",
    remediation:
      "Review the intended policy outcome and configure the required identity verification grant and eligible profile " +
      "for a verification policy.",
  },
  {
    id: "account-recovery-verification-alternatives",
    title: "Account onboarding and recovery: Alternative grant controls",
    appliesWhen: "Identity verification is combined with alternative grant controls using OR",
    requirement: "The Account onboarding and recovery action requires an identity verification grant and an eligible profile.",
    detect: (policy) => {
      if (!isActivePolicy(policy) ||
          !targetsAccountRecovery(policy.conditions.applications.includeUserActions)) return null;
      const grant = policy.grantControls;
      if (!grant || grant.operator !== "OR" || !grant.builtInControls.includes("verifiedID")) return null;
      const alternatives = grant.builtInControls.some((c) => c !== "verifiedID") ||
        grant.customAuthenticationFactors.length > 0 || grant.termsOfUse.length > 0 ||
        grant.authenticationStrength != null;
      return alternatives ? {
        detail: "The policy combines identity verification with alternative grant controls using OR. " +
          "Identity verification may not be required by this policy if an alternative can satisfy it.",
      } : null;
    },
    severity: "high",
    docUrl: "https://learn.microsoft.com/en-us/entra/identity/conditional-access/policy-require-identity-verification",
    remediation: "Review the grant operator and supported controls, then test the intended journey before enforcement.",
  },
  {
    id: "account-recovery-unknown-grant",
    title: "Account onboarding and recovery: Unrecognized grant control",
    appliesWhen: "Graph returns an unrecognized grant control for an account onboarding and recovery policy",
    requirement: "The Account onboarding and recovery action requires an identity verification grant and an eligible profile.",
    detect: (policy) => {
      if (!isActivePolicy(policy) ||
          !targetsAccountRecovery(policy.conditions.applications.includeUserActions) ||
          !policy.grantControls?.builtInControls.includes("unknownFutureValue")) return null;
      return {
        detail: "Graph returned an unrecognized grant control, so the analyzer cannot fully assess the policy's grants.",
      };
    },
    severity: "info",
    docUrl: "https://learn.microsoft.com/en-us/graph/api/resources/conditionalaccessgrantcontrols?view=graph-rest-beta",
    remediation: "Check the policy in Entra and request evolvable enum values when reading the policy.",
  },
  {
    id: "account-recovery-block",
    title: "Account onboarding and recovery: Action is blocked",
    appliesWhen: "A policy blocks the account onboarding and recovery action",
    requirement: "Review applicable policies and test onboarding and recovery journeys before enforcement.",
    detect: (policy) => {
      if (!isActivePolicy(policy) ||
          !targetsAccountRecovery(policy.conditions.applications.includeUserActions) ||
          !hasBlockGrant(policy)) return null;
      return {
        detail: "This policy blocks the targeted action for matching users when enforced. " +
          "Review whether blocking the journey is intentional; report-only does not enforce the block.",
      };
    },
    severity: "medium",
    docUrl: "https://learn.microsoft.com/en-us/entra/identity/conditional-access/policy-require-identity-verification",
    remediation: "Review the intended policy scope and outcome before changing an intentional block.",
  },
  {
    id: "account-recovery-gps-location",
    title: "Account onboarding and recovery: GPS named location",
    appliesWhen: "An account onboarding and recovery policy references a GPS-based named location",
    requirement: "GPS-based named locations are not supported for the Account recovery user-action condition.",
    detect: (policy, _strengths, _eam, context) => {
      if (!isActivePolicy(policy) ||
          !targetsAccountRecovery(policy.conditions.applications.includeUserActions)) return null;
      const locations = policy.conditions.locations;
      const ids = [...(locations?.includeLocations ?? []), ...(locations?.excludeLocations ?? [])];
      if (!context?.namedLocations.some((location) =>
        ids.some((id) => id.toLowerCase() === location.id.toLowerCase()) &&
        location.countryLookupMethod === "authenticatorAppGps")) return null;
      return {
        detail: "A referenced named location uses Authenticator GPS, which is not supported for this action.",
        impactedResources: ["Account onboarding and recovery"],
      };
    },
    severity: "high",
    docUrl: "https://learn.microsoft.com/en-us/entra/identity/conditional-access/policy-require-identity-verification#troubleshoot-onboarding-and-recovery-policy-configuration-errors",
    remediation:
      "Review the named location and use a supported condition for the intended recovery scope. " +
      "Do not broadly exclude users or remove unrelated protections as a workaround.",
  },
  // ═══════════════════════════════════════════════════════════════════════
  // TOKEN PROTECTION
  // ═══════════════════════════════════════════════════════════════════════
  {
    id: "token-prot-apps",
    title: "Token Protection: Supported resource targeting",
    appliesWhen: "Policy uses Token Protection session control",
    requirement:
      "Token Protection policies must only target Exchange Online, SharePoint Online, " +
      "Teams Services, Azure Virtual Desktop, Windows 365, and Windows Cloud Login. " +
      "Apple native support covers Exchange, SharePoint and Teams. Browser support is a separate preview for Azure Resource Manager only. " +
      "Selecting the Office 365 application group may result in unintended failures.",
    detect: (policy) => {
      if (!isActivePolicy(policy) || !hasTokenProtection(policy)) return null;

      const apps = policy.conditions.applications;
      // Check if they're targeting "All" or "Office365" instead of specific apps
      if (apps.includeApplications.includes("All")) {
        return {
          detail:
            'Token Protection policy targets "All cloud apps" instead of specific supported applications. ' +
            "This will block users on unsupported apps like PowerQuery, VS Code extensions, and Office perpetual clients.",
          impactedResources: [
            "PowerShell modules accessing SharePoint",
            "PowerQuery extension for Excel",
            "VS Code extensions accessing Exchange/SharePoint",
            "Office perpetual clients",
          ],
        };
      }
      if (
        apps.includeApplications.some(
          (a) => a.toLowerCase() === OFFICE_365.toLowerCase()
        )
      ) {
        return {
          detail:
            "Token Protection policy uses the Office 365 application group. " +
            "Microsoft warns this may result in unintended failures. Target Exchange Online, " +
            "SharePoint Online, and Teams Services individually instead.",
          impactedResources: ["Office 365 application group members"],
        };
      }
      // Check for unsupported app targets
      const browserPreview = policy.conditions.clientAppTypes.length === 1 &&
        policy.conditions.clientAppTypes[0] === "browser";
      const supportedApps = browserPreview
        ? new Set([AZURE_RESOURCE_MANAGER])
        : TOKEN_PROTECTION_SUPPORTED_APPS;
      const unsupported = apps.includeApplications.filter(
        (a) => !supportedApps.has(a.toLowerCase())
      );
      if (unsupported.length > 0) {
        return {
          detail:
            `Token Protection policy targets ${unsupported.length} application(s) that may not support token protection. ` +
            `Only Exchange Online, SharePoint Online, Teams, Azure Virtual Desktop, Windows 365, and Windows Cloud Login are supported.`,
          impactedResources: unsupported,
        };
      }
      return null;
    },
    severity: "high",
    docUrl:
      "https://learn.microsoft.com/entra/identity/conditional-access/concept-token-protection#deployment",
    remediation:
      "Configure the Token Protection policy to target only: Office 365 Exchange Online, " +
      "Office 365 SharePoint Online, Microsoft Teams Services. If AVD/W365 is deployed, include those too. " +
      "Do NOT use the Office 365 application group. For the browser preview, create a separate Browser-only policy targeting Azure Resource Manager and review the web-app deployment guide.",
  },
  {
    id: "token-prot-platform",
    title: "Token Protection: Platform and client compatibility",
    appliesWhen: "Policy uses Token Protection session control",
    requirement:
      "Native token protection supports Windows, macOS and iOS. The ARM browser preview supports Windows and macOS only and must use a separate Browser-only policy.",
    detect: (policy) => {
      if (!isActivePolicy(policy) || !hasTokenProtection(policy)) return null;

      const platforms = effectivePlatforms(policy);
      const clientTypes = policy.conditions.clientAppTypes;
      const issues: string[] = [];
      const browserPreview = clientTypes.length === 1 && clientTypes[0] === "browser";
      const supportedPlatforms = browserPreview ? ["windows", "macos"] : ["windows", "macos", "ios"];
      if (platforms.length === 0 || platforms.some((p) => !supportedPlatforms.includes(p))) {
        issues.push("Explicitly target supported platforms for this token-protection scenario.");
      }
      if (!browserPreview && (clientTypes.length !== 1 || clientTypes[0] !== "mobileAppsAndDesktopClients")) {
        issues.push("Native policies must select Mobile apps and desktop clients only; keep the ARM browser preview in a separate policy.");
      }
      if (!browserPreview && (platforms.includes("macos") || platforms.includes("ios")) &&
          policy.conditions.applications.includeApplications.some((id) =>
            [AZURE_VIRTUAL_DESKTOP, WINDOWS_365, WINDOWS_CLOUD_LOGIN].includes(id.toLowerCase()))) {
        issues.push("AVD, Windows 365 and Windows Cloud Login token-protection targeting is Windows-specific, not supported for Apple native clients.");
      }

      if (issues.length > 0) {
        return {
          detail: issues.join(" "),
          impactedResources: [
            "Unsupported platform or client combinations",
            "Teams Web (MSAL.js)",
            "Browser-based applications",
          ],
        };
      }
      return null;
    },
    severity: "high",
    docUrl:
      "https://learn.microsoft.com/en-us/entra/identity/conditional-access/concept-token-protection",
    remediation:
      "Separate native and ARM browser policies. Native: Windows/macOS/iOS and Mobile apps and desktop clients. " +
      "Browser preview: Windows/macOS, Browser only and ARM only. Review OS versions, supported web apps, brokers and extensions before enforcement.",
  },
  {
    id: "token-prot-devices",
    title: "Token Protection: Windows device registration review",
    appliesWhen: "Policy uses Token Protection session control",
    requirement:
      "Certain device registration types are unsupported for Token Protection and must be excluded via device filters: " +
      "Surface Hub, Teams Rooms (MTR), Azure AD joined AVD hosts, Cloud PCs, Autopilot self-deploying, Azure VMs, " +
      "and bulk-enrolled devices. Device inventory and registration readiness must be verified in sign-in logs.",
    detect: (policy) => {
      if (!isActivePolicy(policy) || !hasTokenProtection(policy)) return null;
      const platforms = effectivePlatforms(policy);
      if (!platforms.includes("windows") && !platforms.includes("all")) return null;
      if (policy.conditions.platforms?.excludePlatforms.some((p) => p.toLowerCase() === "windows")) return null;

      // Check if there's a device filter to exclude unsupported devices
      const deviceFilter = policy.conditions.devices?.deviceFilter;
      if (!deviceFilter) {
        return {
          detail:
            "Token Protection policy has no device filter to exclude unsupported device types. " +
            "Surface Hub, Teams Rooms (MTR), Cloud PCs (AzureAD joined), AVD session hosts, " +
            "Autopilot self-deploying devices, bulk-enrolled devices, and Azure VMs may be impacted if present and targeted. " +
            "The analyzer does not collect device registration types or token binding readiness.",
          impactedResources: [
            "Surface Hub",
            "Teams Rooms (MTR) on Windows",
            "Cloud PCs (Microsoft Entra joined)",
            "Azure Virtual Desktop session hosts (Microsoft Entra joined)",
            "Windows Autopilot self-deploying devices",
            "Bulk-enrolled Windows devices",
            "Azure VMs with Entra ID auth",
          ],
        };
      }

      // Check if the filter looks like it's excluding the right things
      const rule = deviceFilter.rule.toLowerCase();
      const knownExclusions = [
        { pattern: "cloudpc", label: "Cloud PCs" },
        { pattern: "azurevirtualdesktop", label: "Azure Virtual Desktop" },
        { pattern: "microsoftpowerautomate", label: "Power Automate hosted machines" },
        { pattern: "autopilot", label: "Autopilot self-deploying" },
        { pattern: "securevm", label: "Azure VMs" },
      ];

      const missing = knownExclusions.filter(
        (e) => !rule.includes(e.pattern)
      );
      if (missing.length > 0 && deviceFilter.mode === "exclude") {
        // Some exclusions exist but may be incomplete
        return {
          detail:
            `Token Protection device filter may not cover all unsupported device types. ` +
            `Potentially missing exclusions for: ${missing.map((m) => m.label).join(", ")}.`,
          impactedResources: missing.map((m) => m.label),
        };
      }

      return null;
    },
    severity: "info",
    docUrl:
      "https://learn.microsoft.com/en-us/entra/identity/conditional-access/deployment-guide-token-protection-windows#known-limitations",
    remediation:
      "Add device filter conditions to exclude unsupported types. For example: " +
      'systemLabels -eq "CloudPC" and trustType -eq "AzureAD", ' +
      'systemLabels -eq "AzureVirtualDesktop" and trustType -eq "AzureAD", ' +
      'profileType -eq "SecureVM" and trustType -eq "AzureAD".',
  },

  // ═══════════════════════════════════════════════════════════════════════
  // EMERGENCY ACCESS / BREAK-GLASS
  // ═══════════════════════════════════════════════════════════════════════
  {
    id: "break-glass-missing",
    title: "Break-glass accounts: No user exclusions on broad policy",
    appliesWhen:
      "Policy targets All Users with MFA, identity verification, block, or device compliance",
    requirement:
      "Microsoft recommends excluding emergency access (break-glass) accounts from all CA policies " +
      "to prevent lockout due to policy misconfiguration. At least 2 break-glass accounts should be excluded.",
    detect: (policy) => {
      if (!isActivePolicy(policy)) return null;
      if (!policyTargetsUsers(policy) || hasAgentContext(policy)) return null;
      if (!targetsAllUsers(policy)) return null;
      // Only check for enforcement policies, not permissive ones
      if (
        !hasMfaGrant(policy) &&
        !hasBlockGrant(policy) &&
        !hasDeviceComplianceGrant(policy) &&
        !policy.grantControls?.builtInControls.includes("verifiedID")
      )
        return null;

      if (hasNoUserExclusions(policy)) {
        return {
          detail:
            `Policy "${policy.displayName}" targets All Users with enforcement controls but has NO user exclusions. ` +
            "If this policy is misconfigured or an outage occurs, ALL users (including admins) will be locked out. " +
            "Microsoft strongly recommends excluding at least 2 emergency access accounts.",
          impactedResources: ["All administrators", "Emergency access accounts"],
        };
      }
      return null;
    },
    severity: "critical",
    docUrl:
      "https://learn.microsoft.com/entra/identity/role-based-access-control/security-emergency-access",
    remediation:
      "Exclude at least 2 emergency access (break-glass) accounts from this policy. " +
      "These accounts should have complex passwords, be cloud-only, and be monitored for use via alerts.",
  },

  // ═══════════════════════════════════════════════════════════════════════
  // SURFACE HUB
  // ═══════════════════════════════════════════════════════════════════════
  {
    id: "surface-hub-mfa",
    title: "Surface Hub: Cannot satisfy MFA or compliance requirements",
    appliesWhen:
      "Broad policy requires MFA, device compliance, hybrid join, approved app, or app protection",
    requirement:
      "Surface Hub device accounts are incompatible with MFA, authentication strength, device compliance, " +
      "hybrid join, approved client app, app protection, and password change grant controls. " +
      "Surface Hub accounts must be excluded from such policies.",
    detect: (policy) => {
      if (!isActivePolicy(policy)) return null;
      if (!targetsAllUsers(policy) || !targetsAllApps(policy)) return null;

      const grant = policy.grantControls;
      if (!grant) return null;

      const unsupportedControls = grant.builtInControls.filter((c) =>
        [
          "mfa",
          "compliantDevice",
          "domainJoinedDevice",
          "approvedApplication",
          "compliantApplication",
          "passwordChange",
        ].includes(c)
      );

      const hasAuthStrength = grant.authenticationStrength != null;

      if (unsupportedControls.length === 0 && !hasAuthStrength) return null;

      // This is a broad policy with unsupported controls - check for device filter or service account exclusion
      // We can't tell for sure if Surface Hub is excluded without knowing specific account IDs,
      // but we flag it as a recommendation
      return {
        detail:
          `Policy requires ${[...unsupportedControls, ...(hasAuthStrength ? ["authentication strength"] : [])].join(", ")} ` +
          "for all users. Surface Hub device accounts CANNOT satisfy these controls and will fail to sign in. " +
          "This affects meeting room calendar sync, Teams Rooms sign-in, and collaborative features.",
        impactedResources: [
          "Surface Hub calendar sync",
          "Surface Hub Teams meetings",
          "Surface Hub collaborative whiteboard",
        ],
      };
    },
    severity: "medium",
    docUrl:
      "https://learn.microsoft.com/surface-hub/conditional-access-for-surface-hub",
    remediation:
      "Exclude Surface Hub device accounts (or a group containing them) from this policy. " +
      "Ensure you select the user object, not the device object, when adding the exclusion.",
  },

  // ═══════════════════════════════════════════════════════════════════════
  // TEAMS ROOMS
  // ═══════════════════════════════════════════════════════════════════════
  {
    id: "teams-rooms-mfa",
    title: "Teams Rooms on Windows: MFA and auth strength not supported",
    appliesWhen:
      "Policy requires MFA or authentication strength for all users",
    requirement:
      "Teams Rooms on Windows does NOT support MFA or authentication strength grant controls. " +
      "Teams Rooms resource accounts must be excluded from MFA-enforcing policies.",
    detect: (policy) => {
      if (!isActivePolicy(policy)) return null;
      if (!targetsAllUsers(policy)) return null;

      const grant = policy.grantControls;
      if (!grant) return null;

      if (
        !grant.builtInControls.includes("mfa") &&
        !grant.authenticationStrength
      )
        return null;

      // Flag if broad MFA policy with all users
      if (targetsAllApps(policy)) {
        return {
          detail:
            "Policy requires MFA/authentication strength for all users and all apps. " +
            "Teams Rooms on Windows does NOT support MFA or authentication strength. " +
            "Teams Rooms Android devices support MFA but not authentication strength. " +
            "Room resource accounts will be blocked from signing in.",
          impactedResources: [
            "Teams Rooms on Windows",
            "Teams Rooms on Android (auth strength only)",
            "Teams Panels",
          ],
        };
      }
      return null;
    },
    severity: "medium",
    docUrl:
      "https://learn.microsoft.com/microsoftteams/rooms/supported-ca-and-compliance-policies",
    remediation:
      "Exclude Teams Rooms resource accounts (or a shared device group) from MFA-enforcing policies. " +
      "Use device compliance as an alternative control for Teams Rooms devices.",
  },

  // ═══════════════════════════════════════════════════════════════════════
  // DEVICE CODE FLOW + TEAMS ANDROID
  // ═══════════════════════════════════════════════════════════════════════
  {
    id: "device-code-teams-android",
    title: "Device code block: review Teams device sign-in",
    appliesWhen: "Policy blocks device code authentication flow",
    requirement:
      "A device code block can affect Teams device resource accounts that need remote sign-in. " +
      "Review observed sign-ins, policy scope, and any approved account exclusions.",
    detect: (policy) => {
      if (!isActivePolicy(policy)) return null;
      if (!hasBlockGrant(policy)) return null;

      if (!targetsDeviceCodeFlow(policy)) return null;

      return {
        detail:
          `Policy is ${policy.state === "enabled" ? "enabled" : "report-only"} and blocks device code flow within its configured scope. ` +
          "Teams device remote sign-in may be affected; existing exclusions, other conditions, and sign-in evidence must be reviewed.",
        impactedResources: [
          "Teams Rooms on Android",
          "Teams phones",
          "Teams panels",
          "Remote device sign-in scenarios",
        ],
      };
    },
    severity: "medium",
    docUrl:
      "https://learn.microsoft.com/en-us/entra/identity/conditional-access/policy-teams-devices-device-code-flow",
    remediation:
      "If sign-in evidence confirms a need, consider a narrowly scoped, monitored user group of approved Teams device resource accounts. " +
      "Test changes in report-only and review the phishing risk; device filters are not a substitute for user-account exclusions.",
  },

  // ═══════════════════════════════════════════════════════════════════════
  // SIGN-IN FREQUENCY
  // ═══════════════════════════════════════════════════════════════════════
  {
    id: "signin-freq-teams-rooms",
    title: "Sign-in Frequency: Causes Teams Rooms periodic sign-out",
    appliesWhen: "Policy uses sign-in frequency session control for all users",
    requirement:
      "Teams Rooms and Teams panels do NOT support sign-in frequency session controls. " +
      "Enabling sign-in frequency causes devices to periodically sign out, disrupting meetings.",
    detect: (policy) => {
      if (!isActivePolicy(policy)) return null;
      if (!targetsAllUsers(policy)) return null;

      const sif = policy.sessionControls?.signInFrequency;
      if (!sif?.isEnabled) return null;

      // Check if targeting all apps or M365 services
      if (targetsAllApps(policy)) {
        return {
          detail:
            `Policy enforces sign-in frequency (${sif.value} ${sif.type}) for all users. ` +
            "Teams Rooms, Teams phones, and Teams panels do NOT support this. " +
            "These devices will periodically sign out, disrupting scheduled meetings and room availability.",
          impactedResources: [
            "Teams Rooms on Windows",
            "Teams Rooms on Android",
            "Teams phones",
            "Teams panels",
          ],
        };
      }
      return null;
    },
    severity: "medium",
    docUrl:
      "https://learn.microsoft.com/microsoftteams/rooms/supported-ca-and-compliance-policies",
    remediation:
      "Exclude Teams Rooms and shared device resource accounts from sign-in frequency policies. " +
      "If you need sign-in frequency for admin roles, scope it specifically to admin roles instead of all users.",
  },

  // ═══════════════════════════════════════════════════════════════════════
  // MICROSOFT DEFENDER FOR ENDPOINT
  // ═══════════════════════════════════════════════════════════════════════
  {
    id: "defender-mobile-exclusion",
    title: "Defender Mobile: Must be excluded from restrictive CA policies",
    appliesWhen:
      "Broad block or restrictive CA policy targeting all apps",
    requirement:
      "The Microsoft Defender mobile app needs to constantly run in the background to report device security posture. " +
      "Restrictive CA policies (block policies, frequent sign-in, location blocks) can prevent Defender from reporting, " +
      "leading to devices appearing non-compliant.",
    detect: (policy) => {
      if (!isActivePolicy(policy)) return null;
      if (!targetsAllUsers(policy) || !targetsAllApps(policy)) return null;

      // Only check restrictive policies (block, location-based, sign-in frequency)
      const isRestrictive =
        hasBlockGrant(policy) ||
        (policy.conditions.locations &&
          policy.conditions.locations.includeLocations.length > 0 &&
          hasBlockGrant(policy));

      if (!isRestrictive) return null;

      const excludedApps =
        policy.conditions.applications.excludeApplications.map((a) =>
          a.toLowerCase()
        );
      const hasDefenderExclusion =
        excludedApps.includes(DEFENDER_ATP_XPLAT.toLowerCase()) &&
        excludedApps.includes(DEFENDER_TVM.toLowerCase());

      if (!hasDefenderExclusion) {
        return {
          detail:
            "Restrictive CA policy (block/location-based) targets all apps but does not exclude " +
            "Microsoft Defender for Endpoint mobile apps. This can prevent Defender from reporting " +
            "device posture, causing a compliance loop where devices appear non-compliant because " +
            "Defender can't communicate with its backend.",
          impactedResources: [
            `MicrosoftDefenderATP XPlat (${DEFENDER_ATP_XPLAT})`,
            `Microsoft Defender for Mobile TVM (${DEFENDER_TVM})`,
            "Mobile device compliance reporting",
          ],
        };
      }
      return null;
    },
    severity: "medium",
    docUrl:
      "https://learn.microsoft.com/defender-endpoint/mobile-resources-defender-endpoint#microsoft-defender-mobile-app-exclusion-from-conditional-access-ca-policies",
    remediation:
      `Exclude MicrosoftDefenderATP XPlat (${DEFENDER_ATP_XPLAT}) and ` +
      `Microsoft Defender for Mobile TVM (${DEFENDER_TVM}) from this policy. ` +
      "Create service principals for these apps if they don't exist, then add them to the exclusion list.",
  },

  // ═══════════════════════════════════════════════════════════════════════
  // AZURE VM SIGN-IN
  // ═══════════════════════════════════════════════════════════════════════
  {
    id: "azure-vm-signin-mfa",
    title:
      "Azure VM Sign-In: MFA via RDP requires special client support",
    appliesWhen:
      "Policy requires MFA or device compliance for all users and all cloud apps",
    requirement:
      "The Microsoft Azure Windows Virtual Machine Sign-In app (" +
      WINDOWS_CLOUD_LOGIN +
      ") requires the RDP client to supply the MFA claim. " +
      "Not all RDP clients or environments support interactive MFA. Windows Server devices cannot " +
      "satisfy device compliance rules when used as RDP clients. If Windows Hello for Business is " +
      "not deployed, Microsoft recommends excluding the Azure VM Sign-In app from MFA policies.",
    detect: (policy) => {
      if (!isActivePolicy(policy)) return null;
      if (!targetsAllUsers(policy) || !targetsAllApps(policy)) return null;
      if (!hasMfaGrant(policy) && !hasDeviceComplianceGrant(policy))
        return null;

      const excludedApps =
        policy.conditions.applications.excludeApplications.map((a) =>
          a.toLowerCase()
        );
      if (excludedApps.includes(WINDOWS_CLOUD_LOGIN.toLowerCase()))
        return null;

      return {
        detail:
          "Policy requires MFA or device compliance for all users and all cloud apps but does not exclude " +
          "the Microsoft Azure Windows Virtual Machine Sign-In app. Users connecting via RDP to Azure VMs " +
          "or Arc-enabled Windows Servers must supply MFA claims from the initiating device. " +
          "If Windows Hello for Business is not deployed, users may be unable to complete MFA during " +
          "RDP sessions. Windows Server devices cannot satisfy device compliance requirements as RDP clients.",
        impactedResources: [
          `Microsoft Azure Windows Virtual Machine Sign-In (${WINDOWS_CLOUD_LOGIN})`,
          "RDP connections to Azure VMs",
          "RDP connections to Arc-enabled Windows Servers",
          "Windows Server RDP client devices (device compliance unsupported)",
        ],
      };
    },
    severity: "medium",
    docUrl:
      "https://learn.microsoft.com/entra/identity/devices/howto-vm-sign-in-azure-ad-windows#missing-application",
    remediation:
      "If Windows Hello for Business is not deployed, exclude the Microsoft Azure Windows " +
      `Virtual Machine Sign-In app (${WINDOWS_CLOUD_LOGIN}) from MFA and device compliance policies. ` +
      "Alternatively, ensure all RDP clients support Windows Hello for Business or FIDO2 security " +
      "keys for MFA completion.",
  },

  // ═══════════════════════════════════════════════════════════════════════
  // CONTINUOUS ACCESS EVALUATION
  // ═══════════════════════════════════════════════════════════════════════
  {
    id: "cae-disabled",
    title: "CAE Disabled: Reduces real-time policy enforcement",
    appliesWhen: "Policy explicitly disables Continuous Access Evaluation",
    requirement:
      "Continuous access evaluation (CAE) enables real-time revocation of access tokens. " +
      "Disabling CAE means token revocation relies on token expiry (up to 1 hour), " +
      "creating a window of vulnerability after a security event.",
    detect: (policy) => {
      if (!isActivePolicy(policy)) return null;

      const cae = policy.sessionControls?.continuousAccessEvaluation;
      if (cae && cae.mode === "disabled") {
        return {
          detail:
            "Policy explicitly disables Continuous Access Evaluation (CAE). " +
            "This means access tokens remain valid for up to 1 hour after a security event " +
            "(user disabled, password changed, location change). Real-time token revocation is lost.",
          impactedResources: [
            "Real-time user session revocation",
            "Location-based policy enforcement",
            "Risk-based session termination",
          ],
        };
      }
      return null;
    },
    severity: "high",
    docUrl:
      "https://learn.microsoft.com/entra/identity/conditional-access/concept-continuous-access-evaluation",
    remediation:
      "Remove the CAE disable setting unless strict real-time evaluation is causing issues. " +
      "CAE is auto-enabled and should remain active for security. " +
      "Disabling only works when targeting All resources with no conditions.",
  },

  // ═══════════════════════════════════════════════════════════════════════
  // ADMIN SIGN-IN FREQUENCY ON INDIVIDUAL SERVICES
  // ═══════════════════════════════════════════════════════════════════════
  {
    id: "signin-freq-individual-services",
    title: "Sign-in Frequency: Targeting individual M365 services breaks Teams",
    appliesWhen:
      "Sign-in frequency is applied to specific M365 services rather than all apps",
    requirement:
      "Configuring sign-in frequency on individual Microsoft 365 services (Exchange, SharePoint, Teams) " +
      "can interrupt or stop the Teams device sign-in flow. Use all-apps targeting or admin portal targeting instead.",
    detect: (policy) => {
      if (!isActivePolicy(policy)) return null;
      const sif = policy.sessionControls?.signInFrequency;
      if (!sif?.isEnabled) return null;

      const apps = policy.conditions.applications.includeApplications;
      if (apps.includes("All")) return null; // All apps is fine

      // Check if targeting individual M365 service IDs
      const m365Services = [EXCHANGE_ONLINE, SHAREPOINT_ONLINE, TEAMS_SERVICE];
      const targetsIndividualM365 = apps.some((a) =>
        m365Services.includes(a)
      );

      if (targetsIndividualM365) {
        return {
          detail:
            "Sign-in frequency is configured on individual Microsoft 365 services rather than " +
            "all cloud apps. Microsoft documents that this can interrupt or stop the Teams device " +
            "sign-in flow and is not supported.",
          impactedResources: [
            "Teams sign-in flow",
            "Teams Rooms devices",
            "Teams desktop/mobile clients",
          ],
        };
      }
      return null;
    },
    severity: "medium",
    docUrl:
      "https://learn.microsoft.com/microsoftteams/rooms/supported-ca-and-compliance-policies",
    remediation:
      "Change the sign-in frequency policy to target all cloud apps or use Microsoft Admin Portals " +
      "as the target resource instead of individual M365 services.",
  },

  // ═══════════════════════════════════════════════════════════════════════
  // RESILIENCE DEFAULTS
  // ═══════════════════════════════════════════════════════════════════════
  {
    id: "resilience-disabled-impact",
    title: "Resilience Defaults Disabled: Users blocked during outages",
    appliesWhen: "Policy disables resilience defaults",
    requirement:
      "Disabling resilience defaults means users are denied access when existing sessions expire " +
      "during an Entra ID outage. This should only be done for high-security scenarios.",
    detect: (policy) => {
      if (!isActivePolicy(policy)) return null;
      if (!policy.sessionControls?.disableResilienceDefaults) return null;

      const scope = targetsAllUsers(policy) ? "ALL users" : "targeted users";
      return {
        detail:
          `Policy disables resilience defaults for ${scope}. During an Entra ID outage, ` +
          "users whose sessions expire will be DENIED access until the service recovers. " +
          "This could block productivity for hours during a major outage.",
        impactedResources: [
          "All users covered by this policy during Entra ID outages",
          "Business continuity during identity service disruptions",
        ],
      };
    },
    severity: "medium",
    docUrl:
      "https://learn.microsoft.com/entra/identity/conditional-access/resilience-defaults",
    remediation:
      "Only disable resilience defaults if your organization requires strict real-time policy " +
      "evaluation (e.g., regulated industries). For most organizations, keep resilience defaults enabled.",
  },

  // ═══════════════════════════════════════════════════════════════════════
  // ALL RESOURCES BASELINE-SCOPE ENFORCEMENT
  // ═══════════════════════════════════════════════════════════════════════
  {
    id: "all-resources-exclusion-change",
    title: "All Resources: Review baseline-scope enforcement impact",
    appliesWhen:
      'Policy targets "All resources" (All cloud apps) - with or without app exclusions',
    requirement:
      "When a Conditional Access policy targets 'All cloud apps' and has app exclusions, Microsoft's " +
      "legacy behavior automatically exempted baseline scopes from enforcement. The improved enforcement rollout began June 15, 2026. " +
      "Microsoft maps affected baseline scopes to Windows Azure Active Directory " +
      "(00000002-0000-0000-c000-000000000000) as the enforcement audience. " +
      "All resources policies with exclusions can enforce these scopes without a separate dedicated policy.",
    detect: (policy) => {
      if (!isActivePolicy(policy)) return null;
      if (!targetsAllApps(policy)) return null;

      const hasAppExclusions =
        policy.conditions.applications.excludeApplications.length > 0;
      if (!hasAppExclusions) return null;

      return {
        detail:
          'This policy targets "All cloud apps" with app exclusions. The improved enforcement model evaluates affected baseline scopes via the Windows Azure Active Directory app ' +
          "(00000002-0000-0000-c000-000000000000) as the enforcement audience. " +
          "Public clients using only baseline scopes and excluded confidential clients using baseline directory scopes may receive new challenges. " +
          "Excluded confidential clients using only OIDC scopes are unchanged. Policy JSON alone cannot verify effective tenant enforcement.",
        impactedResources: [
          "Windows Azure Active Directory (00000002-0000-0000-c000-000000000000)",
          "Apps requesting User.Read, openid, profile, email, offline_access scopes",
          "Native clients and SPAs with basic Azure AD Graph access",
        ],
      };
    },
    severity: "info",
    docUrl:
      "https://learn.microsoft.com/en-us/entra/identity/conditional-access/concept-enforcement-resource-exclusions",
    remediation:
      "Review Baseline scopes settings and actual Conditional Access audiences in sign-in logs. " +
      "Prefer improved enforcement; use approved policy-specific customization only for a demonstrated business requirement. " +
      "Do not assume a missing dedicated Windows Azure AD policy is a coverage gap.",
  },

  // ═══════════════════════════════════════════════════════════════════════
  // DIRECTORY SYNC ACCOUNT / ENTRA CONNECT
  // ═══════════════════════════════════════════════════════════════════════
  {
    id: "dirsync-account-mfa",
    title: "Directory Sync Account: Entra Connect v2.5.76.0+ supports app-based auth",
    appliesWhen:
      "MFA policy targeting All Users excludes a Directory Synchronization Accounts role or service account",
    requirement:
      "Prior to Entra Connect v2.5.76.0, organizations excluded Directory Synchronization Accounts " +
      "from MFA policies because the sync engine used a service account that could not perform MFA. " +
      "Starting with Entra Connect v2.5.76.0 (released 2025), application-based authentication is supported, " +
      "eliminating the need for this exclusion. If your organization has upgraded to v2.5.76.0+, the " +
      "Directory Sync account exclusion should be reviewed and potentially removed to close this gap.",
    detect: (policy) => {
      if (!isActivePolicy(policy)) return null;
      if (!targetsAllUsers(policy)) return null;
      if (!hasMfaGrant(policy)) return null;

      // Directory Synchronization Accounts role ID
      const DIRSYNC_ROLE = "d29b2b05-8046-44ba-8758-1e26182fcf32";

      const excludedRoles = policy.conditions.users.excludeRoles ?? [];
      const hasDirSyncExclusion = excludedRoles.includes(DIRSYNC_ROLE);

      // Also check for excluded users/groups that might be sync accounts
      // by looking at the display name pattern (we can't resolve names here,
      // but we flag if there are role exclusions matching the DirSync role)
      if (!hasDirSyncExclusion) return null;

      return {
        detail:
          "This MFA policy excludes the Directory Synchronization Accounts role. " +
          "If your organization is running Entra Connect v2.5.76.0 or later, this exclusion " +
          "may no longer be necessary - v2.5.76.0 introduced application-based authentication " +
          "for the sync engine, meaning the sync service principal can authenticate without " +
          "a traditional user account. Review your Entra Connect version and migrate to " +
          "app-based auth to eliminate this MFA gap.",
        impactedResources: [
          "Directory Synchronization Accounts role",
          "Entra Connect sync service account",
          "Hybrid identity sync pipeline",
        ],
      };
    },
    severity: "medium",
    docUrl:
      "https://learn.microsoft.com/entra/identity/hybrid/connect/reference-connect-version-history",
    remediation:
      "Check your Entra Connect version (Azure Portal → Entra Connect → Version or see the " +
      "[version history](https://learn.microsoft.com/entra/identity/hybrid/connect/reference-connect-version-history)). " +
      "If running v2.5.76.0+, configure application-based authentication for the sync engine " +
      "and remove the Directory Synchronization Accounts role exclusion from your MFA policies. " +
      "If still on an older version, upgrade to v2.5.76.0+ and then migrate to app-based auth.",
  },
  // ═══════════════════════════════════════════════════════════════════════
  // EXTERNAL AUTHENTICATION METHOD (EAM) - DUO, THIRD-PARTY MFA
  // ═══════════════════════════════════════════════════════════════════════
  {
    id: "eam-external-user-impact",
    title: "External Authentication Method (EAM): May block guests and external vendors",
    appliesWhen:
      "MFA policy uses External Authentication Methods via custom auth factors or Authentication Strength " +
      "policies containing external method combinations (e.g. Cisco DUO EAM) and targets All Users or admin roles",
    requirement:
      "When a Conditional Access policy requires an External Authentication Method (EAM) like Cisco DUO, " +
      "RSA SecurID, or another third-party MFA provider, guest users, B2B collaborators, and external " +
      "service providers will be unable to fulfill the EAM claim because they are not enrolled in the " +
      "organization's third-party MFA solution. This effectively blocks external access even though " +
      "standard Entra ID MFA would have been sufficient. Microsoft recommends using authentication " +
      "strength policies with Entra ID native methods for broad user scopes, and scoping EAM " +
      "requirements only to internal users who are enrolled in the third-party provider.",
    detect: (policy, authStrengthPolicies) => {
      if (!isActivePolicy(policy)) return null;
      if (!targetsAllUsers(policy) && !hasAdminRoles(policy)) return null;

      // --- Detection path 1: Legacy custom authentication factors (old Custom Controls) ---
      const customFactors = policy.grantControls?.customAuthenticationFactors ?? [];
      const hasCustomFactors = customFactors.length > 0;

      // --- Detection path 2: Authentication Strength containing external methods ---
      let hasEamViaAuthStrength = false;
      let authStrengthName = "";
      let externalMethods: string[] = [];

      const authStrengthRef = policy.grantControls?.authenticationStrength;
      if (authStrengthRef?.id && authStrengthPolicies) {
        const asp = authStrengthPolicies.get(authStrengthRef.id);
        if (asp) {
          // External Authentication Methods appear in allowedCombinations as entries
          // containing "externalAuthenticationMethodConfiguration" (EAM identifier)
          externalMethods = (asp.allowedCombinations ?? []).filter((combo) =>
            combo.toLowerCase().includes("externalauthenticationmethod")
          );
          if (externalMethods.length > 0) {
            hasEamViaAuthStrength = true;
            authStrengthName = asp.displayName || authStrengthRef.displayName || "Unknown";
          }
        }
      }

      if (!hasCustomFactors && !hasEamViaAuthStrength) return null;

      // Check if guests/external users are NOT excluded
      const users = policy.conditions.users;
      const excludesGuests = users.excludeGuestsOrExternalUsers != null &&
        Object.keys(users.excludeGuestsOrExternalUsers as Record<string, unknown>).length > 0;

      // Build detail message based on detection path
      const eamSource = hasEamViaAuthStrength
        ? `an Authentication Strength policy ("${authStrengthName}") that includes External Authentication Method combinations: ${externalMethods.join(", ")}`
        : "custom authentication factors (legacy Custom Controls)";

      const detail = excludesGuests
        ? `This policy requires ${eamSource} for MFA. While guest users ` +
          "appear to be excluded, verify that ALL external identities are covered by the exclusion - " +
          "B2B direct connect users, service provider accounts, and cross-tenant sync accounts may " +
          "still be impacted if not explicitly excluded."
        : `This policy requires ${eamSource} for MFA and targets ` +
          "All Users without excluding guest or external users. External users (B2B guests, service " +
          "providers, managed service accounts) cannot enroll in your organization's third-party MFA " +
          "provider and will be blocked from accessing resources. Consider excluding external user " +
          "types or creating a separate policy for guests that uses Entra ID native MFA.";

      return {
        detail,
        impactedResources: [
          "B2B guest users",
          "External service providers and vendors",
          "Cross-tenant collaboration partners",
          "Managed service provider (MSP) accounts",
          ...(excludesGuests ? ["Verify: B2B direct connect and cross-tenant sync accounts"] : []),
          ...(hasEamViaAuthStrength ? [`Auth Strength: "${authStrengthName}" - ${externalMethods.length} external method combination(s)`] : []),
        ],
      };
    },
    severity: "high",
    docUrl:
      "https://learn.microsoft.com/entra/identity/authentication/how-to-authentication-external-method-manage",
    remediation:
      "Option 1: Exclude guest and external user types from the EAM policy and create a separate " +
      "CA policy for external users that requires standard Entra ID MFA. " +
      "Option 2: Use an authentication strength policy that accepts both the EAM and Entra ID " +
      "native MFA methods, allowing external users to satisfy the requirement with Microsoft MFA. " +
      "Option 3: Scope the EAM requirement to a security group containing only internal users " +
      "enrolled in the third-party MFA provider.",
  },

  // ─── Approved Client App Grant Retirement ─────────────────────────────────

  {
    id: "approved-client-app-retirement",
    title:
      "Approved Client App grant is read-only - plan App Protection migration",
    appliesWhen:
      "Active policy uses the 'Require approved client app' grant control",
    requirement:
      "Since June 30, 2026, policies using 'Require approved client app' are read-only. " +
      "Existing enabled policies continue to enforce; new policies should use 'Require app protection policy'.",
    detect: (policy) => {
      if (!isActivePolicy(policy)) return null;
      const grants = policy.grantControls?.builtInControls ?? [];
      if (!grants.includes("approvedApplication")) return null;
      return {
        detail:
          `Policy "${policy.displayName}" uses 'Require approved client app' and is read-only since June 30, 2026. ` +
          "Existing enabled policies continue to enforce; retirement alone does not prove an access gap. " +
          "You can disable or delete the policy, but cannot edit it. Plan a replacement using app protection " +
          "and verify supported clients before switching policies.",
        impactedResources: [
          "Mobile device users on iOS and Android",
          "Users accessing M365 apps from mobile devices",
          "Unmanaged BYOD devices",
        ],
      };
    },
    severity: "info",
    docUrl:
      "https://learn.microsoft.com/entra/identity/conditional-access/migrate-approved-client-app",
    remediation:
      "Create a replacement policy using only 'Require app protection policy', test it in report-only, " +
      "then enable it before disabling the old policy. Do not attempt to edit a read-only policy. " +
      "Not every previously approved client supports app protection; verify client and Intune prerequisites.",
  },

  {
    id: "custom-controls-retirement",
    title: "Legacy custom controls - review External MFA migration",
    appliesWhen: "Any policy contains custom authentication factor references",
    requirement:
      "Custom controls are deprecated, creation and editing are restricted, and retirement is planned for 2027. " +
      "Published dates differ; verify current Microsoft and tenant notices. Custom controls do not satisfy the standard Require MFA grant.",
    detect: (policy) => {
      const factors = (policy.grantControls?.customAuthenticationFactors ?? [])
        .map((factor) => factor.trim()).filter(Boolean);
      if (!factors.length) return null;
      const state = policy.state === "enabled" ? "enabled" :
        policy.state === "enabledForReportingButNotEnforced" ? "report-only" : "disabled";
      return {
        detail: `This ${state} policy references deprecated custom authentication factors: ${factors.join(", ")}. ` +
          "These are collected IDs, not verified provider names or proof of enforcement. " +
          "Provider configuration, consent, registration and migration completion are not collected.",
      };
    },
    severity: "info",
    docUrl: "https://learn.microsoft.com/en-us/entra/identity/conditional-access/how-to-migrate-custom-controls-external-mfa",
    remediation:
      "Inventory the referenced controls and confirm the policy state and subject. For supported human-user policies, " +
      "evaluate External MFA with a separate Require MFA policy and a test group; avoid overlapping test groups. " +
      "For non-human or uncertain scope, verify supported controls before choosing a replacement. " +
      "Preserve existing protection until the replacement is validated; do not enable a disabled policy to test it.",
  },
  {
    id: "sms-voice-retirement-strength-review",
    title: "Custom strength allows SMS/voice without passkeys - review retirement readiness",
    appliesWhen: "Active human-user policy uses a resolved custom strength allowing SMS/voice but not FIDO2",
    requirement:
      "Microsoft-provided SMS/voice retires February 1, 2027 for most users, including internal guests, " +
      "and July 1, 2027 for Global Administrators and external users. Provider-delivered telephony is distinct.",
    detect: (policy, strengths) => {
      if (!isActivePolicy(policy) || !policyTargetsUsers(policy)) return null;
      const strengthId = policy.grantControls?.authenticationStrength?.id;
      const strength = strengthId ? strengths?.get(strengthId) : undefined;
      if (!strength || strength.policyType !== "custom") return null;
      const combinations = strength.allowedCombinations.map((combination) => combination.toLowerCase());
      if (!combinations.some((combination) => combination.includes("sms") || combination.includes("voice")) ||
          combinations.some((combination) => combination.includes("fido2"))) return null;
      return {
        detail: `Custom strength "${strength.displayName}" allows SMS/voice and does not allow FIDO2. ` +
          "Review whether affected users can satisfy the strength after Microsoft-provided telephony retirement. " +
          "User registrations, telephony providers and effective method availability are not collected. " +
          "Other allowed supported methods may remain usable; this is not a confirmed lockout.",
      };
    },
    severity: "info",
    docUrl: "https://learn.microsoft.com/en-us/entra/identity/authentication/concept-sms-voice-retirement",
    remediation:
      "Review user method usage, effective passkey profiles and surviving strength combinations. " +
      "Plan supported phishing-resistant methods or a telephony provider where appropriate, and test sign-in. " +
      "Do not require passkeys if another supported method meets the intended strength.",
  },

  // ═══════════════════════════════════════════════════════════════════════
  // USER RISK - DEPRECATED passwordChange + EAM COVERAGE GAP
  // Ref: https://learn.microsoft.com/en-us/entra/id-protection/concept-identity-protection-policies
  // ═══════════════════════════════════════════════════════════════════════
  {
    id: "user-risk-password-change-deprecated",
    title: "User Risk: 'Require password change' is deprecated - migrate to 'Require risk remediation'",
    appliesWhen:
      "User risk policy uses the legacy 'passwordChange' grant control",
    requirement:
      "Microsoft has deprecated the standalone 'Require password change' grant control for user risk policies. " +
      "The replacement is 'Require risk remediation', which supports both password-based and passwordless " +
      "(External Authentication Methods, FIDO2, WHfB) remediation flows. " +
      "Passwordless users cannot complete a password-change-only flow and will be permanently blocked.",
    detect: (policy) => {
      if (!isActivePolicy(policy)) return null;

      const userRiskLevels = policy.conditions.userRiskLevels ?? [];
      if (userRiskLevels.length === 0) return null;

      const grant = policy.grantControls;
      if (!grant) return null;

      const usesPasswordChange = grant.builtInControls.includes("passwordChange");
      if (!usesPasswordChange) return null;

      const usesRiskRemediation = grant.builtInControls.includes("riskRemediation");

      return {
        detail:
          `Policy "${policy.displayName}" uses the legacy 'Require password change' grant control for user risk. ` +
          "This control is deprecated and does not support passwordless users " +
          "(FIDO2, Windows Hello for Business, External Authentication Methods such as Duo). " +
          "Passwordless users flagged as high risk will be unable to self-remediate and will remain blocked. " +
          (usesRiskRemediation
            ? "The policy also has 'riskRemediation' - consider removing 'passwordChange' and keeping only 'riskRemediation'."
            : "Replace with 'Require risk remediation' to support all authentication method types."),
        impactedResources: [
          "Passwordless users (FIDO2, Windows Hello for Business)",
          "External Authentication Method users (Duo, Okta, etc.)",
          "High-risk users who cannot complete a password change flow",
        ],
      };
    },
    severity: "high",
    docUrl:
      "https://learn.microsoft.com/en-us/entra/id-protection/concept-identity-protection-policies",
    remediation:
      "Replace 'Require password change' with 'Require risk remediation' in the grant controls. " +
      "'Require risk remediation' automatically determines the correct remediation path based on the user's " +
      "registered authentication methods - password change for password-based users, secure sign-in for passwordless users. " +
      "See the 'P2 - GLOBAL - GRANT - High-Risk Users - Risk Remediation' or " +
      "'P2 - GLOBAL - GRANT - Medium-Risk Users - Risk Remediation' template in the Templates tab.",
  },

  {
    id: "user-risk-remediation-no-eam-companion",
    title: "User Risk: 'Require risk remediation' uses auth strength - EAM users (e.g. Duo) need a companion policy",
    appliesWhen:
      "User risk policy uses 'Require risk remediation' with an authentication strength object",
    requirement:
      "When 'Require risk remediation' is combined with a custom authentication strength, " +
      "users enrolled in External Authentication Methods (EAM) such as Duo, Okta Verify, or Ping " +
      "cannot satisfy the auth strength requirement - EAM is not supported in authentication strength objects. " +
      "A companion policy targeting the EAM group using the built-in 'Require MFA' control instead of " +
      "an auth strength must exist to allow EAM users to complete risk remediation.",
    detect: (policy, _authStrengthPolicies, eamState) => {
      if (!isActivePolicy(policy)) return null;

      const userRiskLevels = policy.conditions.userRiskLevels ?? [];
      if (userRiskLevels.length === 0) return null;

      const grant = policy.grantControls;
      if (!grant) return null;

      const usesRiskRemediation = grant.builtInControls.includes("riskRemediation");
      if (!usesRiskRemediation) return null;

      // Only flag if the policy uses an authentication strength (custom or built-in object)
      const hasAuthStrength = grant.authenticationStrength != null;
      if (!hasAuthStrength) return null;

      // Gate on real tenant EAM state (see issue #36): this limitation only
      // strands someone if the tenant actually has an EAM configured. A
      // tenant with none can't have EAM-enrolled users, so the finding would
      // be unactionable noise there.
      if (eamState?.state === "none") return null;

      const enabledProviders = eamState?.providers.filter((p) => p.state === "enabled") ?? [];
      const unverified = eamState === undefined || eamState.state === "unknown";

      const scopeNote = unverified
        ? "This tenant's External Authentication Method configuration could not be verified " +
          "(missing a supporting role such as Global Reader/Authentication Policy Administrator, " +
          "or this is an offline export - EAM state isn't captured there). This finding is shown " +
          "as a precaution and may not apply if the tenant has no EAM configured."
        : enabledProviders.length > 0
        ? `This tenant has ${enabledProviders.length} enabled EAM provider(s): ` +
          `${enabledProviders.map((p) => p.appDisplayName || "(unnamed provider)").join(", ")}. ` +
          (enabledProviders.some((p) => p.targetsAllUsers)
            ? "At least one targets all users, so this policy's audience is affected."
            : "Check whether this policy's user scope overlaps the EAM provider's target group(s) " +
              "before treating this as confirmed impact.")
        : "";

      return {
        detail:
          `Policy "${policy.displayName}" combines 'Require risk remediation' with an authentication strength object. ` +
          "Authentication strength objects do NOT support External Authentication Methods (EAM) such as Duo, Okta Verify, or Ping. " +
          "Users enrolled in EAM who are flagged as high risk will be unable to complete the remediation challenge and will remain blocked indefinitely. " +
          "A companion policy targeting only EAM-enrolled users - using the built-in 'Require MFA' control instead of an auth strength - is required to close this gap. " +
          scopeNote,
        impactedResources: [
          "Users enrolled in External Authentication Methods (Duo, Okta Verify, Ping, etc.)",
          "Any tenant using a third-party MFA provider as EAM",
          "High-risk EAM users who cannot complete authentication strength challenges",
        ],
      };
    },
    severity: "high",
    docUrl:
      "https://learn.microsoft.com/en-us/entra/id-protection/concept-identity-protection-policies",
    remediation:
      "Create a companion user risk policy scoped to your EAM user group:\n\n" +
      "• Users: Include - EAM users group only (exclude from the main policy)\n" +
      "• Conditions: User risk = High (same as primary policy)\n" +
      "• Grant: Require MFA (built-in, NOT an authentication strength object) + Require risk remediation\n\n" +
      "This allows EAM users (Duo, Okta, Ping) to satisfy the MFA challenge using their third-party method " +
      "and complete risk remediation. The main policy retains the stronger auth strength for all other users. " +
      "See the 'P2 - GLOBAL - GRANT - EAM - High-Risk Users - Risk Remediation' template in the Templates tab.",
  },
];

// ─── Run all exclusion checks against a single policy ────────────────────────

export interface ExclusionFinding {
  exclusion: DocumentedExclusion;
  result: ExclusionCheckResult;
  policyId: string;
  policyName: string;
}

export function checkPolicyExclusions(
  policy: ConditionalAccessPolicy,
  authStrengthPolicies?: Map<string, AuthenticationStrengthPolicy>,
  eamState?: EamTenantState,
  context?: TenantContext
): ExclusionFinding[] {
  const findings: ExclusionFinding[] = [];

  for (const exclusion of DOCUMENTED_EXCLUSIONS) {
    const result = exclusion.detect(policy, authStrengthPolicies, eamState, context);
    if (result) {
      findings.push({
        exclusion,
        result,
        policyId: policy.id,
        policyName: policy.displayName,
      });
    }
  }

  return findings;
}

export function checkAllPoliciesExclusions(
  policies: ConditionalAccessPolicy[],
  authStrengthPolicies?: Map<string, AuthenticationStrengthPolicy>,
  eamState?: EamTenantState,
  context?: TenantContext
): ExclusionFinding[] {
  return policies.flatMap((p) => checkPolicyExclusions(p, authStrengthPolicies, eamState, context));
}
