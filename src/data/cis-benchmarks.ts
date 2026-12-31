/**
 * CIS Microsoft 365 Foundations Benchmark - Conditional Access Controls
 *
 * Based on CIS Microsoft 365 Foundations Benchmark v8.0.0
 * Section 1.3: Session Timeout (idle session timeout CA policy)
 * Section 5.2.2: Conditional Access (all CA controls)
 *
 * v8.0 changes from v7.0:
 *   - 5.2.2.1 now requires an MFA authentication strength for all users; the
 *     separate admin MFA control is gone.
 *   - New: 5.2.2.2 phishing-resistant strength for all users (L2) and
 *     5.2.2.18 guest reauthentication every 24 hours (L1).
 *   - 5.2.2.5 is now L1; 5.2.2.6 requires risk remediation; 5.2.2.10 requires
 *     a managed device.
 *
 * Only policies that are On satisfy a control. Controls without a §5.2.2
 * equivalent are retained as "Supplementary" (SUP-n) CA hardening, shown but
 * excluded from the official alignment score.
 *
 * Each control defines:
 *   - What to check in the tenant's CA policies
 *   - How to determine pass/fail
 *   - The CIS recommendation text
 */

import { ConditionalAccessPolicy, TenantContext, LicenseRequirement, isLicensed } from "@/lib/graph-client";
import { hasAgentContext } from "@/lib/policy-scope";
import { blocks, evaluate, evaluateAdminRoles, is } from "@/lib/cis-criteria";
import { planRulesAsPolicies } from "@/lib/plan-rules";

// ─── Types ───────────────────────────────────────────────────────────────────

export type CISLevel = "L1" | "L2";

export interface MSLearnReference {
  /** Short label for the link */
  label: string;
  /** Full MS Learn URL */
  url: string;
}

export interface Advisory {
  /** Advisory ID - M365 Message Center ID or custom */
  id: string;
  /** Short title */
  title: string;
  /** Plain-text summary of the impact */
  summary: string;
  /** Severity: info, warning, or critical */
  severity: "info" | "warning" | "critical";
  /** When the change takes effect (ISO date string or descriptive) */
  effectiveDate?: string;
  /** Link to full advisory details */
  url?: string;
}

export interface CISControl {
  /** CIS control ID, e.g. "5.2.2.1" */
  id: string;
  /** CIS section title */
  title: string;
  /** CIS level: L1 (essential) or L2 (defense-in-depth) */
  level: CISLevel;
  /** The CIS benchmark section */
  section: string;
  /** What this control requires */
  description: string;
  /** License required to evaluate this control (undefined = no special license needed) */
  licenseRequirement?: LicenseRequirement;
  /** Supplementary CA hardening - not part of official CIS v8 §5.2.2; excluded from the alignment score */
  supplementary?: boolean;
  /** Step-by-step policy creation guidance when the check fails */
  policyGuidance?: PolicyGuidance;
  /** MS Learn documentation references for this control */
  msLearnLinks?: MSLearnReference[];
  /** Active advisories from M365 Message Center / Roadmap that affect this control */
  advisories?: Advisory[];
  /** The check function - returns pass/fail + detail */
  check: (policies: ConditionalAccessPolicy[], context: TenantContext) => CISCheckResult;
}

export type CISStatus = "pass" | "fail" | "manual" | "not-applicable";

export interface NearMissPolicy {
  /** Policy display name */
  policyName: string;
  /** Current policy state */
  state: "enabled" | "enabledForReportingButNotEnforced" | "disabled";
  /** Criteria the policy satisfies */
  met: string[];
  /** Criteria the policy is missing - these need to be fixed */
  gaps: string[];
  /** Satisfies everything; only its state (report-only or disabled) stops it passing */
  ready?: boolean;
}

export interface ExcludedResource {
  name: string;
  /** Why it is commonly excluded */
  reason: string;
  needsReview: boolean;
}

export interface CISCheckResult {
  status: CISStatus;
  /** Short result description */
  detail: string;
  /** Caveat on a passing result */
  warning?: string;
  /** Policies that satisfy (or partially satisfy) this control */
  matchingPolicies: string[];
  /** Resources a counted policy excludes, against CIS guidance */
  excludedResources?: ExcludedResource[];
  /** Remediation guidance if failed */
  remediation?: string;
  /** Policies that are close but need modifications to satisfy this control */
  nearMissPolicies?: NearMissPolicy[];
}

// ─── Policy Creation Guidance ────────────────────────────────────────────────

/**
 * Step-by-step guidance for creating a policy in the Entra admin center
 * that satisfies a CIS control. The suggestedName follows the IAC naming
 * convention from https://github.com/Jhope188/ConditionalAccessPolicies
 */
export interface PolicyGuidance {
  /** Recommended policy name following IAC naming convention */
  suggestedName: string;
  /** Ordered portal steps - each step maps to a tab / blade in the Entra admin center */
  portalSteps: PortalStep[];
  /** Prerequisite steps that must be completed before the CA policy (e.g. Intune config) */
  prerequisiteSteps?: PrerequisiteSection[];
  /** Sample JSON template for the CA policy */
  sampleJson?: object;
}

export interface PrerequisiteSection {
  /** Section title, e.g. "Part 1: Create Intune App Protection Policies" */
  title: string;
  /** Ordered steps within this prerequisite section */
  steps: PrerequisiteStep[];
}

export interface PrerequisiteStep {
  /** Step label */
  label: string;
  /** Detailed instructions for this step */
  instructions: string[];
}

export interface PortalStep {
  /** Tab / blade name in the Entra admin center */
  tab: string;
  /** What to configure in that tab */
  instructions: string[];
}

export interface CISAlignmentResult {
  controls: CISControlResult[];
  passCount: number;
  failCount: number;
  manualCount: number;
  notApplicableCount: number;
  totalControls: number;
  alignmentScore: number; // 0-100 percentage
  benchmarkVersion: string;
  /** What was evaluated; planRules is null when policy plans could not be read */
  checked?: { policies: number; planRules: number | null };
}

export interface CISControlResult {
  control: CISControl;
  result: CISCheckResult;
}

// ─── Helper Functions ────────────────────────────────────────────────────────

/** Only policies that are On count; report-only and disabled ones are near misses. */
function getEnabled(policies: ConditionalAccessPolicy[]) {
  return policies.filter((p) => !hasAgentContext(p) && p.state === "enabled");
}

function hasGrantControl(
  policy: ConditionalAccessPolicy,
  control: string
): boolean {
  return policy.grantControls?.builtInControls.includes(control) ?? false;
}

function targetsAllUsers(policy: ConditionalAccessPolicy): boolean {
  return policy.conditions.users.includeUsers.includes("All");
}

function targetsAllApps(policy: ConditionalAccessPolicy): boolean {
  return policy.conditions.applications.includeApplications.includes("All");
}

function hasAdminRoles(policy: ConditionalAccessPolicy): boolean {
  return policy.conditions.users.includeRoles.length > 0;
}

function hasAuthStrength(policy: ConditionalAccessPolicy): boolean {
  return policy.grantControls?.authenticationStrength != null;
}

function hasMfaGrant(policy: ConditionalAccessPolicy): boolean {
  return hasGrantControl(policy, "mfa") || hasAuthStrength(policy);
}

/**
 * Check if a policy uses the "Require risk remediation" grant control
 * (preview). This is a new builtInControls value that consolidates
 * password-based and passwordless user-risk remediation into one policy.
 * Only applies to user risk - not sign-in risk.
 * @see https://learn.microsoft.com/entra/id-protection/concept-identity-protection-policies#require-risk-remediation-with-microsoft-managed-remediation-preview
 */
function hasRiskRemediation(policy: ConditionalAccessPolicy): boolean {
  return policy.grantControls?.builtInControls.includes("riskRemediation") ?? false;
}

// ─── Near-Miss Detection ─────────────────────────────────────────────────────

/**
 * Generic near-miss detector - tests each policy individually against a CIS check
 * by pretending it is enabled. Catches disabled policies that would otherwise
 * satisfy the check, and report-only policies missed by cross-referencing checks.
 */
function detectNearMissPolicies(
  control: CISControl,
  context: TenantContext
): NearMissPolicy[] {
  const nearMisses: NearMissPolicy[] = [];

  for (const p of context.policies) {
    const enabledCopy: ConditionalAccessPolicy = { ...p, state: "enabled" };

    try {
      const testResult = control.check([enabledCopy], context);
      if (testResult.status === "pass" || testResult.matchingPolicies.length > 0) {
        const met: string[] = [];
        const gaps: string[] = [];

        const ready = p.state !== "enabled" && testResult.status === "pass";
        if (p.state === "disabled") {
          met.push("Satisfies all check criteria");
          gaps.push("Policy is disabled - enable it or set to report-only");
        } else if (p.state === "enabledForReportingButNotEnforced") {
          met.push("Satisfies all check criteria");
          gaps.push("Policy is in report-only mode (not enforced)");
        } else {
          met.push("Partially satisfies check criteria");
          gaps.push("Review policy configuration - may need adjustments");
        }

        nearMisses.push({
          policyName: p.displayName,
          state: p.state as NearMissPolicy["state"],
          met,
          gaps,
          ready,
        });
      }
    } catch {
      // Skip policies that cause errors in individual testing
    }
  }

  return nearMisses;
}

// ─── CIS Controls ────────────────────────────────────────────────────────────

const NO_CONDITIONS = {
  tab: "Conditions",
  instructions: ["Leave everything Not configured, including Client apps (choosing only Browser leaves desktop and mobile apps uncovered)"],
};

export const CIS_CONTROLS: CISControl[] = [
  // ═══════════════════════════════════════════════════════════════════════
  // Section 5.2.2 - Conditional Access
  // ═══════════════════════════════════════════════════════════════════════
  {
    id: "5.2.2.1",
    title: "Ensure 'MFA Strength' is required for all users",
    level: "L1",
    section: "5.2.2 - Conditional Access",
    description:
      'An enabled CA policy must target "All users" and all resources with no resource exclusions or limiting ' +
      "conditions, and require an MFA authentication strength. The plain 'Require multifactor authentication' " +
      "control no longer qualifies.",
    policyGuidance: {
      suggestedName: "YOURORG - GLOBAL - GRANT - MFAStrength - AllUsers",
      portalSteps: [
        { tab: "Name", instructions: ["Enter policy name: YOURORG - GLOBAL - GRANT - MFAStrength - AllUsers"] },
        { tab: "Users", instructions: ["Include → All users", "Exclude → select break-glass / emergency access accounts"] },
        { tab: "Target resources", instructions: ["Resources → Include → All resources, with no exclusions"] },
        NO_CONDITIONS,
        { tab: "Grant", instructions: ["Grant access → Require authentication strength → Multifactor authentication (Passwordless or Phishing-resistant also qualify)"] },
        { tab: "Enable policy", instructions: ["Set to Report-only first, then switch to On after validation"] },
      ],
    },
    msLearnLinks: [
      { label: "MS Learn: Require MFA strength for all users", url: "https://learn.microsoft.com/entra/identity/conditional-access/policy-all-users-mfa-strength" },
      { label: "MS Learn: Grant controls", url: "https://learn.microsoft.com/entra/identity/conditional-access/concept-conditional-access-grant" },
    ],
    advisories: [
      {
        id: "MC1223829",
        title: "Improved enforcement for policies with resource exclusions",
        summary: "Starting March 27 2026, CA policies targeting All resources will enforce even when resource exclusions exist. Custom apps requesting only OIDC scopes may now receive MFA/compliance challenges.",
        severity: "warning",
        effectiveDate: "2026-03-27",
        url: "https://deltapulse.app/dashboard?message=MC1223829",
      },
    ],
    check: (policies, context) =>
      evaluate(policies, {
        criteria: [is.allUsers, is.allApps, is.noAppExclusions, is.unscoped, is.mfaStrength(context)],
        relevant: (p) => targetsAllUsers(p) && hasMfaGrant(p),
        passes: "requiring an MFA authentication strength for all users and resources",
        fails: "No enabled policy requires an MFA authentication strength for all users on all resources.",
        remediation:
          'Create a CA policy targeting "All users" → "All resources" with no exclusions or limiting conditions, ' +
          'grant "Require authentication strength: Multifactor authentication". Exclude only break-glass accounts.',
      }),
  },
  {
    id: "5.2.2.2",
    title: "Ensure 'Phishing-resistant MFA strength' is required for all users",
    level: "L2",
    section: "5.2.2 - Conditional Access",
    description:
      "An enabled CA policy must require phishing-resistant MFA (Windows Hello for Business, passkey (FIDO2) or " +
      "certificate-based) for all users on all resources. Strengths that also allow Temporary Access Pass pass with a warning.",
    policyGuidance: {
      suggestedName: "YOURORG - GLOBAL - GRANT - PhishingResistantMFA - AllUsers",
      portalSteps: [
        { tab: "Name", instructions: ["Enter policy name: YOURORG - GLOBAL - GRANT - PhishingResistantMFA - AllUsers"] },
        { tab: "Users", instructions: ["Include → All users", "Exclude → select break-glass / emergency access accounts"] },
        { tab: "Target resources", instructions: ["Resources → Include → All resources, with no exclusions"] },
        NO_CONDITIONS,
        { tab: "Grant", instructions: ["Grant access → Require authentication strength → Phishing-resistant MFA"] },
        { tab: "Enable policy", instructions: ["Confirm every user has a phishing-resistant method registered", "Set to Report-only first, then switch to On after validation"] },
      ],
    },
    msLearnLinks: [
      { label: "MS Learn: Authentication strengths", url: "https://learn.microsoft.com/entra/identity/authentication/concept-authentication-strengths" },
    ],
    check: (policies, context) =>
      evaluate(policies, {
        criteria: [is.allUsers, is.allApps, is.noAppExclusions, is.unscoped, is.phishingResistant(context)],
        relevant: (p) => targetsAllUsers(p) && hasMfaGrant(p),
        passes: "requiring phishing-resistant MFA for all users and resources",
        fails: "No enabled policy requires phishing-resistant MFA for all users on all resources.",
        remediation:
          'Create a CA policy targeting "All users" → "All resources" with grant ' +
          '"Require authentication strength: Phishing-resistant MFA". Exclude only break-glass accounts.',
      }),
  },
  {
    id: "SUP-1",
    title: "Ensure multifactor authentication is required for guest and external users",
    level: "L1",
    section: "Supplementary - CA Hardening (not in CIS v8 §5.2.2)",
    supplementary: true,
    description:
      "A CA policy must require MFA for guest, B2B collaboration, and external users to prevent unauthorized access " +
      "through external identities.",
    policyGuidance: {
      suggestedName: "YOURORG - GLOBAL - GRANT - MFA - External-Guest-Users",
      portalSteps: [
        { tab: "Name", instructions: ["Enter policy name: YOURORG - GLOBAL - GRANT - MFA - External-Guest-Users"] },
        { tab: "Users", instructions: ["Include → Select Guest or external users → check all guest/external user types (B2B collaboration, B2B direct connect, local guest, service provider, other external)"] },
        { tab: "Target resources", instructions: ["Cloud apps → Include → All cloud apps"] },
        { tab: "Grant", instructions: ["Grant access → check Require multifactor authentication"] },
        { tab: "Enable policy", instructions: ["Set to Report-only first, then switch to On after validation"] },
      ],
    },
    msLearnLinks: [
      { label: "MS Learn: Require MFA for external users", url: "https://learn.microsoft.com/entra/identity/conditional-access/policy-all-users-mfa-strength" },
      { label: "MS Learn: Microsoft-managed CA policies", url: "https://learn.microsoft.com/entra/identity/conditional-access/managed-policies" },
    ],
    advisories: [
      {
        id: "MC1243549",
        title: "SharePoint OTP retirement - all external users move to Entra B2B",
        summary: "Review the SharePoint legacy OTP transition to Entra B2B and ensure guest MFA coverage. Cached notices disagree on the rollout date; confirm the current MC1243549 message and tenant sharing/authentication configuration before scheduling migration. Static CA checks do not prove migration completion.",
        severity: "warning",
        url: "https://deltapulse.app/dashboard?message=MC1243549",
      },
    ],
    check: (policies) => {
      const matching = getEnabled(policies).filter((p) => {
        const users = p.conditions.users;
        const targetsGuests =
          users.includeGuestsOrExternalUsers != null ||
          users.includeUsers.includes("GuestsOrExternalUsers");
        const requiresMfa =
          hasGrantControl(p, "mfa") || hasAuthStrength(p);
        return targetsGuests && requiresMfa;
      });

      // Also check if All Users MFA covers guests
      const allUsersMfa = getEnabled(policies).filter(
        (p) =>
          targetsAllUsers(p) &&
          targetsAllApps(p) &&
          (hasGrantControl(p, "mfa") || hasAuthStrength(p))
      );

      const total = [...matching, ...allUsersMfa];
      const names = [...new Set(total.map((p) => p.displayName))];

      return {
        status: names.length > 0 ? "pass" : "fail",
        detail:
          names.length > 0
            ? `${names.length} policy(ies) cover guest MFA (dedicated guest policy or all-users MFA).`
            : "No policy requires MFA for guest/external users.",
        matchingPolicies: names,
        remediation:
          "Create a CA policy targeting guest/external user types with MFA grant control using authentication strength, " +
          "or ensure your all-users MFA policy does not exclude guests.",
      };
    },
  },
  {
    id: "5.2.2.5",
    title: "Ensure 'Phishing-resistant MFA strength' is required for Administrators",
    level: "L1",
    section: "5.2.2 - Conditional Access",
    description:
      "Every role with an active or eligible assignment must require phishing-resistant MFA (Windows Hello, " +
      "passkey (FIDO2) or certificate) on all resources, with no limiting conditions. Strengths that also allow " +
      "Temporary Access Pass pass with a warning.",
    policyGuidance: {
      suggestedName: "YOURORG - GLOBAL - GRANT - PhishingResistantMFA - AllAdmins",
      portalSteps: [
        { tab: "Name", instructions: ["Enter policy name: YOURORG - GLOBAL - GRANT - PhishingResistantMFA - AllAdmins"] },
        { tab: "Users", instructions: ["Include → Directory roles → every role with an active or eligible assignment (see Roles & admins)", "Include → users who only hold custom or administrative-unit-scoped roles", "Exclude → select break-glass / emergency access accounts"] },
        { tab: "Target resources", instructions: ["Resources → Include → All resources"] },
        NO_CONDITIONS,
        { tab: "Grant", instructions: ["Grant access → Require authentication strength → Phishing-resistant MFA"] },
        { tab: "Enable policy", instructions: ["Set to Report-only first, then switch to On after validation"] },
      ],
    },
    msLearnLinks: [
      { label: "MS Learn: Require phishing-resistant MFA for admins", url: "https://learn.microsoft.com/entra/identity/conditional-access/policy-admin-phish-resistant-mfa" },
      { label: "MS Learn: Authentication strengths", url: "https://learn.microsoft.com/entra/identity/authentication/concept-authentication-strengths" },
    ],
    check: (policies, context) =>
      evaluateAdminRoles(policies, context, {
        criteria: [is.allApps, is.unscoped, is.phishingResistant(context)],
        relevant: (p) => hasAdminRoles(p) && hasMfaGrant(p),
        passes: "requires phishing-resistant MFA",
        fails: "No enabled policy requires phishing-resistant MFA for admin roles on all resources.",
        remediation:
          "Create a CA policy including every assigned admin role → All resources, grant " +
          '"Require authentication strength: Phishing-resistant MFA".',
      }),
  },
  {
    id: "5.2.2.10",
    title: "Ensure a managed device is required to register security information",
    level: "L1",
    section: "5.2.2 - Conditional Access",
    licenseRequirement: "intunePlan1",
    description:
      "An enabled CA policy for all users must require a compliant device (optionally OR hybrid joined) for the " +
      "'Register security information' user action.",
    policyGuidance: {
      suggestedName: "YOURORG - INTUNE - GRANT - ManagedDevice - RegisterSecurityInfo",
      portalSteps: [
        { tab: "Name", instructions: ["Enter policy name: YOURORG - INTUNE - GRANT - ManagedDevice - RegisterSecurityInfo"] },
        { tab: "Users", instructions: ["Include → All users", "Exclude → select break-glass / emergency access accounts"] },
        { tab: "Target resources", instructions: ["Select User actions → check Register security information"] },
        { tab: "Grant", instructions: ["Grant access → Require device to be marked as compliant", "Optionally add Require Microsoft Entra hybrid joined device and choose Require one of the selected controls"] },
        { tab: "Enable policy", instructions: ["Plan how new users register on an unmanaged device before turning on", "Set to Report-only first, then switch to On after validation"] },
      ],
    },
    msLearnLinks: [
      { label: "MS Learn: User actions", url: "https://learn.microsoft.com/entra/identity/conditional-access/concept-conditional-access-cloud-apps#user-actions" },
    ],
    check: (policies) =>
      evaluate(policies, {
        criteria: [is.allUsers, is.registerSecurityInfo, is.managedDeviceOnly],
        relevant: (p) => p.conditions.applications.includeUserActions.includes("urn:user:registersecurityinfo"),
        passes: "requiring a managed device to register security information",
        fails: "No enabled policy requires a managed device to register security information.",
        remediation:
          'Create a CA policy targeting All users → user action "Register security information" with grant ' +
          '"Require device to be marked as compliant".',
      }),
  },
  {
    id: "5.2.2.7",
    title: "Enable Identity Protection sign-in risk policies",
    level: "L1",
    section: "5.2.2 - Conditional Access",
    licenseRequirement: "entraIdP2",
    description:
      "An enabled CA policy must require MFA with sign-in frequency 'Every time' for high and medium risk sign-ins, " +
      "for all users and resources. Separate High and Medium policies also count. " +
      "Requires Entra ID P2; classified E5 Level 1 in CIS v8.",
    policyGuidance: {
      suggestedName: "YOURORG - P2 - GLOBAL - GRANT - SignInRisk-MediumHigh",
      portalSteps: [
        { tab: "Name", instructions: ["Enter policy name: YOURORG - P2 - GLOBAL - GRANT - SignInRisk-MediumHigh"] },
        { tab: "Users", instructions: ["Include → All users", "Exclude → select break-glass / emergency access accounts"] },
        { tab: "Target resources", instructions: ["Resources → Include → All resources, with no exclusions"] },
        { tab: "Conditions", instructions: ["Sign-in risk → Configure Yes → check High and Medium"] },
        { tab: "Grant", instructions: ["Grant access → check Require multifactor authentication"] },
        { tab: "Session", instructions: ["Sign-in frequency → Every time"] },
        { tab: "Enable policy", instructions: ["Set to Report-only first, then switch to On after validation", "Requires Entra ID P2 license"] },
      ],
    },
    msLearnLinks: [
      { label: "MS Learn: Sign-in risk-based CA policy", url: "https://learn.microsoft.com/entra/identity/conditional-access/policy-risk-based-sign-in" },
      { label: "MS Learn: Configure risk policies", url: "https://learn.microsoft.com/entra/id-protection/howto-identity-protection-configure-risk-policies" },
    ],
    advisories: [
      {
        id: "ID-PROTECTION-RISK-RETIREMENT",
        title: "Legacy ID Protection sign-in risk policies retiring October 2026",
        summary: "The legacy sign-in risk policy configured in Microsoft Entra ID Protection (formerly Identity Protection) is retiring on October 1, 2026. Migrate to Conditional Access sign-in risk policies for unified management, report-only mode, Graph API support, and backup authentication system compatibility.",
        severity: "warning",
        effectiveDate: "2026-10-01",
        url: "https://learn.microsoft.com/entra/id-protection/howto-identity-protection-configure-risk-policies#migrate-risk-policies-to-conditional-access",
      },
    ],
    check: (policies) =>
      evaluate(policies, {
        criteria: [is.allUsers, is.allApps, is.noAppExclusions, is.signInRisk, is.blockOrMfa, is.blockOrEveryTime, is.noUserRisk],
        relevant: (p) => !!p.conditions.signInRiskLevels?.length,
        separable: [is.signInRisk],
        passes: "challenging high and medium risk sign-ins",
        fails: "No enabled policy challenges both high and medium risk sign-ins for all users and resources. Requires Entra ID P2.",
        remediation:
          'Create a CA policy targeting "All users" → "All resources" with sign-in risk "High" and "Medium", ' +
          'grant "Require multifactor authentication" and sign-in frequency "Every time".',
      }),
  },
  {
    id: "5.2.2.6",
    title: "Ensure 'Require risk remediation' is enforced for high risk users",
    level: "L1",
    section: "5.2.2 - Conditional Access",
    licenseRequirement: "entraIdP2",
    description:
      "An enabled CA policy must require risk remediation with an authentication strength and sign-in frequency " +
      "'Every time' for high-risk users, for all users and resources. Requires Entra ID P2; E5 Level 1 in CIS v8.",
    policyGuidance: {
      suggestedName: "YOURORG - P2 - GLOBAL - GRANT - UserRisk-High-Remediation",
      portalSteps: [
        { tab: "Name", instructions: ["Enter policy name: YOURORG - P2 - GLOBAL - GRANT - UserRisk-High-Remediation"] },
        { tab: "Users", instructions: ["Include → All users", "Exclude → select break-glass / emergency access accounts"] },
        { tab: "Target resources", instructions: ["Resources → Include → All resources, with no exclusions"] },
        { tab: "Conditions", instructions: ["User risk → Configure Yes → check High", "Leave sign-in risk unconfigured"] },
        { tab: "Grant", instructions: ["Grant access → Require risk remediation", "Require authentication strength → Multifactor authentication"] },
        { tab: "Session", instructions: ["Sign-in frequency → Every time (added automatically)"] },
        { tab: "Enable policy", instructions: ["Set to Report-only first, then switch to On after validation", "Requires Entra ID P2 license"] },
      ],
    },
    msLearnLinks: [
      { label: "MS Learn: Require risk remediation", url: "https://learn.microsoft.com/entra/id-protection/concept-identity-protection-policies#require-risk-remediation-with-microsoft-managed-remediation-preview" },
      { label: "MS Learn: Configure risk policies", url: "https://learn.microsoft.com/entra/id-protection/howto-identity-protection-configure-risk-policies" },
    ],
    advisories: [
      {
        id: "ID-PROTECTION-RISK-RETIREMENT",
        title: "Legacy ID Protection user risk policies retiring October 2026",
        summary: "The legacy user risk policy configured in Microsoft Entra ID Protection is retiring on October 1, 2026. Migrate to Conditional Access user risk policies for unified management, report-only mode, Graph API support, granular access control, and backup authentication system compatibility.",
        severity: "warning",
        effectiveDate: "2026-10-01",
        url: "https://learn.microsoft.com/entra/id-protection/howto-identity-protection-configure-risk-policies#migrate-risk-policies-to-conditional-access",
      },
    ],
    check: (policies, context) =>
      evaluate(policies, {
        criteria: [is.allUsers, is.allApps, is.noAppExclusions, is.highUserRisk, is.riskRemediation,
          is.mfaStrength(context), is.sifEveryTime, is.noSignInRisk],
        relevant: (p) => !!p.conditions.userRiskLevels?.length,
        passes: "requiring risk remediation for high-risk users",
        fails: "No enabled policy requires risk remediation for high-risk users. Requires Entra ID P2.",
        remediation:
          'Create a CA policy targeting "All users" → "All resources" with user risk "High", grant ' +
          '"Require risk remediation" plus an authentication strength, and sign-in frequency "Every time".',
      }),
  },
  {
    id: "5.2.2.15",
    title: "Ensure exclusionary geographic access controls are utilized",
    level: "L2",
    section: "5.2.2 - Conditional Access",
    description:
      "A CA policy must block access from countries where the organization does not operate using named locations.",
    policyGuidance: {
      suggestedName: "YOURORG - GLOBAL - BLOCK - Countries-NotAllowed",
      portalSteps: [
        { tab: "Prerequisites", instructions: ["Navigate to Protection → Conditional Access → Named locations", "Create a new Countries location with your allowed countries (e.g., 'Allowed Countries')"] },
        { tab: "Name", instructions: ["Enter policy name: YOURORG - GLOBAL - BLOCK - Countries-NotAllowed"] },
        { tab: "Users", instructions: ["Include → All users", "Exclude → select break-glass / emergency access accounts"] },
        { tab: "Target resources", instructions: ["Cloud apps → Include → All cloud apps"] },
        { tab: "Conditions", instructions: ["Locations → Configure Yes → Include: Any location → Exclude: select your Allowed Countries named location"] },
        { tab: "Grant", instructions: ["Block access"] },
        { tab: "Enable policy", instructions: ["Set to Report-only first, then switch to On after validation"] },
      ],
    },
    msLearnLinks: [
      { label: "MS Learn: Named locations in Conditional Access", url: "https://learn.microsoft.com/entra/identity/conditional-access/concept-assignment-network" },
      { label: "MS Learn: Block access by location", url: "https://learn.microsoft.com/entra/identity/conditional-access/howto-conditional-access-policy-location" },
    ],
    check: (policies) =>
      evaluate(policies, {
        criteria: [is.allUsers, is.allApps, is.noAppExclusions, is.geoInclude, is.geoExclude, is.block],
        relevant: (p) => blocks(p) && !!p.conditions.locations?.includeLocations?.length,
        passes: "blocking access outside permitted locations",
        fails: "No enabled policy blocks access from non-permitted locations for all users and resources.",
        remediation:
          "Create a named location with allowed countries, then create a CA policy targeting All users → " +
          "All resources → block access from any location except the allowed list.",
      }),
  },
  {
    id: "5.2.2.3",
    title: "Enable Conditional Access policies to block legacy authentication",
    level: "L1",
    section: "5.2.2 - Conditional Access",
    description:
      "Legacy authentication protocols (IMAP, POP3, SMTP, Exchange ActiveSync) must be blocked " +
      "because they cannot enforce MFA and are a primary attack vector for password spray and credential stuffing.",
    policyGuidance: {
      suggestedName: "YOURORG - GLOBAL - BLOCK - LegacyAuthentication",
      portalSteps: [
        { tab: "Name", instructions: ["Enter policy name: YOURORG - GLOBAL - BLOCK - LegacyAuthentication"] },
        { tab: "Users", instructions: ["Include → All users", "Exclude → select break-glass / emergency access accounts"] },
        { tab: "Target resources", instructions: ["Cloud apps → Include → All cloud apps"] },
        { tab: "Conditions", instructions: ["Client apps → Configure Yes → check Exchange ActiveSync clients and Other clients", "Uncheck Browser and Mobile apps and desktop clients"] },
        { tab: "Grant", instructions: ["Block access"] },
        { tab: "Enable policy", instructions: ["Set to Report-only first, then switch to On after validation"] },
      ],
    },
    msLearnLinks: [
      { label: "MS Learn: Block legacy authentication", url: "https://learn.microsoft.com/entra/identity/conditional-access/policy-block-legacy-authentication" },
    ],
    check: (policies) =>
      evaluate(policies, {
        criteria: [is.allUsers, is.allApps, is.noAppExclusions, is.legacyClients, is.block],
        relevant: (p) => blocks(p) && p.conditions.clientAppTypes.some((t) => t === "exchangeActiveSync" || t === "other"),
        separable: [is.legacyClients],
        passes: "blocking legacy authentication",
        fails: "No enabled policy blocks both legacy client types for all users and resources.",
        remediation:
          'Create a CA policy targeting "All users" → "All resources" with client apps "Exchange ActiveSync clients" ' +
          'and "Other clients" and grant control "Block access".',
      }),
  },
  {
    id: "SUP-2",
    title: "Ensure continuous access evaluation is not disabled",
    level: "L1",
    section: "Supplementary - CA Hardening (not in CIS v8 §5.2.2)",
    supplementary: true,
    description:
      "Continuous access evaluation (CAE) enables real-time revocation of access tokens when security events occur. " +
      "No CA policy should explicitly disable CAE, as this creates a vulnerability window up to 1 hour after a " +
      "security event (user disabled, password change, location change).",
    policyGuidance: {
      suggestedName: "(No new policy needed - remove CAE disable from offending policies)",
      portalSteps: [
        { tab: "Identify", instructions: ["Open each failing policy listed above in Protection → Conditional Access → Policies"] },
        { tab: "Session", instructions: ["Click Session → find Customize continuous access evaluation → set to Do not disable (or remove the setting entirely)"] },
        { tab: "Save", instructions: ["Save the policy - CAE is enabled by default and should not be disabled"] },
      ],
    },
    msLearnLinks: [
      { label: "MS Learn: Continuous access evaluation", url: "https://learn.microsoft.com/entra/identity/conditional-access/concept-continuous-access-evaluation" },
      { label: "MS Learn: Session controls", url: "https://learn.microsoft.com/entra/identity/conditional-access/concept-conditional-access-session" },
    ],
    check: (policies) => {
      const disablingPolicies = getEnabled(policies).filter((p) => {
        const cae = p.sessionControls?.continuousAccessEvaluation;
        return cae && cae.mode === "disabled";
      });

      return {
        status: disablingPolicies.length === 0 ? "pass" : "fail",
        detail:
          disablingPolicies.length === 0
            ? "No policy disables continuous access evaluation. CAE is active."
            : `${disablingPolicies.length} policy(ies) explicitly disable CAE, reducing real-time security enforcement.`,
        matchingPolicies: disablingPolicies.map((p) => p.displayName),
        remediation:
          "Remove the CAE disable setting from all CA policies unless strict real-time evaluation is " +
          "causing specific documented issues. CAE should remain enabled for real-time token revocation.",
      };
    },
  },
  {
    id: "SUP-3",
    title: "Ensure unknown or unsupported device platforms are blocked",
    level: "L1",
    section: "Supplementary - CA Hardening (not in CIS v8 §5.2.2)",
    supplementary: true,
    description:
      "Users should be blocked from accessing resources when the device type is unknown or unsupported. " +
      "This prevents attackers from spoofing user-agent strings to bypass platform-specific controls.",
    policyGuidance: {
      suggestedName: "YOURORG - GLOBAL - BLOCK - UnsupportedDevicePlatforms",
      portalSteps: [
        { tab: "Name", instructions: ["Enter policy name: YOURORG - GLOBAL - BLOCK - UnsupportedDevicePlatforms"] },
        { tab: "Users", instructions: ["Include → All users", "Exclude → select break-glass / emergency access accounts"] },
        { tab: "Target resources", instructions: ["Cloud apps → Include → All cloud apps"] },
        { tab: "Conditions", instructions: ["Device platforms → Configure Yes → Include: Select All platforms → Exclude: check Android, iOS, Windows, macOS (leave Linux and other unchecked)"] },
        { tab: "Grant", instructions: ["Block access"] },
        { tab: "Enable policy", instructions: ["Set to Report-only first, review sign-in logs for unexpected blocks, then switch to On"] },
      ],
    },
    msLearnLinks: [
      { label: "MS Learn: Block unknown device platforms", url: "https://learn.microsoft.com/entra/identity/conditional-access/policy-all-users-device-unknown-unsupported" },
      { label: "MS Learn: Conditions - device platforms", url: "https://learn.microsoft.com/entra/identity/conditional-access/concept-conditional-access-conditions#device-platforms" },
    ],
    check: (policies) => {
      const isBlockUnsupported = (p: ConditionalAccessPolicy) => {
        const platforms = p.conditions.platforms;
        if (!platforms) return false;
        const targetsUnknown =
          platforms.includePlatforms.includes("all") &&
          platforms.excludePlatforms.length > 0 &&
          hasGrantControl(p, "block");
        const explicitBlock =
          platforms.includePlatforms.some((plat) =>
            ["unknownFutureValue", "linux"].includes(plat)
          ) && hasGrantControl(p, "block");
        return targetsUnknown || explicitBlock;
      };

      const enabled = getEnabled(policies).filter(isBlockUnsupported);
      const disabled = policies
        .filter((p) => p.state === "disabled")
        .filter(isBlockUnsupported);

      if (enabled.length > 0) {
        return {
          status: "pass",
          detail: `Found ${enabled.length} enabled policy(ies) blocking unknown/unsupported device platforms.`,
          matchingPolicies: enabled.map((p) => p.displayName),
        };
      }

      if (disabled.length > 0) {
        return {
          status: "manual",
          detail:
            `Found ${disabled.length} matching policy(ies) but currently disabled: ` +
            disabled.map((p) => p.displayName).join(", ") +
            ". Enable the policy to pass this control.",
          matchingPolicies: disabled.map((p) => p.displayName),
          remediation:
            "A policy that blocks unsupported device platforms exists but is disabled. " +
            "Review and enable it to satisfy this CIS control.",
        };
      }

      return {
        status: "fail",
        detail: "No policy blocks unknown or unsupported device platforms.",
        matchingPolicies: [],
        remediation:
          "Create a CA policy that blocks access from unsupported device platforms. Target all platforms, " +
          "exclude known platforms (Windows, macOS, iOS, Android), and set grant control to Block.",
      };
    },
  },
  {
    id: "5.2.2.12",
    title: "Ensure the device code sign-in flow is blocked",
    level: "L1",
    section: "5.2.2 - Conditional Access",
    description:
      "Device code flow should be blocked to prevent device code phishing attacks where attackers trick users " +
      "into authenticating on their behalf. Exclude Teams Rooms / phone resource accounts if needed.",
    policyGuidance: {
      suggestedName: "YOURORG - GLOBAL - BLOCK - DeviceCodeAuthFlow",
      portalSteps: [
        { tab: "Name", instructions: ["Enter policy name: YOURORG - GLOBAL - BLOCK - DeviceCodeAuthFlow"] },
        { tab: "Users", instructions: ["Include → All users", "Exclude → break-glass accounts and Teams Rooms / phone resource accounts"] },
        { tab: "Target resources", instructions: ["Cloud apps → Include → All cloud apps"] },
        { tab: "Conditions", instructions: ["Authentication flows → Configure Yes → check 'Device code flow'"] },
        { tab: "Grant", instructions: ["Block access"] },
        { tab: "Enable policy", instructions: ["Set to Report-only first, verify Teams Rooms / phone devices still function, then switch to On"] },
      ],
    },
    msLearnLinks: [
      { label: "MS Learn: Block device code flow", url: "https://learn.microsoft.com/entra/identity/conditional-access/policy-block-authentication-flows" },
      { label: "MS Learn: Authentication flows condition", url: "https://learn.microsoft.com/entra/identity/conditional-access/concept-conditional-access-conditions#authentication-flows" },
    ],
    check: (policies) =>
      evaluate(policies, {
        criteria: [is.allUsers, is.allApps, is.deviceCodeFlow, is.block],
        relevant: is.deviceCodeFlow.ok,
        passes: "blocking the device code flow",
        fails: "No enabled policy blocks the device code flow for all users and resources.",
        remediation:
          'Create a CA policy targeting "All users" → "All resources" with authentication flow condition ' +
          '"Device code flow" and grant control "Block access". Exclude Teams device resource accounts if needed.',
      }),
  },
  {
    id: "5.2.2.4",
    title: "Ensure Sign-in frequency is enabled and browser sessions are not persistent for Administrative users",
    level: "L1",
    section: "5.2.2 - Conditional Access",
    description:
      "Administrative sessions should enforce a limited sign-in frequency (e.g., 4 hours or less) AND have " +
      "persistent browser sessions disabled ('Never persistent'). This reduces the window of opportunity if an " +
      "admin session token is compromised and prevents tokens from surviving a browser restart on shared devices.",
    policyGuidance: {
      suggestedName: "YOURORG - APP - SESSION - AdminPortal-SIF(4Hours)",
      portalSteps: [
        { tab: "Name", instructions: ["Enter policy name: YOURORG - APP - SESSION - AdminPortal-SIF(4Hours)"] },
        { tab: "Users", instructions: ["Include → Directory roles → every role with an active or eligible assignment", "Include → users who only hold custom or scoped roles", "Exclude → select break-glass / emergency access accounts"] },
        { tab: "Target resources", instructions: ["Resources → Include → All resources, with no exclusions"] },
        NO_CONDITIONS,
        { tab: "Session", instructions: ["Sign-in frequency → 4 hours or less", "Persistent browser session → Never persistent"] },
        { tab: "Enable policy", instructions: ["Set to Report-only first, confirm admin workflows are not disrupted, then switch to On"] },
      ],
    },
    msLearnLinks: [
      { label: "MS Learn: Sign-in frequency", url: "https://learn.microsoft.com/entra/identity/conditional-access/concept-session-lifetime#user-sign-in-frequency" },
      { label: "MS Learn: Session controls", url: "https://learn.microsoft.com/entra/identity/conditional-access/concept-conditional-access-session" },
    ],
    check: (policies, context) =>
      evaluateAdminRoles(policies, context, {
        criteria: [is.allApps, is.noAppExclusions, is.unscoped, is.sifWithin(4, "4 hours"), is.neverPersistent],
        relevant: (p) => hasAdminRoles(p) &&
          (!!p.sessionControls?.signInFrequency?.isEnabled || !!p.sessionControls?.persistentBrowser?.isEnabled),
        separable: [is.sifWithin(4, "4 hours"), is.neverPersistent],
        passes: "enforces 4-hour, non-persistent sessions",
        fails: "No enabled policy limits admin sign-in frequency to 4 hours with non-persistent browser sessions.",
        remediation:
          "Create a CA policy including every assigned admin role → All resources, with sign-in frequency of " +
          "4 hours or less and persistent browser session 'Never persistent'.",
      }),
  },

  // ═══════════════════════════════════════════════════════════════════════
  // Identity Protection, device & risk controls (CIS v8 §5.2.2)
  // ═══════════════════════════════════════════════════════════════════════
  {
    id: "SUP-4",
    title: "Ensure high-risk users are blocked",
    level: "L1",
    section: "Supplementary - CA Hardening (not in CIS v8 §5.2.2)",
    supplementary: true,
    licenseRequirement: "entraIdP2",
    description:
      "A CA policy should block access or require risk remediation for users with high user risk level. This ensures compromised accounts " +
      "are immediately locked out or forced through self-service remediation.",
    policyGuidance: {
      suggestedName: "YOURORG - P2 - GLOBAL - BLOCK - HighRiskUsers",
      portalSteps: [
        { tab: "Name", instructions: ["Enter policy name: YOURORG - P2 - GLOBAL - BLOCK - HighRiskUsers"] },
        { tab: "Users", instructions: ["Include → All users", "Exclude → break-glass / emergency access accounts"] },
        { tab: "Target resources", instructions: ["Cloud apps → Include → All cloud apps"] },
        { tab: "Conditions", instructions: ["User risk → Configure Yes → select 'High'"] },
        { tab: "Grant", instructions: ["Block access, OR Grant access → Require password change + MFA, OR Grant access → Require risk remediation (preview)"] },
        { tab: "Enable policy", instructions: ["Set to Report-only first, review Identity Protection risk reports, then switch to On"] },
      ],
    },
    msLearnLinks: [
      { label: "MS Learn: Block access for high-risk users", url: "https://learn.microsoft.com/entra/identity/conditional-access/policy-risk-based-user" },
      { label: "MS Learn: ID Protection - risk policies", url: "https://learn.microsoft.com/entra/id-protection/howto-identity-protection-configure-risk-policies" },
    ],
    check: (policies) => {
      const matching = getEnabled(policies).filter((p) => {
        const riskLevels = p.conditions.userRiskLevels ?? [];
        return (
          riskLevels.includes("high") &&
          (hasGrantControl(p, "block") ||
            hasGrantControl(p, "passwordChange") ||
            hasRiskRemediation(p))
        );
      });

      return {
        status: matching.length > 0 ? "pass" : "fail",
        detail:
          matching.length > 0
            ? `Found ${matching.length} policy(ies) blocking or requiring remediation for high-risk users` +
              (matching.some((p) => hasRiskRemediation(p)) ? " (using Require Risk Remediation)." : ".")
            : "No policy blocks or forces remediation for high-risk users.",
        matchingPolicies: matching.map((p) => p.displayName),
        remediation:
          'Create a CA policy targeting "All users" with user risk condition set to "High" and ' +
          'grant control "Block access", "Require password change + MFA", or "Require risk remediation" (preview). Requires Entra ID P2.',
      };
    },
  },
  {
    id: "5.2.2.8",
    title: "Ensure 'sign-in risk' is blocked for medium and high risk",
    level: "L2",
    section: "5.2.2 - Conditional Access",
    licenseRequirement: "entraIdP2",
    description:
      "An enabled CA policy must block sign-ins with high or medium risk for all users and resources.",
    policyGuidance: {
      suggestedName: "YOURORG - P2 - GLOBAL - BLOCK - SignInRisk-MediumHigh",
      portalSteps: [
        { tab: "Name", instructions: ["Enter policy name: YOURORG - P2 - GLOBAL - BLOCK - SignInRisk-MediumHigh"] },
        { tab: "Users", instructions: ["Include → All users", "Exclude → break-glass / emergency access accounts"] },
        { tab: "Target resources", instructions: ["Resources → Include → All resources, with no exclusions"] },
        { tab: "Conditions", instructions: ["Sign-in risk → Configure Yes → check High and Medium"] },
        { tab: "Grant", instructions: ["Block access"] },
        { tab: "Enable policy", instructions: ["Set to Report-only first, review Identity Protection risk reports, then switch to On"] },
      ],
    },
    msLearnLinks: [
      { label: "MS Learn: Block access for high-risk sign-ins", url: "https://learn.microsoft.com/entra/identity/conditional-access/policy-risk-based-sign-in" },
      { label: "MS Learn: ID Protection - risk policies", url: "https://learn.microsoft.com/entra/id-protection/howto-identity-protection-configure-risk-policies" },
    ],
    check: (policies) =>
      evaluate(policies, {
        criteria: [is.allUsers, is.allApps, is.noAppExclusions, is.signInRisk, is.block, is.noUserRisk],
        relevant: (p) => !!p.conditions.signInRiskLevels?.length,
        separable: [is.signInRisk],
        passes: "blocking high and medium risk sign-ins",
        fails: "No enabled policy blocks both high and medium risk sign-ins for all users and resources.",
        remediation:
          'Create a CA policy targeting "All users" → "All resources" with sign-in risk "High" and "Medium" and ' +
          'grant control "Block access". Requires Entra ID P2.',
      }),
  },
  {
    id: "5.2.2.9",
    title: "Ensure a managed device is required for authentication",
    level: "L1",
    section: "5.2.2 - Conditional Access",
    licenseRequirement: "intunePlan1",
    description:
      "A CA policy should require device compliance for accessing corporate resources, ensuring only healthy " +
      "managed devices enrolled in Intune can connect.",
    policyGuidance: {
      suggestedName: "YOURORG - INTUNE - GRANT - RequireCompliantDevice",
      portalSteps: [
        { tab: "Name", instructions: ["Enter policy name: YOURORG - INTUNE - GRANT - RequireCompliantDevice"] },
        { tab: "Users", instructions: ["Include → All users", "Exclude → break-glass accounts, guest users, and service accounts that don't use devices"] },
        { tab: "Target resources", instructions: ["Cloud apps → Include → All cloud apps (or select specific apps like Office 365)"] },
        { tab: "Conditions", instructions: ["Device platforms → Configure Yes → Include: Windows, macOS, iOS, Android (select platforms managed by Intune)"] },
        { tab: "Grant", instructions: ["Grant access → Require device to be marked as compliant"] },
        { tab: "Enable policy", instructions: ["Set to Report-only first - ensure Intune compliance policies are configured and devices have time to enroll, then switch to On"] },
      ],
    },
    msLearnLinks: [
      { label: "MS Learn: Require compliant device", url: "https://learn.microsoft.com/entra/identity/conditional-access/policy-all-users-device-compliance" },
      { label: "MS Learn: Intune device compliance", url: "https://learn.microsoft.com/mem/intune/protect/device-compliance-get-started" },
      { label: "MS Learn: Grant controls", url: "https://learn.microsoft.com/entra/identity/conditional-access/concept-conditional-access-grant#require-device-to-be-marked-as-compliant" },
    ],
    check: (policies) =>
      evaluate(policies, {
        criteria: [is.allUsers, is.allApps, is.managedDeviceOnly, is.noRisk],
        relevant: (p) => hasGrantControl(p, "compliantDevice") || hasGrantControl(p, "domainJoinedDevice"),
        passes: "requiring a managed device for authentication",
        fails: "No enabled policy requires a compliant device for all users and resources.",
        remediation:
          'Create a CA policy targeting All users → All resources with grant control "Require device to be ' +
          'marked as compliant" (optionally OR hybrid joined). This requires Intune compliance policies.',
      }),
  },
  {
    id: "5.2.2.16",
    title: "Ensure Token Protection is enforced for session tokens",
    level: "L2",
    section: "5.2.2 - Conditional Access",
    description:
      "Token protection (token binding) should be configured for Exchange Online, SharePoint Online, and Teams " +
      "to prevent token replay attacks. Only supported on Windows 10+ with supported applications.",
    policyGuidance: {
      suggestedName: "YOURORG - APP - SESSION - Windows - TokenProtection",
      portalSteps: [
        { tab: "Name", instructions: ["Enter policy name: YOURORG - APP - SESSION - Windows - TokenProtection"] },
        { tab: "Users", instructions: ["Include → All users", "Exclude → break-glass accounts, Surface Hub device accounts, Teams Rooms accounts"] },
        { tab: "Target resources", instructions: ["Cloud apps → Include → Select apps → Office 365 Exchange Online, Office 365 SharePoint Online, Microsoft Teams"] },
        { tab: "Conditions", instructions: ["Device platforms → Configure Yes → Include: Windows only", "Client apps → Configure Yes → Mobile apps and desktop clients only"] },
        { tab: "Session", instructions: ["Require token protection for sign-in sessions → Enabled"] },
        { tab: "Enable policy", instructions: ["Set to Report-only first - token protection is in preview and may affect non-Windows clients. Verify Windows SSO works, then switch to On"] },
      ],
    },
    msLearnLinks: [
      { label: "MS Learn: Token protection", url: "https://learn.microsoft.com/entra/identity/conditional-access/concept-token-protection" },
      { label: "MS Learn: Protecting tokens in Entra", url: "https://learn.microsoft.com/entra/identity/devices/protecting-tokens-microsoft-entra-id" },
    ],
    check: (policies) =>
      evaluate(policies, {
        criteria: [is.someUsers, is.tokenApps, is.windows, is.desktopClientsOnly, is.tokenProtection],
        relevant: is.tokenProtection.ok,
        passes: "enforcing token protection",
        fails: "No enabled policy enforces token protection for Exchange, SharePoint and Teams on Windows.",
        remediation:
          "Create a CA policy targeting Exchange Online, SharePoint Online, and Teams Services with session " +
          'control "Require token protection for sign-in sessions". Target Windows platform only, ' +
          "desktop clients only. Exclude Surface Hub and Teams Rooms device accounts.",
      }),
  },
  {
    id: "5.2.2.11",
    title: "Ensure sign-in frequency for Intune Enrollment is set to 'Every time'",
    level: "L1",
    section: "5.2.2 - Conditional Access",
    description:
      "A CA policy must target the Microsoft Intune Enrollment resource and set sign-in frequency to 'Every time'. " +
      "This forces fresh authentication during device enrollment, preventing a stolen or replayed token from being " +
      "used to enrol an attacker-controlled device. Microsoft applies a five-minute clock skew when 'Every time' is set.",
    policyGuidance: {
      suggestedName: "YOURORG - APP - SESSION - IntuneEnrollment-SIF(EveryTime)",
      portalSteps: [
        { tab: "Name", instructions: ["Enter policy name: YOURORG - APP - SESSION - IntuneEnrollment-SIF(EveryTime)"] },
        { tab: "Users", instructions: ["Include → All users", "Exclude → break-glass / emergency access accounts"] },
        { tab: "Target resources", instructions: ["Resources (cloud apps) → Include → Select resources → Microsoft Intune Enrollment", "Note: if the app is missing, create the service principal for app ID d4ebce55-015a-49b5-a083-c84d1797ae8c"] },
        { tab: "Grant", instructions: ["Grant access → Require multifactor authentication (or an authentication strength)"] },
        { tab: "Session", instructions: ["Sign-in frequency → Every time"] },
        { tab: "Enable policy", instructions: ["Set to Report-only first, verify enrollment still works, then switch to On"] },
      ],
    },
    msLearnLinks: [
      { label: "MS Learn: Require reauthentication every time", url: "https://learn.microsoft.com/entra/identity/conditional-access/policy-all-users-device-registration" },
      { label: "MS Learn: Sign-in frequency", url: "https://learn.microsoft.com/entra/identity/conditional-access/concept-session-lifetime#user-sign-in-frequency" },
    ],
    check: (policies) =>
      evaluate(policies, {
        criteria: [is.allUsers, is.intuneEnrollment, is.mfa, is.sifEveryTime],
        relevant: is.intuneEnrollment.ok,
        separable: [is.mfa, is.sifEveryTime],
        passes: "requiring MFA every time for Intune Enrollment",
        fails: "No enabled policy requires MFA with 'Every time' sign-in for Microsoft Intune Enrollment.",
        remediation:
          "Create a CA policy targeting All users → Microsoft Intune Enrollment with MFA and sign-in frequency " +
          "'Every time'. Exclude only break-glass accounts.",
      }),
  },
  {
    id: "5.2.2.13",
    title: "Ensure that periodic reauthentication is required for all users",
    level: "L1",
    section: "5.2.2 - Conditional Access",
    description:
      "A CA policy must enforce periodic reauthentication for all users with a sign-in frequency of 7 days or less. " +
      "This limits how long a refresh token remains valid, reducing the window in which a stolen token can be replayed.",
    policyGuidance: {
      suggestedName: "YOURORG - GLOBAL - SESSION - PeriodicReauth(7Days)",
      portalSteps: [
        { tab: "Name", instructions: ["Enter policy name: YOURORG - GLOBAL - SESSION - PeriodicReauth(7Days)"] },
        { tab: "Users", instructions: ["Include → All users", "Exclude → break-glass / emergency access accounts"] },
        { tab: "Target resources", instructions: ["Resources (cloud apps) → Include → All resources (All cloud apps)"] },
        { tab: "Session", instructions: ["Sign-in frequency → Periodic reauthentication → set to 7 days or less"] },
        { tab: "Enable policy", instructions: ["Set to Report-only for at least one week, review impact, then switch to On"] },
      ],
    },
    msLearnLinks: [
      { label: "MS Learn: User sign-in frequency", url: "https://learn.microsoft.com/entra/identity/conditional-access/concept-session-lifetime#user-sign-in-frequency" },
    ],
    check: (policies) =>
      evaluate(policies, {
        criteria: [is.allUsers, is.allApps, is.sifWithin(168, "7 days"), is.noRisk],
        relevant: (p) => targetsAllUsers(p) && !!p.sessionControls?.signInFrequency?.isEnabled,
        passes: "enforcing periodic reauthentication of 7 days or less",
        fails: "No enabled policy enforces periodic reauthentication of 7 days or less for all users.",
        remediation:
          "Create a CA policy targeting All users → All resources with session control 'Periodic reauthentication' " +
          "set to 7 days or less. Exclude only break-glass accounts.",
      }),
  },
  {
    id: "5.2.2.14",
    title: "Ensure trusted 'named locations' are defined",
    level: "L2",
    section: "5.2.2 - Conditional Access",
    description:
      "At least one trusted, IP-range named location should be defined. Trusted named locations underpin " +
      "location-based Conditional Access (e.g. requiring MFA off-network) and reduce friction for known corporate egress IPs.",
    policyGuidance: {
      suggestedName: "Named location: Corporate IP ranges (trusted)",
      portalSteps: [
        { tab: "Named locations", instructions: ["Protection → Conditional Access → Named locations → IP ranges location"] },
        { tab: "Configure", instructions: ["Enter a name (e.g. 'Corporate IP ranges')", "Add your egress IP ranges in CIDR notation", "Check 'Mark as trusted location'", "Click Create"] },
      ],
    },
    msLearnLinks: [
      { label: "MS Learn: Named locations", url: "https://learn.microsoft.com/entra/identity/conditional-access/concept-assignment-network" },
    ],
    check: (_policies, context) => {
      const trusted = context.namedLocations.filter(
        (loc) =>
          loc.isTrusted === true &&
          (loc["@odata.type"]?.toLowerCase().includes("ipnamedlocation") ||
            (loc.ipRanges != null && loc.ipRanges.length > 0))
      );

      return {
        status: trusted.length > 0 ? "pass" : "fail",
        detail:
          trusted.length > 0
            ? `Found ${trusted.length} trusted IP-range named location(s): ${trusted.map((l) => l.displayName).join(", ")}.`
            : "No trusted IP-range named location is defined in the tenant.",
        matchingPolicies: [],
        remediation:
          "Define at least one trusted IP-range named location: Protection → Conditional Access → Named locations → " +
          "IP ranges location. Add your corporate egress CIDR ranges and check 'Mark as trusted location'.",
      };
    },
  },
  {
    id: "5.2.2.17",
    title: "Ensure authentication transfer is blocked",
    level: "L1",
    section: "5.2.2 - Conditional Access",
    description:
      "A CA policy must block the authentication transfer flow (e.g. QR-code hand-off of an authenticated session " +
      "from desktop to mobile). Blocking it prevents an attacker from coercing a user into transferring a valid session.",
    policyGuidance: {
      suggestedName: "YOURORG - GLOBAL - BLOCK - AuthenticationTransfer",
      portalSteps: [
        { tab: "Name", instructions: ["Enter policy name: YOURORG - GLOBAL - BLOCK - AuthenticationTransfer"] },
        { tab: "Users", instructions: ["Include → All users", "Exclude → break-glass / emergency access accounts"] },
        { tab: "Target resources", instructions: ["Resources (cloud apps) → Include → All resources (All cloud apps)"] },
        { tab: "Conditions", instructions: ["Authentication flows → Configure Yes → check 'Authentication transfer'"] },
        { tab: "Grant", instructions: ["Block access"] },
        { tab: "Enable policy", instructions: ["Set to Report-only first, then switch to On when ready"] },
      ],
    },
    msLearnLinks: [
      { label: "MS Learn: Authentication flows condition", url: "https://learn.microsoft.com/entra/identity/conditional-access/concept-conditional-access-conditions#authentication-flows" },
    ],
    check: (policies) =>
      evaluate(policies, {
        criteria: [is.allUsers, is.allApps, is.noAppExclusions, is.authTransfer, is.block],
        relevant: is.authTransfer.ok,
        passes: "blocking authentication transfer",
        fails: "No enabled policy blocks authentication transfer for all users and resources.",
        remediation:
          'Create a CA policy targeting All users → All resources with the authentication flow condition ' +
          '"Authentication transfer" and grant control "Block access". Exclude only break-glass accounts.',
      }),
  },
  {
    id: "5.2.2.18",
    title: "Ensure that periodic reauthentication is required for guest users",
    level: "L1",
    section: "5.2.2 - Conditional Access",
    description:
      "An enabled CA policy must require guests (or all users) to reauthenticate at least every 24 hours on all resources.",
    policyGuidance: {
      suggestedName: "YOURORG - GLOBAL - SESSION - Guests - PeriodicReauth(1Day)",
      portalSteps: [
        { tab: "Name", instructions: ["Enter policy name: YOURORG - GLOBAL - SESSION - Guests - PeriodicReauth(1Day)"] },
        { tab: "Users", instructions: ["Include → Guest or external users → B2B collaboration guest, Local guest and Other external users, from All organizations", "Exclude → select break-glass / emergency access accounts"] },
        { tab: "Target resources", instructions: ["Resources → Include → All resources"] },
        NO_CONDITIONS,
        { tab: "Session", instructions: ["Sign-in frequency → Periodic reauthentication → 1 day (24 hours) or less"] },
        { tab: "Enable policy", instructions: ["Set to Report-only first, then switch to On after validation"] },
      ],
    },
    msLearnLinks: [
      { label: "MS Learn: User sign-in frequency", url: "https://learn.microsoft.com/entra/identity/conditional-access/concept-session-lifetime#user-sign-in-frequency" },
    ],
    check: (policies) =>
      evaluate(policies, {
        criteria: [is.coversGuests, is.allApps, is.unscoped, is.sifWithin(24, "24 hours")],
        relevant: (p) => is.coversGuests.ok(p) && !!p.sessionControls?.signInFrequency?.isEnabled,
        passes: "requiring guests to reauthenticate at least daily",
        fails: "No enabled policy requires guest users to reauthenticate every 24 hours or less.",
        remediation:
          "Create a CA policy targeting guest and external users → All resources with periodic reauthentication of 1 day or less.",
      }),
  },
  {
    id: "SUP-5",
    title: "Ensure app protection policy is required for mobile devices",
    level: "L2",
    section: "Supplementary - CA Hardening (not in CIS v8 §5.2.2)",
    supplementary: true,
    licenseRequirement: "intunePlan1",
    description:
      "A CA policy should require an Intune app protection policy for mobile device access, ensuring " +
      "corporate data is protected within managed apps even on unmanaged (BYOD) devices.",
    policyGuidance: {
      suggestedName: "YOURORG - INTUNE - GRANT - AppProtection-Mobile",
      prerequisiteSteps: [
        {
          title: "Part 1: Create Intune App Protection Policies",
          steps: [
            {
              label: "Create iOS App Protection Policy",
              instructions: [
                "Sign in to Intune admin center (intune.microsoft.com) → Apps → App protection policies",
                "Click + Create policy → iOS/iPadOS",
                "Name: YOURORG - iOS App Protection Policy",
                "Target apps: Core Microsoft Apps (Outlook, Teams, OneDrive, Edge, Word, Excel, PowerPoint, OneNote, SharePoint, To Do)",
                "Data protection: Block org data transfer to unmanaged apps, Restrict cut/copy/paste between apps, Encrypt org data",
                "Access requirements: Require PIN for access, require biometric instead of PIN (optional)",
                "Conditional launch: Max OS version, jailbreak/rooted detection → Block access",
                "Assignments: All Users (or target security group)",
              ],
            },
            {
              label: "Create Android App Protection Policy",
              instructions: [
                "In Intune admin center → Apps → App protection policies",
                "Click + Create policy → Android",
                "Name: YOURORG - Android App Protection Policy",
                "Target apps: Core Microsoft Apps (same set as iOS)",
                "Data protection: Block org data transfer to unmanaged apps, Restrict cut/copy/paste, Encrypt org data, Block screen capture",
                "Access requirements: Require PIN for access, require biometric instead of PIN (optional)",
                "Conditional launch: Max OS version, rooted device detection → Block access, SafetyNet device attestation → Block access",
                "Assignments: All Users (or target security group)",
              ],
            },
            {
              label: "Install Broker Apps (User Requirement)",
              instructions: [
                "iOS devices: Users must install Microsoft Authenticator from the App Store",
                "Android devices: Users must install Intune Company Portal from the Play Store",
                "These broker apps are required for app protection policy enforcement",
              ],
            },
          ],
        },
      ],
      portalSteps: [
        { tab: "Name", instructions: ["Enter policy name: YOURORG - INTUNE - GRANT - AppProtection-Mobile"] },
        { tab: "Users", instructions: ["Include → All users", "Exclude → break-glass / emergency access accounts", "Exclude → users with fully managed (compliant) devices if desired"] },
        { tab: "Target resources", instructions: ["Cloud apps → Include → All cloud apps (or select Office 365 suite)"] },
        { tab: "Conditions", instructions: ["Device platforms → Configure Yes → Include: Android, iOS only", "Client apps → Mobile apps and desktop clients"] },
        { tab: "Grant", instructions: ["Grant access → Select Require app protection policy", "Do not add the read-only Require approved client app control to a new policy"] },
        { tab: "Enable policy", instructions: ["Set to Report-only first", "Verify sign-in logs and CA insights workbook", "Once confirmed, switch to On"] },
      ],
      sampleJson: {
        displayName: "YOURORG - INTUNE - GRANT - AppProtection-Mobile",
        state: "disabled",
        conditions: {
          users: {
            includeUsers: ["All"],
            excludeUsers: [],
            excludeGroups: ["<Break-Glass-Group-ID>"],
          },
          applications: {
            includeApplications: ["All"],
          },
          platforms: {
            includePlatforms: ["android", "iOS"],
          },
          clientAppTypes: ["mobileAppsAndDesktopClients"],
        },
        grantControls: {
          operator: "OR",
          builtInControls: ["compliantApplication"],
        },
      },
    },
    msLearnLinks: [
      { label: "MS Learn: Require app protection policy", url: "https://learn.microsoft.com/mem/intune/apps/app-protection-policy" },
      { label: "MS Learn: Intune app protection", url: "https://learn.microsoft.com/mem/intune/apps/app-protection-policy" },
      { label: "MS Learn: Migrate approved client app to app protection", url: "https://learn.microsoft.com/entra/identity/conditional-access/migrate-approved-client-app" },
    ],
    advisories: [
      {
        id: "APPROVED-CLIENT-APP-RETIREMENT",
        title: "Approved client app grant is read-only from June 30, 2026",
        summary: "Existing enabled approved-client policies continue to enforce, but cannot be created or edited after June 30, 2026. Plan and test replacement app-protection policies before disabling old policies. New policies should use only Require app protection policy.",
        severity: "info",
        effectiveDate: "2026-06-30",
        url: "https://learn.microsoft.com/entra/identity/conditional-access/migrate-approved-client-app",
      },
    ],
    check: (policies) => {
      const matching = getEnabled(policies).filter((p) => {
        const hasAppProtection =
          hasGrantControl(p, "compliantApplication") ||
          hasGrantControl(p, "approvedApplication");
        return hasAppProtection;
      });

      return {
        status: matching.length > 0 ? "pass" : "fail",
        detail:
          matching.length > 0
            ? `Found ${matching.length} policy(ies) requiring app protection or approved apps.`
            : "No policy requires app protection or approved client apps for mobile devices.",
        matchingPolicies: matching.map((p) => p.displayName),
        remediation:
          "Create a CA policy targeting iOS and Android platforms with grant control " +
          '"Require app protection policy". Existing enabled approved-client policies remain enforced but are read-only. ' +
          "This requires Intune app protection policies to be configured first.",
      };
    },
  },

  // ═══════════════════════════════════════════════════════════════════════
  // Section 1.3 - Session Timeout
  // ═══════════════════════════════════════════════════════════════════════
  {
    id: "1.3.2",
    title: "Ensure 'Idle session timeout' is set to '3 hours (or less)' for unmanaged devices",
    level: "L2",
    section: "1.3 - Session Timeout",
    description:
      "CIS §1.3.2 needs the Microsoft 365 admin center idle session timeout set to 3 hours or less, AND an " +
      "enabled CA policy for all users targeting Office 365, browser client apps only, with 'Use app enforced " +
      "restrictions'. App enforced restrictions applies the timeout to unmanaged devices. The admin-center " +
      "timeout cannot be read via Graph, so this check verifies the Conditional Access half.",
    policyGuidance: {
      suggestedName: "YOURORG - APP - SESSION - O365 - IdleTimeout-Unmanaged",
      portalSteps: [
        { tab: "Prerequisites", instructions: ["Microsoft 365 admin center → Settings → Org settings → Security & Privacy → Idle session timeout → turn on and set to 3 hours (or less)"] },
        { tab: "Name", instructions: ["Enter policy name: YOURORG - APP - SESSION - O365 - IdleTimeout-Unmanaged"] },
        { tab: "Users", instructions: ["Include → All users", "Exclude → break-glass accounts"] },
        { tab: "Target resources", instructions: ["Cloud apps → Include → Select apps → Office 365"] },
        { tab: "Conditions", instructions: ["Client apps → Configure Yes → check Browser only (uncheck Mobile apps and desktop clients)"] },
        { tab: "Session", instructions: ["Use app enforced restrictions → Enabled"] },
        { tab: "Enable policy", instructions: ["Set to Report-only first, verify user experience is acceptable, then switch to On"] },
      ],
    },
    msLearnLinks: [
      { label: "MS Learn: M365 idle session timeout", url: "https://learn.microsoft.com/microsoft-365/admin/manage/idle-session-timeout-web-apps" },
      { label: "MS Learn: App enforced restrictions", url: "https://learn.microsoft.com/entra/identity/conditional-access/concept-conditional-access-session#application-enforced-restrictions" },
    ],
    check: (policies) =>
      evaluate(policies, {
        criteria: [is.allUsers, ...is.idleTimeout],
        relevant: (p) => !!p.sessionControls?.applicationEnforcedRestrictions?.isEnabled,
        passes:
          "applying app enforced restrictions to Office 365 in the browser (also confirm the Microsoft 365 " +
          "admin center idle session timeout is 3 hours or less, which Graph cannot read)",
        fails: "No enabled policy applies app enforced restrictions to Office 365 in the browser for all users.",
        remediation:
          "Two parts are required for CIS §1.3.2: " +
          "(1) Microsoft 365 admin center → Settings → Org settings → Security & Privacy → Idle session timeout → set to 3 hours or less; AND " +
          '(2) a Conditional Access policy targeting All users → Office 365, Client apps = Browser only, Session = "Use app enforced restrictions", enabled.',
      }),
  },
];

// ─── CIS Alignment Runner ────────────────────────────────────────────────────

export function runCISAlignment(tenant: TenantContext): CISAlignmentResult {
  // Policy plan rules enforce like policies, so they count toward every control.
  const context: TenantContext = {
    ...tenant,
    policies: [...tenant.policies, ...planRulesAsPolicies(tenant.policyPlans)],
  };
  const results: CISControlResult[] = CIS_CONTROLS.map((control) => {
    // License-aware: if the control requires a license the tenant doesn't have,
    // mark it not-applicable so it doesn't penalise the score.
    if (
      control.licenseRequirement &&
      !isLicensed(context.licenses, control.licenseRequirement)
    ) {
      const licenseLabel =
        control.licenseRequirement === "entraIdP2"
          ? "Entra ID P2"
          : control.licenseRequirement === "intunePlan1"
            ? "Intune Plan 1"
            : "Entra ID P1";
      return {
        control,
        result: {
          status: "not-applicable" as CISStatus,
          detail: `Requires ${licenseLabel} license (not detected in tenant).`,
          matchingPolicies: [],
          remediation: `This control requires a ${licenseLabel} license to evaluate. Acquire the license or exclude this control from scoring.`,
        },
      };
    }

    const result = control.check(context.policies, context);

    // Name excluded apps the built-in catalogue does not know.
    for (const resource of result.excludedResources ?? []) {
      resource.name = context.servicePrincipals?.get(resource.name.toLowerCase())?.displayName ?? resource.name;
    }

    // Generic near-miss detection for failed checks - if the check
    // didn't already provide check-specific near-misses, scan all
    // policies individually to find disabled/partial matches.
    if (result.status === "fail" && !result.nearMissPolicies?.length) {
      const nearMisses = detectNearMissPolicies(control, context);
      if (nearMisses.length > 0) {
        result.nearMissPolicies = nearMisses;
      }
    }

    return { control, result };
  });

  // Supplementary controls are extra CA hardening not part of the official
  // CIS v8 §5.2.2 set - they are evaluated and shown, but excluded from the
  // headline counts and the alignment score.
  const official = results.filter((r) => !r.control.supplementary);

  const passCount = official.filter((r) => r.result.status === "pass").length;
  const failCount = official.filter((r) => r.result.status === "fail").length;
  const manualCount = official.filter(
    (r) => r.result.status === "manual"
  ).length;
  const notApplicableCount = official.filter(
    (r) => r.result.status === "not-applicable"
  ).length;

  // Manual controls count as 0.5 in both numerator and denominator so they
  // reduce the score proportionally (same as the composite pillar calculation).
  const scorable = official.filter(
    (r) => r.result.status !== "not-applicable"
  );
  const weightedPassed = passCount + manualCount * 0.5;
  const alignmentScore =
    scorable.length > 0
      ? Math.round((weightedPassed / scorable.length) * 100)
      : 0;

  return {
    controls: results,
    passCount,
    failCount,
    manualCount,
    notApplicableCount,
    totalControls: official.length,
    alignmentScore,
    benchmarkVersion: "8.0.0",
    checked: {
      policies: tenant.policies.length,
      planRules: tenant.policyPlans ? context.policies.length - tenant.policies.length : null,
    },
  };
}
