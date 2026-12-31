/**
 * Conditional Access Policy Analyzer Engine
 *
 * Evaluates CA policies against best practices derived from:
 *   - Fabian Bader's "Conditional Access bypasses" research
 *   - EntraScopes.com FOCI family data
 *   - Microsoft documentation
 *   - Swiss-cheese defense model principles
 */

import {
  AppliedCaPolicy,
  ConditionalAccessPolicy,
  NamedLocation,
  ServicePrincipal,
  TenantContext,
  targetsDeviceCodeFlow,
} from "./graph-client";
import { PolicyAppImpact } from "./policy-app-impact";
import { CISAlignmentResult } from "@/data/cis-benchmarks";
import { TemplateAnalysisResult } from "./template-matcher";
import { isFociApp, getFociApp } from "@/data/foci-families";
import {
  CA_IMMUNE_RESOURCE_MAP,
  DEVICE_REGISTRATION_RESOURCE,
  WELL_KNOWN_APP_MAP,
  CA_BYPASS_APPS,
} from "@/data/ca-bypass-database";
import { APP_DESCRIPTION_MAP } from "@/data/app-descriptions";
import {
  checkPolicyExclusions,
  ExclusionFinding,
} from "@/data/known-exclusions";
import { ADMIN_ROLE_IDS } from "@/data/policy-templates";
import { matchesManagedPolicyName } from "@/data/microsoft-managed-policies";
import { assessPhishingResistantStrength, policyUsesPhishingResistant } from "./phishing-resistant";
import { describeUserAction, targetsAccountRecovery } from "./user-actions";
import { describeAuthenticationFlows, describeTermsOfUse, summarizeGuestsOrExternalUsers } from "./condition-labels";
import { hasAgentContext, policyTargetsUsers, targetsAgentIdentities } from "./policy-scope";
import { EMERGENCY_ACCESS_NAME, includedEmergencyAccess, planRulesAsPolicies } from "./plan-rules";
import { blocksEverything, dedicatedProtectionIntent, targetsOnlyGlobalAdmins, type ProtectionIntent } from "./protection-policies";

const plural = (n: number, one: string, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;

// ─── Finding Types ───────────────────────────────────────────────────────────

export type Severity = "critical" | "high" | "medium" | "low" | "info";

export interface ExcludedAppDetail {
  appId: string;
  displayName: string;
  purpose: string;
  exclusionReason: string;
  risk: string;
}

/** An app found in the sign-in logs that has no service principal. */
export interface DiscoveredAppDetail {
  appId: string;
  displayName: string;
  signInCount: number;
  seenIn?: string;
  lastSeen?: string;
  requestId?: string;
  userPrincipalName?: string;
  ipAddress?: string;
  clientAppUsed?: string;
  resourceId?: string;
  resourceDisplayName?: string;
  conditionalAccessStatus?: string;
  errorCode?: number;
  failureReason?: string;
  observedBlocked?: boolean;
  isWorkloadIdentity: boolean;
  logQueryUrl: string;
  /** What Entra recorded on the representative sign-in - evidence, not prediction. */
  observedPolicies?: AppliedCaPolicy[];
  /** What would happen once the service principal exists. */
  predictedImpact: PolicyAppImpact[];
  severity: Severity;
  bypassNote?: string;
  baselineNote?: string;
  phantomExclusionPolicies: string[];
  evidenceMissing: boolean;
  /** Tenant-owned service principals with the same display name but a different app ID. */
  sameNameServicePrincipals?: { appId: string; displayName: string }[];
  /** Explains recorded impact separately from hypothetical policy activation. */
  evidenceNote?: string;
}

export interface Finding {
  id: string;
  policyId: string;
  policyName: string;
  severity: Severity;
  category: string;
  title: string;
  description: string;
  recommendation: string;
  kind?: "issue" | "coverage";
  documentationUrl?: string;
  /** Optional list of related app/resource IDs for cross-referencing */
  relatedIds?: string[];
  /** Detailed per-app info for consolidated exclusion findings */
  excludedApps?: ExcludedAppDetail[];
  discoveredApps?: DiscoveredAppDetail[];
  /** Set when the user can confirm this as an intentional protection policy. */
  confirmKey?: string;
  confirmed?: boolean;
}

export interface AnalysisResult {
  tenantSummary: TenantSummary;
  policyResults: PolicyResult[];
  findings: Finding[];
  exclusionFindings: ExclusionFinding[];
  overallScore: number; // 0-100
}

export interface TenantSummary {
  totalPolicies: number;
  enabledPolicies: number;
  reportOnlyPolicies: number;
  disabledPolicies: number;
  totalFindings: number;
  criticalFindings: number;
  highFindings: number;
  mediumFindings: number;
  lowFindings: number;
  infoFindings: number;
}

export interface PolicyResult {
  policy: ConditionalAccessPolicy;
  findings: Finding[];
  visualization: PolicyVisualization;
}

// ─── Composite Score ─────────────────────────────────────────────────────────

export interface CompositeScoreResult {
  /** Overall 0-100 score */
  overall: number;
  /** CIS alignment component */
  cisScore: number;
  cisMax: number;
  /** Template coverage component */
  templateScore: number;
  templateMax: number;
  /** Configuration quality component (finding deductions) */
  configScore: number;
  configMax: number;
  /** Human-readable letter grade */
  grade: string;
}

// ─── Visualization Model ─────────────────────────────────────────────────────

export interface PolicyVisualization {
  targetUsers: string;
  targetApps: string;
  conditions: string[];
  grantControls: string[];
  sessionControls: string[];
  state: string;
}

// ─── Main Analyzer ───────────────────────────────────────────────────────────

let findingCounter = 0;
function nextFindingId(): string {
  return `F-${String(++findingCounter).padStart(4, "0")}`;
}

export function analyzeAllPolicies(tenant: TenantContext): AnalysisResult {
  findingCounter = 0;
  const findings: Finding[] = [];
  const policyResults: PolicyResult[] = [];
  // Policy plan rules enforce like policies, so they get the same checks.
  const planRules = planRulesAsPolicies(tenant.policyPlans);
  const context: TenantContext = { ...tenant, policies: [...tenant.policies, ...planRules] };

  // Identify break-glass candidate once for use in per-policy checks
  const breakGlass = identifyBreakGlass(context);

  for (const policy of context.policies) {
    const policyFindings: Finding[] = [];

    // Run all checks
    policyFindings.push(
      ...checkFociExclusions(policy),
      ...checkResourceExclusion(policy, context),
      ...checkCAImmuneResources(policy),
      ...checkGrantControlOperator(policy),
      ...checkDeviceRegistrationBypass(policy, context),
      ...checkServicePrincipalExclusions(policy, context),
      ...checkBaselineEnforcement(policy, context),
      ...checkMissingMFA(policy),
      ...checkAllUsersAllApps(policy, breakGlass),
      ...checkReportOnlyState(policy),
      ...checkSessionControls(policy),
      ...checkLocationConditions(policy, context),
      ...checkLegacyAuth(policy),
      ...checkCABypassApps(policy, context),
      ...checkUserAgentBypass(policy, context),
      ...checkMicrosoftManagedPolicy(policy),
      ...checkPrivilegedRoleExclusions(policy, context),
      ...checkGuestExternalUserExclusions(policy, context),
      ...checkGuestRiskRemediation(policy),
      ...checkCredentialRegistrationConstraints(policy, context),
      ...checkGuestAuthenticationStrength(policy, context),
      ...checkPhishingResistantRecovery(policy, context),
      ...checkProtectedActions(policy, context),
      ...offerAdminProtectionConfirmation(policy, checkBreakGlassPerPolicy(policy, breakGlass, context)),
      ...checkDeviceCodeTeamsExceptions(policy, context)
    );

    findings.push(...policyFindings);

    // Plan rules are listed on the Policy Plans tab, not the Policies tab.
    if (planRules.includes(policy)) continue;
    policyResults.push({
      policy,
      findings: policyFindings,
      visualization: buildVisualization(policy, context),
    });
  }

  findings.push(...checkPlanSharedEmergencyAccess(context, breakGlass));
  findings.push(...checkPlanSharedExclusion(context, breakGlass));

  // Tenant-wide checks
  findings.push(...checkTenantWideGaps(context));
  const hasAssistiveUserRiskPolicy = context.policies.some((policy) =>
    policy.state !== "disabled" && policyTargetsUsers(policy) && Boolean(policy.conditions.agentIdRiskLevels)
  );
  const hasUserScopedAssistivePolicy = context.policies.some((policy) =>
    policy.state !== "disabled" && policyTargetsUsers(policy) && hasAgentContext(policy)
  );
  if ((context.licenses.hasAgent365 === true || hasAssistiveUserRiskPolicy) && !hasUserScopedAssistivePolicy) {
    findings.push({
      id: nextFindingId(),
      policyId: "tenant-wide",
      policyName: "Tenant-Wide Analysis",
      severity: "info",
      category: "Assistive Agents",
      title: "Assistive-agent protection: coverage unverified",
      description: "No active standalone policy with agent-context selectors was found in the collected data. " +
        "Older exports or API responses may omit preview fields. " +
        "This does not prove that assistive-agent protection is absent.",
      recommendation: "Review the Entra assistive-agent setting and policy plans; consider Microsoft's high-risk block example in report-only. " +
        "Verify licensing, agent identity, WAM for supported local Windows scenarios, and sign-in evidence before enforcement.",
      documentationUrl: "https://learn.microsoft.com/en-us/entra/identity/conditional-access/policy-assistive-agents",
    });
  }

  // If tenant-level conditionalAccess settings were populated during graph
  // collection, surface a tenant-wide informational finding describing the
  // baseline enforcement status so operators see whether enforcement is
  // enabled, disabled, custom, or unset. `conditionalAccessSettings` is
  // undefined only if the fetch itself failed (permissions/network); it is
  // an object with `advancedSettings: null` when the tenant simply has no
  // selection saved yet - both cases are handled below.
  const casettings = context.conditionalAccessSettings;
  const advanced = casettings?.advancedSettings ?? null;
  const baselineScope = advanced?.baselineScopes?.resourceAppId ?? null;
  if (casettings !== undefined && casettings !== null && "advancedSettings" in casettings) {
    let title = "Conditional Access baseline enforcement";
    let desc = "Baseline enforcement setting not present (not collected).";
    const severity: Severity = "info";

    if (baselineScope == null) {
      title = "Baseline enforcement status: unset / not selected";
      desc =
        "Conditional Access advanced settings include no baseline enforcement selection (advancedSettings.baselineScopes is null). " +
        "No explicit selection is returned. This does not establish whether automatic baseline-scope enforcement is active; review Baseline scopes settings and sign-in audience evidence.";
    } else if (String(baselineScope).toLowerCase() === "00000000-0000-0000-0000-000000000000") {
      title = "Baseline enforcement: explicitly disabled";
      desc =
        "Tenant Conditional Access settings indicate baseline enforcement is explicitly disabled (resourceAppId = 00000000-0000-0000-0000-000000000000). " +
        "Low-privilege scopes will not be automatically enforced by the baseline audience.";
    } else if (String(baselineScope).toLowerCase() === "00000002-0000-0000-c000-000000000000") {
      title = "Baseline enforcement: enabled for Windows Azure AD (Azure AD Graph)";
      desc =
        "Tenant Conditional Access is configured to enforce baseline scopes using the Windows Azure AD enforcement audience (00000002-0000-0000-c000-000000000000). " +
        "Low-privilege scope enforcement behavior will apply to policies as they evaluate these scopes.";
    } else {
      title = "Baseline enforcement: enabled for custom app";
      desc =
        `Tenant Conditional Access baseline enforcement is configured for a custom app (resourceAppId = ${baselineScope}). ` +
        "A custom audience can retain legacy behavior for policies that exclude it. Review the intended policy-specific exemptions.";
    }

    findings.push({
      id: nextFindingId(),
      policyId: "",
      policyName: "",
      severity,
      category: "Baseline Enforcement",
      title,
      description: desc,
      recommendation:
        "Review Baseline scopes settings and sign-in audiences. Improved enforcement can apply through existing All resources policies; a dedicated Azure AD Graph policy is not universally required.",
    });
  }

  // MS Learn documented exclusion checks
  const exclusionFindings: ExclusionFinding[] = context.policies.flatMap((p) =>
    checkPolicyExclusions(p, context.authStrengthPolicies, context.eamState, context)
  );

  // Promote high-impact findings and selected informational reviews.
  for (const ef of exclusionFindings) {
    // The "All resources" low-privilege scope change is already surfaced once by
    // the tenant-wide Low-Privilege Scope Enforcement check; don't also promote
    // the documented-exclusion entry into the main list (it remains visible in
    // the exclusion-findings view).
    if (ef.exclusion.id === "all-resources-exclusion-change") continue;
    if (ef.exclusion.severity === "critical" || ef.exclusion.severity === "high" ||
        ef.exclusion.id === "assistive-agent-context-review" ||
        ef.exclusion.id === "custom-controls-retirement") {
      const promoted: Finding = {
        id: nextFindingId(),
        policyId: ef.policyId,
        policyName: ef.policyName,
        severity: ef.exclusion.severity,
        category: "MS Learn: Documented Exclusion",
        title: ef.exclusion.title,
        description: ef.result.detail,
        recommendation: ef.exclusion.remediation,
        documentationUrl: ef.exclusion.docUrl,
        relatedIds: ef.result.impactedResources,
      };
      findings.push(promoted);
      // Also surface inline on the policy card
      const pr = policyResults.find((r) => r.policy.id === ef.policyId);
      if (pr) pr.findings.push(promoted);
    }
  }

  unscoreMicrosoftManagedRules(context, findings, policyResults);

  const summary = buildSummary(tenant, findings);
  const overallScore = calculateScore(summary);

  return { tenantSummary: summary, policyResults, findings, exclusionFindings, overallScore };
}

/**
 * Microsoft owns the rules in its managed plans, so their findings are reported
 * but not scored. A missing break-glass exclusion on a rule that is On still
 * counts, because exclusions can be edited per rule.
 */
function unscoreMicrosoftManagedRules(
  context: TenantContext,
  findings: Finding[],
  policyResults: PolicyResult[]
): void {
  const managed = new Map<string, string>(
    (context.policyPlans ?? [])
      .filter((plan) => plan.templateId)
      .flatMap((plan) => plan.rules
        .filter((rule) => /^microsoft[- ]managed\b/i.test(rule.displayName))
        .map((rule) => [`${plan.id}/${rule.id}`, rule.state] as const))
  );
  const unscored = (f: Finding): Finding => {
    const state = managed.get(f.policyId);
    if (!state || f.severity === "info") return f;
    if (state === "enabled" && /break-glass/i.test(`${f.category} ${f.title}`)) return f;
    return {
      ...f,
      severity: "info",
      confirmKey: undefined,
      title: `${f.title} (Microsoft-managed, not scored)`,
      description: `${f.description}\n\nMicrosoft manages this rule, so it does not affect your score.`,
    };
  };
  findings.splice(0, findings.length, ...findings.map(unscored));
  for (const result of policyResults) result.findings = result.findings.map(unscored);
}

/** A rule added to a plan later only inherits break-glass protection from the shared conditions. */
function checkPlanSharedExclusion(
  context: TenantContext,
  breakGlass: BreakGlassCandidate | null
): Finding[] {
  if (!breakGlass) return [];
  const field = breakGlass.type === "user" ? "Users" : "Groups";
  return (context.policyPlans ?? [])
    .filter((plan) => !plan.templateId)
    .filter((plan) => {
      const users = plan.sharedConditions?.users;
      return ![...(users?.[`exclude${field}`] ?? []), ...(users?.[`include${field}`] ?? [])].includes(breakGlass.id);
    })
    .map((plan) => ({
      id: nextFindingId(),
      policyId: plan.id,
      policyName: plan.displayName,
      severity: "info",
      category: "Break-Glass",
      title: "Policy plan does not exclude break-glass in its shared conditions",
      description:
        "Rules can exclude emergency access one at a time, but a new rule added to this plan would not be protected.",
      recommendation:
        `Add the break-glass ${breakGlass.type} to the plan's shared conditions under Excluded ${field.toLowerCase()}.`,
    }));
}

// ─── Check: FOCI Family Exclusions ───────────────────────────────────────────

function checkFociExclusions(policy: ConditionalAccessPolicy): Finding[] {
  const findings: Finding[] = [];
  if (policy.state === "disabled") return findings;
  const excluded = policy.conditions.applications.excludeApplications;

  for (const appId of excluded) {
    if (isFociApp(appId) && applicationExclusionScope(policy, appId) === "targeted") {
      const app = getFociApp(appId)!;
      findings.push({
        id: nextFindingId(),
        policyId: policy.id,
        policyName: policy.displayName,
        severity: "medium",
        category: "FOCI Token Sharing",
        title: `Excluded resource "${app.displayName}" matches a FOCI client`,
        description:
          `This policy targets and excludes resource "${app.displayName}" (${appId}); its ID also appears in the ` +
          "FOCI client research catalog. Conditional Access evaluates the requested resource, not simply the client ID. " +
          "A FOCI catalog match does not establish that other family resources are excluded or that a bypass occurred. " +
          "Other policies may still apply.",
        recommendation:
          "Review the business need for this resource exclusion, the requested resources and other applicable policies. " +
          "Use sign-in evidence and test changes in report-only before modifying an exclusion.",
        relatedIds: [appId],
      });
    }
  }

  return findings;
}

// ─── Check: Resource Exclusion - Low-Privilege Scope Enforcement (March 2026) ─
// Consolidated into the tenant-wide "Low-Privilege Scope Enforcement" check in
// checkTenantWideGaps, which reports a single rollup across all affected
// policies (and adjusts severity based on Azure AD Graph coverage). This
// per-policy check previously duplicated that finding - plus the MS Learn
// "all-resources-exclusion-change" documented-exclusion entry - producing the
// same concern up to three times for one policy. No longer fires per-policy.

function checkResourceExclusion(
  _policy: ConditionalAccessPolicy,
  _context: TenantContext
): Finding[] {
  return [];
}

// ─── Check: CA-Immune Resources ──────────────────────────────────────────────
// Moved to tenant-wide check - no longer fires per-policy

function checkCAImmuneResources(
  _policy: ConditionalAccessPolicy
): Finding[] {
  return [];
}

// ─── Check: Grant Control Operator (AND vs OR) ──────────────────────────────

/**
 * Controls that are considered equivalent strength when combined with OR.
 * An OR *between members of the same group* is a Microsoft-recommended pattern
 * (e.g. "require compliant device OR hybrid joined device"), not a
 * "weakest control wins" weakness - there is no weaker control to downgrade to.
 * Controls not listed here (mfa, passwordChange, …) are treated as their own
 * distinct strength tier so mixing them with anything still flags.
 */
const EQUIVALENT_STRENGTH_GROUPS: Record<string, string> = {
  compliantDevice: "device-trust",
  domainJoinedDevice: "device-trust",
  approvedApplication: "app-protection",
  compliantApplication: "app-protection",
};

/** Human-friendly labels for built-in grant controls used in finding text. */
const GRANT_CONTROL_LABELS: Record<string, string> = {
  mfa: "Require MFA",
  compliantDevice: "Require compliant device",
  domainJoinedDevice: "Require Microsoft Entra hybrid joined device",
  approvedApplication: "Require approved client app",
  compliantApplication: "Require app protection policy",
  passwordChange: "Require password change",
};

function labelControl(c: string): string {
  return GRANT_CONTROL_LABELS[c] ?? c;
}

function checkGrantControlOperator(
  policy: ConditionalAccessPolicy
): Finding[] {
  const findings: Finding[] = [];
  const grant = policy.grantControls;

  // Note: disabled/report-only policies are still evaluated here (not
  // skipped) so admins see the potential impact if the policy were turned on.
  if (!grant || grant.operator !== "OR") return findings;

  // "block" is terminal and never combined meaningfully with other controls;
  // evaluate the OR only across the non-block controls.
  const controls = grant.builtInControls.filter((c) => c !== "block");
  if (controls.length <= 1) return findings;

  // Determine how many distinct strength tiers the OR spans. Controls in a
  // known equivalence group collapse to that group's name; anything else is
  // its own tier keyed by the control itself.
  const groupOf = (c: string) => EQUIVALENT_STRENGTH_GROUPS[c] ?? `unique:${c}`;
  const distinctGroups = new Set(controls.map(groupOf));
  const soleGroup = distinctGroups.size === 1 ? [...distinctGroups][0] : null;
  // A single group (all device-trust or all app-protection) is the classic
  // accepted pattern. An OR spanning BOTH groups - e.g. "compliant device OR
  // app protection policy" - is also accepted: it's Microsoft's recommended
  // MDM-or-MAM pattern for mobile/BYOD (managed device satisfies compliance,
  // unmanaged BYOD satisfies MAM instead). Both are management-based controls;
  // neither is a "weaker" fallback for the other.
  const isManagedAccessOnly = [...distinctGroups].every(
    (g) => g === "device-trust" || g === "app-protection"
  );
  const isAcceptedEquivalentOr = soleGroup !== null || isManagedAccessOnly;

  const labels = controls.map(labelControl);

  if (isAcceptedEquivalentOr) {
    // OR between controls of equivalent strength - no weakest-link downgrade.
    const spansBothGroups = soleGroup === null && isManagedAccessOnly;
    findings.push({
      id: nextFindingId(),
      policyId: policy.id,
      policyName: policy.displayName,
      severity: "info",
      category: "Swiss Cheese Model",
      title: 'Grant controls use "OR" between equivalent-strength controls - accepted pattern',
      description:
        `This policy requires ${labels.join(" OR ")}. ` +
        `Although it uses the OR operator, all controls are management-based controls of equivalent strength, ` +
        `so there is no "weakest control" for an attacker to downgrade to.\n\n` +
        (spansBothGroups
          ? `Requiring a **compliant/hybrid-joined device OR an approved app/app protection policy** is ` +
            `Microsoft's recommended MDM-or-MAM pattern for mobile and BYOD scenarios: a managed device satisfies ` +
            `compliance, and an unmanaged BYOD device satisfies app protection instead. Both paths enforce ` +
            `management-based control of equivalent strength - neither is a weaker fallback for the other.`
          : soleGroup === "device-trust"
          ? `Requiring a **compliant device OR a Microsoft Entra hybrid joined device** is a Microsoft-recommended ` +
            `way to require a managed, trusted device while supporting both Intune-managed and hybrid-joined ` +
            `estates. Both controls enforce device trust - neither is weaker than the other.`
          : `Requiring an **approved client app OR an app protection policy** is Microsoft's recommended mobile ` +
            `application management (MAM) pattern. Both controls enforce app-level protection of equivalent strength.`),
      recommendation:
        "No change required - this OR is between controls of equivalent strength and does not weaken the policy. " +
        "If you intend these device/app controls to be layered on top of MFA, add MFA as a separate policy or as an " +
        "AND condition; do not rely on this policy alone for the MFA layer.",
    });
    return findings;
  }

  // Mixed strength tiers - a weaker control can satisfy the policy in place of a
  // stronger one, which is the genuine "weakest control is effective" weakness.
  findings.push({
    id: nextFindingId(),
    policyId: policy.id,
    policyName: policy.displayName,
    severity: "high",
    category: "Swiss Cheese Model",
    title: 'Grant controls use "OR" - weakest control is effective',
    description:
      `This policy requires ${labels.join(" OR ")}. ` +
      `With the OR operator across controls of differing strength, only the WEAKEST control needs to be ` +
      `satisfied - an attacker satisfies the easiest one and skips the rest. ` +
      `This contradicts the Swiss cheese model of layered security.`,
    recommendation:
      'Change the operator to "AND" so ALL controls must be satisfied, or ' +
      "split into separate policies each requiring a single control. " +
      "Per Fabian Bader: use AND, not OR, for grant controls of differing strength.",
  });

  return findings;
}

// ─── Check: Device Registration Bypass ───────────────────────────────────────

/** User action targeting device registration/join (only MFA/TOU controls apply). */
const REGISTER_DEVICE_ACTION = "urn:user:registerdevice";

/** Whether a policy requires MFA or an authentication strength. */
function policyRequiresMfa(policy: ConditionalAccessPolicy): boolean {
  const g = policy.grantControls;
  return !!g && (g.builtInControls.includes("mfa") || g.authenticationStrength != null);
}

function checkDeviceRegistrationBypass(
  policy: ConditionalAccessPolicy,
  context: TenantContext
): Finding[] {
  const findings: Finding[] = [];
  if (policy.state === "disabled") return findings;

  const apps = policy.conditions.applications;
  const grant = policy.grantControls;
  const locations = policy.conditions.locations;

  // The Device Registration Service is only reachable by a policy that targets
  // it explicitly (via the register-device user action or the DRS resource) or
  // that targets "All" apps. A policy scoped to other specific apps or user
  // actions cannot affect device registration at all - so it can't be a
  // registration bypass. (Note: "AllAgentIdResources" etc. are NOT "All".)
  const explicitlyTargetsRegistration =
    apps.includeApplications.includes(DEVICE_REGISTRATION_RESOURCE.resourceId) ||
    apps.includeUserActions.includes(REGISTER_DEVICE_ACTION);
  const targetsAllApps = apps.includeApplications.includes("All");
  if (!explicitlyTargetsRegistration && !targetsAllApps) return findings;

  const usesLocationCondition =
    !!locations &&
    (locations.includeLocations.length > 0 || locations.excludeLocations.length > 0);
  const requiresCompliantDevice =
    grant?.builtInControls.includes("compliantDevice") ||
    grant?.builtInControls.includes("domainJoinedDevice");

  // Only location/device-compliance controls are ignored by the DRS. If the
  // policy uses neither, there is nothing the DRS would silently skip.
  if (!usesLocationCondition && !requiresCompliantDevice) return findings;

  // The DRS *does* honor MFA / authentication strength. If this policy already
  // requires MFA, device registration is protected by it - no bypass.
  if (policyRequiresMfa(policy)) return findings;

  // The documented mitigation is a dedicated policy requiring MFA/auth-strength
  // for the register-device user action (or the DRS resource). If such an
  // enabled policy exists, device registration is already protected - the
  // location/compliance limitation of THIS policy is moot.
  const hasRegistrationMfaPolicy = context.policies.some((p) => {
    if (p.id === policy.id || p.state === "disabled") return false;
    const pa = p.conditions.applications;
    const coversRegistration =
      pa.includeUserActions.includes(REGISTER_DEVICE_ACTION) ||
      pa.includeApplications.includes(DEVICE_REGISTRATION_RESOURCE.resourceId);
    return coversRegistration && policyRequiresMfa(p);
  });
  if (hasRegistrationMfaPolicy) return findings;

  // Genuine gap: the policy leans on controls the DRS ignores, requires no MFA
  // itself, and no dedicated registration-MFA policy exists.
  const blocks = grant?.builtInControls.includes("block");
  const issues: string[] = [];
  if (usesLocationCondition) issues.push("location-based conditions");
  if (requiresCompliantDevice) issues.push("a compliant/hybrid-joined device requirement");

  // Explicitly targeting registration with non-MFA controls is a clear
  // misconfiguration (High). Merely covering it incidentally via "All apps" is
  // a lower-confidence gap (Medium).
  const severity: Severity = explicitlyTargetsRegistration ? "high" : "medium";

  const framing = blocks
    ? `This policy blocks access using ${issues.join(" and ")}, but those conditions are NOT evaluated for the ` +
      `Device Registration Service (${DEVICE_REGISTRATION_RESOURCE.resourceId}). Device registration is therefore ` +
      `not covered by this block and can still occur (for example from an untrusted location).`
    : `This policy relies on ${issues.join(" and ")} to grant access, but those controls are NOT evaluated for the ` +
      `Device Registration Service (${DEVICE_REGISTRATION_RESOURCE.resourceId}) - only MFA / authentication strength is.`;

  findings.push({
    id: nextFindingId(),
    policyId: policy.id,
    policyName: policy.displayName,
    severity,
    category: "Device Registration Bypass",
    title: explicitlyTargetsRegistration
      ? "Device registration protected only by controls the service ignores"
      : "Device Registration Service not covered by this policy's controls",
    description:
      `${framing} The DRS only honors MFA grant controls (MSRC VULN-153600 - confirmed by-design by Microsoft). ` +
      `No separate enabled policy was found that requires MFA or authentication strength for the register-device ` +
      `user action, so device registration currently has no working control from this policy.`,
    recommendation:
      'Create (or enable) a dedicated policy that requires MFA or authentication strength for the ' +
      '"Register or join devices" user action. Do not rely on location or device compliance to protect device enrollment.',
    relatedIds: [DEVICE_REGISTRATION_RESOURCE.resourceId],
  });

  return findings;
}

// ─── Check: Service Principal Exclusions ─────────────────────────────────────

/**
 * Built-in Conditional Access application *groups*. These appear in include/
 * exclude lists as string identifiers (not GUIDs) and are not service
 * principals, so they are absent from the SP list and app catalog. Recognize
 * them so they aren't mislabeled as "unrecognized app IDs".
 */
const CA_APP_GROUP_ALIASES: Record<string, { displayName: string; purpose: string }> = {
  office365: {
    displayName: "Office 365 (app group)",
    purpose:
      "Built-in Conditional Access application group covering the core Office 365 services " +
      "(Exchange Online, SharePoint Online, Teams, and related apps).",
  },
  microsoftadminportals: {
    displayName: "Microsoft Admin Portals (app group)",
    purpose:
      "Built-in Conditional Access application group covering the Microsoft admin portals " +
      "(Microsoft Entra admin center, Microsoft 365 admin center, Azure portal, and others).",
  },
};

// Microsoft-documented resource IDs, not the backend services portals call.
// https://learn.microsoft.com/entra/identity/conditional-access/concept-conditional-access-cloud-apps#microsoft-admin-portals
const ADMIN_PORTAL_RESOURCES = new Set([
  "497effe9-df71-4043-a8bb-14cf78c4b63b",
  "c44b4083-3bb0-49c1-b47d-974e53cbdf3c",
  "00000006-0000-0ff1-ce00-000000000000",
  "80ccca67-54bd-44ab-8625-4b79c4dc7775",
]);
const AZURE_MANAGEMENT_GROUP = "797f4846-ba00-4fd7-ba43-dac1f8f63013";
const APP_ID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

function applicationExclusionScope(
  policy: ConditionalAccessPolicy,
  excludedId: string
): "targeted" | "not-targeted" | "unknown" {
  const apps = policy.conditions.applications;
  const included = apps.includeApplications.map((id) => id.toLowerCase());
  const excluded = excludedId.toLowerCase();
  if (apps.applicationFilter?.rule) return "unknown";
  if (included.length === 0) {
    return apps.includeUserActions.length || apps.includeAuthenticationContextClassReferences?.length
      ? "not-targeted" : "unknown";
  }
  if (included.every((id) => id === "none")) return "not-targeted";
  if (included.includes("all") || included.includes(excluded) || excluded === "all") return "targeted";

  const isAdminGroup = excluded === "microsoftadminportals";
  if (isAdminGroup && included.some((id) => ADMIN_PORTAL_RESOURCES.has(id))) return "targeted";
  if (included.includes("microsoftadminportals") && ADMIN_PORTAL_RESOURCES.has(excluded)) return "targeted";

  if (
    included.some((id) => id === "office365" || id === AZURE_MANAGEMENT_GROUP ||
      (!APP_ID_PATTERN.test(id) && id !== "microsoftadminportals" && id !== "none")) ||
    excluded === "office365" || excluded === AZURE_MANAGEMENT_GROUP ||
    (!APP_ID_PATTERN.test(excluded) && !isAdminGroup)
  ) return "unknown";

  return "not-targeted";
}

const AUTHENTICATOR_REGISTRATION_APP = "6aa00308-ea33-4caa-90d6-ae905d8cb51b";
const SHAREPOINT_APP = "00000003-0000-0ff1-ce00-000000000000";
const WINDOWS_AZURE_AD_APP = "00000002-0000-0000-c000-000000000000";
const GUEST_ALLOWLIST_APPS = new Set([
  "office365", SHAREPOINT_APP, WINDOWS_AZURE_AD_APP,
  "00000012-0000-0000-c000-000000000000", "1b912ec3-a9dd-4c4d-a53e-76aa7adb28d7",
  "ea890292-c8c8-4433-b5ea-b09d0668e1a6", "0000000c-0000-0000-c000-000000000000",
  "65d91a3d-ab74-42e6-8a2f-0add61688c74", "4660504c-45b3-4674-a709-71951a6b0763",
  "2793995e-0a7d-40d7-bd35-6968ba142197", "8c59ead7-d703-4a27-9e55-c96a0054c8d2",
  "19db86c3-b2b9-44cc-b339-36da233a3be2",
]);

function isExpectedRegistrationExclusion(policy: ConditionalAccessPolicy, id: string): boolean {
  return id.toLowerCase() === AUTHENTICATOR_REGISTRATION_APP &&
    policy.conditions.applications.includeApplications.some((app) => app.toLowerCase() === "all") &&
    !policy.grantControls?.builtInControls.includes("block") &&
    Boolean(policy.grantControls?.authenticationStrength ||
      policy.grantControls?.builtInControls.includes("compliantApplication"));
}

function guestAllowListCandidate(policy: ConditionalAccessPolicy): boolean {
  const { users, applications } = policy.conditions;
  const grant = policy.grantControls;
  const namedUsers = users.includeUsers.filter((id) =>
    !["none", "guestsorexternalusers"].includes(id.toLowerCase()));
  return Boolean(grant && grant.builtInControls.length === 1 &&
    grant.builtInControls[0] === "block" && !grant.authenticationStrength &&
    !grant.customAuthenticationFactors.length && !grant.termsOfUse.length &&
    applications.includeApplications.some((id) => id.toLowerCase() === "all") &&
    applications.excludeApplications.length && !applications.applicationFilter &&
    !users.includeUsers.some((id) => id.toLowerCase() === "all") &&
    !users.includeGroups.length && !users.includeRoles.length &&
    (namedUsers.length || users.includeGuestsOrExternalUsers ||
      users.includeUsers.some((id) => id.toLowerCase() === "guestsorexternalusers")));
}

function guestCompanionCoversUsers(block: ConditionalAccessPolicy, companion: ConditionalAccessPolicy): boolean {
  const source = block.conditions.users;
  const target = companion.conditions.users;
  const lower = (ids: string[]) => ids.map((id) => id.toLowerCase());
  for (const [sourceExcluded, targetExcluded] of [
    [source.excludeUsers, target.excludeUsers],
    [source.excludeGroups, target.excludeGroups],
    [source.excludeRoles, target.excludeRoles],
  ]) {
    const excluded = new Set(lower(sourceExcluded));
    if (targetExcluded.some((id) => !excluded.has(id.toLowerCase()))) return false;
  }
  if (target.excludeGuestsOrExternalUsers) return false;
  const targetUsers = lower(target.includeUsers);
  const sourceUsers = lower(source.includeUsers).filter((id) => id !== "none");
  if (!targetUsers.includes("all")) {
    if (sourceUsers.some((id) => id !== "guestsorexternalusers" && !targetUsers.includes(id))) return false;
    if (source.includeGuestsOrExternalUsers || sourceUsers.includes("guestsorexternalusers")) {
      if (!targetUsers.includes("guestsorexternalusers")) {
        const from = guestTypeSelection(source.includeGuestsOrExternalUsers);
        const to = guestTypeSelection(target.includeGuestsOrExternalUsers);
        if (!from.types.length || !to.allTenants || !from.types.every((type) => to.types.includes(type))) return false;
      }
    }
  }
  return true;
}

function guestCompanionCoversApp(block: ConditionalAccessPolicy, companion: ConditionalAccessPolicy, app: string): boolean {
  const conditions = companion.conditions;
  const grant = companion.grantControls;
  if (companion.state !== "enabled" || !grant || grant.builtInControls.includes("block") ||
      hasAgentContext(companion) || targetsAgentIdentities(companion) ||
      !(grant.builtInControls.includes("mfa") || grant.authenticationStrength) ||
      (grant.operator === "OR" && (grant.builtInControls.some((control) => control !== "mfa") ||
        grant.customAuthenticationFactors.length > 0 || grant.termsOfUse.length > 0)) ||
      conditions.locations || conditions.platforms || conditions.devices || conditions.authenticationFlows ||
      conditions.userRiskLevels.length || conditions.signInRiskLevels.length ||
      conditions.servicePrincipalRiskLevels?.length || conditions.insiderRiskLevels ||
      conditions.clientAppTypes.some((type) => type.toLowerCase() !== "all") ||
      !guestCompanionCoversUsers(block, companion)) return false;
  const applications = conditions.applications;
  if (applications.applicationFilter || applications.includeUserActions.length ||
      applications.includeAuthenticationContextClassReferences.length ||
      applications.excludeApplications.some((id) =>
        id.toLowerCase() === app || (app === SHAREPOINT_APP && id.toLowerCase() === "office365"))) return false;
  return applications.includeApplications.some((id) =>
    ["all", app].includes(id.toLowerCase()) ||
    (app === SHAREPOINT_APP && id.toLowerCase() === "office365"));
}

function checkPhishingResistantRecovery(policy: ConditionalAccessPolicy, context: TenantContext): Finding[] {
  if (policy.state === "disabled" || !policyUsesPhishingResistant(policy, context) ||
      !assessPhishingResistantStrength(policy, context).tapAllowed) return [];
  return [{
    id: nextFindingId(), policyId: policy.id, policyName: policy.displayName,
    severity: "info", category: "Authentication Strength",
    title: "Temporary Access Pass allowed for recovery",
    description: "TAP allowed for recovery. Limit who can issue it and keep its lifetime short.",
    recommendation: "Review TAP issuance permissions and lifetime, then test the recovery process.",
    documentationUrl: "https://learn.microsoft.com/en-us/entra/identity/authentication/howto-authentication-temporary-access-pass",
  }];
}

function checkServicePrincipalExclusions(
  policy: ConditionalAccessPolicy,
  context: TenantContext
): Finding[] {
  if (policy.state === "disabled") return [];
  const excluded = policy.conditions.applications.excludeApplications;
  const isGuestAllowList = guestAllowListCandidate(policy) &&
    excluded.some((id) => GUEST_ALLOWLIST_APPS.has(id.toLowerCase()));
  const groups: Record<"targeted" | "not-targeted" | "unknown", ExcludedAppDetail[]> = {
    targeted: [], "not-targeted": [], unknown: [],
  };
  let hasHighRisk = false;

  for (const appId of excluded) {
    if (isGuestAllowList || isExpectedRegistrationExclusion(policy, appId)) continue;
    const scope = applicationExclusionScope(policy, appId);
    if (isFociApp(appId) && scope === "targeted") continue;

    const sp = context.servicePrincipals.get(appId.toLowerCase());
    const bypassApp = CA_BYPASS_APPS.find(
      (a) => a.appId.toLowerCase() === appId.toLowerCase()
    );
    const appDesc = APP_DESCRIPTION_MAP.get(appId.toLowerCase());
    const appGroup = CA_APP_GROUP_ALIASES[appId.toLowerCase()];

    const name = appDesc?.displayName ?? sp?.displayName ?? bypassApp?.displayName ?? appGroup?.displayName ?? getFociApp(appId)?.displayName ?? appId;
    const purpose = appDesc?.purpose ?? bypassApp?.description ?? appGroup?.purpose ?? (sp ? `Service principal: ${sp.servicePrincipalType ?? "Application"}` : "Unrecognized app ID - not found in service principal list or known app catalog.");
    const reason = appDesc?.commonExclusionReason ?? "No documented exclusion reason. Review whether this exclusion is necessary.";
    const risk = appDesc?.exclusionRisk ?? (bypassApp ? "high" : "medium");

    if (scope === "targeted" && (risk === "critical" || risk === "high" || bypassApp)) hasHighRisk = true;
    groups[scope].push({
      appId,
      displayName: name,
      purpose,
      exclusionReason: scope === "targeted" ? reason : scope === "not-targeted"
        ? "This resource is not in the policy's included application targets."
        : "The policy's application group or filter membership could not be determined.",
      risk: scope === "targeted" ? risk : "info",
    });
  }

  const findings: Finding[] = [];
  const registrationExcluded = excluded.some((id) => isExpectedRegistrationExclusion(policy, id));
  const strength = policy.grantControls?.authenticationStrength;
  const strengthMethods = strength
    ? context.authStrengthPolicies.get(strength.id)?.allowedCombinations ?? strength.allowedCombinations ?? []
    : [];
  const allowsPasskey = Boolean(strength && (strengthMethods.length
    ? strengthMethods.some((method) => method.toLowerCase().split(/[,\s]+/).includes("fido2"))
    : strength.id.toLowerCase() === "00000000-0000-0000-0000-000000000004" ||
      /passkey|fido2/i.test(strength.displayName)));
  const allResources = policy.conditions.applications.includeApplications.some((id) => id.toLowerCase() === "all");
  if (registrationExcluded || (allResources && allowsPasskey)) {
    const principalPresent = context.servicePrincipals.has(AUTHENTICATOR_REGISTRATION_APP);
    findings.push({
      id: nextFindingId(), policyId: policy.id, policyName: policy.displayName,
      severity: "info", category: "App Exclusion",
      title: registrationExcluded ? "Authenticator credential registration exclusion" : "Review Authenticator passkey registration access",
      description: registrationExcluded
        ? "Microsoft Authenticator Credential Registration is excluded to help prevent credential-registration loops."
        : "An All resources passkey strength policy may block users from registering the passkey needed to satisfy it.",
      recommendation: registrationExcluded
        ? "Validate the registration journey and scope the exclusion appropriately."
        : "Review whether to exclude Microsoft Authenticator Credential Registration and test the registration journey." +
          (principalPresent ? "" : " The service principal was not found in the collected inventory; verify and create it first if missing."),
      documentationUrl: "https://learn.microsoft.com/en-us/entra/identity/authentication/how-to-enable-authenticator-passkey#workarounds-for-an-authentication-strength-conditional-access-policy-loop",
      relatedIds: [AUTHENTICATOR_REGISTRATION_APP],
    });
  }
  if (isGuestAllowList) {
    const extras = excluded.filter((id) => !GUEST_ALLOWLIST_APPS.has(id.toLowerCase()));
    const missing = [SHAREPOINT_APP, WINDOWS_AZURE_AD_APP].filter((app) =>
      !context.policies.some((candidate) => guestCompanionCoversApp(policy, candidate, app)));
    const companions = context.policies.filter((candidate) =>
      [SHAREPOINT_APP, WINDOWS_AZURE_AD_APP].some((app) => guestCompanionCoversApp(policy, candidate, app)));
    const names = (id: string) => APP_DESCRIPTION_MAP.get(id.toLowerCase())?.displayName ??
      context.servicePrincipals.get(id.toLowerCase())?.displayName ?? id;
    findings.push({
      id: nextFindingId(), policyId: policy.id, policyName: policy.displayName,
      severity: missing.length ? "high" : "info", category: "App Exclusion",
      title: missing.length ? "Guest allow-list: MFA companion coverage unverified" : "Guest allow-list block (recognised design)",
      description: missing.length
        ? `No enabled, sufficiently scoped MFA or strength companion was verified for: ${missing.map(names).join(", ")}. This does not prove that the users lack MFA.`
        : `Enabled MFA or strength companion policy coverage was found: ${companions.map((p) => p.displayName).join(", ")}.`,
      recommendation: "Review guest targeting, app exclusions and effective MFA coverage; validate the policy combination with pilot sign-ins.",
      documentationUrl: "https://vansurksum.com/2025/10/12/configuring-conditional-access-for-guest-users-allowing-only-office-365-and-essential-apps/",
      relatedIds: missing,
    });
    if (extras.length) findings.push({
      id: nextFindingId(), policyId: policy.id, policyName: policy.displayName,
      severity: "medium", category: "App Exclusion",
      title: "Guest allow-list includes additional apps",
      description: `Additional excluded apps: ${extras.map(names).join(", ")}.`,
      recommendation: "Review whether each additional app is required for this guest population.",
      relatedIds: extras,
    });
    if (excluded.some((id) => id.toLowerCase() === SHAREPOINT_APP) &&
        !excluded.some((id) => id.toLowerCase() === "office365")) findings.push({
      id: nextFindingId(), policyId: policy.id, policyName: policy.displayName,
      severity: "info", category: "App Exclusion",
      title: "SharePoint excluded without Office 365 app group",
      description: "Exchange Online and Teams remain in this block policy's scope when their resources are not separately excluded.",
      recommendation: "Review the intended guest resource access and test the application journeys.",
    });
  }
  const appDetails = groups.targeted;
  const highRiskApps = appDetails.filter((a) => a.risk === "critical" || a.risk === "high");
  if (appDetails.length) findings.push({
    id: nextFindingId(),
    policyId: policy.id,
    policyName: policy.displayName,
    severity: hasHighRisk ? "high" : "medium",
    category: "App Exclusion",
    title: `${plural(appDetails.length, "app")} excluded from this policy${highRiskApps.length > 0 ? ` (${highRiskApps.length} high-risk)` : ""}`,
    description:
      `This policy targets and excludes: ${appDetails.map((a) => a.displayName).join(", ")}. ` +
      `These exclusions remove the resources from this policy's scope; other policies may still apply. ` +
      (highRiskApps.length > 0
        ? `High-risk exclusions: ${highRiskApps.map((a) => a.displayName).join(", ")}.`
        : "All exclusions are low/medium risk - expand for details on each app."),
    recommendation:
      "Review each exclusion and ensure it has a documented business justification. " +
      "Consider using separate targeted policies with reduced controls instead of excluding apps.",
    relatedIds: appDetails.map((a) => a.appId),
    excludedApps: appDetails,
  });

  for (const scope of ["not-targeted", "unknown"] as const) {
    const details = groups[scope];
    if (!details.length) continue;
    const redundant = scope === "not-targeted";
    findings.push({
      id: nextFindingId(),
      policyId: policy.id,
      policyName: policy.displayName,
      severity: "info",
      category: "App Exclusion",
      title: redundant
        ? `${details.length} app exclusion(s) outside this policy's target scope`
        : `${details.length} app exclusion(s) require scope verification`,
      description: redundant
        ? `The policy does not include ${details.map((a) => a.displayName).join(", ")} as application targets. This comparison accounts for the documented Microsoft Admin Portals members. These exclusions do not change this policy's application scope.`
        : `The engine cannot determine whether ${details.map((a) => a.displayName).join(", ")} overlap this policy's application targets because group membership or an application filter requires verification. No bypass is confirmed.`,
      recommendation: redundant
        ? "Review and optionally remove these redundant exclusions. Recheck them if the policy's target scope changes."
        : "Verify the current application group membership or filter attributes and review any effective exclusions. Do not assume the exclusions are redundant.",
      documentationUrl: "https://learn.microsoft.com/entra/identity/conditional-access/concept-conditional-access-cloud-apps",
      relatedIds: details.map((a) => a.appId),
      excludedApps: details,
    });
  }
  return findings;
}

/**
 * Check Baseline enforcement setting and recommend a SEPARATE dedicated
 * policy targeting the Windows Azure AD (Azure AD Graph) baseline-scopes
 * audience when a tenant has an "All resources" policy with app exclusions
 * and tenant-level baseline enforcement is not already covering that app.
 *
 * This fires on ANY enabled policy that targets "All" apps and has one or
 * more excluded apps/service principals - it does NOT require the policy to
 * specifically target the Azure AD Graph app itself. The fix is to deploy a
 * new, separate policy (the 'GLOBAL - GRANT - MFA - WindowsAzureAD-BaselineScopes'
 * template) rather than to modify the existing "All resources" policy.
 *
 * Conditions for a finding:
 * - Policy targets "All" resources
 * - Policy has one or more excluded apps/service principals
 * - Tenant conditional access settings indicate baseline enforcement is
 *   disabled, unset, or set to a different app id (i.e. not already
 *   covering the Windows Azure AD app)
 */
export function checkBaselineEnforcement(
  policy: ConditionalAccessPolicy,
  context: TenantContext
): Finding[] {
  const findings: Finding[] = [];
  if (!policy || policy.state === "disabled") return findings;

  const WINDOWS_AZURE_AD_RESOURCE = "00000002-0000-0000-c000-000000000000";

  const apps = policy.conditions.applications;
  if (!apps || !Array.isArray(apps.includeApplications)) return findings;

  // Does this policy target "All" resources/apps?
  const targetsAllApps = apps.includeApplications
    .map((a) => String(a).toLowerCase())
    .includes("all");

  if (!targetsAllApps) return findings;

  // Any excluded apps/service principals on the policy?
  const excluded = apps.excludeApplications ?? [];
  if (!excluded || excluded.length === 0) return findings;

  // Read tenant-level conditionalAccess settings (typed field on TenantContext).
  const casettings = context.conditionalAccessSettings;
  const advanced = casettings?.advancedSettings ?? null;
  const baselineScope = advanced?.baselineScopes?.resourceAppId ?? null;

  // Interpret values as described:
  // - 00000002-...  => enforcement enabled for Windows Azure AD app
  // - 00000000-...  => enforcement explicitly disabled
  // - other GUID    => custom app id (treated as "enabled for custom app")
  // - null/undefined/advancedSettings:null => no selection saved (treat as not enabled)
  const isEnforcedForAzureAd =
    String(baselineScope).toLowerCase() === WINDOWS_AZURE_AD_RESOURCE.toLowerCase();

  if (isEnforcedForAzureAd) return findings; // tenant already enforces the Azure AD baseline audience

  // The tenant setting is null/unset - but that state is ambiguous. Microsoft's
  // Low-Privilege Scope Enforcement rollout (MC1223829) silently enables itself
  // tenant-wide without ever writing a record to advancedSettings.baselineScopes,
  // so "unset" reads identically whether the rollout hasn't reached this tenant
  // yet, or it already has and enforcement is live. Before recommending a new
  // policy, check for empirical sign-in log evidence that this policy is
  // already being evaluated against the Windows Azure AD Graph audience - if
  // so, the recommendation below is unnecessary.
  // See: https://mikecrowley.us/2026/08/03/ca-baseline-scopes-enforcement-impact/
  const evidenceLastSeen = context.policySignInMatches?.baselineAudienceEvidence?.get(
    policy.id
  );
  if (evidenceLastSeen) {
    findings.push({
      id: nextFindingId(),
      policyId: policy.id,
      policyName: policy.displayName,
      severity: "info",
      category: "Baseline Enforcement",
      title: "Baseline scope enforcement already active (detected via sign-in logs)",
      description:
        `This policy targets "All" resources with ${excluded.length} excluded app(s), and the tenant's ` +
        `advancedSettings.baselineScopes reads unset/null. That field is ambiguous by design - Microsoft's ` +
        `automatic Low-Privilege Scope Enforcement rollout (MC1223829) never writes a record when it enables ` +
        `itself, so "unset" looks identical whether the rollout hasn't reached this tenant or already has. ` +
        `Sign-in log evidence resolves the ambiguity here: this policy was observed evaluating a sign-in ` +
        `against the Windows Azure Active Directory (Azure AD Graph) audience as recently as ${evidenceLastSeen} - ` +
        `proof that baseline scopes are already being routed through Conditional Access for this policy. ` +
        `No additional dedicated policy is needed for this audience.`,
      recommendation:
        "No action required for this policy's baseline coverage - the sign-in logs show it is already enforcing against the Windows Azure AD Graph audience. If you want to confirm going forward without relying on log sampling, deploy a report-only policy explicitly targeting Windows Azure Active Directory to make the behavior visible in the tenant setting.",
      relatedIds: excluded,
    });
    return findings;
  }

  // If we get here: policy targets "All" apps and has exclusions, but tenant
  // baseline enforcement does not already cover the Windows Azure AD app -
  // recommend deploying a dedicated, separate policy for that audience.
  //
  // Make it explicit whether a sign-in log scan actually ran and found no
  // evidence, versus the scan never running at all - otherwise this reads as
  // "no evidence" either way, and the user can't tell whether the tenant
  // setting is truly the last word here or just unverified.
  const scanWasPerformed = context.policySignInMatches != null;
  const scanTruncated = !!context.policySignInMatches &&
    (context.policySignInMatches.scanTruncated ||
      !!context.policySignInMatches.scanError ||
      context.policySignInMatches.rowsMissingCaData > 0);
  const evidenceStatusNote = scanWasPerformed
    ? scanTruncated
      ? "The sign-in log scan is incomplete (missing Conditional Access data or a request error), so it could not confirm one way or the other whether baseline scopes are silently active for this policy."
      : "No baseline-audience matches were found in the sampled sign-ins. This does not prove that baseline enforcement is inactive."
    : "No sign-in log scan was performed for this analysis, so it's unverified either way whether Microsoft's silent baseline-scope rollout (MC1223829) has reached this tenant - the tenant setting alone cannot confirm it, since that field stays null/unset even after the rollout silently activates.";

  findings.push({
    id: nextFindingId(),
    policyId: policy.id,
    policyName: policy.displayName,
    severity: "info",
    category: "Baseline Enforcement",
    title: "Review baseline-scope enforcement settings and application impact",
    description:
      `This policy targets "All" resources but has ${excluded.length} excluded app(s). ` +
      `Tenant baseline enforcement for the Windows Azure AD app could not be confirmed from the tenant setting (value: ${baselineScope ?? "unset/null"}). ` +
      `${evidenceStatusNote} ` +
      `Improved enforcement evaluates affected baseline scopes through existing All resources policies with exclusions. A missing dedicated Azure AD Graph policy does not establish a coverage gap. ` +
      `Public clients using only baseline scopes and excluded confidential clients using baseline directory scopes can receive new challenges; excluded confidential clients requesting only OIDC scopes are unchanged.`,
    recommendation:
      "Review Baseline scopes settings, effective resource exclusions and sign-in audiences. Validate affected apps with an approved pilot; do not add a dedicated policy solely because a setting or sampled log is missing.",
    relatedIds: excluded,
  });

  return findings;
}

// ─── Check: Missing MFA ─────────────────────────────────────────────────────

function checkMissingMFA(policy: ConditionalAccessPolicy): Finding[] {
  const findings: Finding[] = [];
  const grant = policy.grantControls;
  if (policy.state === "disabled") return findings;
  if (!grant || grant.builtInControls.length === 0) return findings;
  if (grant.builtInControls.includes("block")) return findings;

  const requiresMfa =
    grant.builtInControls.includes("mfa") || grant.authenticationStrength != null;
  if (requiresMfa) return findings;
  if (targetsAccountRecovery(policy.conditions.applications.includeUserActions) ||
      (grant.builtInControls.includes("verifiedID") &&
       policy.conditions.applications.includeUserActions.length > 0)) return findings;

  // Agent / workload-identity policies (e.g. `includeUsers: ["None"]` targeting
  // agent identities) cannot perform interactive MFA - requiring it of them is
  // not meaningful.
  if (!policyTargetsUsers(policy)) return findings;

  // A policy whose grant controls are ALL strong device-trust / app-protection
  // controls is not "missing MFA" in a weak sense - requiring a compliant/hybrid
  // device or app protection is a legitimate standalone control, typically
  // layered on top of a separate MFA baseline. (The "no MFA anywhere in the
  // tenant" case is covered by the tenant-wide MFA-coverage check.)
  const allStrongNonMfaControls = grant.builtInControls.every(
    (c) => c in EQUIVALENT_STRENGTH_GROUPS
  );
  if (allStrongNonMfaControls) return findings;

  findings.push({
    id: nextFindingId(),
    policyId: policy.id,
    policyName: policy.displayName,
    severity: "medium",
    category: "Swiss Cheese Model",
    title: "Policy does not require MFA",
    description:
      `This policy grants access with: ${grant.builtInControls.join(", ")} but does not require MFA. ` +
      `Per the Swiss cheese model, MFA should be the bare minimum requirement layered under everything else.`,
    recommendation:
      "Add MFA as a grant control requirement. MFA should be the baseline layer of defense. " +
      "Consider using Authentication Strengths for phishing-resistant MFA.",
  });

  return findings;
}

// ─── Check: All Users + All Apps Coverage ────────────────────────────────────

function checkAllUsersAllApps(
  policy: ConditionalAccessPolicy,
  breakGlass: BreakGlassCandidate | null
): Finding[] {
  const findings: Finding[] = [];
  if (!policyTargetsUsers(policy)) return findings;
  const { users, applications } = policy.conditions;

  const targetsAllUsers = users.includeUsers.includes("All");
  const targetsAllApps = applications.includeApplications.includes("All");

  if (!(targetsAllUsers && targetsAllApps && policy.state === "enabled")) {
    return findings;
  }

  // Break-glass exclusions are expected best practice (Microsoft recommends
  // excluding emergency-access accounts from every CA policy) and are already
  // surfaced by the dedicated Break-Glass check - which flags a positive
  // "Break-glass excluded ✓". Counting them here as a "gap" both contradicts
  // that finding and buries real exclusions in noise. Exclude the identified
  // break-glass account/group from the tally.
  const bgId = breakGlass?.id?.toLowerCase();
  const isBreakGlass = (id: string) => bgId != null && id.toLowerCase() === bgId;

  const nonBgUserExclusions =
    users.excludeUsers.filter((id) => !isBreakGlass(id)).length +
    users.excludeGroups.filter((id) => !isBreakGlass(id)).length +
    users.excludeRoles.filter((id) => !isBreakGlass(id)).length;
  const appExclusions = applications.excludeApplications.filter((id) =>
    !isExpectedRegistrationExclusion(policy, id)).length;

  // Only break-glass (or nothing) excluded - expected hygiene, not a gap.
  if (nonBgUserExclusions === 0 && appExclusions === 0) return findings;

  // App exclusions are a genuine bypass surface and keep Medium; user/group/role
  // exclusions beyond break-glass are an audit reminder and drop to Low.
  const severity: Severity = appExclusions > 0 ? "medium" : "low";
  const bgExcluded =
    users.excludeUsers.some(isBreakGlass) || users.excludeGroups.some(isBreakGlass);
  const bgNote = bgExcluded
    ? " (the break-glass exclusion is expected and is not counted here)"
    : "";

  findings.push({
    id: nextFindingId(),
    policyId: policy.id,
    policyName: policy.displayName,
    severity,
    category: "Policy Scope",
    title: "Broad policy with exclusions - review for gaps",
    description:
      `This policy targets All Users and All Cloud Apps but has exclusions beyond break-glass. ` +
      `Non-break-glass user/group/role exclusions: ${nonBgUserExclusions}, ` +
      `App exclusions: ${appExclusions}.${bgNote} ` +
      `Exclusions create potential bypass paths.`,
    recommendation:
      "Regularly audit exclusions. Ensure every excluded entity - other than documented " +
      "break-glass accounts - has a business justification and is covered by a compensating policy.",
  });

  return findings;
}

// ─── Check: Report-Only Policies ─────────────────────────────────────────────

function checkReportOnlyState(
  policy: ConditionalAccessPolicy
): Finding[] {
  if (policy.state !== "enabledForReportingButNotEnforced") return [];

  return [
    {
      id: nextFindingId(),
      policyId: policy.id,
      policyName: policy.displayName,
      severity: "info",
      category: "Policy State",
      title: "Policy is in report-only mode",
      description:
        "This policy is enabled for reporting but NOT enforced. " +
        "It will log what WOULD happen but takes no action.",
      recommendation:
        "Review sign-in logs to validate the policy's impact, then enable enforcement when ready.",
    },
  ];
}

// ─── Check: Session Controls ─────────────────────────────────────────────────

function checkSessionControls(
  policy: ConditionalAccessPolicy
): Finding[] {
  const findings: Finding[] = [];
  const session = policy.sessionControls;
  if (!session || policy.state === "disabled") return findings;

  if (session.disableResilienceDefaults) {
    findings.push({
      id: nextFindingId(),
      policyId: policy.id,
      policyName: policy.displayName,
      severity: "medium",
      category: "Resilience",
      title: "Resilience defaults are disabled",
      description:
        "This policy disables resilience defaults, which means users may be blocked during an Entra ID outage.",
      recommendation:
        "Only disable resilience defaults if strict real-time policy evaluation is required. " +
        "For most organizations, keeping resilience defaults improves availability.",
    });
  }

  return findings;
}

// ─── Check: Location Conditions ──────────────────────────────────────────────

function checkLocationConditions(
  policy: ConditionalAccessPolicy,
  context: TenantContext
): Finding[] {
  const findings: Finding[] = [];
  const locations = policy.conditions.locations;
  if (!locations || policy.state === "disabled") return findings;

  const allInclude = locations.includeLocations;
  const allExclude = locations.excludeLocations;
  const usesAllTrusted = allInclude.includes("AllTrusted") || allExclude.includes("AllTrusted");

  // 1) Check for untrusted named locations directly referenced
  for (const locId of [...allInclude, ...allExclude]) {
    if (locId === "AllTrusted" || locId === "All") continue;
    const loc = context.namedLocations.find((l) => l.id === locId);
    if (loc && loc.isTrusted === false) {
      findings.push({
        id: nextFindingId(),
        policyId: policy.id,
        policyName: policy.displayName,
        severity: "medium",
        category: "Location Configuration",
        title: `Named location "${loc.displayName}" is not marked as trusted`,
        description:
          `The named location "${loc.displayName}" used in this policy is not marked as trusted. ` +
          `If this policy also references "All trusted locations", this location will NOT be included ` +
          `in the trusted set and users from this location may be unexpectedly blocked or challenged.`,
        recommendation:
          `Mark "${loc.displayName}" as trusted in Entra ID if it represents a known-good network, ` +
          `or ensure the policy logic handles untrusted locations as intended.`,
      });
    }
  }

  // 2) Policy uses "AllTrustedLocations" but some named locations are not trusted
  // Only IP-range locations can be marked trusted at all - "The All trusted
  // locations option only applies to Named locations that have IP ranges
  // selected" (Microsoft Learn). Country/region locations always report
  // isTrusted: false and are not a misconfiguration, so they're excluded here.
  if (usesAllTrusted) {
    const untrusted = context.namedLocations.filter(
      (l) =>
        !l.isTrusted &&
        l["@odata.type"] !== "#microsoft.graph.countryNamedLocation"
    );
    if (untrusted.length > 0) {
      const names = untrusted.map((l) => l.displayName).join(", ");
      findings.push({
        id: nextFindingId(),
        policyId: policy.id,
        policyName: policy.displayName,
        severity: "high",
        category: "Location Configuration",
        title: `Policy uses "All trusted locations", and ${plural(untrusted.length, "location")} ${untrusted.length === 1 ? "is" : "are"} not trusted`,
        description:
          `This policy conditions on "All trusted locations" but the following named location(s) ` +
          `are not marked as trusted and will be EXCLUDED from the trusted set: ${names}. ` +
          `Users signing in from these locations will not be recognized as coming from a trusted ` +
          `location, which may cause accidental lockouts or unexpected MFA prompts.`,
        recommendation:
          "Review each untrusted named location in Entra ID → Protection → Conditional Access → Named locations. " +
          "Mark locations as trusted if they represent corporate offices, VPNs, or other known-good networks. " +
          "If a location should not be trusted, ensure this policy's behavior is correct for non-trusted traffic.",
      });
    }
  }

  // 3) Orphaned location reference - policy references a location ID that doesn't exist
  for (const locId of [...allInclude, ...allExclude]) {
    if (locId === "AllTrusted" || locId === "All") continue;
    const exists = context.namedLocations.some((l) => l.id === locId);
    if (!exists) {
      findings.push({
        id: nextFindingId(),
        policyId: policy.id,
        policyName: policy.displayName,
        severity: "medium",
        category: "Location Configuration",
        title: `Policy references a deleted or missing named location`,
        description:
          `This policy references named location ID "${locId}" which does not exist. ` +
          `The location may have been deleted. This stale reference will never match any traffic, ` +
          `which could silently change the policy's effective behavior - potentially blocking or ` +
          `allowing access unintentionally.`,
        recommendation:
          "Remove the stale location reference from this policy and replace it with a valid named location if needed.",
      });
    }
  }

  // 4) Country-based location with no countries - will never match
  for (const locId of [...allInclude, ...allExclude]) {
    if (locId === "AllTrusted" || locId === "All") continue;
    const loc = context.namedLocations.find((l) => l.id === locId);
    if (
      loc &&
      loc["@odata.type"] === "#microsoft.graph.countryNamedLocation" &&
      (!loc.countriesAndRegions || loc.countriesAndRegions.length === 0)
    ) {
      findings.push({
        id: nextFindingId(),
        policyId: policy.id,
        policyName: policy.displayName,
        severity: "high",
        category: "Location Configuration",
        title: `Country location "${loc.displayName}" has no countries defined`,
        description:
          `This policy references the country-based named location "${loc.displayName}" which has ` +
          `zero countries configured. The location condition will never match any traffic, which ` +
          `could create a security gap (if used as an include condition) or make the exclude ` +
          `condition meaningless.`,
        recommendation:
          "Add the intended countries to this named location, or remove it from this policy.",
      });
    }
  }

  return findings;
}

// ─── Check: Legacy Authentication ────────────────────────────────────────────

function checkLegacyAuth(policy: ConditionalAccessPolicy): Finding[] {
  const findings: Finding[] = [];
  const clientAppTypes = policy.conditions.clientAppTypes;

  if (
    clientAppTypes.includes("exchangeActiveSync") ||
    clientAppTypes.includes("other")
  ) {
    const grant = policy.grantControls;
    const blocks = grant?.builtInControls.includes("block");

    if (!blocks) {
      findings.push({
        id: nextFindingId(),
        policyId: policy.id,
        policyName: policy.displayName,
        severity: "high",
        category: "Legacy Authentication",
        title: "Legacy auth clients targeted but NOT blocked",
        description:
          "This policy targets legacy authentication clients (Exchange ActiveSync / Other) " +
          "but does not block them. Legacy auth cannot support MFA.",
        recommendation:
          "Block legacy authentication. Legacy auth protocols cannot perform MFA and are a " +
          "common attack vector for password spray and credential stuffing attacks.",
      });
    }
  }

  return findings;
}

// ─── Check: Known CA Bypass Apps ─────────────────────────────────────────────

// checkCABypassApps is now consolidated into checkServicePrincipalExclusions
function checkCABypassApps(
  _policy: ConditionalAccessPolicy,
  _context: TenantContext
): Finding[] {
  return []; // Bypass app info is now included in the consolidated App Exclusion finding
}

// ─── Check: User-Agent / Platform Bypass (MFASweep-style) ────────────────────
// Tools like MFASweep enumerate user-agent strings to find gaps where
// platform-specific CA policies can be bypassed by spoofing the UA.

const DEVICE_PLATFORMS_DOC_URL =
  "https://learn.microsoft.com/en-us/entra/identity/conditional-access/concept-conditional-access-conditions#device-platforms";

const TEAMS_ROOMS_PLAN_RULE =
  '(user.assignedPlans -any (assignedPlan.servicePlanId -eq "ecc74eae-eeb7-4ad5-9c88-e8b2bfca75b8" -and assignedPlan.capabilityStatus -eq "Enabled")) -or ' +
  '(user.assignedPlans -any (assignedPlan.servicePlanId -eq "c8529366-cffd-4415-ab8f-be0144a33ab1" -and assignedPlan.capabilityStatus -eq "Enabled"))';

function isExampleTeamsRoomsRule(rule: string): boolean {
  const normalize = (value: string) => value.replace(/\s+/g, "").toLowerCase();
  const terms = TEAMS_ROOMS_PLAN_RULE.split(" -or ");
  return [terms.join(" -or "), terms.reverse().join(" -or ")]
    .some((candidate) => normalize(candidate) === normalize(rule));
}

function checkDeviceCodeTeamsExceptions(policy: ConditionalAccessPolicy, context: TenantContext): Finding[] {
  if (policy.state === "disabled" || !policyTargetsUsers(policy) ||
      !policy.grantControls?.builtInControls.includes("block") || !targetsDeviceCodeFlow(policy)) return [];

  const objects = new Map([...context.directoryObjects.values()].map((object) => [object.id.toLowerCase(), object]));
  const groups = [
    ...policy.conditions.users.includeGroups.map((id) => ({ id, scope: "included" })),
    ...policy.conditions.users.excludeGroups.map((id) => ({ id, scope: "excluded" })),
  ];
  const describeGroup = (id: string) => {
    const name = objects.get(id.toLowerCase())?.displayName;
    return name && name.toLowerCase() !== id.toLowerCase() ? `${name} (${id})` : id;
  };
  const isDynamic = (id: string) =>
    objects.get(id.toLowerCase())?.groupTypes?.some((type) => type.toLowerCase() === "dynamicmembership") ?? false;
  const isDynamicUser = (id: string) =>
    isDynamic(id) && /\buser\./i.test(objects.get(id.toLowerCase())?.membershipRule ?? "");
  const possibleTeamsGroup = (id: string) => {
    const group = objects.get(id.toLowerCase());
    if (!isDynamicUser(id) || !group) return false;
    return isExampleTeamsRoomsRule(group.membershipRule ?? "") ||
      /teams.*(?:room|device|phone|panel)|(?:room|device|phone|panel).*teams/i.test(group.displayName);
  };
  const excludedGroups = policy.conditions.users.excludeGroups;
  const dynamicUserGroups = excludedGroups.filter(isDynamicUser);
  const candidateGroups = dynamicUserGroups.filter(possibleTeamsGroup);
  const groupStatusUnknown = excludedGroups.some((id) => {
    const group = objects.get(id.toLowerCase());
    if (!group?.groupTypes) return true;
    return isDynamic(id) && (typeof group.membershipRule !== "string" ||
      !/\b(?:user|device)\./i.test(group.membershipRule));
  });
  const groupDetails = groups.map(({ id, scope }) => {
    const group = objects.get(id.toLowerCase());
    const label = `${group?.displayName ?? id} (${id}, ${scope})`;
    if (!group?.groupTypes) return `${label}: dynamic membership not collected`;
    if (!group.groupTypes.some((type) => type.toLowerCase() === "dynamicmembership")) return `${label}: not dynamic`;
    if (typeof group.membershipRule !== "string") return `${label}: dynamic rule not collected`;
    const userRule = /\buser\./i.test(group.membershipRule);
    const exampleRule = userRule && isExampleTeamsRoomsRule(group.membershipRule);
    const processing = group.membershipRuleProcessingState ?? "unknown";
    return `${label}: dynamic ${userRule ? "user" : "non-user or unrecognized"} rule, processing ${processing}` +
      (exampleRule ? ", matches a previously suggested Teams Rooms example" : ", Teams membership not verified");
  });
  const missingDynamic = dynamicUserGroups.length === 0 && !groupStatusUnknown;
  const recommendation = dynamicUserGroups.length > 0
    ? `Review the excluded dynamic user group${dynamicUserGroups.length === 1 ? "" : "s"} ${dynamicUserGroups.map(describeGroup).join(", ")}. ` +
      "Confirm which accounts need Teams device-code sign-in, their membership, rule processing and permissions; a name or dynamic rule alone does not prove membership."
    : groupStatusUnknown
      ? "Resolve the excluded groups' membership types and rules before deciding whether a dynamic user-group exception is missing. " +
        "Confirm actual Teams account membership and the need for device-code sign-in."
      : "If sign-in evidence shows an exception is needed, use an approved, monitored user group; a static group can also be valid. " +
      "For a Teams Rooms dynamic user group, select service plans confirmed on your resource accounts using Microsoft's service plan reference: " +
      "https://learn.microsoft.com/en-us/entra/identity/users/licensing-service-plan-reference. " +
      "Validate assigned plans and every matched account; plan availability and enabled status vary, and other Teams device accounts may not match. " +
      "Control who can assign licenses and modify the group, check dynamic-group licensing, and test in report-only.";
  const findings: Finding[] = [{
    id: nextFindingId(),
    policyId: policy.id,
    policyName: policy.displayName,
    severity: missingDynamic ? (policy.state === "enabled" ? "high" : "medium") : "info",
    category: "Device Code and Teams",
    title: missingDynamic ? "Device code: no dynamic user group excluded" : "Device code: review Teams account targeting",
    description:
      `This device-code block is ${policy.state === "enabled" ? "enabled" : "report-only"}. ` +
      (groupDetails.length ? `Policy groups: ${groupDetails.join("; ")}. ` : "No groups are explicitly included or excluded. ") +
      (missingDynamic ? "No excluded group was identified as a dynamic user group. " :
        groupStatusUnknown ? "Some excluded group metadata is unavailable; a missing dynamic group cannot be confirmed. " : "") +
      (candidateGroups.length ? `Possible Teams account group${candidateGroups.length === 1 ? "" : "s"}: ${candidateGroups.map(describeGroup).join(", ")}; confirm membership. ` : "") +
      "An included group is targeted, not exempted; exclusions take precedence. " +
      "Group membership, Teams usage, other policy conditions and actual sign-in impact are not established by this check.",
    recommendation,
    documentationUrl: "https://learn.microsoft.com/en-us/entra/identity/conditional-access/policy-teams-devices-device-code-flow",
    relatedIds: groups.map((group) => group.id),
  }];

  for (const platform of context.policies) {
    const platforms = platform.conditions.platforms;
    const includePlatforms = new Set(platforms?.includePlatforms.map((value) => value.toLowerCase()) ?? []);
    const excludePlatforms = new Set(platforms?.excludePlatforms.map((value) => value.toLowerCase()) ?? []);
    const includes = (value: string) => (includePlatforms.has("all") || includePlatforms.has(value)) && !excludePlatforms.has(value);
    const includesUnknown = includePlatforms.has("all") && !excludePlatforms.has("unknown");
    if (platform.id === policy.id || platform.state === "disabled" ||
        !platform.grantControls?.builtInControls.includes("block") ||
        !platforms || (!includes("linux") && !includes("android") && !includesUnknown) ||
        !policyTargetsUsers(platform) ||
        platform.conditions.applications.includeApplications.length === 0) continue;
    const platformGroups = new Set(platform.conditions.users.excludeGroups.map((id) => id.toLowerCase()));
    const missingCandidates = candidateGroups.filter((id) => !platformGroups.has(id.toLowerCase()));
    if (!missingCandidates.length) continue;
    const platformList = platforms.excludePlatforms.length ? platforms.excludePlatforms.join(", ") : "none";
    findings.push({
      id: nextFindingId(),
      policyId: policy.id,
      policyName: policy.displayName,
      severity: platform.state === "enabled" ? "medium" : "info",
      category: "Device Code and Teams",
      title: "Device code exceptions: review unknown-platform policy",
      description:
        `The ${platform.state === "enabled" ? "enabled" : "report-only"} policy "${platform.displayName}" (${platform.id}) includes: ${platforms.includePlatforms.join(", ") || "none"}; excludes: ${platformList}. ` +
        `Android is ${includes("android") ? "included in" : "outside"} and Linux is ${includes("linux") ? "included in" : "outside"} the platform condition. ` +
        (includesUnknown ? "Unknown platforms are also included; excluding Android or Linux does not exclude unknown. " : "") +
        `It does not explicitly exclude these possible Teams account groups excluded from the device-code policy: ${missingCandidates.map(describeGroup).join(", ")}. ` +
        "Different groups can overlap; " +
        "other exclusions and conditions may prevent impact, and group names or rules do not prove Teams account membership. No blocked sign-in is proven.",
      recommendation:
        "Review actual device-code sign-ins and both policies' complete scope before changing exclusions. If an approved Teams account needs an exception, " +
        `consider excluding the verified Teams account group ${missingCandidates.map(describeGroup).join(", ")} from "${platform.displayName}" with compensating controls. ` +
        "A platform-policy account exception applies beyond device-code flow. " +
        "Test in report-only and monitor for device-code phishing.",
      documentationUrl: DEVICE_PLATFORMS_DOC_URL,
      relatedIds: [platform.id, ...missingCandidates],
    });
  }
  return findings;
}

/**
 * Whether a policy blocks access from unknown/unsupported device platforms -
 * the recommended companion control that closes the user-agent-spoofing path.
 * The canonical pattern includes "all" platforms, excludes the recognized ones,
 * and blocks, so anything unrecognized is denied. Requires broad scope (All
 * Users + All Apps) to count as a tenant-wide compensating control.
 */
function isBlockUnknownPlatformsPolicy(p: ConditionalAccessPolicy): boolean {
  if (p.state !== "enabled") return false;
  const pl = p.conditions.platforms;
  const blocks = p.grantControls?.builtInControls.includes("block");
  return (
    !!blocks &&
    !!pl &&
    pl.includePlatforms.includes("all") &&
    pl.excludePlatforms.length > 0 &&
    p.conditions.users.includeUsers.includes("All") &&
    p.conditions.applications.includeApplications.includes("All")
  );
}

function checkUserAgentBypass(
  policy: ConditionalAccessPolicy,
  context: TenantContext
): Finding[] {
  const findings: Finding[] = [];
  if (policy.state === "disabled") return findings;

  const platforms = policy.conditions.platforms;
  const grant = policy.grantControls;
  const clientAppTypes = policy.conditions.clientAppTypes;

  // 1) Platform-specific policies that don't cover all platforms
  if (platforms && platforms.includePlatforms.length > 0) {
    const includesAll = platforms.includePlatforms.includes("all");

    if (!includesAll) {
      const targeted = platforms.includePlatforms;
      const requiresMfa =
        grant?.builtInControls.includes("mfa") ||
        grant?.authenticationStrength != null;
      const requiresCompliance =
        grant?.builtInControls.includes("compliantDevice") ||
        grant?.builtInControls.includes("domainJoinedDevice");

      if (requiresMfa || requiresCompliance) {
        const companion = context.policies.find(
          (p) => p.id !== policy.id && isBlockUnknownPlatformsPolicy(p)
        );

        if (companion) {
          findings.push({
            id: nextFindingId(),
            policyId: policy.id,
            policyName: policy.displayName,
            severity: "info",
            kind: "coverage",
            category: "Platform Coverage",
            documentationUrl: DEVICE_PLATFORMS_DOC_URL,
            title: `Platform condition targets ${targeted.join(", ")} - unknown-platform bypass covered by companion policy`,
            description:
              `This policy enforces controls only for platforms: ${targeted.join(", ")}. ` +
              `On its own that would allow a user-agent-spoofing bypass to an unrecognized platform, but ` +
              `**${companion.displayName}** blocks access from unknown/unsupported platforms tenant-wide, ` +
              `which closes that path.`,
            recommendation:
              `No action required for the unknown-platform bypass - it is covered by **${companion.displayName}**. ` +
              `Do verify that any recognized platforms you intentionally do not target here (e.g. iOS/Android) are ` +
              `covered by another policy such as app protection / MAM.`,
          });
        } else {
          findings.push({
            id: nextFindingId(),
            policyId: policy.id,
            policyName: policy.displayName,
            severity: "high",
            category: "User-Agent Bypass",
            documentationUrl: DEVICE_PLATFORMS_DOC_URL,
            title: `Platform condition only targets ${targeted.join(", ")} - user-agent spoofing risk`,
            description:
              `This policy enforces controls only for platforms: ${targeted.join(", ")}. ` +
              `An attacker can spoof their user-agent string to appear as an unrecognized platform ` +
              `(e.g. ChromeOS or a custom UA) to bypass this policy entirely. ` +
              `Tools like MFASweep actively exploit this gap by enumerating user-agent strings.`,
            recommendation:
              "Change the platform condition to target \"All platforms\" instead of specific platforms, or " +
              "create a companion policy that blocks access from unknown/unsupported device platforms " +
              "(supplementary CA hardening). Device platform identifiers are not verified; use device compliance " +
              "or app protection for recognized platforms as appropriate.",
          });
        }
      }
    }
  }

  // 2) Client app type coverage gaps
  const hasClientFilter = clientAppTypes.length > 0 && !clientAppTypes.includes("all");
  if (hasClientFilter) {
    const hasBrowser = clientAppTypes.includes("browser");
    const hasMobile = clientAppTypes.includes("mobileAppsAndDesktopClients");
    const requiresMfa =
      grant?.builtInControls.includes("mfa") ||
      grant?.authenticationStrength != null;

    if (requiresMfa && (!hasBrowser || !hasMobile)) {
      const missing: string[] = [];
      if (!hasBrowser) missing.push("browser");
      if (!hasMobile) missing.push("mobileAppsAndDesktopClients");

      findings.push({
        id: nextFindingId(),
        policyId: policy.id,
        policyName: policy.displayName,
        severity: "medium",
        category: "User-Agent Bypass",
        title: `MFA policy does not cover client app type(s): ${missing.join(", ")}`,
        description:
          `This policy requires MFA but only targets client app types: ${clientAppTypes.join(", ")}. ` +
          `Missing coverage for: ${missing.join(", ")}. An attacker can use a client matching ` +
          `the uncovered app type to bypass MFA. MFASweep tests both browser and desktop/mobile ` +
          `client types to find these gaps.`,
        recommendation:
          "Ensure MFA policies cover all modern client app types: both \"browser\" and " +
          "\"mobileAppsAndDesktopClients\". Use a separate policy to block legacy auth " +
          "(exchangeActiveSync + other).",
      });
    }
  }

  return findings;
}

// ─── Check: Privileged Role Exclusions ────────────────────────────────────────
// Flags when highly privileged Entra ID roles (Global Admin, Privileged Role
// Admin, etc.) are excluded from CA policies, creating a gap that attackers
// can exploit after compromising a privileged account.

/** Roles considered high-privilege - excluding these from CA is a critical gap */
const HIGH_PRIVILEGE_ROLE_IDS: Record<string, string> = {
  [ADMIN_ROLE_IDS.globalAdmin]: "Global Administrator",
  [ADMIN_ROLE_IDS.privilegedRoleAdmin]: "Privileged Role Administrator",
  [ADMIN_ROLE_IDS.privilegedAuthAdmin]: "Privileged Authentication Administrator",
  [ADMIN_ROLE_IDS.securityAdmin]: "Security Administrator",
  [ADMIN_ROLE_IDS.conditionalAccessAdmin]: "Conditional Access Administrator",
  [ADMIN_ROLE_IDS.applicationAdmin]: "Application Administrator",
  [ADMIN_ROLE_IDS.cloudAppAdmin]: "Cloud Application Administrator",
  [ADMIN_ROLE_IDS.exchangeAdmin]: "Exchange Administrator",
  [ADMIN_ROLE_IDS.sharePointAdmin]: "SharePoint Administrator",
  [ADMIN_ROLE_IDS.userAdmin]: "User Administrator",
  [ADMIN_ROLE_IDS.authenticationAdmin]: "Authentication Administrator",
  [ADMIN_ROLE_IDS.authenticationPolicyAdmin]: "Authentication Policy Administrator",
  [ADMIN_ROLE_IDS.hybridIdentityAdmin]: "Hybrid Identity Administrator",
  [ADMIN_ROLE_IDS.intuneAdministrator]: "Intune Administrator",
};

/** Subset that is ultra-critical - Global Admin + Privileged Role Admin */
const CRITICAL_ROLE_IDS = new Set([
  ADMIN_ROLE_IDS.globalAdmin.toLowerCase(),
  ADMIN_ROLE_IDS.privilegedRoleAdmin.toLowerCase(),
  ADMIN_ROLE_IDS.privilegedAuthAdmin.toLowerCase(),
  ADMIN_ROLE_IDS.conditionalAccessAdmin.toLowerCase(),
]);

function checkPrivilegedRoleExclusions(
  policy: ConditionalAccessPolicy,
  context: TenantContext
): Finding[] {
  const findings: Finding[] = [];
  if (!policyTargetsUsers(policy)) return findings;

  const excludedRoles = policy.conditions.users.excludeRoles;
  if (excludedRoles.length === 0) return findings;

  const excludedHighPriv: { id: string; name: string; critical: boolean }[] = [];

  for (const roleId of excludedRoles) {
    const lower = roleId.toLowerCase();
    const name = HIGH_PRIVILEGE_ROLE_IDS[roleId] ?? HIGH_PRIVILEGE_ROLE_IDS[lower];
    if (name) {
      excludedHighPriv.push({
        id: roleId,
        name,
        critical: CRITICAL_ROLE_IDS.has(lower),
      });
    }
  }

  if (excludedHighPriv.length === 0) return findings;

  const hasCritical = excludedHighPriv.some((r) => r.critical);
  const criticalNames = excludedHighPriv.filter((r) => r.critical).map((r) => r.name);
  const allNames = excludedHighPriv.map((r) => r.name);

  // Check if excluded admin roles are covered by a separate dedicated policy
  const excludedRoleIdsLower = new Set(excludedHighPriv.map((r) => r.id.toLowerCase()));
  const coveringPolicy = context.policies.find((p) => {
    if (p.id === policy.id || p.state === "disabled") return false;
    const pu = p.conditions.users;
    const pg = p.grantControls;
    // Policy must enforce MFA or auth strength
    const enforcesMfa =
      pg?.builtInControls.includes("mfa") ||
      pg?.authenticationStrength != null;
    if (!enforcesMfa) return false;
    // Policy must include the excluded roles (via includeRoles or All Users without re-excluding them)
    const includesViaRoles = [...excludedRoleIdsLower].every((rid) =>
      pu.includeRoles.some((ir) => ir.toLowerCase() === rid)
    );
    const includesViaAllUsers =
      pu.includeUsers.includes("All") &&
      ![...excludedRoleIdsLower].some((rid) =>
        pu.excludeRoles.some((er) => er.toLowerCase() === rid)
      );
    return includesViaRoles || includesViaAllUsers;
  });

  // Determine what grant controls the policy enforces
  const grant = policy.grantControls;
  const requiresMfa =
    grant?.builtInControls.includes("mfa") ||
    grant?.authenticationStrength != null;
  const requiresCompliance =
    grant?.builtInControls.includes("compliantDevice") ||
    grant?.builtInControls.includes("domainJoinedDevice");
  const blocks = grant?.builtInControls.includes("block");

  // Targeting security info registration is especially dangerous
  const targetsSecurityRegistration = policy.conditions.applications
    .includeUserActions?.includes("urn:user:registersecurityinfo");
  const targetsAllApps = policy.conditions.applications.includeApplications.includes("All");

  let severity: Severity = hasCritical ? "critical" : "high";
  let attackScenario = "";

  if (targetsSecurityRegistration) {
    attackScenario =
      `This policy protects security info registration but excludes ${criticalNames.length > 0 ? criticalNames.join(", ") : allNames.join(", ")}. ` +
      `An attacker who compromises one of these admin accounts can register their own MFA methods ` +
      `(phone, authenticator app) from ANY location or device with NO controls. This gives them ` +
      `persistent access that survives a password reset.`;
    severity = "critical";
  } else if (blocks) {
    attackScenario =
      `This policy blocks access but excludes privileged role(s): ${allNames.join(", ")}. ` +
      `These admin accounts bypass the block entirely, creating a privileged access path.`;
  } else if (requiresMfa && targetsAllApps) {
    attackScenario =
      `This policy requires MFA for all apps but excludes: ${allNames.join(", ")}. ` +
      `These admins can access all cloud apps without MFA - the highest-value accounts ` +
      `have the weakest protection.`;
  } else {
    attackScenario =
      `This policy excludes ${excludedHighPriv.length} privileged role(s): ${allNames.join(", ")}. ` +
      `Privileged accounts should have EQUAL or STRICTER controls, not exemptions.`;
  }

  // Downgrade severity if a compensating policy covers the excluded roles
  if (coveringPolicy) {
    severity = "info";
  }

  const coveredNote = coveringPolicy
    ? ` However, these roles appear to be covered by a separate policy: **${coveringPolicy.displayName}**` +
      ` (${coveringPolicy.state === "enabledForReportingButNotEnforced" ? "report-only" : "enabled"}).` +
      ` Verify that policy enforces equivalent or stricter controls for these admin roles.`
    : ` No separate policy was found that covers these excluded admin roles with MFA or authentication strength.` +
      ` Per Microsoft Zero Trust and CIS benchmarks, privileged roles should be the FIRST` +
      ` users subject to strong controls, not excluded from them.`;

  findings.push({
    id: nextFindingId(),
    policyId: policy.id,
    policyName: policy.displayName,
    severity,
    category: "Privileged Role Exclusion",
    title: `${plural(excludedHighPriv.length, "privileged role")} excluded${hasCritical ? ", including critical admin roles" : ""}${coveringPolicy ? " (covered by separate policy)" : ""}`,
    description: attackScenario + coveredNote,
    recommendation: coveringPolicy
      ? `The excluded admin roles appear covered by **${coveringPolicy.displayName}**. ` +
        `Confirm that policy enforces equivalent controls (MFA, authentication strength, device compliance). ` +
        `Break-glass accounts should still be excluded by specific user ID, never by role.`
      : `Remove ${allNames.join(", ")} from the excluded roles. ` +
        `If you need emergency access, exclude 1-2 dedicated break-glass accounts by user ID ` +
        `(in excludeUsers) instead of excluding an entire admin role. ` +
        `Break-glass accounts should have complex passwords, be cloud-only, and be monitored with alerts.`,
    relatedIds: excludedHighPriv.map((r) => r.id),
  });

  return findings;
}

// ─── Check: Guest / External User Exclusions ─────────────────────────────────
// Flags when policies broadly exclude guests or external users, creating a
// gap unless a separate dedicated policy covers those user types.

/** Guest/external user type flags from MS Graph */
const GUEST_TYPE_LABELS: Record<string, string> = {
  internalGuest: "Internal guest users",
  b2bCollaborationGuest: "B2B collaboration guest users",
  b2bCollaborationMember: "B2B collaboration member users",
  b2bDirectConnectUser: "B2B direct connect users",
  otherExternalUser: "Other external users",
  serviceProvider: "Service provider users",
};

function isUserRiskRemediationPolicy(policy: ConditionalAccessPolicy): boolean {
  return policy.conditions.userRiskLevels.length > 0 &&
    Boolean(policy.grantControls?.builtInControls.includes("riskRemediation")) &&
    !policy.grantControls?.builtInControls.includes("block");
}

function guestTypeSelection(value: unknown): { types: string[]; allTenants: boolean } {
  if (!value || typeof value !== "object") return { types: [], allTenants: false };
  const selection = value as { guestOrExternalUserTypes?: unknown; externalTenants?: unknown };
  const types = typeof selection.guestOrExternalUserTypes === "string"
    ? selection.guestOrExternalUserTypes.split(",").map((type) => type.trim().toLowerCase())
      .filter((type) => type && type !== "none")
    : [];
  const tenants = selection.externalTenants;
  const allTenants = Boolean(tenants && typeof tenants === "object" &&
    (("membershipKind" in tenants && tenants.membershipKind === "all") ||
      ("@odata.type" in tenants && typeof tenants["@odata.type"] === "string" &&
        tenants["@odata.type"].toLowerCase().includes("allexternaltenants"))));
  return { types, allTenants };
}

function checkGuestRiskRemediation(policy: ConditionalAccessPolicy): Finding[] {
  if (policy.state === "disabled" || !isUserRiskRemediationPolicy(policy) ||
      hasAgentContext(policy) || targetsAgentIdentities(policy)) return [];
  const users = policy.conditions.users;
  if (users.excludeUsers.some((id) => id.toLowerCase() === "guestsorexternalusers")) return [];
  const allTypes = Object.keys(GUEST_TYPE_LABELS).map((type) => type.toLowerCase());
  const broad = users.includeUsers.some((id) => ["all", "guestsorexternalusers"].includes(id.toLowerCase()));
  const selected = guestTypeSelection(users.includeGuestsOrExternalUsers).types;
  const included = broad ? allTypes : selected;
  if (!included.length) return [];
  const excluded = guestTypeSelection(users.excludeGuestsOrExternalUsers);
  if (excluded.allTenants && included.every((type) => excluded.types.includes(type))) return [];

  return [{
    id: nextFindingId(),
    policyId: policy.id,
    policyName: policy.displayName,
    severity: policy.state === "enabled" ? "medium" : "info",
    category: "Risk Remediation",
    title: "Guest or external users may be in risk remediation scope",
    description:
      "This user-risk policy includes guest or external user types and configures Require risk remediation. " +
      "Microsoft states that this control is not supported for external and guest users because their sessions cannot be revoked. " +
      "The policy configuration does not establish actual membership, a matching risky sign-in, or a blocked user. " +
      (policy.state === "enabled" ? "The policy is enabled." : "The policy is report-only and does not enforce the control."),
    recommendation:
      "Review the included and excluded user types, external tenant scope, and sign-in evidence. " +
      "Use an appropriate separate risk response for affected external identities and coordinate remediation with their home organization. " +
      "Test any changes in report-only; do not remove guest protections without reviewing the alternatives.",
    documentationUrl: "https://learn.microsoft.com/en-us/entra/id-protection/concept-identity-protection-policies#require-risk-remediation-control",
  }];
}

function checkGuestExternalUserExclusions(
  policy: ConditionalAccessPolicy,
  context: TenantContext
): Finding[] {
  const findings: Finding[] = [];
  if (isUserRiskRemediationPolicy(policy)) return findings;

  const users = policy.conditions.users;
  const targetsAllUsers = users.includeUsers.includes("All");
  if (!targetsAllUsers) return findings;

  // Check 1: Simple "GuestsOrExternalUsers" in excludeUsers
  const excludesGuestsSimple = users.excludeUsers.includes("GuestsOrExternalUsers");

  // Check 2: Structured excludeGuestsOrExternalUsers object
  const excludeGuestsObj = users.excludeGuestsOrExternalUsers as {
    guestOrExternalUserTypes?: string;
    externalTenants?: {
      "@odata.type"?: string;
      membershipKind?: string;
    };
  } | null | undefined;

  const hasStructuredGuestExclusion = excludeGuestsObj?.guestOrExternalUserTypes != null;
  const hasAnyGuestExclusion = excludesGuestsSimple || hasStructuredGuestExclusion;

  if (!hasAnyGuestExclusion) return findings;

  // Parse structured guest exclusion details
  let excludedGuestTypes: string[] = [];
  let externalTenantScope = "";

  if (hasStructuredGuestExclusion && excludeGuestsObj) {
    excludedGuestTypes = (excludeGuestsObj.guestOrExternalUserTypes ?? "")
      .split(",")
      .map((t) => t.trim())
      .filter(Boolean);

    const tenants = excludeGuestsObj.externalTenants;
    if (tenants?.["@odata.type"]?.includes("AllExternalTenants") || tenants?.membershipKind === "all") {
      externalTenantScope = "all external organizations";
    } else if (tenants?.membershipKind === "enumerated") {
      externalTenantScope = "specific external organizations";
    }
  }

  const allKnownTypes = Object.keys(GUEST_TYPE_LABELS);
  const excludesAllTypes = excludesGuestsSimple ||
    allKnownTypes.every((t) => excludedGuestTypes.includes(t));

  // Determine what grant controls are bypassed
  const grant = policy.grantControls;
  const requiresMfa =
    grant?.builtInControls.includes("mfa") || grant?.authenticationStrength != null;
  const requiresCompliance =
    grant?.builtInControls.includes("compliantDevice") ||
    grant?.builtInControls.includes("domainJoinedDevice");
  const blocks = grant?.builtInControls.includes("block");

  const targetsSecurityRegistration = policy.conditions.applications
    .includeUserActions?.includes("urn:user:registersecurityinfo");
  const targetsAllApps = policy.conditions.applications.includeApplications.includes("All");

  // Check if there's a separate policy covering guests
  const hasGuestCoveragePolicy = context.policies.some((p) => {
    if (p.id === policy.id || p.state === "disabled") return false;
    const pu = p.conditions.users;
    // Policy that includes guests explicitly
    const includesGuests =
      pu.includeUsers.includes("GuestsOrExternalUsers") ||
      (pu.includeGuestsOrExternalUsers != null);
    // Or policy that targets All Users without guest exclusions
    const allWithoutGuestExcl =
      pu.includeUsers.includes("All") &&
      !pu.excludeUsers.includes("GuestsOrExternalUsers") &&
      pu.excludeGuestsOrExternalUsers == null;
    return includesGuests || allWithoutGuestExcl;
  });

  // Build human-readable description of excluded types
  let guestDescription = "";
  let excludedTypesList: string[] = [];
  
  if (excludesGuestsSimple) {
    guestDescription = "all guest and external users";
    excludedTypesList = Object.keys(GUEST_TYPE_LABELS);
  } else {
    const typeLabels = excludedGuestTypes
      .map((t) => GUEST_TYPE_LABELS[t] ?? t)
      .join(", ");
    guestDescription = typeLabels + (externalTenantScope ? ` from ${externalTenantScope}` : "");
    excludedTypesList = excludedGuestTypes;
  }

  // Categorize guest types by enforcement model
  const resourceTenantEnforceable = excludedTypesList.filter(t => 
    ["b2bCollaborationGuest", "b2bCollaborationMember", "internalGuest", "serviceProvider"].includes(t)
  );
  const homeTenantOnly = excludedTypesList.filter(t => t === "b2bDirectConnectUser");
  const otherTypes = excludedTypesList.filter(t => t === "otherExternalUser");

  // Build enforcement model explanation
  let enforcementDetail = "";
  if (resourceTenantEnforceable.length > 0) {
    const types = resourceTenantEnforceable.map(t => GUEST_TYPE_LABELS[t] ?? t).join(", ");
    enforcementDetail += `\n\n**Resource tenant enforceable (excluded from this policy):** ${types}. ` +
      `These guest types can be required to satisfy MFA in YOUR tenant if you enable MFA trust in Cross-Tenant Access Settings. ` +
      `The guest completes MFA in their home tenant, and you trust that MFA claim via inbound trust settings.`;
  }
  if (homeTenantOnly.length > 0) {
    enforcementDetail += `\n\n**Home tenant only (excluded from this policy):** ${GUEST_TYPE_LABELS["b2bDirectConnectUser"]}. ` +
      `These users authenticate entirely in their home tenant - your CA policies are NOT enforced. ` +
      `You cannot directly require MFA for B2B Direct Connect users, but you can require their home tenant has equivalent policies via trust settings.`;
  }
  if (otherTypes.length > 0) {
    enforcementDetail += `\n\n**Other external users (excluded from this policy):** ${GUEST_TYPE_LABELS["otherExternalUser"]}. ` +
      `External identities not covered by B2B collaboration or direct connect.`;
  }

  // Severity depends on scope and whether compensating policy exists
  let severity: Severity;
  let context_detail = "";

  if (targetsSecurityRegistration) {
    severity = hasGuestCoveragePolicy ? "medium" : "high";
    context_detail =
      `This policy protects security info registration but excludes ${guestDescription}. ` +
      `A compromised B2B guest account could register attacker-controlled MFA methods from ` +
      `any location without any controls.`;
  } else if (blocks && targetsAllApps) {
    severity = hasGuestCoveragePolicy ? "medium" : "high";
    context_detail =
      `This policy blocks access for all apps but excludes ${guestDescription}. ` +
      `These external users bypass the block entirely.`;
  } else if (requiresMfa && targetsAllApps) {
    severity = hasGuestCoveragePolicy ? "medium" : "high";
    context_detail =
      `This policy requires MFA for all apps but excludes ${guestDescription}. ` +
      `These external users can access resources without MFA.`;
  } else {
    severity = hasGuestCoveragePolicy ? "low" : "medium";
    context_detail =
      `This policy targets all users but excludes ${guestDescription}. ` +
      `External users bypass this policy's controls.`;
  }

  if (!hasGuestCoveragePolicy) {
    context_detail += ` No separate policy was found covering guest/external users for ` +
      `comparable controls - this creates an unprotected gap.`;
  }

  findings.push({
    id: nextFindingId(),
    policyId: policy.id,
    policyName: policy.displayName,
    severity,
    category: "Guest/External User Exclusion",
    title: `${excludesAllTypes ? "All" : excludedGuestTypes.length} guest/external user type(s) excluded${!hasGuestCoveragePolicy ? " - no compensating policy found" : ""}`,
    description:
      context_detail +
      (excludedGuestTypes.length > 0 && !excludesGuestsSimple
        ? ` **Excluded types:** ${excludedGuestTypes.map((t) => GUEST_TYPE_LABELS[t] ?? t).join(", ")}.`
        : excludesGuestsSimple
        ? ` **Excluded types:** All guest and external user types.`
        : "") +
      (externalTenantScope
        ? ` **Tenant scope:** ${externalTenantScope}.`
        : "") +
      enforcementDetail,
    recommendation:
      hasGuestCoveragePolicy
        ? `A compensating policy was found, but verify it enforces equivalent controls for guest/external users. ` +
          `Ensure the guest policy covers the same apps and actions as this policy. ` +
          `**For B2B Collaboration guests (b2bCollaborationGuest, b2bCollaborationMember):** Enable MFA trust in ` +
          `Cross-Tenant Access Settings (Entra Admin Center → External Identities → Cross-tenant access settings → ` +
          `Inbound access settings → Trust settings → "Trust multi-factor authentication from Azure AD tenants"). ` +
          `**For B2B Direct Connect users:** Your CA policies do not apply - require equivalent policies in the partner tenant via trust settings.`
        : `Create a dedicated CA policy for guest/external users with appropriate controls, or ` +
          `remove the guest exclusion from this policy. Per CIS and Microsoft Zero Trust guidance, ` +
          `guest accounts should be subject to at least MFA and ideally session time restrictions. ` +
          `If guests must be excluded from this specific policy, create companion policies like ` +
          `"GLOBAL - GRANT - MFA - B2B-Guest" (for internalGuest, b2bCollaborationMember, b2bDirectConnectUser, serviceProvider) and ` +
          `"GLOBAL - GRANT - MFA - Mixed-Guests" (for b2bCollaborationGuest, otherExternalUser) to ensure coverage. ` +
          `**For B2B Collaboration guests (b2bCollaborationGuest, b2bCollaborationMember):** Enable MFA trust in ` +
          `Cross-Tenant Access Settings to require guests complete MFA in their home tenant before accessing your resources. ` +
          `**For B2B Direct Connect users:** These users authenticate in their home tenant only - your CA policies do NOT apply. ` +
          `Require the partner organization has equivalent policies via Cross-Tenant Access Settings trust configuration.`,
  });

  return findings;
}

// ─── Check: Credential Registration Constraints (July 2026) ───────────────────
// Per Microsoft Message Center post MC1326253, Conditional Access policies
// scoped to "Register security info" will be evaluated during Windows Hello for
// Business (WHfB) and macOS Platform SSO (PSSO) credential registration -
// closing the gap where these flows previously enforced MFA but did NOT evaluate
// registration-targeting CA policies (authentication strength, trusted
// locations, other Grant controls). This check flags policies that may prevent
// users from setting up new devices due to constraints that cannot be satisfied
// during initial device setup.
//
// Rollout: gradual from July 6, 2026; complete for all tenants July 13, 2026.
// Reference: MC1326253 - "Conditional Access policies now apply to Windows Hello
// for Business and macOS Platform SSO registration".
// https://learn.microsoft.com/entra/identity/conditional-access/policy-all-users-security-info-registration

function checkCredentialRegistrationConstraints(
  policy: ConditionalAccessPolicy,
  context: TenantContext
): Finding[] {
  const findings: Finding[] = [];

  // Only check enabled policies targeting "Register security info" user action
  if (policy.state === "disabled") return findings;

  const targetsSecurityRegistration = policy.conditions.applications
    .includeUserActions?.includes("urn:user:registersecurityinfo");

  if (!targetsSecurityRegistration) return findings;

  const grant = policy.grantControls;
  const session = policy.sessionControls;
  const conditions = policy.conditions;

  // Check for constraints that may be problematic during initial device setup
  const requiresCompliance =
    grant?.builtInControls.includes("compliantDevice") ||
    grant?.builtInControls.includes("domainJoinedDevice");

  const requiresApprovedApp = grant?.builtInControls.includes("approvedApplication");
  const requiresAppProtection = grant?.builtInControls.includes("compliantApplication");

  const hasLocationConditions =
    (conditions.locations?.includeLocations?.length ?? 0) > 0 ||
    (conditions.locations?.excludeLocations?.length ?? 0) > 0;

  const hasDeviceFilter = conditions.devices?.deviceFilter?.rule != null;

  // If the operator is OR and MFA (or an authentication strength) is also an
  // option, device/app compliance is an alternative path, not a gate - a user
  // on a brand-new device can still satisfy the policy via MFA (TAP, FIDO2,
  // Authenticator), so it does not block WHfB/Platform SSO registration.
  const hasMfaAlternative =
    grant?.operator === "OR" &&
    (grant.builtInControls.includes("mfa") ||
      grant.authenticationStrength != null);

  // Flag high-risk constraints
  const issues: string[] = [];

  if (requiresCompliance && !hasMfaAlternative) {
    issues.push(
      "**Device compliance**: Users provisioning WHfB/Platform SSO on a NEW device cannot satisfy this requirement during initial setup (device isn't enrolled yet)"
    );
  }

  if ((requiresApprovedApp || requiresAppProtection) && !hasMfaAlternative) {
    issues.push(
      "**Approved/protected app**: Users setting up credentials during device provisioning may not have approved apps installed yet"
    );
  }

  if (hasLocationConditions) {
    const includedLocs = conditions.locations?.includeLocations ?? [];
    const excludedLocs = conditions.locations?.excludeLocations ?? [];

    // If requiring trusted locations
    if (
      includedLocs.length > 0 &&
      !includedLocs.includes("All") &&
      !includedLocs.includes("AllTrusted")
    ) {
      const namedLocNames = includedLocs
        .map((id) => {
          if (id === "00000000-0000-0000-0000-000000000000") return "MFA Trusted IPs (legacy)";
          const loc = context.namedLocations.find((l) => l.id === id);
          return loc?.displayName ?? id;
        })
        .join(", ");

      issues.push(
        `**Trusted location requirement**: Policy requires access from: ${namedLocNames}. Users setting up credentials from home/remote locations (common for new device setup) will be blocked`
      );
    }

    // If blocking untrusted locations
    if (excludedLocs.includes("AllTrusted") && !includedLocs.includes("AllTrusted")) {
      issues.push(
        "**Untrusted location block**: Policy blocks access from untrusted locations. Users setting up new devices from home/public networks may be blocked"
      );
    }
  }

  if (hasDeviceFilter) {
    issues.push(
      "**Device filter**: Device filters may not evaluate correctly on devices during initial provisioning before they're fully enrolled/registered"
    );
  }

  // No blocking constraints detected - emit an informational finding so the
  // policy still surfaces the MC1326253 change context and confirms it looks
  // safe to apply during WHfB / macOS Platform SSO registration.
  if (issues.length === 0) {
    const stateNote =
      policy.state === "enabledForReportingButNotEnforced"
        ? `This policy is currently in **report-only** mode - switch it to **On** before July 6, 2026 if you want it enforced during registration.`
        : `This policy is **enabled**, so it will begin applying during registration automatically as the rollout reaches your tenant.`;

    findings.push({
      id: nextFindingId(),
      policyId: policy.id,
      policyName: policy.displayName,
      severity: "info",
      category: "Credential Registration Constraints",
      title: 'Targets "Register security info" - will apply to WHfB / Platform SSO registration (July 2026)',
      description:
        `**From July 6, 2026** (rollout complete July 13, 2026), this policy will be evaluated during Windows Hello for Business ` +
        `and macOS Platform SSO credential registration - not just sign-in. Today these flows enforce MFA but do not evaluate your ` +
        `registration-targeting Conditional Access policies; this change (Microsoft Message Center post **MC1326253**) closes that gap.\n\n` +
        `**Good news:** this policy requires only **MFA / authentication strength** with no device-compliance, trusted-location, ` +
        `approved/protected-app, or device-filter constraints - so it should **not** block users provisioning a new device. ` +
        `This is the recommended configuration for a registration-targeting policy.\n\n` +
        stateNote,
      recommendation:
        `No changes required. Before the rollout reaches your tenant (July 6–13, 2026):\n\n` +
        `1. **Confirm the grant control is achievable on a new device** - e.g. a user enrolling WHfB can satisfy your ` +
        `authentication strength (FIDO2 key, Authenticator push, or a Temporary Access Pass) without already holding the ` +
        `credential they're about to register.\n\n` +
        `2. **Keep it free of device/location constraints** - adding device compliance or a trusted-location requirement here ` +
        `would block first-time setup from new or remote devices.\n\n` +
        `3. **Update helpdesk docs** - users may see a new authentication prompt during device setup.\n\n` +
        `Reference: MC1326253 / [Require MFA for security info registration](https://learn.microsoft.com/entra/identity/conditional-access/policy-all-users-security-info-registration).`,
    });
    return findings;
  }

  // Determine severity based on how likely this is to block legitimate enrollment
  let severity: Severity = "medium";
  if (
    (requiresCompliance && !hasMfaAlternative) ||
    (hasLocationConditions && !conditions.locations?.includeLocations?.includes("All"))
  ) {
    severity = "high";
  }

  findings.push({
    id: nextFindingId(),
    policyId: policy.id,
    policyName: policy.displayName,
    severity,
    category: "Credential Registration Constraints",
    title: "Policy may block Windows Hello / Platform SSO setup on new devices (July 2026 enforcement)",
    description:
      `**From July 6, 2026** (rollout complete July 13, 2026), this policy will be enforced during Windows Hello for Business and macOS Platform SSO ` +
      `credential registration - not just sign-in. Today these flows enforce MFA but do not evaluate your ` +
      `registration-targeting Conditional Access policies; this change closes that gap. This policy has the following ` +
      `constraints that may prevent users from completing device setup:\n\n` +
      issues.map((i) => `• ${i}`).join("\n") +
      `\n\n` +
      `When users provision WHfB on a new laptop or register macOS Platform SSO credentials for the first time, ` +
      `they may not be able to satisfy these requirements. This can block legitimate enrollment flows. ` +
      `Per Microsoft's Message Center post (MC1326253), admins should review policies targeting "Register security info" ` +
      `and test with report-only mode before the rollout reaches their tenant (July 6–13, 2026).`,
    recommendation:
      requiresCompliance && !hasMfaAlternative
        ? `**High Priority**: Remove device compliance requirements from this policy or add exclusions for users ` +
          `during initial device provisioning. Consider one of these approaches:\n\n` +
          `1. **Separate policies**: Create one policy for sign-in (with compliance) and a second policy for ` +
          `registration (requiring only MFA + phishing-resistant authentication)\n\n` +
          `2. **Temporary Access Pass (TAP)**: Use TAP for new device enrollment flows, excluded from this policy\n\n` +
          `3. **Location bypass**: Allow registration from trusted corporate networks only (where IT can assist)\n\n` +
          `4. **Report-only mode**: Enable report-only mode BEFORE July 6, 2026 to see impact without blocking users\n\n` +
          `Recommended grant controls for registration policies: MFA + authentication strength (phishing-resistant) ` +
          `- avoid device compliance/location requirements.`
        : hasLocationConditions
        ? `**Review Recommended**: If users commonly set up new devices from home/remote locations, consider:\n\n` +
          `1. Allow "All locations" for registration (even if blocking specific locations for sign-in)\n\n` +
          `2. Include "MFA Trusted IPs" or home office locations in allowed locations\n\n` +
          `3. Create a separate policy for registration with relaxed location requirements\n\n` +
          `4. Use report-only mode before July 6, 2026 to identify affected users\n\n` +
          `Remember: MFA is still required by default for ALL passwordless credential registration (WHfB, ` +
          `Platform SSO, passkeys) even without CA policies.`
        : `Review this policy's device filter and app requirements to ensure they don't block legitimate ` +
          `credential registration flows. Test with report-only mode before July 6, 2026 enforcement. ` +
          `Per Microsoft guidance: ensure users setting up new devices can satisfy policy requirements, ` +
          `or add exclusions/adjust conditions for the registration flow.`,
  });

  return findings;
}

// ─── Microsoft-Managed Policy Check (per-policy) ─────────────────────────────

const MANAGED_POLICY_KEYWORDS = [
  "block legacy authentication",
  "block device code flow",
  "multifactor authentication for admins",
  "multifactor authentication for all users",
  "multifactor authentication for per-user",
  "reauthentication for risky sign-ins",
  "block access for high-risk users",
  "block all high risk agents",
];

function checkMicrosoftManagedPolicy(
  policy: ConditionalAccessPolicy
): Finding[] {
  const findings: Finding[] = [];
  const name = policy.displayName.toLowerCase();

  const isManaged = MANAGED_POLICY_KEYWORDS.some((kw) => name.includes(kw));
  if (!isManaged || policy.state !== "disabled") return findings;

  findings.push({
    id: nextFindingId(),
    policyId: policy.id,
    policyName: policy.displayName,
    severity: "info",
    category: "Microsoft-Managed Policies",
    title: "MC1246002: Disabled managed policy - possible Baseline Security Mode phantom draft",
    description:
      "Between Nov 2025 and Feb 2026, Baseline Security Mode accidentally created " +
      "disabled draft CA policies in some tenants (MC1246002). These phantom policies are not a " +
      "security risk - Microsoft is removing unintended drafts automatically. If you did not " +
      "intentionally disable this managed policy, this is likely the cause.",
    recommendation:
      "No action required if this was created by Baseline Security Mode. Microsoft will clean up " +
      "phantom drafts. If you intentionally disabled this managed policy, consider enabling it in " +
      "report-only mode to evaluate its impact. " +
      "See: https://learn.microsoft.com/entra/identity/conditional-access/managed-policies",
  });

  return findings;
}

// ─── Check: Guest Users with Authentication Strength Requirements ──────────────

/**
 * Check: Guest Users Requiring Authentication Strength (MFA Trust)
 * 
 * Detects policies requiring authentication strength (especially phishing-resistant MFA)
 * for guest users. Guest users authenticate in their home tenant, so the resource tenant
 * must trust inbound MFA claims via Cross-Tenant Access Settings.
 * 
 * Reference: https://learn.microsoft.com/entra/external-id/cross-tenant-access-settings-b2b-collaboration
 * Reference: https://learn.microsoft.com/entra/external-id/authentication-conditional-access
 */
function checkGuestAuthenticationStrength(
  policy: ConditionalAccessPolicy,
  context: TenantContext
): Finding[] {
  const findings: Finding[] = [];

  // Only check enabled policies
  if (policy.state === "disabled") return findings;

  const users = policy.conditions.users;
  const grant = policy.grantControls;

  // Check if policy targets guest/external users
  const targetsGuests =
    users.includeUsers.includes("GuestsOrExternalUsers") ||
    users.includeGuestsOrExternalUsers != null;

  // Check if policy requires authentication strength
  const requiresAuthStrength = grant?.authenticationStrength != null;

  // Check if policy requires MFA (which may include authentication strength)
  const requiresMFA = grant?.builtInControls.includes("mfa");

  if (!targetsGuests || (!requiresAuthStrength && !requiresMFA)) {
    return findings;
  }

  // Requiring MFA / authentication strength for guests is best practice, not a
  // weakness - this finding is an *operational advisory* that Cross-Tenant
  // Access Settings (inbound MFA trust) must be configured so guests aren't
  // unexpectedly blocked. Report it as informational, not High/Medium.
  const severity: Severity = "info";
  let strengthType = "MFA";

  if (requiresAuthStrength) {
    const authStrengthName = grant.authenticationStrength?.displayName || "Unknown";

    // Phishing-resistant detection now reads allowedCombinations from the
    // tenant authentication-strength catalog, so custom strengths whose
    // displayName doesn't say "phishing-resistant" but whose underlying
    // methods are (FIDO2 / WHfB / x509) are still classified correctly.
    strengthType = policyUsesPhishingResistant(policy, context)
      ? "Phishing-resistant MFA"
      : `Authentication strength: ${authStrengthName}`;
  }

  // Determine guest user types being targeted
  const guestTypes: string[] = [];
  if (users.includeGuestsOrExternalUsers) {
    const guestConfig = users.includeGuestsOrExternalUsers as any;
    const guestTypeString = guestConfig.guestOrExternalUserTypes || "";
    
    if (guestTypeString.includes("b2bCollaborationGuest")) {
      guestTypes.push("B2B Collaboration guests");
    }
    if (guestTypeString.includes("b2bCollaborationMember")) {
      guestTypes.push("B2B Collaboration members");
    }
    if (guestTypeString.includes("b2bDirectConnectUser")) {
      guestTypes.push("B2B Direct Connect users");
    }
    if (guestTypeString.includes("internalGuest")) {
      guestTypes.push("Internal guests");
    }
    if (guestTypeString.includes("serviceProvider")) {
      guestTypes.push("Service provider users");
    }
  }

  const guestTypeText =
    guestTypes.length > 0
      ? guestTypes.join(", ")
      : "All guest/external users";

  findings.push({
    id: nextFindingId(),
    policyId: policy.id,
    policyName: policy.displayName,
    severity: severity,
    category: "Guest Authentication Requirements",
    title: `Guest users required to satisfy ${strengthType} - may need Cross-Tenant Access Settings`,
    description:
      `This policy requires **${strengthType}** for **${guestTypeText}**. ` +
      `\n\n**Important:** Guest users authenticate in their **home tenant**, not in your resource tenant. ` +
      `For guests to satisfy this policy requirement, you must:\n\n` +
      `1. **Enable MFA trust in Cross-Tenant Access Settings** for the guest's home tenant\n` +
      `2. The guest must have already completed MFA in their home tenant\n` +
      `3. The home tenant must present an MFA claim that satisfies your authentication strength requirement\n\n` +
      `**B2B Collaboration guests** can satisfy MFA requirements if their home tenant presents MFA claims ` +
      `AND you trust those claims in Cross-Tenant Access Settings.\n\n` +
      `**B2B Direct Connect users** authenticate entirely in their home tenant - your policy requirements ` +
      `are not directly enforced, but you can require that their home tenant has equivalent policies.\n\n` +
      `${
        requiresAuthStrength && strengthType.includes("Phishing-resistant")
          ? `**Phishing-resistant MFA note:** Very few tenants have phishing-resistant MFA deployed. ` +
            `If you require phishing-resistant MFA for guests, ensure their home tenant supports FIDO2, ` +
            `Windows Hello for Business, or Certificate-Based Authentication, AND that you trust those ` +
            `MFA claims inbound.\n\n`
          : ""
      }` +
      `Without Cross-Tenant Access MFA trust enabled, guest users will be **blocked** even if they ` +
      `completed MFA in their home tenant.`,
    recommendation:
      `**Action Required:**\n\n` +
      `1. **Review Cross-Tenant Access Settings**: Navigate to **Entra Admin Center → External Identities → ` +
      `Cross-tenant access settings → Inbound access settings**\n\n` +
      `2. **Enable MFA trust** for each organization whose guests need access:\n` +
      `   - **Default settings**: Apply to all external organizations (broadest)\n` +
      `   - **Organization-specific settings**: Apply to specific partner tenants only (most secure)\n\n` +
      `3. **Configure B2B collaboration trust settings**:\n` +
      `   - Check "Trust multi-factor authentication from Azure AD tenants"\n` +
      `   - Optionally: "Trust compliant devices" and "Trust hybrid Azure AD joined devices"\n\n` +
      `4. **Validate guest sign-in flow**: Test with a guest user from a trusted tenant to confirm MFA claims ` +
      `are honored\n\n` +
      `5. **Consider scoping**: If only specific guest users need ${strengthType}, use the ` +
      `\`includeGuestsOrExternalUsers\` condition to target specific guest types rather than all guests\n\n` +
      `6. **Use report-only mode first**: Enable this policy in report-only mode and review sign-in logs ` +
      `to identify which guests would be blocked before enforcing\n\n` +
      `**Learn more:**\n` +
      `- [Configure Cross-Tenant Access Settings](https://learn.microsoft.com/entra/external-id/cross-tenant-access-settings-b2b-collaboration)\n` +
      `- [B2B Collaboration MFA](https://learn.microsoft.com/entra/external-id/authentication-conditional-access#mfa-for-azure-ad-external-users)\n` +
      `- [Authentication strength for external users](https://learn.microsoft.com/entra/identity/authentication/concept-authentication-strengths#external-users)\n` +
      `- [B2B Direct Connect](https://learn.microsoft.com/entra/external-id/b2b-direct-connect-overview)`,
  });

  return findings;
}

// ─── Check: Protected Actions Configuration ──────────────────────────────────

/**
 * Check: Protected Actions Best Practices
 * 
 * Protected Actions require additional authentication for sensitive admin operations
 * like deleting CA policies, modifying PIM roles, etc. This check identifies
 * common misconfigurations and best practices.
 * 
 * Reference: https://learn.microsoft.com/entra/identity/conditional-access/overview
 */
function checkProtectedActions(
  policy: ConditionalAccessPolicy,
  context: TenantContext
): Finding[] {
  const findings: Finding[] = [];
  if (!policyTargetsUsers(policy)) return findings;

  const userActions = policy.conditions.applications.includeUserActions;
  
  // Not a protected actions policy if no user actions
  if (userActions.length === 0) return findings;

  // Check if this is targeting protected actions (starts with microsoft.directory)
  const protectedActions = userActions.filter(action => 
    action.startsWith("microsoft.directory")
  );

  if (protectedActions.length === 0) return findings;

  const grant = policy.grantControls;
  const users = policy.conditions.users;

  // CRITICAL: Protected Actions must use authentication strength, not basic MFA
  const usesBasicMFA = grant?.builtInControls.includes("mfa") && !grant?.authenticationStrength;
  const usesAuthStrength = grant?.authenticationStrength != null;

  if (usesBasicMFA) {
    findings.push({
      id: nextFindingId(),
      policyId: policy.id,
      policyName: policy.displayName,
      severity: "high",
      category: "Protected Actions Configuration",
      title: "Protected Actions policy uses basic MFA instead of authentication strength",
      description:
        `This policy targets protected actions (${protectedActions.join(", ")}) but uses the basic "Require MFA" ` +
        `grant control instead of an authentication strength. **Protected Actions policies MUST use authentication strength** ` +
        `to function correctly.\n\n` +
        `When using basic MFA:\n` +
        `- The policy may not enforce correctly during the protected action\n` +
        `- Users may bypass the additional authentication requirement\n` +
        `- Microsoft's recommendation is always authentication strength for Protected Actions\n\n` +
        `Protected Actions are sensitive operations like:\n` +
        `- \`microsoft.directory.conditionalAccessPolicies.delete\` - Deleting CA policies\n` +
        `- \`microsoft.directory.conditionalAccessPolicies.update\` - Modifying CA policies\n` +
        `- \`microsoft.directory.roleManagement.update\` - Changing role assignments\n` +
        `- \`microsoft.directory.applications.update\` - Modifying app registrations\n\n` +
        `These require phishing-resistant or strong authentication to prevent privilege escalation attacks.`,
      recommendation:
        `**Action Required:**\n\n` +
        `1. **Replace the grant control**: Remove "Require multifactor authentication" and add an authentication strength:\n` +
        `   - Recommended: "Phishing-resistant MFA" strength for maximum security\n` +
        `   - Minimum: "Multifactor authentication" strength (allows broader MFA methods)\n\n` +
        `2. **Navigate to**: Entra Admin Center → Protection → Conditional Access → [This Policy] → Grant\n` +
        `3. **Select**: "Require authentication strength" → Choose your strength policy\n` +
        `4. **Verify admin registration**: Ensure all targeted admins have registered the required auth methods before enforcing\n\n` +
        `5. **Use report-only mode first**: Enable report-only to validate that admins can satisfy the strength requirement\n\n` +
        `**Learn more:**\n` +
        `- [Protected Actions for CA](https://learn.microsoft.com/entra/identity/conditional-access/overview)\n` +
        `- [Authentication Strengths](https://learn.microsoft.com/entra/identity/authentication/concept-authentication-strengths)`,
    });
  }

  // BEST PRACTICE: Protected Actions should target admins, not all users
  const targetsAllUsers = users.includeUsers.includes("All");
  const targetsAdminRoles = users.includeRoles && users.includeRoles.length > 0;

  if (targetsAllUsers && !targetsAdminRoles) {
    findings.push({
      id: nextFindingId(),
      policyId: policy.id,
      policyName: policy.displayName,
      severity: "medium",
      category: "Protected Actions Configuration",
      title: "Protected Actions policy targets 'All users' instead of specific admin roles",
      description:
        `This policy targets protected actions (${protectedActions.join(", ")}) and applies to **All users**. ` +
        `\n\nProtected Actions are typically administrative operations that only admins can perform. Targeting "All users" ` +
        `creates unnecessary auth prompts for non-admin users who wouldn't be able to perform these actions anyway.\n\n` +
        `**Best practice:** Target only the specific admin roles that perform these protected actions:\n` +
        `- For CA policy changes: Conditional Access Administrator, Security Administrator\n` +
        `- For role management: Privileged Role Administrator, Global Administrator\n` +
        `- For app registration changes: Application Administrator, Cloud Application Administrator\n\n` +
        `This improves user experience and reduces support burden from unnecessary MFA prompts.`,
      recommendation:
        `**Review Recommended:**\n\n` +
        `1. **Determine which roles perform these actions** in your environment\n` +
        `2. **Update the policy**: Change from "All users" to specific directory roles\n` +
        `3. **Exclude break-glass accounts**: Ensure emergency access accounts can bypass if needed\n\n` +
        `Example role assignments:\n` +
        `- Delete/Update CA policies → Conditional Access Administrator, Security Administrator\n` +
        `- Role management → Privileged Role Administrator\n` +
        `- App registrations → Application Administrator, Cloud Application Administrator\n\n` +
        `**Learn more:**\n` +
        `- [Protected Actions Scoping](https://learn.microsoft.com/entra/identity/conditional-access/overview)`,
    });
  }

  // CHECK: Phishing-resistant MFA recommendation for Protected Actions
  if (usesAuthStrength && grant?.authenticationStrength) {
    const authStrengthName = grant.authenticationStrength.displayName || "";
    // Reads allowedCombinations from the tenant authentication-strength
    // catalog so custom strengths that include FIDO2 / WHfB / x509 cert MFA
    // are correctly classified as phishing-resistant.
    const isPhishingResistant = policyUsesPhishingResistant(policy, context);

    if (!isPhishingResistant) {
      findings.push({
        id: nextFindingId(),
        policyId: policy.id,
        policyName: policy.displayName,
        severity: "info",
        category: "Protected Actions Configuration",
        title: `Protected Actions using "${authStrengthName}" - consider phishing-resistant MFA`,
        description:
          `This policy protects sensitive admin actions (${protectedActions.join(", ")}) using the ` +
          `"${authStrengthName}" authentication strength.\n\n` +
          `**Microsoft's recommendation:** Use **phishing-resistant MFA** for Protected Actions to prevent ` +
          `privilege escalation attacks. Standard MFA methods (SMS, TOTP, push notifications) can be defeated ` +
          `by adversary-in-the-middle (AiTM) phishing attacks.\n\n` +
          `Protected Actions are high-value targets:\n` +
          `- Attackers who compromise an admin account want to delete CA policies to remove security controls\n` +
          `- Modifying role assignments enables persistent access\n` +
          `- Changing app registrations can grant broad API permissions\n\n` +
          `Phishing-resistant methods include:\n` +
          `- FIDO2 security keys\n` +
          `- Windows Hello for Business\n` +
          `- Certificate-Based Authentication\n` +
          `- Passkeys in Microsoft Authenticator`,
        recommendation:
          `**Consider Upgrading:**\n\n` +
          `1. **Deploy phishing-resistant credentials** to admins who perform protected actions\n` +
          `2. **Update this policy** to use the "Phishing-resistant MFA" authentication strength\n` +
          `3. **Use Temporary Access Pass (TAP)** to bootstrap phishing-resistant credential registration\n\n` +
          `This is informational only - your current configuration meets minimum requirements. ` +
          `Upgrading to phishing-resistant provides defense-in-depth against sophisticated attacks.\n\n` +
          `**Learn more:**\n` +
          `- [Phishing-resistant authentication methods](https://learn.microsoft.com/entra/identity/authentication/concept-authentication-strengths#built-in-authentication-strengths)\n` +
          `- [Deploy phishing-resistant auth](https://learn.microsoft.com/entra/identity/authentication/how-to-mfa-number-match)`,
      });
    }
  }

  // CHECK: Report-only mode for Protected Actions (best practice for initial deployment)
  if (policy.state === "enabledForReportingButNotEnforced") {
    findings.push({
      id: nextFindingId(),
      policyId: policy.id,
      policyName: policy.displayName,
      severity: "info",
      category: "Protected Actions Configuration",
      title: "Protected Actions policy in report-only mode - consider enabling for enforcement",
      description:
        `This Protected Actions policy is currently in **report-only mode**. While this is the recommended ` +
        `initial deployment state, once you've validated that admins can satisfy the requirements, the policy ` +
        `should be enabled for enforcement.\n\n` +
        `In report-only mode:\n` +
        `- The additional authentication is NOT required\n` +
        `- Sign-in logs show what WOULD have happened\n` +
        `- Admins can still perform protected actions without the additional verification\n\n` +
        `This means your protected actions are currently NOT protected. Report-only should be a temporary ` +
        `validation phase, not a permanent state.`,
      recommendation:
        `**Next Steps:**\n\n` +
        `1. **Review sign-in logs**: Check if admins successfully satisfy the authentication strength in report-only\n` +
        `2. **Validate admin readiness**: Confirm all targeted admins have registered required credentials\n` +
        `3. **Enable enforcement**: Change policy state from "Report-only" to "On"\n` +
        `4. **Monitor for issues**: Watch for authentication failures in the first 24-48 hours\n\n` +
        `Recommendation: Enable enforcement after 1-2 weeks of successful report-only validation.\n\n` +
        `**Learn more:**\n` +
        `- [Deploy Protected Actions](https://learn.microsoft.com/entra/identity/conditional-access/overview)`,
    });
  }

  // CHECK: Break-glass account exclusions
  const hasExclusions = users.excludeUsers && users.excludeUsers.length > 0;
  if (!hasExclusions && policy.state === "enabled") {
    findings.push({
      id: nextFindingId(),
      policyId: policy.id,
      policyName: policy.displayName,
      severity: "medium",
      category: "Protected Actions Configuration",
      title: "Protected Actions policy has no user exclusions - ensure break-glass access",
      description:
        `This policy protects sensitive admin actions but does not exclude any users (such as break-glass accounts). ` +
        `\n\n**Risk:** If the authentication strength requirement fails (e.g., FIDO2 not working, auth service outage), ` +
        `admins may be unable to perform critical operations like:\n` +
        `- Disabling a misconfigured CA policy that locks out users\n` +
        `- Modifying role assignments to restore access\n` +
        `- Responding to security incidents that require CA policy changes\n\n` +
        `Break-glass accounts should be excluded from Protected Actions policies to ensure emergency access to ` +
        `critical admin operations.`,
      recommendation:
        `**Review Recommended:**\n\n` +
        `1. **Identify break-glass accounts**: Typically 2 emergency access accounts with permanent Global Admin\n` +
        `2. **Exclude from this policy**: Add break-glass accounts to the "Exclude users" list\n` +
        `3. **Compensating controls**: Ensure break-glass accounts are:\n` +
        `   - Cloud-only (not synced from AD)\n` +
        `   - Monitored with alerts for any sign-in activity\n` +
        `   - Excluded from ALL CA policies that could block emergency access\n` +
        `   - Using strong, randomly generated passwords stored in a secure physical location\n\n` +
        `Protected Actions policies should allow break-glass bypass to prevent self-inflicted lockouts.\n\n` +
        `**Learn more:**\n` +
        `- [Manage emergency access accounts](https://learn.microsoft.com/entra/identity/role-based-access-control/security-emergency-access)`,
    });
  }

  return findings;
}

// ─── Break-Glass Identification Helper ────────────────────────────────────────

interface BreakGlassCandidate {
  id: string;
  count: number;
  policies: string[];
  type: "user" | "group";
}

/**
 * Identifies the most likely break-glass account or group by analyzing exclusion
 * patterns across enabled policies that target human users.
 *
 * Prefers a candidate whose directory display name matches the break-glass
 * naming convention over pure exclusion frequency (issue #44). Frequency alone
 * can pick the wrong candidate: a broad, unrelated group (e.g. a general
 * "GlobalExclusions" group) excluded from more policies than the tenant's
 * actual, deliberately-named break-glass group would otherwise win by count.
 * Falls back to the frequency heuristic when no excluded candidate's name
 * matches.
 */
function identifyBreakGlass(context: TenantContext): BreakGlassCandidate | null {
  const enabled = context.policies.filter(
    (p) => p.state === "enabled" || p.state === "enabledForReportingButNotEnforced"
  );

  const candidates = new Map<string, { count: number; policies: string[]; type: "user" | "group" }>();

  for (const p of enabled) {
    if (!policyTargetsUsers(p) || hasAgentContext(p)) continue;
    if (!p.conditions.users.includeUsers.includes("All")) continue;

    for (const userId of p.conditions.users.excludeUsers) {
      if (userId === "GuestsOrExternalUsers") continue;
      if (!candidates.has(userId)) {
        candidates.set(userId, { count: 0, policies: [], type: "user" });
      }
      const c = candidates.get(userId)!;
      c.count++;
      c.policies.push(p.displayName);
    }

    for (const groupId of p.conditions.users.excludeGroups) {
      if (!candidates.has(groupId)) {
        candidates.set(groupId, { count: 0, policies: [], type: "group" });
      }
      const c = candidates.get(groupId)!;
      c.count++;
      c.policies.push(p.displayName);
    }
  }

  let namedMatch: BreakGlassCandidate | null = null;
  for (const [id, data] of candidates.entries()) {
    const displayName = context.directoryObjects.get(id)?.displayName;
    // A deliberately named break-glass group is a stronger signal than exclusion frequency (issue #44).
    if (displayName && EMERGENCY_ACCESS_NAME.test(displayName)) {
      if (!namedMatch || data.count > namedMatch.count) {
        namedMatch = { id, ...data };
      }
    }
  }
  if (namedMatch) return namedMatch;

  let primary: BreakGlassCandidate | null = null;
  for (const [id, data] of candidates.entries()) {
    if (!primary || data.count > primary.count) {
      primary = { id, ...data };
    }
  }
  return primary;
}

// ─── Per-Policy Break-Glass Exclusion Check ──────────────────────────────────

/** A plan's shared inclusion puts emergency access in scope of every rule that does not exclude it. */
function checkPlanSharedEmergencyAccess(
  context: TenantContext,
  breakGlass: BreakGlassCandidate | null
): Finding[] {
  return (context.policyPlans ?? []).flatMap((plan) => {
    const intents = planRulesAsPolicies([plan]).map((rule) =>
      dedicatedProtectionIntent(rule, context.directoryObjects, breakGlass?.id));
    return includedEmergencyAccess(plan.sharedConditions?.users, context.directoryObjects, breakGlass?.id)
      .map(({ id, name }): Finding => {
        const affected = plan.rules.filter((rule) =>
          ![...(rule.conditions?.users?.excludeUsers ?? []), ...(rule.conditions?.users?.excludeGroups ?? []),
            ...(plan.sharedConditions?.users?.excludeUsers ?? []), ...(plan.sharedConditions?.users?.excludeGroups ?? [])]
            .includes(id));
        const live = affected.filter((rule) => rule.state !== "disabled");
        // A plan whose every rule is a dedicated protection policy is confirmable.
        if (affected.length === plan.rules.length && affected.length > 0 &&
            intents.every((i) => i === "auth" || i === "restricts")) {
          return protectionFinding(plan.id, plan.displayName,
            intents.includes("restricts") ? "restricts" : "auth", `**${name}** in its shared conditions`);
        }
        return {
          id: nextFindingId(),
          policyId: plan.id,
          policyName: plan.displayName,
          severity: live.length ? "critical" : "high",
          category: "Break-Glass",
          title: "Break-glass INCLUDED in policy plan shared conditions",
          description:
            `**${name}** is under **Included** in this plan's shared conditions, so every rule inherits it as a target. ` +
            "Emergency access accounts must only ever be excluded. " +
            (affected.length
              ? `Rules that would apply to it: ${affected.map((r) => `${r.displayName} (${plain(r.state)})`).join("; ")}.`
              : "Every current rule also excludes it, but a new rule would not be protected."),
          recommendation:
            `Edit the plan's shared conditions: remove **${name}** from Included groups/users and add it under Excluded. ` +
            "Do this before turning any rule on.",
        };
      });
  });
}

const plain = (state: string) =>
  state === "enabled" ? "On" : state === "disabled" ? "Off" : "Report-only";

/** Emergency access that a policy targets directly, which is a lockout risk. */
function checkEmergencyAccessIncluded(
  policy: ConditionalAccessPolicy,
  breakGlass: BreakGlassCandidate | null,
  context: TenantContext
): Finding[] | null {
  const users = policy.conditions.users;
  const excluded = [...users.excludeUsers, ...users.excludeGroups];
  const included = includedEmergencyAccess(users, context.directoryObjects, breakGlass?.id)
    .filter(({ id }) => !excluded.includes(id));
  const intent = dedicatedProtectionIntent(policy, context.directoryObjects, breakGlass?.id);
  if (!intent && included.length === 0) return null;
  // The plan-level finding already covers inherited inclusions.
  const plan = context.policyPlans?.find((p) => policy.id.startsWith(`${p.id}/`));
  const shared = [...(plan?.sharedConditions?.users?.includeUsers ?? []), ...(plan?.sharedConditions?.users?.includeGroups ?? [])];
  if (included.length > 0 && included.every(({ id }) => shared.includes(id))) return [];

  const names = included.map((i) => i.name).join(", ") || "the emergency accounts";
  if (intent && intent !== "lockout") {
    return [protectionFinding(policy.id, policy.displayName, intent,
      included.length ? `**${names}**` : "a specific set of accounts and is named for emergency access")];
  }

  return [{
    id: nextFindingId(),
    policyId: policy.id,
    policyName: policy.displayName,
    severity: policy.state === "disabled" ? "high" : "critical",
    category: "Break-Glass",
    title: "Break-glass INCLUDED in policy targeting",
    description:
      `**${names}** is under **Included**, so this ${plain(policy.state)} policy applies to emergency access. ` +
      (policy.state === "enabled"
        ? "It can lock out the accounts you rely on to recover the tenant."
        : "Turning it on can lock out the accounts you rely on to recover the tenant."),
    recommendation: `Remove **${names}** from Included and add it under Excluded.`,
  }];
}

/**
 * A Global Admin protection policy often covers break-glass on purpose (e.g.
 * phishing-resistant MFA), so let the user confirm that instead of "fixing" it.
 */
function offerAdminProtectionConfirmation(
  policy: ConditionalAccessPolicy,
  findings: Finding[]
): Finding[] {
  if (!targetsOnlyGlobalAdmins(policy) || blocksEverything(policy)) return findings;
  return findings.map((f) =>
    f.category === "Break-Glass" && f.severity !== "info"
      ? {
          ...f,
          confirmKey: `${policy.id}:${policy.grantControls?.builtInControls.join("+") || "strength"}`,
          recommendation:
            `${f.recommendation}\n\nIf this Global Admin protection is meant to cover emergency accounts too, ` +
            "confirm it as intentional after testing that they can meet its requirements.",
        }
      : f
  );
}

function checkBreakGlassPerPolicy(
  policy: ConditionalAccessPolicy,
  breakGlass: BreakGlassCandidate | null,
  context: TenantContext
): Finding[] {
  if (policyTargetsUsers(policy) && !hasAgentContext(policy)) {
    const included = checkEmergencyAccessIncluded(policy, breakGlass, context);
    if (included) return included;
  }
  if (!breakGlass) return []; // Tenant-wide finding handles this case

  const label = breakGlass.type === "user" ? "break-glass account" : "break-glass group";
  const displayName =
    breakGlass.type === "user"
      ? context.directoryObjects.get(breakGlass.id)?.displayName ?? `ID: ${breakGlass.id.substring(0, 8)}…`
      : context.directoryObjects.get(breakGlass.id)?.displayName ?? `ID: ${breakGlass.id.substring(0, 8)}…`;

  const excluded =
    breakGlass.type === "user"
      ? policy.conditions.users.excludeUsers.includes(breakGlass.id)
      : policy.conditions.users.excludeGroups.includes(breakGlass.id);

  // Skip workload-identity-only policies (e.g. agent-identity policies using the
  // `includeUsers: ["None"]` sentinel) - break-glass is a human group and does
  // not apply to them.
  if (!policyTargetsUsers(policy) || hasAgentContext(policy)) return [];

  if (excluded) {
    return [
      {
        id: nextFindingId(),
        policyId: policy.id,
        policyName: policy.displayName,
        severity: "info",
        category: "Break-Glass",
        title: `Break-glass ${breakGlass.type} excluded ✓`,
        description:
          `The ${label} **${displayName}** is excluded from this policy. ` +
          `This ensures emergency access is preserved if this policy causes a lockout.`,
        recommendation:
          `No action required. Verify the ${label} periodically to ensure it is still valid ` +
          `and monitored for sign-in activity.`,
      },
    ];
  } else {
    // Determine severity based on policy characteristics
    const grant = policy.grantControls;
    const blocks = grant?.builtInControls.includes("block");
    const requiresMfa =
      grant?.builtInControls.includes("mfa") || grant?.authenticationStrength != null;
    const requiresCompliance =
      grant?.builtInControls.includes("compliantDevice") ||
      grant?.builtInControls.includes("domainJoinedDevice");
    const targetsAllUsers = policy.conditions.users.includeUsers.includes("All");
    const targetsAllApps =
      policy.conditions.applications.includeApplications.includes("All");

    // Critical: blocks all users + all apps without break-glass
    // High: MFA/compliance for all users without break-glass
    // Medium: other policies without break-glass
    let severity: Severity = "low";
    if (blocks && targetsAllUsers && targetsAllApps) {
      severity = "high";
    } else if ((requiresMfa || requiresCompliance) && targetsAllUsers) {
      severity = "medium";
    } else if (blocks && targetsAllUsers) {
      severity = "medium";
    }

    // Microsoft managed & disabled - just informational
    const isMicrosoftManaged =
      policy.displayName.toLowerCase().includes("microsoft managed") || policy.templateId != null;
    if (isMicrosoftManaged && policy.state === "disabled") {
      return [
        {
          id: nextFindingId(),
          policyId: policy.id,
          policyName: policy.displayName,
          severity: "info",
          category: "Break-Glass",
          title: `Break-glass ${breakGlass.type} not excluded (disabled Microsoft managed policy)`,
          description:
            `The ${label} **${displayName}** is not excluded from this policy, but the policy is ` +
            `disabled and Microsoft managed. No risk while disabled.`,
          recommendation:
            `If you enable this policy, add the ${label} **${displayName}** to the exclusions first ` +
            `to prevent emergency access lockout.`,
        },
      ];
    }

    // Report-only - medium: will block break-glass once switched to enabled
    if (policy.state === "enabledForReportingButNotEnforced") {
      return [
        {
          id: nextFindingId(),
          policyId: policy.id,
          policyName: policy.displayName,
          severity: "medium",
          category: "Break-Glass",
          title: `Break-glass ${breakGlass.type} not excluded (report-only policy)`,
          description:
            `The ${label} **${displayName}** is not excluded from this policy. ` +
            `This policy is currently in report-only mode so there is no enforcement risk, ` +
            `but the ${label} should be added before switching to enabled.`,
          recommendation:
            `Add the ${label} **${displayName}** to the user/group exclusions before ` +
            `enabling enforcement on this policy.`,
        },
      ];
    }

    // Disabled non-managed - low: will block break-glass if enabled without adding exclusion
    if (policy.state === "disabled") {
      return [
        {
          id: nextFindingId(),
          policyId: policy.id,
          policyName: policy.displayName,
          severity: "low",
          category: "Break-Glass",
          title: `Break-glass ${breakGlass.type} not excluded (disabled policy)`,
          description:
            `The ${label} **${displayName}** is not excluded from this policy. ` +
            `This policy is currently disabled so there is no enforcement risk.`,
          recommendation:
            `Add the ${label} **${displayName}** to the exclusions before enabling this policy.`,
        },
      ];
    }

    return [
      {
        id: nextFindingId(),
        policyId: policy.id,
        policyName: policy.displayName,
        severity,
        category: "Break-Glass",
        title: `Break-glass ${breakGlass.type} NOT excluded ⚠`,
        description:
          `The ${label} **${displayName}** is NOT excluded from this enabled policy. ` +
          `If this policy causes a lockout (e.g. misconfigured MFA, compliance, or block rule), ` +
          `the ${label} will also be blocked and cannot be used for emergency access.`,
        recommendation:
          `Add the ${label} **${displayName}** to the ${breakGlass.type === "user" ? "excluded users" : "excluded groups"} ` +
          `for this policy to preserve emergency access.\n\n` +
          `**Steps:**\n` +
          `1. Edit this policy in the Entra admin center\n` +
          `2. Under Users → Exclude → ${breakGlass.type === "user" ? "Select excluded users" : "Select excluded groups"}\n` +
          `3. Add **${displayName}**\n` +
          `4. Save the policy`,
      },
    ];
  }
}

// ─── Tenant-Wide Gap Analysis ────────────────────────────────────────────────

function checkTenantWideGaps(context: TenantContext): Finding[] {
  const findings: Finding[] = [];
  const enabled = context.policies.filter((p) => p.state === "enabled");
  const reportOnly = context.policies.filter(
    (p) => p.state === "enabledForReportingButNotEnforced"
  );

  // A policy "covers MFA for all users" when it includes "All" users (or every
  // member of the tenant) AND its grant controls require MFA or an
  // authentication strength.
  const isMfaForAll = (p: ConditionalAccessPolicy) => {
    const users = p.conditions.users;
    const grant = p.grantControls;
    return (
      policyTargetsUsers(p) && !hasAgentContext(p) &&
      users.includeUsers.includes("All") &&
      (grant?.builtInControls.includes("mfa") ||
        grant?.authenticationStrength != null)
    );
  };

  // Check if any policy requires MFA for all users
  const hasMfaForAll = enabled.some(isMfaForAll);
  const reportOnlyMfaForAll = reportOnly.find(isMfaForAll);

  if (!hasMfaForAll) {
    if (reportOnlyMfaForAll) {
      // A report-only policy already covers MFA for all users. Downgrade the
      // finding from critical to medium - the rule exists, it just isn't
      // enforced yet.
      findings.push({
        id: nextFindingId(),
        policyId: reportOnlyMfaForAll.id,
        policyName: reportOnlyMfaForAll.displayName,
        severity: "medium",
        category: "MFA Coverage",
        title: "MFA for All Users exists but is Report-only",
        description:
          `The policy **${reportOnlyMfaForAll.displayName}** requires MFA for All Users, ` +
          `but is currently in **Report-only** mode and is not enforced. Sign-ins are logged but not blocked, ` +
          "so users can still authenticate without MFA.",
        recommendation:
          "After observing report-only telemetry for 7–14 days with no unexpected blocks, " +
          "switch this policy to **On** (enabled) so MFA is actually enforced. " +
          "Confirm break-glass accounts are excluded before flipping the state.",
      });
    } else {
      findings.push({
        id: nextFindingId(),
        policyId: "tenant-wide",
        policyName: "Tenant-Wide Analysis",
        severity: "critical",
        category: "MFA Coverage",
        title: "No policy requires MFA for All Users",
        description:
          "No enabled or report-only policy was found that requires MFA (or authentication strength) for All Users. " +
          "This means there may be users who can authenticate without MFA.",
        recommendation:
          "Create a baseline policy requiring MFA for All Users and All Cloud Apps. " +
          "This is the foundation of the Swiss cheese model - MFA is the bare minimum.",
      });
    }
  }

  // Check for legacy auth blocking
  const blocksLegacy = enabled.some((p) => {
    const types = p.conditions.clientAppTypes;
    const grant = p.grantControls;
    return (
      (types.includes("exchangeActiveSync") || types.includes("other")) &&
      grant?.builtInControls.includes("block")
    );
  });

  if (!blocksLegacy) {
    findings.push({
      id: nextFindingId(),
      policyId: "tenant-wide",
      policyName: "Tenant-Wide Analysis",
      severity: "critical",
      category: "Legacy Auth",
      title: "No policy blocks legacy authentication",
      description:
        "No enabled policy was found that blocks legacy authentication protocols. " +
        "Legacy auth cannot support MFA and is a top attack vector.",
      recommendation:
        "Create a policy that blocks Exchange ActiveSync and Other client types for All Users.",
    });
  }

  // ─── Comprehensive Break-Glass Account Review (Tenant-Wide Summary) ─────────
  // Uses the identifyBreakGlass() helper (same candidate used by per-policy checks)
  // to generate a tenant-wide summary showing total policy coverage.

  const primaryBreakGlass = identifyBreakGlass(context);

  // Count break-glass coverage across ALL policies (not just critical ones)
  const allPolicies = context.policies;
  const totalPolicyCount = allPolicies.length;
  const userTargetingPolicies = allPolicies.filter((p) => policyTargetsUsers(p) && !hasAgentContext(p));
  const agentContextPolicyCount = allPolicies.filter((p) => policyTargetsUsers(p) && hasAgentContext(p)).length;
  const agentContextNote = agentContextPolicyCount
    ? ` ${agentContextPolicyCount} user-scoped agent-context policy(ies) were not assessed for emergency-access applicability.`
    : "";

  let policiesWithBreakGlass = 0;
  let policiesWithoutBreakGlass = 0;
  const withoutNames: string[] = [];
  const withNames: string[] = [];

  if (primaryBreakGlass) {
    for (const p of userTargetingPolicies) {
      const excluded =
        primaryBreakGlass.type === "user"
          ? p.conditions.users.excludeUsers.includes(primaryBreakGlass.id)
          : p.conditions.users.excludeGroups.includes(primaryBreakGlass.id);
      if (excluded) {
        policiesWithBreakGlass++;
        withNames.push(p.displayName);
      } else {
        policiesWithoutBreakGlass++;
        withoutNames.push(p.displayName);
      }
    }
  }

  if (primaryBreakGlass) {
    const breakGlassLabel = primaryBreakGlass.type === "user" ? "Break-glass account" : "Break-glass group";
    const bgDisplayName =
      primaryBreakGlass.type === "user"
        ? context.directoryObjects.get(primaryBreakGlass.id)?.displayName ?? `ID: ${primaryBreakGlass.id.substring(0, 8)}…`
        : context.directoryObjects.get(primaryBreakGlass.id)?.displayName ?? `ID: ${primaryBreakGlass.id.substring(0, 8)}…`;

    if (policiesWithoutBreakGlass > 0) {
      // Some policies missing break-glass
      const enabledWithout = withoutNames.filter(name => {
        const p = allPolicies.find(pol => pol.displayName === name);
        return p && p.state === "enabled";
      });
      const severity = enabledWithout.length > 0 ? "high" as const : "medium" as const;

      findings.push({
        id: nextFindingId(),
        policyId: "tenant-wide",
        policyName: "Tenant-Wide Analysis",
        severity,
        category: "Break-Glass",
        title: `${breakGlassLabel} coverage: ${policiesWithBreakGlass} of ${userTargetingPolicies.length} policies (${totalPolicyCount} total in tenant)`,
        description:
          `**${breakGlassLabel}:** ${bgDisplayName}\n\n` +
          `**Tenant overview:**\n` +
          `- **Total policies in tenant:** ${totalPolicyCount}\n` +
          `- **User policies assessed:** ${userTargetingPolicies.length}${agentContextNote}\n` +
          `- **With break-glass excluded:** ${policiesWithBreakGlass} ✓\n` +
          `- **Without break-glass excluded:** ${policiesWithoutBreakGlass} ⚠\n\n` +
          `The ${breakGlassLabel.toLowerCase()} **${bgDisplayName}** was detected by analyzing exclusion patterns across your policies. ` +
          `${policiesWithoutBreakGlass} user-targeting policy(ies) do NOT exclude this ${breakGlassLabel.toLowerCase()}.\n\n` +
          `**Why this matters:**\n` +
          `Without break-glass exclusions, a misconfigured CA policy can lock out ALL administrators. ` +
          `Microsoft recommends excluding break-glass accounts from every Conditional Access policy to ensure emergency access.\n\n` +
          `**Policies WITHOUT break-glass exclusion:** ${withoutNames.slice(0, 10).join(", ")}` +
          (withoutNames.length > 10 ? ` and ${withoutNames.length - 10} more...` : ""),
        recommendation:
          `**Add break-glass exclusions to all policies:**\n\n` +
          `1. **Review all ${policiesWithoutBreakGlass} policies** listed above\n` +
          `2. Edit each policy → Users → Exclude → ${primaryBreakGlass.type === "user" ? "Select excluded users" : "Select excluded groups"}\n` +
          `3. Add **${bgDisplayName}**\n` +
          `4. Save each policy\n\n` +
          `**Best Practices:**\n` +
          `- Exclude break-glass from ALL CA policies, not just critical ones\n` +
          `- Use cloud-only accounts with 16+ char passwords stored in a physical safe\n` +
          `- No mailbox assigned (prevents phishing)\n` +
          `- Set up Azure Monitor alerts for ANY break-glass sign-in\n` +
          `- Test quarterly to verify emergency access still works\n\n` +
          `**Learn More:**\n` +
          `- [Manage emergency access accounts](https://learn.microsoft.com/entra/identity/role-based-access-control/security-emergency-access)`,
      });
    } else {
      // All policies have break-glass - positive finding
      findings.push({
        id: nextFindingId(),
        policyId: "tenant-wide",
        policyName: "Tenant-Wide Analysis",
        severity: "info",
        category: "Break-Glass",
        title: `${breakGlassLabel} excluded from all ${userTargetingPolicies.length} ${agentContextPolicyCount ? "assessed user" : "user-targeting"} policies ✓ (${totalPolicyCount} total in tenant)`,
        description:
          `**${breakGlassLabel}:** ${bgDisplayName}\n\n` +
          `**Tenant overview:**\n` +
          `- **Total policies in tenant:** ${totalPolicyCount}\n` +
          `- **User policies assessed:** ${userTargetingPolicies.length}${agentContextNote}\n` +
          `- **With break-glass excluded:** ${policiesWithBreakGlass} ✓\n` +
          `- **Without break-glass excluded:** 0\n\n` +
          `The ${breakGlassLabel.toLowerCase()} **${bgDisplayName}** is excluded from all assessed user-targeting Conditional Access policies. ` +
          `Verify emergency access across all applicable policies and sign-in paths.\n\n` +
          `**Break-glass accounts** are cloud-only emergency access accounts with permanent Global Admin privileges that ` +
          `are excluded from all CA policies to prevent administrative lockout.`,
        recommendation:
          `**Ongoing Maintenance:**\n\n` +
          `1. **Verify this is your intended break-glass ${primaryBreakGlass.type}**: Confirm **${bgDisplayName}** is correct\n` +
          `2. **Monitor for sign-in activity**: Set up Azure Monitor alerts for ANY activity on this ${primaryBreakGlass.type}\n` +
          `3. **Test quarterly**: Verify emergency access works every 3 months\n` +
          `4. **Review new policies**: Ensure any new CA policies also exclude this ${primaryBreakGlass.type}\n` +
          `5. **Maintain 2 break-glass accounts**: If this is a single account, create a second for redundancy\n\n` +
          `**Learn More:**\n` +
          `- [Manage emergency access accounts](https://learn.microsoft.com/entra/identity/role-based-access-control/security-emergency-access)`,
      });
    }
  } else if (userTargetingPolicies.length > 0) {
    // No break-glass candidate detected at all
    const criticalPolicies = enabled.filter(p => {
      if (!policyTargetsUsers(p) || hasAgentContext(p)) return false;
      const targetsAllUsers = p.conditions.users.includeUsers.includes("All");
      if (!targetsAllUsers) return false;
      const grant = p.grantControls;
      return grant?.builtInControls.includes("mfa") || grant?.authenticationStrength != null ||
             grant?.builtInControls.includes("block") || grant?.builtInControls.includes("compliantDevice");
    });

    const criticalList = criticalPolicies.slice(0, 10).map(p => "- " + p.displayName).join("\n");
    const criticalOverflow = criticalPolicies.length > 10 ? "\n...and " + (criticalPolicies.length - 10) + " more" : "";

    findings.push({
      id: nextFindingId(),
      policyId: "tenant-wide",
      policyName: "Tenant-Wide Analysis",
      severity: "critical",
      category: "Break-Glass",
      title: `No break-glass account or group detected across ${userTargetingPolicies.length} user-targeting policies`,
      description:
        `No consistent user or group exclusions were found across your ${userTargetingPolicies.length} user-targeting policies that would indicate ` +
        `a break-glass (emergency access) account or group.\n\n` +
        `**Tenant overview:**\n` +
        `- **Total policies in tenant:** ${totalPolicyCount}\n` +
        `- **Policies targeting users:** ${userTargetingPolicies.length}\n` +
        `- **Break-glass exclusions found:** 0 ❌\n\n` +
        `**Why this is critical:**\n` +
        `Without break-glass accounts excluded from CA policies, a misconfiguration can lock out ALL administrators, ` +
        `including Global Admins. Microsoft Support intervention may be required, causing extended downtime.\n\n` +
        `**Critical policies that need break-glass exclusions:**\n` +
        criticalList + criticalOverflow,
      recommendation:
        `**IMMEDIATE ACTION REQUIRED:**\n\n` +
        `1. **Create 2 break-glass accounts**: Cloud-only, Global Admin, 16+ char passwords, no mailbox\n` +
        `2. **Exclude from ALL ${userTargetingPolicies.length} user-targeting CA policies**: Edit each policy → Users → Exclude → Add both accounts\n` +
        `3. **Set up Azure Monitor alerts**: Alert on ANY break-glass sign-in\n` +
        `4. **Test quarterly**: Verify emergency access works\n\n` +
        `**Learn More:**\n` +
        `- [Manage emergency access accounts](https://learn.microsoft.com/entra/identity/role-based-access-control/security-emergency-access)\n` +
        `- [Plan for CA lockout prevention](https://learn.microsoft.com/entra/identity/role-based-access-control/security-emergency-access)`,
    });
  }

  // Check for user-agent / platform spoofing coverage (MFASweep-style)
  const blocksUnknownPlatforms = enabled.some((p) => {
    const platforms = p.conditions.platforms;
    if (!platforms) return false;
    return (
      platforms.includePlatforms.includes("all") &&
      platforms.excludePlatforms.length > 0 &&
      p.grantControls?.builtInControls.includes("block")
    );
  });

  const mfaPoliciesUseSpecificPlatforms = enabled.some((p) => {
    const platforms = p.conditions.platforms;
    if (!platforms || platforms.includePlatforms.length === 0) return false;
    const requiresMfa =
      p.grantControls?.builtInControls.includes("mfa") ||
      p.grantControls?.authenticationStrength != null;
    return (
      requiresMfa &&
      !platforms.includePlatforms.includes("all") &&
      platforms.includePlatforms.length > 0
    );
  });

  if (mfaPoliciesUseSpecificPlatforms && !blocksUnknownPlatforms) {
    findings.push({
      id: nextFindingId(),
      policyId: "tenant-wide",
      policyName: "Tenant-Wide Analysis",
      severity: "high",
      category: "User-Agent Bypass",
      title: "MFA policies use platform-specific conditions without blocking unknown platforms",
      documentationUrl: DEVICE_PLATFORMS_DOC_URL,
      description:
        "One or more MFA policies target specific device platforms (e.g. iOS, Android, Windows) " +
        "instead of all platforms, AND no policy blocks unknown or unsupported device platforms. " +
        "This creates a gap exploitable by tools like MFASweep, which enumerate user-agent strings " +
        "to find platforms where MFA is not enforced. An attacker can spoof a ChromeOS or " +
        "unrecognized user-agent to bypass MFA entirely.",
      recommendation:
        "Either change all MFA policies to target 'All platforms' (recommended), or create a " +
        "companion policy that blocks access from unknown/unsupported device platforms (supplementary CA hardening). " +
        "Device platform identifiers are not verified; use device compliance or app protection " +
        "for recognized platforms as appropriate.",
    });
  }

  // Check for guest/external user coverage gaps at the tenant level
  const guestExcludingPolicies = enabled.filter((p) => {
    if (isUserRiskRemediationPolicy(p)) return false;
    const users = p.conditions.users;
    if (!users.includeUsers.includes("All")) return false;
    const excludesGuestsSimple = users.excludeUsers.includes("GuestsOrExternalUsers");
    const excludeGuestsObj = users.excludeGuestsOrExternalUsers as {
      guestOrExternalUserTypes?: string;
    } | null | undefined;
    return excludesGuestsSimple || excludeGuestsObj?.guestOrExternalUserTypes != null;
  });

  const hasGuestSpecificMfa = enabled.some((p) => {
    const users = p.conditions.users;
    const includesGuests =
      users.includeUsers.includes("GuestsOrExternalUsers") ||
      users.includeGuestsOrExternalUsers != null;
    const requiresMfa =
      p.grantControls?.builtInControls.includes("mfa") ||
      p.grantControls?.authenticationStrength != null;
    return includesGuests && requiresMfa;
  });

  if (guestExcludingPolicies.length > 0 && !hasGuestSpecificMfa && !hasMfaForAll) {
    findings.push({
      id: nextFindingId(),
      policyId: "tenant-wide",
      policyName: "Tenant-Wide Analysis",
      severity: "high",
      category: "Guest/External User Coverage",
      title: `${plural(guestExcludingPolicies.length, "policy", "policies")} ${guestExcludingPolicies.length === 1 ? "excludes" : "exclude"} guests, and no guest-specific MFA policy exists`,
      description:
        `${guestExcludingPolicies.length} enabled policy(ies) exclude guest/external users, and no dedicated ` +
        `policy was found requiring MFA specifically for guests. Guest accounts are a common lateral ` +
        `movement target - B2B collaboration accounts, external partners, and service providers should ` +
        `all be subject to at least MFA controls. Policies excluding guests: ` +
        `${guestExcludingPolicies.map((p) => p.displayName).join(", ")}.`,
      recommendation:
        "Create a dedicated CA policy requiring MFA for all guest/external users across all cloud apps. " +
        "Include session controls like sign-in frequency (e.g., 1 hour) for guests. " +
        "Consider requiring compliant devices or approved apps for guest access to sensitive resources.",
    });
  }

  // Check for privileged role exclusions across the tenant
  const critRoleIds = new Set([
    ADMIN_ROLE_IDS.globalAdmin.toLowerCase(),
    ADMIN_ROLE_IDS.privilegedRoleAdmin.toLowerCase(),
    ADMIN_ROLE_IDS.privilegedAuthAdmin.toLowerCase(),
    ADMIN_ROLE_IDS.conditionalAccessAdmin.toLowerCase(),
  ]);

  const policiesExcludingCritRoles = enabled.filter((p) => {
    return policyTargetsUsers(p) &&
      p.conditions.users.excludeRoles.some((r) => critRoleIds.has(r.toLowerCase()));
  });

  if (policiesExcludingCritRoles.length > 0) {
    const affectedNames = policiesExcludingCritRoles.map((p) => p.displayName);
    findings.push({
      id: nextFindingId(),
      policyId: "tenant-wide",
      policyName: "Tenant-Wide Analysis",
      severity: "critical",
      category: "Privileged Role Exclusion",
      title: `${plural(policiesExcludingCritRoles.length, "policy", "policies")} ${policiesExcludingCritRoles.length === 1 ? "excludes" : "exclude"} critical admin roles such as Global Administrator`,
      description:
        `${policiesExcludingCritRoles.length} enabled policy(ies) exclude one or more critical admin roles from ` +
        `their controls: ${affectedNames.join(", ")}. Global Administrators and Privileged Role Administrators ` +
        `are the highest-value targets for attackers. Excluding them from CA policies means these ` +
        `accounts have WEAKER protection than regular users - the opposite of Zero Trust principles. ` +
        `Break-glass access should use dedicated accounts excluded by user ID, not entire admin roles.`,
      recommendation:
        "Remove admin role exclusions from all CA policies. Instead: " +
        "1) Create 2 cloud-only break-glass accounts with complex passwords, " +
        "2) Exclude them by user ID (not role) from MFA policies, " +
        "3) Set up Azure Monitor alerts for any break-glass sign-in, " +
        "4) Ensure all admin roles are subject to phishing-resistant MFA (FIDO2 or certificate-based). " +
        "Per CIS 6.2.1 and Microsoft Zero Trust: admins should have equal or stricter controls.",
    });
  }

  // Check for Identity Protection / Risk-based Conditional Access
  const hasUserRiskPolicy = enabled.some((p) => {
    const conditions = p.conditions as any;
    return conditions.userRiskLevels && conditions.userRiskLevels.length > 0;
  });

  const hasSignInRiskPolicy = enabled.some((p) => {
    const conditions = p.conditions as any;
    return conditions.signInRiskLevels && conditions.signInRiskLevels.length > 0;
  });

  if (!hasUserRiskPolicy) {
    findings.push({
      id: nextFindingId(),
      policyId: "tenant-wide",
      policyName: "Tenant-Wide Analysis",
      severity: "high",
      category: "Identity Protection",
      title: "No policy enforces controls based on user risk level",
      description:
        `No enabled Conditional Access policy was found that uses **user risk levels** as a condition. ` +
        `Microsoft Entra ID Protection continuously evaluates user accounts for compromise indicators ` +
        `such as leaked credentials, anomalous behavior patterns, and threat intelligence signals.\n\n` +
        `**Without user risk policies:**\n` +
        `- Compromised accounts can operate undetected until manual discovery\n` +
        `- Attackers with stolen credentials gain persistent access\n` +
        `- No automated response to credential leaks or account takeovers\n` +
        `- You're not leveraging Microsoft's threat intelligence for proactive defense\n\n` +
        `User risk is calculated based on:\n` +
        `- Leaked credentials detected in dark web / paste sites\n` +
        `- Anomalous user activity patterns\n` +
        `- Impossible travel detection\n` +
        `- Anonymous IP usage from TOR/VPNs\n` +
        `- Malware-linked IP addresses\n\n` +
        `Microsoft recommends blocking high-risk users or requiring password change + MFA.`,
      recommendation:
        `**Action Required:**\n\n` +
        `1. **Enable Azure AD Premium P2** (required for Identity Protection)\n` +
        `2. **Create a user risk policy**:\n` +
        `   - Target: All users (exclude break-glass accounts)\n` +
        `   - Condition: User risk level = High\n` +
        `   - Grant: Require password change + MFA\n` +
        `   - Or: Block access for high-risk users\n\n` +
        `3. **Monitor User Risk Events**:\n` +
        `   - Review Entra Admin Center → Protection → Identity Protection → Risky Users\n` +
        `   - Investigate and remediate flagged accounts\n` +
        `   - Set up alerts for high-risk detections\n\n` +
        `4. **Start with report-only mode** to understand impact before enforcement\n\n` +
        `**Example policy configuration:**\n` +
        `- Users: All users (exclude 2 break-glass accounts)\n` +
        `- Conditions: User risk = High\n` +
        `- Grant: Require password change + Require MFA\n` +
        `- Session: Sign-in frequency = Every time\n\n` +
        `**Learn more:**\n` +
        `- [Identity Protection Overview](https://learn.microsoft.com/entra/id-protection/overview-identity-protection)\n` +
        `- [User Risk Policy](https://learn.microsoft.com/entra/id-protection/howto-identity-protection-configure-risk-policies#user-risk-policy)\n` +
        `- [Risk-based Conditional Access](https://learn.microsoft.com/entra/identity/conditional-access/howto-conditional-access-policy-risk-user)`,
    });
  }

  if (!hasSignInRiskPolicy) {
    findings.push({
      id: nextFindingId(),
      policyId: "tenant-wide",
      policyName: "Tenant-Wide Analysis",
      severity: "high",
      category: "Identity Protection",
      title: "No policy enforces controls based on sign-in risk level",
      description:
        `No enabled Conditional Access policy was found that uses **sign-in risk levels** as a condition. ` +
        `Microsoft Entra ID Protection analyzes each sign-in in real-time for risk indicators ` +
        `such as unfamiliar locations, anonymous IPs, malware-linked infrastructure, and atypical behavior.\n\n` +
        `**Without sign-in risk policies:**\n` +
        `- Attackers with valid credentials can sign in from anywhere without additional verification\n` +
        `- Credential stuffing attacks go undetected\n` +
        `- Sign-ins from TOR, VPNs, or known malicious IPs are allowed\n` +
        `- No automated response to suspicious sign-in patterns\n` +
        `- Adversary-in-the-middle (AiTM) phishing attacks may succeed\n\n` +
        `Sign-in risk is calculated in real-time based on:\n` +
        `- Anonymous IP addresses (TOR, proxy, VPN)\n` +
        `- Atypical travel patterns\n` +
        `- Malware-linked IP addresses\n` +
        `- Unfamiliar sign-in properties\n` +
        `- Password spray attacks\n` +
        `- Impossible travel\n` +
        `- Token anomalies\n\n` +
        `Microsoft recommends requiring MFA for medium/high-risk sign-ins or blocking high-risk sign-ins entirely.`,
      recommendation:
        `**Action Required:**\n\n` +
        `1. **Enable Azure AD Premium P2** (required for Identity Protection)\n` +
        `2. **Create a sign-in risk policy**:\n` +
        `   - Target: All users (exclude break-glass accounts)\n` +
        `   - Condition: Sign-in risk level = Medium and High\n` +
        `   - Grant: Require MFA (phishing-resistant recommended)\n\n` +
        `3. **Consider blocking high-risk sign-ins**:\n` +
        `   - Create a second policy for sign-in risk = High\n` +
        `   - Grant: Block access\n` +
        `   - This prevents account takeover attempts\n\n` +
        `4. **Monitor Sign-In Risk Events**:\n` +
        `   - Review Entra Admin Center → Protection → Identity Protection → Risky Sign-Ins\n` +
        `   - Investigate flagged sign-ins\n` +
        `   - Confirm legitimate users or dismiss false positives\n\n` +
        `5. **Start with report-only mode** to baseline risk detections\n\n` +
        `**Example policy configuration:**\n` +
        `Policy 1 - Require MFA for risky sign-ins:\n` +
        `- Users: All users (exclude break-glass)\n` +
        `- Conditions: Sign-in risk = Medium, High\n` +
        `- Grant: Require MFA\n\n` +
        `Policy 2 - Block high-risk sign-ins:\n` +
        `- Users: All users (exclude break-glass)\n` +
        `- Conditions: Sign-in risk = High\n` +
        `- Grant: Block access\n\n` +
        `**Learn more:**\n` +
        `- [Sign-in Risk Policy](https://learn.microsoft.com/entra/id-protection/howto-identity-protection-configure-risk-policies#sign-in-risk-policy)\n` +
        `- [Risk-based Conditional Access](https://learn.microsoft.com/entra/identity/conditional-access/howto-conditional-access-policy-risk)\n` +
        `- [Identity Protection Risk Events](https://learn.microsoft.com/entra/id-protection/concept-identity-protection-risks)`,
    });
  }

  // Check for high-value application coverage
  const HIGH_VALUE_APPS = {
    "797f4846-ba00-4fd7-ba43-dac1f8f63013": {
      name: "Azure Management",
      description: "Portal, ARM, PowerShell, CLI",
      risk: "critical",
    },
    "00000002-0000-0ff1-ce00-000000000000": {
      name: "Office 365 Exchange Online",
      description: "Email, calendar, contacts",
      risk: "high",
    },
    "00000003-0000-0ff1-ce00-000000000000": {
      name: "Office 365 SharePoint Online",
      description: "SharePoint, OneDrive",
      risk: "high",
    },
    "00000003-0000-0000-c000-000000000000": {
      name: "Microsoft Graph",
      description: "API access to M365 data",
      risk: "critical",
    },
    "c44b4083-3bb0-49c1-b47d-974e53cbdf3c": {
      name: "Azure Portal",
      description: "Web-based Azure management",
      risk: "critical",
    },
  };

  const unprotectedHighValueApps: Array<{ id: string; name: string; description: string; risk: string }> = [];

  for (const [appId, appInfo] of Object.entries(HIGH_VALUE_APPS)) {
    const isCovered = enabled.some((p) => {
      const apps = p.conditions.applications;
      const includesAll = apps.includeApplications.includes("All");
      const includesSpecific = apps.includeApplications.includes(appId);
      const isExcluded = apps.excludeApplications.includes(appId);
      const hasMfaOrBlock =
        p.grantControls?.builtInControls.includes("mfa") ||
        p.grantControls?.builtInControls.includes("block") ||
        p.grantControls?.authenticationStrength != null;

      return (includesAll || includesSpecific) && !isExcluded && hasMfaOrBlock;
    });

    if (!isCovered) {
      unprotectedHighValueApps.push({ id: appId, ...appInfo });
    }
  }

  if (unprotectedHighValueApps.length > 0) {
    const criticalApps = unprotectedHighValueApps.filter((a) => a.risk === "critical");
    const highApps = unprotectedHighValueApps.filter((a) => a.risk === "high");

    findings.push({
      id: nextFindingId(),
      policyId: "tenant-wide",
      policyName: "Tenant-Wide Analysis",
      severity: criticalApps.length > 0 ? "critical" : "high",
      category: "Application Coverage",
      title: `${plural(unprotectedHighValueApps.length, "high-value application")} ${unprotectedHighValueApps.length === 1 ? "lacks" : "lack"} an MFA or block policy${criticalApps.length > 0 ? ` (${criticalApps.length} critical)` : ""}`,
      description:
        `${unprotectedHighValueApps.length} high-value Microsoft application(s) do not have Conditional Access ` +
        `policies requiring MFA, authentication strength, or blocking access. These applications provide ` +
        `access to critical tenant resources and should have the strongest protection.\n\n` +
        `**Unprotected applications:**\n` +
        unprotectedHighValueApps
          .map(
            (app) =>
              `- **${app.name}** (${app.description}) - ${app.risk.toUpperCase()} RISK\n` +
              `  App ID: \`${app.id}\``
          )
          .join("\n") +
        `\n\n` +
        `**Risk by application:**\n` +
        `- **Azure Management / Azure Portal**: Full control over subscription resources, ability to create backdoors, exfiltrate data, deploy crypto miners\n` +
        `- **Microsoft Graph**: API access to all M365 data (mail, files, users, groups), can be used to escalate privileges\n` +
        `- **Exchange Online**: Access to corporate email, potential for business email compromise (BEC)\n` +
        `- **SharePoint/OneDrive**: Access to corporate documents, intellectual property theft risk\n\n` +
        `Without MFA/strong auth on these apps, a compromised password grants full access to your tenant's most sensitive resources.`,
      recommendation:
        `**Action Required:**\n\n` +
        `Create specific Conditional Access policies for high-value applications:\n\n` +
        `**For Azure Management / Azure Portal:**\n` +
        `1. Target: All users\n` +
        `2. Cloud apps: Select "Azure Management" (includes Portal, ARM, PowerShell, CLI)\n` +
        `3. Grant: Require phishing-resistant MFA (FIDO2 or certificate-based)\n` +
        `4. Session: Sign-in frequency = Every time (prevent token reuse)\n` +
        `5. Exclude: Break-glass accounts only\n\n` +
        `**For Office 365 (Exchange, SharePoint, Teams):**\n` +
        `1. Target: All users\n` +
        `2. Cloud apps: Select "Office 365"\n` +
        `3. Grant: Require MFA (standard or phishing-resistant)\n` +
        `4. Consider device compliance or approved client app requirements\n\n` +
        `**For Microsoft Graph API:**\n` +
        `1. Target: All users\n` +
        `2. Cloud apps: Select "Microsoft Graph"\n` +
        `3. Grant: Require MFA + compliant device\n` +
        `4. Session: Sign-in frequency = Every time\n\n` +
        `**Best practice:** Use "All cloud apps" policies for baseline MFA, then layer application-specific ` +
        `policies with stronger controls (phishing-resistant MFA, device compliance) for high-value resources.\n\n` +
        `**Learn more:**\n` +
        `- [Securing privileged access](https://learn.microsoft.com/entra/identity/role-based-access-control/security-planning)\n` +
        `- [Application-specific CA policies](https://learn.microsoft.com/entra/identity/conditional-access/concept-conditional-access-cloud-apps)\n` +
        `- [Phishing-resistant authentication](https://learn.microsoft.com/entra/identity/authentication/concept-authentication-strengths)`,
    });
  }

  // CA-Immune resources - single tenant-wide awareness finding
  const allAppsPolicies = context.policies.filter(
    (p) =>
      p.state !== "disabled" &&
      p.conditions.applications.includeApplications.includes("All")
  );
  if (allAppsPolicies.length > 0) {
    findings.push({
      id: nextFindingId(),
      policyId: "tenant-wide",
      policyName: "Tenant-Wide Analysis",
      severity: "info",
      category: "CA-Immune Resources",
      title: `6 Microsoft resources are always immune to Conditional Access`,
      description:
        `${allAppsPolicies.length} of your policies target "All cloud apps", but 6 Microsoft resources ` +
        `are always excluded from CA evaluation: Microsoft Intune Checkin, Windows Notification Service, ` +
        `Microsoft Mobile Application Management, Azure MFA Connector, OCaaS Client Interaction Service, ` +
        `and Authenticator App. These will show 'notApplied' in sign-in logs regardless of your policies.`,
      recommendation:
        "This is by-design and cannot be changed. Monitor sign-in logs for these resource IDs " +
        "as they can be used for password verification without triggering CA.",
    });
  }

  // Microsoft-managed CA policies awareness
  // Detect if tenant has policies matching known Microsoft-managed policy patterns
  const managedPolicies = context.policies.filter((p) => matchesManagedPolicyName(p.displayName));

  if (managedPolicies.length > 0) {
    const managedNames = managedPolicies.map((p) => p.displayName);
    const reportOnly = managedPolicies.filter(
      (p) => p.state === "enabledForReportingButNotEnforced"
    );
    const disabled = managedPolicies.filter((p) => p.state === "disabled");

    let detail =
      `Detected ${managedPolicies.length} Microsoft-managed Conditional Access policy(ies): ` +
      `${managedNames.join(", ")}. `;

    if (reportOnly.length > 0) {
      detail += `${reportOnly.length} are in report-only mode. `;
    }
    if (disabled.length > 0) {
      detail += `${disabled.length} are disabled. `;
    }

    detail +=
      "Microsoft-managed policies auto-adapt to tenant changes and cannot be renamed or deleted. " +
      "They may overlap with your custom policies - review for redundancy or conflicts. ";

    findings.push({
      id: nextFindingId(),
      policyId: "tenant-wide",
      policyName: "Tenant-Wide Analysis",
      severity: "info",
      category: "Microsoft-Managed Policies",
      title: `${plural(managedPolicies.length, "Microsoft-managed policy", "Microsoft-managed policies")} detected`,
      description: detail,
      recommendation:
        "Review Microsoft-managed policies alongside your custom policies for overlap. " +
        "Consider enabling managed policies that are in report-only mode for defense-in-depth. " +
        "You can exclude users from managed policies but cannot rename or delete them. " +
        "See: https://learn.microsoft.com/entra/identity/conditional-access/managed-policies",
    });
  }

  // ── Low-Privilege Scope Enforcement Change (March-June 2026) ──
  // Tenant-wide check: identify policies with resource exclusions that are
  // affected by Microsoft's enforcement change for low-privilege scopes.
  const policiesWithResourceExclusions = enabled.filter(p => {
    const apps = p.conditions.applications;
    return apps.includeApplications.includes("All") && apps.excludeApplications.length > 0;
  });

  if (policiesWithResourceExclusions.length > 0) {
    const policyNames = policiesWithResourceExclusions.map(p => p.displayName).join(", ");
    const totalExclusions = policiesWithResourceExclusions.reduce(
      (sum, p) => sum + p.conditions.applications.excludeApplications.length, 0
    );

    // Check if any policy explicitly targets Azure AD Graph (the new enforcement audience)
    const hasAzureADGraphPolicy = enabled.some(p => {
      const apps = p.conditions.applications;
      return apps.includeApplications.some(a => 
        a.toLowerCase() === "00000002-0000-0000-c000-000000000000"
      );
    });

    findings.push({
      id: nextFindingId(),
      policyId: "tenant-wide",
      policyName: "Tenant-Wide Analysis",
      severity: "info",
      category: "Low-Privilege Scope Enforcement",
      title: `${plural(policiesWithResourceExclusions.length, "\"All resources\" policy", "\"All resources\" policies")} with exclusions: review baseline scope impact`,
      description:
        `**${policiesWithResourceExclusions.length} enabled policy(ies) target "All resources" with a combined ` +
        `${totalExclusions} app exclusion(s):** ${policyNames}.\n\n` +
        `The improved enforcement rollout began June 15, 2026 and affects these policies. Previously, ` +
        `low-privilege scopes (\`User.Read\`, \`openid\`, \`profile\`, \`email\`, \`offline_access\`, \`People.Read\`) ` +
        `were automatically exempt from CA enforcement when ANY resource was excluded. This created a bypass path ` +
        `where apps could read directory data without meeting policy controls.\n\n` +
        `**What's changing:**\n` +
        `These scopes are now mapped to **Azure AD Graph** (Windows Azure Active Directory, ` +
        `ID: 00000002-0000-0000-c000-000000000000) as the enforcement audience. ` +
        `Any "All resources" policy - even with exclusions - will enforce on these scopes.\n\n` +
        `**Confidential client impact:**\n` +
        `Confidential client apps (server-to-server) that were excluded from your policies and relied on ` +
        `low-privilege scopes had an even broader set of unprotected scopes:\n` +
        `- \`User.Read.All\`, \`User.ReadBasic.All\` - enumerate directory users\n` +
        `- \`People.Read.All\` - read organizational relationships\n` +
        `- \`GroupMember.Read.All\` - enumerate security group memberships\n` +
        `- \`Member.Read.Hidden\` - read hidden group memberships\n\n` +
        `These scopes will now also face CA enforcement, closing the directory enumeration bypass.` +
        (hasAzureADGraphPolicy
          ? `\n\n**A policy explicitly targets Azure AD Graph.** Review its effective users, exclusions and controls; explicit resource targeting alone does not prove protection.`
          : `\n\n**No dedicated Azure AD Graph policy is present.** This is not itself a coverage gap: existing All resources policies can enforce baseline scopes. ` +
            `Review tenant settings and affected client sign-ins. Excluded confidential clients requesting only OIDC scopes are unchanged.`),
      recommendation:
        `**Recommended Actions:**\n\n` +
        `1. **Review existing controls and exclusions**: Preserve approved application exceptions while assessing actual baseline-scope impact.\n\n` +
        `2. **Review Baseline scopes settings**: Improved enforcement can apply through existing All resources policies. ` +
        `A custom audience excluded by selected policies can deliberately retain their legacy behavior; neither null settings nor missing sampled matches prove enforcement is absent.\n\n` +
        `3. **Review apps requesting only low-privilege scopes**:\n` +
        `   - Entra Admin Center → Entra ID → Monitoring & health → Usage & insights\n` +
        `   - Filter sign-in logs by resource "Windows Azure Active Directory"\n` +
        `   - Identify apps that may receive new CA challenges\n\n` +
        `4. **Update custom apps**: Applications only requesting \`openid\`, \`profile\`, \`User.Read\` ` +
        `that are not designed to handle CA claims challenges must be updated. See: ` +
        `[CA developer guidance](https://learn.microsoft.com/entra/identity-platform/v2-conditional-access-dev-guide)\n\n` +
        `5. **Pilot deliberate changes**: A dedicated policy can be an intentional design choice, not a universal post-rollout prerequisite. ` +
        `Validate real sign-in audiences and claims-challenge handling before changing enforcement.\n\n` +
        `**Learn More:**\n` +
        `- [Enforcement with resource exclusions](https://learn.microsoft.com/en-us/entra/identity/conditional-access/concept-enforcement-resource-exclusions)\n` +
        `- [Legacy behavior reference](https://learn.microsoft.com/entra/identity/conditional-access/concept-conditional-access-cloud-apps#legacy-conditional-access-behavior-when-an-all-resources-policy-has-a-resource-exclusion)\n` +
        `- [Identify affected applications (PowerShell)](https://learn.microsoft.com/entra/identity/conditional-access/concept-conditional-access-cloud-apps#powershell)`,
    });
  }

  // ── Excluded Apps With No Alternative CA Coverage ──
  // Per https://learn.microsoft.com/entra/identity/conditional-access/concept-conditional-access-cloud-apps:
  // "Microsoft recommends creating a baseline MFA policy targeting all users and
  //  all resources WITHOUT any resource exclusions."
  // When an app is excluded from an "All resources" policy it MUST have its own
  // dedicated CA policy - otherwise it has zero Conditional Access coverage.
  // Some apps also cannot be individually targeted (they only appear via "All
  // resources"), so excluding them creates an uncloseable gap.
  {
    // Build a set of app IDs that are excluded from at least one enabled "All resources" policy
    const excludedFromAllResources = new Map<string, string[]>(); // appId → [policyNames]
    for (const p of enabled) {
      const apps = p.conditions.applications;
      if (!apps.includeApplications.includes("All")) continue;
      for (const exclId of apps.excludeApplications) {
        const existing = excludedFromAllResources.get(exclId) ?? [];
        existing.push(p.displayName);
        excludedFromAllResources.set(exclId, existing);
      }
    }

    // For each excluded app, check if any other enabled policy covers it
    // Coverage = policy targets the specific app directly OR targets "All" without excluding it
    const uncoveredExclusions: Array<{
      appId: string;
      displayName: string;
      excludedFrom: string[];
    }> = [];

    for (const [appId, excludedFrom] of excludedFromAllResources) {
      const isCovered = enabled.some((p) => {
        const apps = p.conditions.applications;
        const isExcludedHere = apps.excludeApplications.includes(appId);
        if (isExcludedHere) return false; // still excluded in this policy
        // Directly targeted
        if (apps.includeApplications.includes(appId)) return true;
        // Covered by an "All resources" policy that does NOT exclude it
        if (apps.includeApplications.includes("All") && !isExcludedHere) return true;
        return false;
      });

      if (!isCovered) {
        // Resolve display name
        const sp = context.servicePrincipals.get(appId.toLowerCase());
        const appDesc = APP_DESCRIPTION_MAP.get(appId.toLowerCase());
        const displayName =
          appDesc?.displayName ?? sp?.displayName ?? appId;
        uncoveredExclusions.push({ appId, displayName, excludedFrom });
      }
    }

    if (uncoveredExclusions.length > 0) {
      const appList = uncoveredExclusions
        .map(
          (a) =>
            `- **${a.displayName}** (\`${a.appId}\`)\n` +
            `  Excluded from: ${a.excludedFrom.join(", ")}\n` +
            `  → No dedicated CA policy found for this app`
        )
        .join("\n");

      findings.push({
        id: nextFindingId(),
        policyId: "tenant-wide",
        policyName: "Tenant-Wide Analysis",
        severity: "high",
        category: "Application Coverage",
        title: `${plural(uncoveredExclusions.length, "app")} excluded from "All resources" policies with no other Conditional Access coverage`,
        description:
          `**${uncoveredExclusions.length} application(s) are excluded from your "All resources" Conditional Access ` +
          `policies and have no dedicated policy covering them - they receive zero CA enforcement:**\n\n` +
          `${appList}\n\n` +
          `Per Microsoft documentation, when an app is excluded from an "All resources" (All cloud apps) policy, ` +
          `it falls completely outside your CA baseline. Microsoft's recommendation is clear:\n\n` +
          `> *"Microsoft recommends creating a baseline multifactor authentication policy targeting all users and ` +
          `all resources without any resource exclusions."*\n\n` +
          `Additionally, **some applications cannot be individually targeted in the CA app picker** - ` +
          `the only way to protect them is via an "All resources" policy. Excluding them creates an uncloseable gap ` +
          `unless you remove the exclusion.`,
        recommendation:
          `**To close the scope gap, choose one of these approaches for each excluded app:**\n\n` +
          `**Option A (Preferred): Remove the exclusion**\n` +
          `Remove the app exclusion from your "All resources" policy. If the app needs different controls, ` +
          `create a separate policy targeting that specific app with the appropriate grant controls. ` +
          `The "All resources" policy then acts as the baseline floor.\n\n` +
          `**Option B: Create a dedicated app policy**\n` +
          `Create a new Conditional Access policy that explicitly targets the excluded app by its App ID:\n` +
          `1. Target resources → Select resources → enter the App ID\n` +
          `2. Users: All users (or scoped to the app's user population)\n` +
          `3. Grant: Require MFA or appropriate controls\n` +
          `4. Enable in report-only first to validate impact\n\n` +
          `**Important:** Some apps (not individually targetable) can only be protected via "All resources" - ` +
          `for those, **Option A is the only option**. Check if the app ID appears in the Entra app picker; ` +
          `if not, remove the exclusion instead.\n\n` +
          `**Learn more:**\n` +
          `- [Target resources in CA policies](https://learn.microsoft.com/entra/identity/conditional-access/concept-conditional-access-cloud-apps)\n` +
          `- [Baseline MFA for all users](https://learn.microsoft.com/entra/identity/conditional-access/policy-all-users-mfa-strength)\n` +
          `- [CA policy best practices](https://learn.microsoft.com/entra/identity/conditional-access/plan-conditional-access)`,
      });
    }
  }

  return findings;
}

// ─── Visualization Builder ───────────────────────────────────────────────────

function buildVisualization(
  policy: ConditionalAccessPolicy,
  context: TenantContext
): PolicyVisualization {
  const { users, applications, locations, platforms } = policy.conditions;

  // Users summary
  let targetUsers = "None";
  if (users.includeUsers.includes("All")) {
    const excCount = users.excludeUsers.length + users.excludeGroups.length + users.excludeRoles.length;
    targetUsers = excCount > 0 ? `All users (${excCount} exclusions)` : "All users";
  } else if (users.includeUsers.includes("GuestsOrExternalUsers")) {
    targetUsers = summarizeGuestsOrExternalUsers(users.includeGuestsOrExternalUsers) ?? "Guests / External users";
  } else {
    const count = users.includeUsers.filter((user) => user !== "None").length + users.includeGroups.length + users.includeRoles.length;
    const guests = summarizeGuestsOrExternalUsers(users.includeGuestsOrExternalUsers);
    targetUsers = count > 0 ? `${count} specific user/group/role targets${guests ? ` + ${guests}` : ""}` :
      guests ?? "0 specific user/group/role targets";
  }

  // Apps summary
  let targetApps = "None";
  if (applications.includeApplications.includes("All")) {
    const excCount = applications.excludeApplications.length;
    targetApps = excCount > 0 ? `All cloud apps (${excCount} exclusions)` : "All cloud apps";
  } else if (applications.includeUserActions.length > 0) {
    targetApps = `User actions: ${applications.includeUserActions.map(describeUserAction).join(", ")}`;
  } else {
    const appNames = applications.includeApplications.map((id) => {
      const lower = id.toLowerCase();
      const known = WELL_KNOWN_APP_MAP.get(lower);
      if (known?.displayName) return known.displayName;
      const sp = context.servicePrincipals.get(lower);
      if (sp?.displayName) return sp.displayName;
      return id;
    });
    targetApps = appNames.join(", ");
  }

  // Conditions
  const conditions: string[] = [];
  if (locations && locations.includeLocations.length > 0) {
    const locNames = locations.includeLocations.map((id) => {
      if (id === "AllTrusted") return "All trusted locations";
      if (id === "All") return "All locations";
      const loc = context.namedLocations.find((l) => l.id === id);
      return loc ? loc.displayName : id;
    });
    conditions.push(`Locations: ${locNames.join(", ")}`);
    if (locations.excludeLocations.length > 0) {
      const exclNames = locations.excludeLocations.map((id) => {
        if (id === "AllTrusted") return "All trusted locations";
        if (id === "All") return "All locations";
        const loc = context.namedLocations.find((l) => l.id === id);
        return loc ? loc.displayName : id;
      });
      conditions.push(`Exclude locations: ${exclNames.join(", ")}`);
    }
  }
  if (platforms && platforms.includePlatforms.length > 0) {
    let platText = `Platforms: ${platforms.includePlatforms.join(", ")}`;
    if (platforms.excludePlatforms.length > 0) {
      platText += ` (exclude: ${platforms.excludePlatforms.join(", ")})`;
    }
    conditions.push(platText);
  }
  if (policy.conditions.userRiskLevels.length > 0) {
    conditions.push(`User risk: ${policy.conditions.userRiskLevels.join(", ")}`);
  }
  if (policy.conditions.signInRiskLevels.length > 0) {
    conditions.push(`Sign-in risk: ${policy.conditions.signInRiskLevels.join(", ")}`);
  }
  if (policy.conditions.clientAppTypes.length > 0) {
    conditions.push(`Client apps: ${policy.conditions.clientAppTypes.join(", ")}`);
  }
  if (policy.conditions.devices?.deviceFilter) {
    conditions.push(`Device filter: ${policy.conditions.devices.deviceFilter.rule}`);
  }
  const authFlows = describeAuthenticationFlows(policy.conditions.authenticationFlows);
  if (authFlows) conditions.push(authFlows);
  if (hasAgentContext(policy)) {
    conditions.push(`Agent context: include ${policy.conditions.agentContext?.includeAgentContexts?.join(", ") || "none"}; exclude ${policy.conditions.agentContext?.excludeAgentContexts?.join(", ") || "none"} (preview values unverified)`);
  }

  // Grant controls
  const grantControls: string[] = [];
  if (policy.grantControls) {
    const g = policy.grantControls;
    if (g.builtInControls.includes("block")) {
      grantControls.push("🚫 Block access");
    } else {
      const controls = g.builtInControls.map((c) => {
        switch (c) {
          case "mfa": return "✅ Require MFA";
          case "compliantDevice": return "📱 Require compliant device";
          case "domainJoinedDevice": return "💻 Require hybrid Azure AD joined";
          case "approvedApplication": return "✅ Require approved app";
          case "compliantApplication": return "✅ Require app protection policy";
          case "passwordChange": return "🔑 Require password change";
          case "verifiedID": return "Require identity verification";
          case "riskRemediation": return "Require risk remediation";
          default: return c;
        }
      });
      if (g.authenticationStrength) {
        controls.push(`🛡️ Auth strength: ${g.authenticationStrength.displayName ?? g.authenticationStrength.id}`);
      }
      const termsOfUse = describeTermsOfUse(g.termsOfUse);
      if (termsOfUse) controls.push(termsOfUse);
      if (controls.length) grantControls.push(controls.join(` ${g.operator} `));
    }
  }

  // Session controls
  const sessionControls: string[] = [];
  if (policy.sessionControls) {
    const s = policy.sessionControls;
    if (s.signInFrequency?.isEnabled) {
      sessionControls.push(`Sign-in frequency: ${s.signInFrequency.value} ${s.signInFrequency.type}`);
    }
    if (s.persistentBrowser?.isEnabled) {
      sessionControls.push(`Persistent browser: ${s.persistentBrowser.mode}`);
    }
    if (s.cloudAppSecurity?.isEnabled) {
      sessionControls.push("Cloud App Security");
    }
    if (s.globalSecureAccessFilteringProfile?.isEnabled) {
      sessionControls.push(`Global Secure Access filtering profile: ${s.globalSecureAccessFilteringProfile.profileId || "profile ID unavailable"}`);
    }
    if (s.continuousAccessEvaluation) {
      sessionControls.push(`CAE: ${s.continuousAccessEvaluation.mode}`);
    }
    if (s.disableResilienceDefaults) {
      sessionControls.push("⚠️ Resilience defaults disabled");
    }
  }

  const stateMap: Record<string, string> = {
    enabled: "✅ Enabled",
    disabled: "⛔ Disabled",
    enabledForReportingButNotEnforced: "📊 Report-only",
  };

  return {
    targetUsers,
    targetApps,
    conditions,
    grantControls,
    sessionControls,
    state: stateMap[policy.state] ?? policy.state,
  };
}

// ─── Scoring ─────────────────────────────────────────────────────────────────

/**
 * Drops findings the user confirmed as intentional to info and re-scores.
 * Keys carry the protection intent, so a policy that later becomes more
 * restrictive asks again.
 */
export function applyConfirmations(
  context: TenantContext,
  analysis: AnalysisResult,
  confirmedKeys: Iterable<string>
): AnalysisResult {
  const keys = new Set([...confirmedKeys].map((k) => k.toLowerCase()));
  if (!analysis.findings.some((f) => f.confirmKey && keys.has(f.confirmKey.toLowerCase()))) return analysis;
  const confirm = (f: Finding): Finding =>
    f.confirmKey && keys.has(f.confirmKey.toLowerCase())
      ? { ...f, severity: "info", confirmed: true, title: `${f.title.replace(/^Confirm: /, "")} (confirmed intentional)` }
      : f;
  const findings = analysis.findings.map(confirm);
  const tenantSummary = buildSummary(context, findings);
  return {
    ...analysis,
    findings,
    policyResults: analysis.policyResults.map((r) => ({ ...r, findings: r.findings.map(confirm) })),
    tenantSummary,
    overallScore: calculateScore(tenantSummary),
  };
}

function protectionFinding(
  policyId: string,
  policyName: string,
  intent: Exclude<ProtectionIntent, "lockout">,
  target: string
): Finding {
  return {
    id: nextFindingId(),
    policyId,
    policyName,
    confirmKey: `${policyId}:${intent}`,
    severity: intent === "auth" ? "low" : "medium",
    category: "Break-Glass",
    title: intent === "auth"
      ? "Confirm: break-glass protection policy is intentional"
      : "Confirm: policy restricting break-glass is intentional",
    description:
      `This looks like a policy built to protect emergency access: it targets ${target}. ` +
      (intent === "auth"
        ? "It only asks for strong sign-in."
        : "It also limits how those accounts sign in (device, location, block or similar), which can get in the way of recovery."),
    recommendation:
      "If this is deliberate, confirm it and test that each account can still sign in (register two phishing-resistant methods per account first). " +
      "If not, move the accounts from Include to Exclude.",
  };
}

function buildSummary(context: TenantContext, findings: Finding[]): TenantSummary {
  return {
    totalPolicies: context.policies.length,
    enabledPolicies: context.policies.filter((p) => p.state === "enabled").length,
    reportOnlyPolicies: context.policies.filter(
      (p) => p.state === "enabledForReportingButNotEnforced"
    ).length,
    disabledPolicies: context.policies.filter((p) => p.state === "disabled").length,
    totalFindings: findings.length,
    criticalFindings: findings.filter((f) => f.severity === "critical").length,
    highFindings: findings.filter((f) => f.severity === "high").length,
    mediumFindings: findings.filter((f) => f.severity === "medium").length,
    lowFindings: findings.filter((f) => f.severity === "low").length,
    infoFindings: findings.filter((f) => f.severity === "info").length,
  };
}

/**
 * Merge tenant-wide findings and re-derive summary + score. Without this the
 * Findings tab shows them while every severity count and score is still
 * computed from the pre-merge list.
 */
export function withExtraFindings(
  context: TenantContext,
  analysis: AnalysisResult,
  extra: Finding[]
): AnalysisResult {
  if (extra.length === 0) return analysis;
  const findings = [...analysis.findings, ...extra];
  const tenantSummary = buildSummary(context, findings);
  return {
    ...analysis,
    findings,
    tenantSummary,
    overallScore: calculateScore(tenantSummary),
  };
}

function calculateScore(summary: TenantSummary): number {
  let score = 100;
  score -= summary.criticalFindings * 15;
  score -= summary.highFindings * 8;
  score -= summary.mediumFindings * 4;
  score -= summary.lowFindings * 1;
  return Math.max(0, Math.min(100, score));
}

// ─── Composite Scoring ──────────────────────────────────────────────────────
//
// Three-pillar model:
//   CIS Alignment    (50 pts) - weighted pass rate of CIS L1/L2 controls
//   Template Coverage (25 pts) - weighted best-practice template coverage
//   Config Quality    (25 pts) - finding-severity deductions with per-tier caps
//
// This ensures tenants that pass CIS checks and have matching policies always
// get credit, instead of the old model that only subtracted from 100.

export function calculateCompositeScore(
  analysis: AnalysisResult,
  cisResult: CISAlignmentResult,
  templateResult: TemplateAnalysisResult,
): CompositeScoreResult {
  // ── CIS Alignment (50 points max) ──
  // L1 (essential) controls carry 3× weight
  // L2 (defense-in-depth) controls carry 1× weight
  const CIS_MAX = 50;
  let cisWeightTotal = 0;
  let cisWeightEarned = 0;

  for (const cr of cisResult.controls) {
    const weight = cr.control.level === "L1" ? 3 : 1;
    if (cr.result.status === "not-applicable") continue;
    cisWeightTotal += weight;
    if (cr.result.status === "pass") {
      cisWeightEarned += weight;
    } else if (cr.result.status === "manual") {
      cisWeightEarned += weight * 0.5;
    }
  }

  const cisScore =
    cisWeightTotal > 0
      ? Math.round((cisWeightEarned / cisWeightTotal) * CIS_MAX)
      : 0;

  // ── Template Coverage (25 points max) ──
  // Uses the pre-computed priority-weighted coverage score
  const TEMPLATE_MAX = 25;
  const templateScore = Math.round((templateResult.coverageScore / 100) * TEMPLATE_MAX);

  // ── Configuration Quality (25 points max) ──
  // Deductions per severity, each capped to prevent a single tier
  // from consuming the entire budget
  const CONFIG_MAX = 25;
  const s = analysis.tenantSummary;

  const critPenalty = Math.min(s.criticalFindings * 5, 15);
  const highPenalty = Math.min(s.highFindings * 1.5, 10);
  const medPenalty = Math.min(s.mediumFindings * 0.5, 8);
  const lowPenalty = Math.min(s.lowFindings * 0.25, 3);
  const totalPenalty = Math.min(
    critPenalty + highPenalty + medPenalty + lowPenalty,
    CONFIG_MAX,
  );
  const configScore = Math.round(CONFIG_MAX - totalPenalty);

  const overall = Math.max(0, Math.min(100, cisScore + templateScore + configScore));

  const grade =
    overall >= 90
      ? "A"
      : overall >= 80
        ? "B"
        : overall >= 65
          ? "C"
          : overall >= 50
            ? "D"
            : "F";

  return {
    overall,
    cisScore,
    cisMax: CIS_MAX,
    templateScore,
    templateMax: TEMPLATE_MAX,
    configScore,
    configMax: CONFIG_MAX,
    grade,
  };
}
