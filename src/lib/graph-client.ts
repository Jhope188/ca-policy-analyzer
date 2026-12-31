/**
 * Microsoft Graph Client
 *
 * Fetches Conditional Access policies, named locations, service principals,
 * and directory objects for the connected tenant.
 */

import { Client } from "@microsoft/microsoft-graph-client";
import {
  AccountInfo,
  InteractionRequiredAuthError,
  IPublicClientApplication,
} from "@azure/msal-browser";
import { scopesFor } from "./msal-config";
import { RUN_STEPS } from "./run-steps";

// ─── Types ───────────────────────────────────────────────────────────────────

export interface ConditionalAccessPolicy {
  id: string;
  templateId?: string | null;
  displayName: string;
  state: "enabled" | "disabled" | "enabledForReportingButNotEnforced";
  createdDateTime: string;
  modifiedDateTime: string;
  conditions: {
    users: {
      includeUsers: string[];
      excludeUsers: string[];
      includeGroups: string[];
      excludeGroups: string[];
      includeRoles: string[];
      excludeRoles: string[];
      includeGuestsOrExternalUsers?: unknown;
      excludeGuestsOrExternalUsers?: unknown;
    };
    applications: {
      includeApplications: string[];
      excludeApplications: string[];
      includeUserActions: string[];
      includeAuthenticationContextClassReferences: string[];
      applicationFilter?: { mode: string; rule: string };
    };
    clientAppTypes: string[];
    platforms?: {
      includePlatforms: string[];
      excludePlatforms: string[];
    };
    locations?: {
      includeLocations: string[];
      excludeLocations: string[];
    };
    userRiskLevels: string[];
    signInRiskLevels: string[];
    servicePrincipalRiskLevels?: string[];
    devices?: {
      deviceFilter?: { mode: string; rule: string };
      includeDevices?: string[];
      excludeDevices?: string[];
    };
    clientApplications?: {
      includeServicePrincipals: string[];
      excludeServicePrincipals: string[];
      servicePrincipalFilter?: { mode: string; rule: string };
      /** Agent identity principal scoping (Preview) */
      includeAgentIdServicePrincipals?: string[];
      excludeAgentIdServicePrincipals?: string[];
      agentIdServicePrincipalFilter?: { mode: string; rule: string };
    };
    /** Agent identity risk levels (Preview) - separate from signInRiskLevels */
    agentIdRiskLevels?: string;
    /** Beta agent-context selectors; Graph has not documented their values. */
    agentContext?: {
      includeAgentContexts: string[];
      excludeAgentContexts: string[];
    };
    insiderRiskLevels?: string;
    authenticationFlows?: {
      transferMethods?: string;
    };
  };
  grantControls?: {
    operator: "AND" | "OR";
    builtInControls: string[];
    customAuthenticationFactors: string[];
    termsOfUse: string[];
    authenticationStrength?: {
      id: string;
      displayName: string;
      allowedCombinations?: string[];
    };
  };
  sessionControls?: {
    applicationEnforcedRestrictions?: { isEnabled: boolean };
    cloudAppSecurity?: { isEnabled: boolean; cloudAppSecurityType: string };
    signInFrequency?: {
      isEnabled: boolean;
      value: number;
      type: string;
      frequencyInterval: string;
    };
    persistentBrowser?: { isEnabled: boolean; mode: string };
    continuousAccessEvaluation?: { mode: string };
    disableResilienceDefaults?: boolean;
    secureSignInSession?: { isEnabled: boolean };
    globalSecureAccessFilteringProfile?: { isEnabled: boolean; profileId?: string | null };
  };
}

/**
 * Conditional Access policy plans (preview) - see
 * https://learn.microsoft.com/entra/identity/conditional-access/concept-conditional-access-policy-plans
 *
 * A `conditionalAccessConditionSet` has the same shape as a policy's
 * `conditions`, but every field is optional - a plan's `sharedConditions`
 * and a rule's `conditions` are each allowed to specify only part of it.
 */
export type ConditionalAccessConditionSet = Partial<ConditionalAccessPolicy["conditions"]>;

export interface ConditionalAccessPolicyRuleControls {
  grantControls?: ConditionalAccessPolicy["grantControls"];
  sessionControls?: ConditionalAccessPolicy["sessionControls"];
}

export interface ConditionalAccessPolicyRule {
  id: string;
  displayName: string;
  description?: string | null;
  state: "enabled" | "disabled" | "enabledForReportingButNotEnforced";
  conditions?: ConditionalAccessConditionSet;
  controls?: ConditionalAccessPolicyRuleControls;
}

export interface ConditionalAccessPolicyPlan {
  id: string;
  displayName: string;
  description?: string | null;
  owners?: string[];
  tags?: string[];
  version?: number;
  /** ID of the Microsoft-managed template the plan was created from, null for custom plans */
  templateId?: string | null;
  createdDateTime?: string;
  modifiedDateTime?: string;
  sharedConditions?: ConditionalAccessConditionSet;
}

/** A plan plus its rules, fetched via the plan's `rules` navigation property. */
export interface ConditionalAccessPolicyPlanWithRules extends ConditionalAccessPolicyPlan {
  rules: ConditionalAccessPolicyRule[];
}

export interface NamedLocation {
  id: string;
  displayName: string;
  isTrusted?: boolean;
  "@odata.type": string;
  ipRanges?: { cidrAddress: string }[];
  countriesAndRegions?: string[];
  countryLookupMethod?: string;
  includeUnknownCountriesAndRegions?: boolean;
}

export interface ServicePrincipal {
  id: string;
  appId: string;
  displayName: string;
  servicePrincipalType: string;
  appOwnerOrganizationId?: string;
  tags?: string[];
}

export interface DirectoryObject {
  id: string;
  displayName: string;
  "@odata.type": string;
  groupTypes?: string[];
  membershipRule?: string | null;
  membershipRuleProcessingState?: string | null;
}

export function targetsDeviceCodeFlow(policy: ConditionalAccessPolicy): boolean {
  return policy.conditions.authenticationFlows?.transferMethods?.split(",")
    .some((method) => method.trim().toLowerCase() === "devicecodeflow") ?? false;
}

/**
 * As the sign-in log recorded it - Entra's verdict, not our prediction.
 * `conditionsNotSatisfied` containing "application" is the bypass, evidenced.
 */
export interface AppliedCaPolicy {
  id: string;
  displayName: string;
  /** success | failure | notApplied | notEnabled | reportOnly* | unknown */
  result: string;
  enforcedGrantControls: string[];
  enforcedSessionControls: string[];
  /** Comma-separated multi-valued enum, e.g. "application,users" */
  conditionsSatisfied?: string;
  conditionsNotSatisfied?: string;
}

export interface UnregisteredSignInApp {
  appId: string;
  signInCount: number;
  displayName?: string;
  seenIn?: string;
  signInEventType?: SignInEventType;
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
  appliedPolicies?: AppliedCaPolicy[];
  isWorkloadIdentity: boolean;
  logQueryUrl: string;
}

export interface UnregisteredSignInAppsResult {
  apps: UnregisteredSignInApp[];
  /** Hit the endpoint's 1000-row ceiling - the list may be incomplete. */
  truncated: boolean;
  /** Apps listed without a usable evidence row. */
  evidenceCapped: number;
  windowStart: string;
}

export type SignInAppEvidence = Omit<
  UnregisteredSignInApp,
  "appId" | "signInCount" | "logQueryUrl"
>;

/** CA denial codes documented in Microsoft's Conditional Access troubleshooting guidance. */
export function isConfirmedCaBlock(app: SignInAppEvidence): boolean {
  return Boolean(
    app.lastSeen &&
    app.conditionalAccessStatus === "failure" &&
    app.errorCode !== undefined &&
    [53000, 53001, 53002, 53003, 53004, 53009].includes(app.errorCode) &&
    app.appliedPolicies?.some((policy) => policy.result === "failure")
  );
}

function appEvidencePriority(app: SignInAppEvidence): number {
  if (isConfirmedCaBlock(app)) return 2;
  return app.lastSeen && app.appliedPolicies?.some((policy) => policy.result === "reportOnlyFailure") ? 1 : 0;
}

/**
 * A single sign-in event attributed to one policy via
 * `appliedConditionalAccessPolicies`. `status` reflects Entra's own verdict
 * for that policy on that event - "blocked" for an enabled policy that denied
 * access, "wouldBlock" for a report-only policy that would have.
 */
export interface PolicySignInMatch {
  id: string;
  createdDateTime: string;
  userPrincipalName?: string;
  ipAddress?: string;
  location?: string;
  clientAppUsed?: string;
  status: "blocked" | "wouldBlock";
  /** Human-readable reason derived from conditionsNotSatisfied / grant controls */
  failureReason?: string;
  failureDetail?: string;
}

export interface PolicySignInMatches {
  matches: PolicySignInMatch[];
  /** More matches exist for this policy than we kept (capped per policy). */
  truncated: boolean;
}

export interface PolicySignInLogResult {
  /** Keyed by Conditional Access policy ID */
  byPolicy: Map<string, PolicySignInMatches>;
  windowStart: string;
  /** The scan stopped before covering the requested window. */
  scanTruncated: boolean;
  /** All pages for the most recent seven days were retrieved. */
  recentWindowComplete?: boolean;
  /** Total sign-in rows actually read from Graph across all pages fetched -
   * surfaced so "0 matches" is distinguishable from "the scan barely ran". */
  rowsScanned: number;
  /** Of rowsScanned, how many came back with appliedConditionalAccessPolicies
   * missing or invalid. Per Microsoft's docs Graph silently omits this field (no
   * error) when the caller can read sign-ins but not CA data - if this equals
   * rowsScanned, every policy will show 0 matches regardless of what actually
   * happened in the tenant, and that's a permissions problem, not a bug here. */
  rowsMissingCaData: number;
  /** Set when a request failed/errored and ended the scan early. */
  scanError?: string;
  /**
   * Empirical evidence that a policy is already being evaluated against the
   * Windows Azure AD Graph ("baseline scopes") audience - keyed by policy ID,
   * value is the most recent sign-in's createdDateTime where this policy
   * appeared in appliedConditionalAccessPolicies for a sign-in whose resource
   * was Windows Azure Active Directory. Reuses the same scanned rows as
   * byPolicy, so this costs nothing extra.
   *
   * Why this exists: Microsoft's Low-Privilege Scope Enforcement rollout
   * (MC1223829) is a *silent* tenant default once it lands - it writes no
   * record to `advancedSettings.baselineScopes`, so that field reads
   * identically (null) whether the rollout hasn't reached the tenant yet, or
   * whether it has already completed and enforcement is live. The tenant
   * setting alone cannot tell those two states apart; only observed sign-in
   * evidence can. See https://mikecrowley.us/2026/08/03/ca-baseline-scopes-enforcement-impact/
   */
  baselineAudienceEvidence: Map<string, string>;
  /** Representative app evidence, preferring a confirmed CA denial, then report-only failure. */
  appEvidence?: Map<string, SignInAppEvidence>;
}

export interface AuthenticationStrengthPolicy {
  id: string;
  displayName: string;
  description: string;
  policyType: "builtIn" | "custom" | "unknownFutureValue";
  /** Authentication method mode combinations, e.g. "password,sms", "fido2", "externalAuthenticationMethodConfiguration,…" */
  allowedCombinations: string[];
  requirementsSatisfied: "none" | "mfa" | "unknownFutureValue";
}

// ─── Tenant Context ──────────────────────────────────────────────────────────

export type LicenseRequirement = "entraIdP1" | "entraIdP2" | "intunePlan1" | "workloadIdPremium" | "agent365";

export interface TenantLicenses {
  hasEntraIdP1: boolean;
  hasEntraIdP2: boolean;
  hasIntunePlan1: boolean;
  hasWorkloadIdPremium: boolean;
  /** Undefined when agent licensing was not collected, including older exports. */
  hasAgent365?: boolean;
}

/** Well-known service plan IDs */
const SERVICE_PLAN_IDS: Record<string, string> = {
  entraIdP1: "41781fb2-bc02-4b7c-bd55-b576c07bb09d",
  entraIdP2: "eec0eb4f-6444-4f95-aba0-50c24d67f998",
  intunePlan1: "c1ec4a95-1f05-45b3-a911-aa3fa01094f5",
  // AAD_WRKLDID_P1 - included in Workload_Identities_Premium_CN SKU
  workloadIdPremiumP1: "84c289f0-efcb-486f-8581-07f44fc9efad",
  // AAD_WRKLDID_P2 - included in Workload_Identities_P2 and Workload_Identities_Premium_CN SKUs
  workloadIdPremiumP2: "7dc0e92d-bf15-401d-907e-0884efe7c760",
  agent365: "d0ce5ebb-9db0-491f-b780-8973a1d815fe",
};

export type LicenseSource = "subscribedSkus" | "exportFlags" | "inferred";

export interface TermsOfUseAgreement {
  id: string;
  displayName?: string;
  isPerDeviceAcceptanceRequired?: boolean;
}

export interface AdminRoleAssignment {
  roleDefinitionId: string;
  roleName: string;
  isBuiltIn: boolean;
  principalId: string;
  /** "user", "group" or "servicePrincipal" when known */
  principalType?: string;
  directoryScopeId: string;
  /** PIM-eligible rather than active */
  eligible?: boolean;
}

export interface AdminRoles {
  /** Active plus (when readable) PIM-eligible directory role assignments */
  assignments: AdminRoleAssignment[];
  eligibleCollected: boolean;
}

/**
 * Combines the raw roleDefinitions, roleAssignments and roleEligibilitySchedules
 * collections. Pass `eligible` as undefined when it could not be read, and []
 * when the tenant has no PIM eligibility.
 */
export function buildAdminRoles(
  definitions: unknown[] | undefined,
  active: unknown[] | undefined,
  eligible: unknown[] | undefined
): AdminRoles | undefined {
  if (!definitions?.length || !active) return undefined;
  type Raw = Record<string, unknown>;
  const roles = new Map((definitions as Raw[]).map((d) => [String(d.id), d]));
  const assignments = ([...active, ...(eligible ?? [])] as Raw[]).map((a, index) => {
    const role = roles.get(String(a.roleDefinitionId));
    const principal = a.principal as Raw | undefined;
    const type = principal?.["@odata.type"];
    return {
      roleDefinitionId: String(a.roleDefinitionId),
      roleName: String(role?.displayName ?? a.roleDefinitionId),
      isBuiltIn: role?.isBuiltIn !== false,
      principalId: String(a.principalId),
      principalType: typeof type === "string" ? type.replace("#microsoft.graph.", "") : undefined,
      directoryScopeId: String(a.directoryScopeId ?? "/"),
      eligible: index >= active.length,
    };
  });
  return { assignments, eligibleCollected: eligible !== undefined };
}

async function fetchCollection(client: Client, path: string): Promise<unknown[]> {
  const items: unknown[] = [];
  let next: string | undefined = path;
  while (next) {
    const response: { value?: unknown[]; "@odata.nextLink"?: string } = await client.api(next).get();
    items.push(...(response.value ?? []));
    next = response["@odata.nextLink"];
  }
  return items;
}

async function fetchAdminRoles(client: Client): Promise<AdminRoles | undefined> {
  const base = "/roleManagement/directory";
  let definitions: unknown[];
  let active: unknown[];
  try {
    definitions = await fetchCollection(client, `${base}/roleDefinitions`);
    active = await fetchCollection(client, `${base}/roleAssignments?$expand=principal`);
  } catch (error) {
    console.warn("Admin role assignments could not be read; admin CIS checks need manual review.", error);
    return undefined;
  }
  let eligible: unknown[] | undefined;
  try {
    eligible = await fetchCollection(client, `${base}/roleEligibilitySchedules?$expand=principal`);
  } catch (error) {
    const { code, message } = error as { code?: string; message?: string };
    // Tenants without PIM licensing have no eligible assignments to miss.
    if (`${code} ${message}`.includes("AadPremiumLicenseRequired")) eligible = [];
    else console.warn("PIM-eligible role assignments could not be read.", error);
  }
  return buildAdminRoles(definitions, active, eligible);
}

export interface TenantContext {
  /** Active and eligible admin role assignments; undefined when not collected */
  adminRoles?: AdminRoles;
  /** Entra ID tenant display name (from /organization) */
  tenantDisplayName: string;
  /** Entra ID tenant ID */
  tenantId: string;
  policies: ConditionalAccessPolicy[];
  namedLocations: NamedLocation[];
  servicePrincipals: Map<string, ServicePrincipal>;
  directoryObjects: Map<string, DirectoryObject>;
  licenses: TenantLicenses;
  /** Where `licenses` came from: the tenant's subscribedSkus (live read or an
   * export's subscribedSkus), explicit flags in an offline export, or the
   * policy-based fallback. Optional so older callers stay valid. */
  licenseSource?: LicenseSource;
  /** Authentication strength policies (built-in + custom) - used to detect EAM usage */
  authStrengthPolicies: Map<string, AuthenticationStrengthPolicy>;
  /** Optional supplied agreement configuration; missing data does not prove an agreement is absent. */
  termsOfUseAgreements?: Map<string, TermsOfUseAgreement>;
  /**
   * Tenant-wide External Authentication Method (EAM) configuration state -
   * used to gate the user-risk-remediation-no-eam-companion exclusion check
   * so it doesn't fire in tenants with no EAM provider configured. Undefined
   * for offline exports predating this dataset - treat the same as "unknown".
   */
  eamState?: EamTenantState;
  /** Undefined when the scan was skipped - no AuditLog.Read.All, no P1, or an
   * offline export that predates this dataset. */
  unregisteredSignInApps?: UnregisteredSignInAppsResult;
  /** Per-policy sign-in log matches (blocked / would-block). Undefined when
   * the sign-in log scan was skipped, same conditions as unregisteredSignInApps. */
  policySignInMatches?: PolicySignInLogResult;
  /**
   * Tenant-wide Conditional Access settings (identity/conditionalAccess/settings).
   * Null or undefined when unavailable or not collected.
   */
  conditionalAccessSettings?: ConditionalAccessSettings | null;
  /**
   * Conditional Access policy plans (preview), each with its rules.
   * Undefined when the fetch failed (preview not enabled for the tenant,
   * missing permission, or an offline export predating this dataset) -
   * treat the same as "not scanned", not "zero plans".
   */
  policyPlans?: ConditionalAccessPolicyPlanWithRules[];
}

/**
 * GET /identity/conditionalAccess/settings (beta) - single $entity, not a
 * collection. advancedSettings.baselineScopes.resourceAppId indicates the
 * Low-Privilege Scope Enforcement ("baseline") audience:
 *   - 00000002-0000-0000-c000-000000000000 => enforcement enabled for
 *     Windows Azure Active Directory (Azure AD Graph)
 *   - 00000000-0000-0000-0000-000000000000 => enforcement explicitly disabled
 *   - any other GUID => enforcement customized to that app
 *   - advancedSettings: null => no selection has ever been saved
 */
export interface ConditionalAccessSettings {
  advancedSettings?: {
    baselineScopes?: {
      resourceAppId?: string | null;
    } | null;
    [key: string]: unknown;
  } | null;
  exclusions?: {
    allResourcesExclusions?: {
      userActionExclusions?: Array<{ userAction: string; state: string }> | null;
    } | null;
  } | null;
  modifiedDateTime?: string | null;
  [key: string]: unknown;
}

// ─── Graph Client Factory ────────────────────────────────────────────────────

function createGraphClient(
  msalInstance: IPublicClientApplication,
  account: AccountInfo,
  scopes: string[]
): Client {
  return Client.init({
    authProvider: async (done) => {
      try {
        const response = await msalInstance.acquireTokenSilent({
          scopes,
          account,
        });
        done(null, response.accessToken);
      } catch (error) {
        // Redirect, never popup: a Popup-type auth response left in the URL
        // makes MSAL's isInPopup() true, after which every acquireTokenSilent
        // throws block_nested_popups for the rest of the session.
        if (error instanceof InteractionRequiredAuthError) {
          try {
            await msalInstance.acquireTokenRedirect({
              scopes,
              account,
            });
            done(
              new Error(
                "Additional permissions are required. Redirecting to Microsoft to grant them…"
              ),
              null
            );
          } catch (redirectError) {
            done(redirectError as Error, null);
          }
        } else {
          done(error as Error, null);
        }
      }
    },
  });
}

// ─── Data Fetching ───────────────────────────────────────────────────────────

async function fetchAllPages<T>(
  client: Client,
  url: string,
  apiVersion?: string,
  /** Bounds each page request - unset (the default) preserves prior
   * behavior for callers fetching cheap metadata collections. Pass this for
   * any endpoint that can be slow enough to stall a request indefinitely
   * (see fetchUnregisteredSignInApps) so a stalled page rejects instead of
   * hanging the run. */
  timeoutMs?: number
): Promise<T[]> {
  const results: T[] = [];
  let nextLink: string | undefined = url;

  while (nextLink) {
    let req = client.api(nextLink);
    if (apiVersion) req = req.version(apiVersion);
    // Request evolvable enum members (e.g. riskRemediation) that would
    // otherwise be returned as "unknownFutureValue" by the beta endpoint
    if (apiVersion === "beta") {
      req = req.header("Prefer", "include-unknown-enum-members");
    }
    let response;
    if (timeoutMs) {
      const controller = new AbortController();
      response = await withTimeout(req.option("signal", controller.signal).get(), timeoutMs, () => controller.abort());
    } else {
      response = await req.get();
    }
    results.push(...(response.value ?? []));
    nextLink = response["@odata.nextLink"];
  }

  return results;
}

export async function fetchConditionalAccessPolicies(
  client: Client
): Promise<ConditionalAccessPolicy[]> {
  // Use the beta endpoint to ensure policies using preview features
  // (time-based conditions, agents scope, etc.) are included
  return fetchAllPages<ConditionalAccessPolicy>(
    client,
    "/identity/conditionalAccess/policies",
    "beta"
  );
}

export async function fetchNamedLocations(
  client: Client
): Promise<NamedLocation[]> {
  return fetchAllPages<NamedLocation>(
    client,
    "/identity/conditionalAccess/namedLocations",
    "beta"
  );
}

/**
 * Conditional Access policy plans (preview). Covered by the same
 * `Policy.Read.ConditionalAccess` / `Policy.Read.All` delegated scope already
 * requested for policies - no additional consent needed. Tenants where the
 * preview isn't enabled, or that have no plans, simply return an empty list;
 * callers should still expect a 404/400 in tenants where the endpoint itself
 * isn't available yet and degrade gracefully (see loadTenantContext).
 */
export async function fetchConditionalAccessPolicyPlans(
  client: Client
): Promise<ConditionalAccessPolicyPlan[]> {
  return fetchAllPages<ConditionalAccessPolicyPlan>(
    client,
    "/identity/conditionalAccess/plans",
    "beta"
  );
}

export async function fetchConditionalAccessPolicyPlanRules(
  client: Client,
  planId: string
): Promise<ConditionalAccessPolicyRule[]> {
  return fetchAllPages<ConditionalAccessPolicyRule>(
    client,
    `/identity/conditionalAccess/plans/${planId}/rules`,
    "beta"
  );
}

/** Fetches every plan and, for each, its rules - one request per plan for rules, run concurrently. */
export async function fetchConditionalAccessPolicyPlansWithRules(
  client: Client
): Promise<ConditionalAccessPolicyPlanWithRules[]> {
  const plans = await fetchConditionalAccessPolicyPlans(client);
  const withRules = await Promise.all(
    plans.map(async (plan) => ({
      ...plan,
      rules: await fetchConditionalAccessPolicyPlanRules(client, plan.id),
    }))
  );
  return withRules;
}

export async function fetchServicePrincipals(
  client: Client
): Promise<ServicePrincipal[]> {
  return fetchAllPages<ServicePrincipal>(
    client,
    "/servicePrincipals?$select=id,appId,displayName,servicePrincipalType,appOwnerOrganizationId,tags&$top=999"
  );
}

export async function fetchAuthenticationStrengthPolicies(
  client: Client
): Promise<AuthenticationStrengthPolicy[]> {
  return fetchAllPages<AuthenticationStrengthPolicy>(
    client,
    "/policies/authenticationStrengthPolicies?$select=id,displayName,description,policyType,allowedCombinations,requirementsSatisfied",
    "beta"
  );
}

/** One configured External Authentication Method provider (Duo, Okta, Ping, etc.). */
export interface ExternalAuthMethodConfig {
  id: string;
  appDisplayName?: string;
  state: "enabled" | "disabled";
  /** true when includeTargets contains the "all users" group. */
  targetsAllUsers: boolean;
  includeGroupIds: string[];
}

export interface EamTenantState {
  /** "enabled" if at least one EAM provider is enabled in the tenant, "none"
   * if the tenant has zero EAM providers (or all are disabled), "unknown" if
   * the policy couldn't be read (missing permission/role, or an offline
   * export - which carries no EAM data at all). "unknown" must never be
   * treated the same as "none": that would silently suppress a real gap. */
  state: "enabled" | "none" | "unknown";
  providers: ExternalAuthMethodConfig[];
}

/**
 * GET /policies/authenticationMethodsPolicy (v1.0) - returns
 * authenticationMethodConfigurations, including entries of type
 * #microsoft.graph.externalAuthenticationMethodConfiguration for EAM
 * providers (Duo, Okta Verify, Ping, etc.).
 * https://learn.microsoft.com/en-us/graph/api/authenticationmethodspolicy-get
 *
 * Least-privileged scope is Policy.Read.AuthenticationMethod; Policy.Read.All
 * (already requested by this app) is documented as a higher-privileged
 * alternative that also works - no new consent needed. Still requires a
 * supporting directory role (Global Reader or Authentication Policy
 * Administrator) beyond the scope, so this can fail even with the right
 * consent - callers must treat a failure as "unknown", not "none".
 */
export function parseEamTenantState(response: unknown): EamTenantState {
  const configs: Array<Record<string, unknown>> =
    (response as { authenticationMethodConfigurations?: Array<Record<string, unknown>> } | undefined)
      ?.authenticationMethodConfigurations ?? [];

  const providers: ExternalAuthMethodConfig[] = configs
    .filter(
      (c) =>
        c["@odata.type"] === "#microsoft.graph.externalAuthenticationMethodConfiguration"
    )
    .map((c) => {
      const includeTargets = (c.includeTargets as Array<Record<string, unknown>>) ?? [];
      const targetsAllUsers = includeTargets.some(
        (t) => t.id === "all_users" || t.targetType === "group" && t.id === "all_users"
      );
      const includeGroupIds = includeTargets
        .filter((t) => t.id !== "all_users")
        .map((t) => String(t.id))
        .filter(Boolean);
      return {
        id: String(c.id ?? ""),
        appDisplayName: (c.appDisplayName as string) || undefined,
        state: c.state === "enabled" ? "enabled" : "disabled",
        targetsAllUsers,
        includeGroupIds,
      };
    });

  const anyEnabled = providers.some((p) => p.state === "enabled");
  return { state: anyEnabled ? "enabled" : "none", providers };
}

export async function fetchEamTenantState(client: Client): Promise<EamTenantState> {
  try {
    const response = await client
      .api("/policies/authenticationMethodsPolicy")
      .version("v1.0")
      .get();
    return parseEamTenantState(response);
  } catch (error) {
    console.warn("[fetchEamTenantState] could not read authenticationMethodsPolicy:", error);
    return { state: "unknown", providers: [] };
  }
}

// ─── Unregistered Sign-In Apps ───────────────────────────────────────────────

/** All-zero GUID means "unknown app" in the sign-in logs. */
const NULL_GUID = "00000000-0000-0000-0000-000000000000";

/**
 * The sign-in summary can report a resource URI as the appId. Such a row is not
 * an app that could have a service principal.
 */
export function isAppIdGuid(appId: string): boolean {
  return /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(appId);
}

/** signInEventsAppSummary tops out at 1000 rows and covers a fixed 30 days. */
const APP_SUMMARY_MAX_ROWS = 1000;
const DISCOVERY_WINDOW_DAYS = 30;
export const POLICY_SIGNIN_WINDOW_DAYS = 14;

// ponytail: fixed evidence cap, surfaced as `evidenceCapped` so the UI never
// implies full coverage. Make it a user control if anyone actually hits it.
const EVIDENCE_LOOKUP_CAP = 60;
const EVIDENCE_BATCH_SIZE = 5;

/**
 * `/auditLogs/signIns` returns `interactiveUser` unless another type is named
 * in the filter, so an app that only signs in non-interactively - or as a
 * service principal or managed identity - is invisible to an unqualified query.
 */
export type SignInEventType =
  | "interactiveUser"
  | "nonInteractiveUser"
  | "servicePrincipal"
  | "managedIdentity";

export const SIGNIN_EVENT_TYPE_LABELS: Record<SignInEventType, string> = {
  interactiveUser: "Interactive",
  nonInteractiveUser: "Non-interactive",
  servicePrincipal: "Service principal",
  managedIdentity: "Managed identity",
};

/** Interactive first: most common, and needs no filter clause. */
const EVIDENCE_PROBE_ORDER: SignInEventType[] = [
  "interactiveUser",
  "nonInteractiveUser",
  "servicePrincipal",
  "managedIdentity",
];

/**
 * Graph Explorer permalink returning exactly this app's sign-in log entries.
 * `headers` is base64 of `[{name,value}]`; without the `Prefer` header the beta
 * endpoint returns `unknownFutureValue` for the newer `conditionsNotSatisfied`
 * members - the ones that evidence a bypass. No `/en-us/` in the path, so the
 * page opens in the visitor's own locale.
 */
export function buildSignInLogQueryUrl(
  appId: string,
  windowStart: string,
  eventType?: SignInEventType
): string {
  let filter = `appId eq '${appId}' and createdDateTime ge ${windowStart}`;
  if (eventType && eventType !== "interactiveUser") {
    filter += ` and signInEventTypes/any(t: t eq '${eventType}')`;
  }
  const request = `auditLogs/signIns?$filter=${filter}&$top=50`;
  const headers = btoa(
    JSON.stringify([{ name: "Prefer", value: "include-unknown-enum-members" }])
  );

  return (
    "https://developer.microsoft.com/graph/graph-explorer" +
    `?request=${encodeURIComponent(request)}` +
    "&method=GET&version=beta" +
    `&GraphUrl=${encodeURIComponent("https://graph.microsoft.com")}` +
    `&headers=${encodeURIComponent(headers)}`
  );
}

/**
 * Graph Explorer permalink for "the rest" of a policy's sign-in matches
 * beyond what the UI shows inline - same time window and `$select` as the
 * scan itself (so the `appliedConditionalAccessPolicies` column is present),
 * capped at a larger `$top` for manual review.
 *
 * Deliberately does NOT filter server-side by policy id:
 * `appliedConditionalAccessPolicies` is not documented as a filterable
 * property on `/auditLogs/signIns` (only `createdDateTime`, `appId`,
 * `signInEventTypes/any(...)` and a few others are), and a previous attempt
 * to filter on the sibling `conditionalAccessStatus` property was silently
 * rejected by Graph, producing an empty-looking scan instead of an error.
 * Given that history, this link intentionally stays on the known-supported
 * `createdDateTime` filter and asks the admin to locate this policy by name
 * within the `appliedConditionalAccessPolicies` column of the results,
 * rather than risk the same failure mode for a "convenience" filter.
 */
export function buildPolicySignInLogQueryUrl(
  policyDisplayName: string,
  windowStart: string
): string {
  // Left unencoded here, same as buildSignInLogQueryUrl above - the whole
  // `request` string gets encodeURIComponent'd once below when it's placed
  // into the outer URL's query string. Encoding it here too would double-
  // encode (e.g. a literal space becomes %2520 instead of %20).
  const request =
    `auditLogs/signIns?$filter=createdDateTime ge ${windowStart}` +
    `&$select=${POLICY_SIGNIN_SELECT}` +
    `&$orderby=createdDateTime desc` +
    `&$top=200`;
  const headers = btoa(
    JSON.stringify([{ name: "Prefer", value: "include-unknown-enum-members" }])
  );

  return (
    "https://developer.microsoft.com/graph/graph-explorer" +
    `?request=${encodeURIComponent(request)}` +
    "&method=GET&version=beta" +
    `&GraphUrl=${encodeURIComponent("https://graph.microsoft.com")}` +
    `&headers=${encodeURIComponent(headers)}` +
    // Not consumed by Graph Explorer itself - harmless, but documents intent
    // in the URL for anyone inspecting it, and is a no-op if stripped.
    `&note=${encodeURIComponent(
      `Find "${policyDisplayName}" in appliedConditionalAccessPolicies`
    )}`
  );
}

/**
 * Graph Explorer permalink scoped to ONE specific sign-in match - the closest
 * this app gets to "show me just this failed sign-in". Unlike
 * buildPolicySignInLogQueryUrl (date-only, because policy attribution isn't
 * filterable), this filters by `userPrincipalName eq` and a narrow
 * `createdDateTime` window bracketing the exact match - both are documented
 * as filterable on `/auditLogs/signIns`:
 *   https://learn.microsoft.com/en-us/graph/api/resources/signin
 *     userPrincipalName: "Supports $filter (eq, startsWith)"
 *     createdDateTime:   "Supports $orderby, $filter (eq, le, and ge)"
 * This is real, documented filter support - not a repeat of the
 * appliedConditionalAccessPolicies/conditionalAccessStatus mistakes from
 * earlier in this project's history. Still can't filter by policy directly,
 * so the result may include other sign-ins from the same user that day; the
 * exact match is easy to spot since the window is only +/-2 hours.
 *
 * Falls back to `undefined` for matches with no userPrincipalName (e.g. a
 * workload identity / service principal sign-in) - there's no equally
 * reliable narrow filter for those today, so callers should fall back to
 * buildPolicySignInLogQueryUrl in that case rather than get a link that
 * silently returns nothing useful.
 */
export function buildSignInMatchLogQueryUrl(
  match: Pick<PolicySignInMatch, "userPrincipalName" | "createdDateTime">
): string | undefined {
  if (!match.userPrincipalName) return undefined;

  const matchTime = new Date(match.createdDateTime).getTime();
  if (Number.isNaN(matchTime)) return undefined;

  const isoNoMillis = (ms: number) =>
    new Date(ms).toISOString().replace(/\.\d{3}Z$/, ".000Z");
  const WINDOW_MS = 2 * 60 * 60 * 1000; // +/-2h - narrow, but tolerant of clock/paging skew
  const rangeStart = isoNoMillis(matchTime - WINDOW_MS);
  const rangeEnd = isoNoMillis(matchTime + WINDOW_MS);

  // userPrincipalName values from Graph are always lowercase per the docs
  // ("This value is always in lowercase"); escape a literal single quote per
  // OData string-literal syntax ('' inside the quoted string) just in case.
  const upn = match.userPrincipalName.toLowerCase().replace(/'/g, "''");

  const request =
    `auditLogs/signIns?$filter=` +
    `userPrincipalName eq '${upn}' and createdDateTime ge ${rangeStart} and createdDateTime le ${rangeEnd}` +
    `&$select=${POLICY_SIGNIN_SELECT}` +
    `&$orderby=createdDateTime desc` +
    `&$top=25`;
  const headers = btoa(
    JSON.stringify([{ name: "Prefer", value: "include-unknown-enum-members" }])
  );

  return (
    "https://developer.microsoft.com/graph/graph-explorer" +
    `?request=${encodeURIComponent(request)}` +
    "&method=GET&version=beta" +
    `&GraphUrl=${encodeURIComponent("https://graph.microsoft.com")}` +
    `&headers=${encodeURIComponent(headers)}`
  );
}

/**
 * Captured from a live page; Microsoft documents no deep link. A fragment never
 * reaches the server, so a wrong blade looks fine from the outside - hence
 * scripts/check-links.ts pins this one.
 */
export const ENTRA_SIGNIN_LOGS_URL =
  "https://entra.microsoft.com/#view/Microsoft_AAD_IAM/SignInLogsList.ReactView" +
  "/timeRangeType/last24hours/showApplicationSignIns~/true";

export const ENTRA_SIGNIN_LOGS_PATH =
  "Entra ID > Monitoring & health > Sign-in logs";

function normalizeAppliedPolicies(
  raw: unknown
): AppliedCaPolicy[] | undefined {
  if (!Array.isArray(raw)) return undefined;
  return raw.map((entry) => {
    const p = (entry ?? {}) as Partial<AppliedCaPolicy>;
    return {
      id: p.id ?? "",
      displayName: p.displayName ?? "(unnamed policy)",
      result: p.result ?? "unknown",
      enforcedGrantControls: p.enforcedGrantControls ?? [],
      enforcedSessionControls: p.enforcedSessionControls ?? [],
      conditionsSatisfied: p.conditionsSatisfied,
      conditionsNotSatisfied: p.conditionsNotSatisfied,
    };
  });
}

function extractSignInAppEvidence(
  row: Record<string, unknown>,
  fallbackEventType?: SignInEventType
): SignInAppEvidence {
  const str = (key: string) => {
    const value = row[key];
    return typeof value === "string" && value.trim() ? value : undefined;
  };
  const rawTypes = Array.isArray(row.signInEventTypes) ? row.signInEventTypes : [];
  const eventType = EVIDENCE_PROBE_ORDER.find((type) => rawTypes.includes(type)) ?? fallbackEventType;
  const status = row.status && typeof row.status === "object" && !Array.isArray(row.status)
    ? row.status as Record<string, unknown>
    : {};
  const userPrincipalName = str("userPrincipalName");
  return {
    displayName: str("appDisplayName"),
    signInEventType: eventType,
    seenIn: eventType ? SIGNIN_EVENT_TYPE_LABELS[eventType] : undefined,
    lastSeen: str("createdDateTime"),
    requestId: str("id"),
    userPrincipalName,
    ipAddress: str("ipAddress"),
    clientAppUsed: str("clientAppUsed"),
    resourceId: str("resourceId"),
    resourceDisplayName: str("resourceDisplayName"),
    conditionalAccessStatus: str("conditionalAccessStatus"),
    errorCode: typeof status.errorCode === "number" ? status.errorCode : undefined,
    failureReason: typeof status.failureReason === "string" ? status.failureReason : undefined,
    appliedPolicies: normalizeAppliedPolicies(row.appliedConditionalAccessPolicies),
    isWorkloadIdentity: eventType === "servicePrincipal" || eventType === "managedIdentity" ||
      (!eventType && !userPrincipalName),
  };
}

const EVIDENCE_SELECT = [
  "id",
  "createdDateTime",
  "userPrincipalName",
  "ipAddress",
  "appDisplayName",
  "signInEventTypes",
  "clientAppUsed",
  "resourceDisplayName",
  "resourceId",
  "status",
  "servicePrincipalId",
  "conditionalAccessStatus",
  "appliedConditionalAccessPolicies",
].join(",");

/**
 * `/auditLogs/signInEventsAppSummary` aggregates every sign-in across the
 * full 30-day window into one row per app - like appliedConditionalAccessPolicies
 * above, this can be slow enough on a heavy tenant to stall the request with
 * no natural ceiling. Unlike fetchPolicySignInMatches, this call had no
 * timeout at all until now, so a stalled request left the "Scanning sign-in
 * logs for unregistered apps" step hanging indefinitely instead of degrading
 * to "not scanned" via the try/catch already in loadTenantContext.
 */
const UNREGISTERED_APPS_SUMMARY_TIMEOUT_MS = 30_000;

/**
 * Per-probe timeout for a single evidence lookup, and a wall-clock budget
 * across the whole enrichment phase - same two-safeguard pattern as the
 * policy-matches scan above. fetchAppEvidence already treats a probe failure
 * as non-fatal (continues to the next event type / leaves the app listed
 * without evidence), so a timeout here is handled identically - it just
 * bounds how long that "non-fatal" wait can take instead of letting a
 * stalled probe hang forever.
 */
const APP_EVIDENCE_REQUEST_TIMEOUT_MS = 15_000;
const APP_EVIDENCE_TIME_BUDGET_MS = 60_000;

/**
 * Newest sign-in for one app. `$top=1` with no `$orderby` relies on the
 * endpoint's default newest-first ordering - combining the two is unreliable.
 */
async function fetchAppEvidence(
  client: Client,
  appId: string,
  windowStart: string,
  deadline: number
): Promise<Partial<UnregisteredSignInApp> & { lookupFailed?: boolean }> {
  for (const eventType of EVIDENCE_PROBE_ORDER) {
    const remaining = deadline - Date.now();
    if (remaining <= 0) break;
    let filter = `appId eq '${appId}' and createdDateTime ge ${windowStart}`;
    if (eventType !== "interactiveUser") {
      filter += ` and signInEventTypes/any(t: t eq '${eventType}')`;
    }
    const controller = new AbortController();
    try {
      const response = await withTimeout(
        client
          .api("/auditLogs/signIns")
          .version("beta")
          .header("Prefer", "include-unknown-enum-members")
          .filter(filter)
          .select(EVIDENCE_SELECT)
          .top(1)
          .option("signal", controller.signal)
          .get(),
        Math.min(APP_EVIDENCE_REQUEST_TIMEOUT_MS, remaining),
        () => controller.abort()
      );

      const row: Record<string, unknown> | undefined = response?.value?.[0];
      if (!row) continue;

      const evidence = extractSignInAppEvidence(row, eventType);
      return {
        ...evidence,
        logQueryUrl: buildSignInLogQueryUrl(appId, windowStart, eventType),
      };
    } catch (error) {
      console.warn("[fetchAppEvidence] sign-in evidence could not be read:", error);
      if (isTimeoutError(error)) return { lookupFailed: true };
    }
  }

  return {};
}

async function fetchAppRegistrationName(
  client: Client,
  appId: string,
  deadline: number
): Promise<string | undefined> {
  const remaining = deadline - Date.now();
  if (remaining <= 0) return undefined;
  const controller = new AbortController();
  try {
    const response = await withTimeout(
      client.api("/applications").version("v1.0")
        .filter(`appId eq '${appId.replace(/'/g, "''")}'`)
        .select("appId,displayName").top(1)
        .option("signal", controller.signal).get(),
      Math.min(APP_EVIDENCE_REQUEST_TIMEOUT_MS, remaining),
      () => controller.abort()
    );
    if (!Array.isArray(response?.value)) throw new Error("Microsoft Graph returned an app-name lookup without a value array.");
    const registration: Record<string, unknown> | undefined = response.value[0];
    if (!registration) return undefined;
    if (typeof registration.appId !== "string" || registration.appId.toLowerCase() !== appId.toLowerCase()) {
      throw new Error("Microsoft Graph returned an app registration with a different or missing app ID.");
    }
    const name = registration.displayName;
    return typeof name === "string" && name.trim() ? name : undefined;
  } catch (error) {
    console.warn("[fetchAppRegistrationName] tenant app name could not be read:", error);
    return undefined;
  }
}

/**
 * Apps that signed in over the last 30 days with no service principal.
 * `signInEventsAppSummary` gives one row per app in one request; paging raw
 * sign-in logs for 30 days is not viable from a browser.
 * Requires `AuditLog.Read.All` and Entra ID P1.
 */
export async function fetchUnregisteredSignInApps(
  client: Client,
  servicePrincipals: Map<string, ServicePrincipal>,
  appEvidence?: Map<string, SignInAppEvidence>
): Promise<UnregisteredSignInAppsResult> {
  const windowStart = new Date(
    Date.now() - DISCOVERY_WINDOW_DAYS * 24 * 60 * 60 * 1000
  )
    .toISOString()
    .replace(/\.\d{3}Z$/, ".000Z");

  const summary = await fetchAllPages<{ appId: string; signInCount: number }>(
    client,
    "/auditLogs/signInEventsAppSummary",
    "beta",
    UNREGISTERED_APPS_SUMMARY_TIMEOUT_MS
  );

  const candidates = summary
    .filter(
      (row) =>
        row.appId &&
        row.appId !== NULL_GUID &&
        isAppIdGuid(row.appId) &&
        !servicePrincipals.has(row.appId.toLowerCase())
    )
    .sort((a, b) => (b.signInCount ?? 0) - (a.signInCount ?? 0));

  const apps: UnregisteredSignInApp[] = candidates.map((row) => ({
    ...appEvidence?.get(row.appId.toLowerCase()),
    appId: row.appId,
    signInCount: row.signInCount ?? 0,
    isWorkloadIdentity: appEvidence?.get(row.appId.toLowerCase())?.isWorkloadIdentity ?? false,
    // Reuse the observed type; without evidence, do not assume interactive.
    logQueryUrl: buildSignInLogQueryUrl(row.appId, windowStart, appEvidence?.get(row.appId.toLowerCase())?.signInEventType),
  }));

  const toEnrich = apps.filter((app) => !app.lastSeen || !app.displayName).slice(0, EVIDENCE_LOOKUP_CAP);
  const enrichmentStart = Date.now();
  let enrichedCount = 0;
  for (let i = 0; i < toEnrich.length; i += EVIDENCE_BATCH_SIZE) {
    // Per-probe timeouts above bound each individual request, but a heavy
    // tenant with many distinct apps could still stack up enough slow
    // probes across batches to make this step take minutes - this wall-clock
    // budget stops enrichment early rather than letting that compound
    // unbounded. Apps past this point stay listed by ID/count only, same as
    // the existing EVIDENCE_LOOKUP_CAP cutoff.
    if (Date.now() - enrichmentStart >= APP_EVIDENCE_TIME_BUDGET_MS) {
      console.warn(
        `[fetchUnregisteredSignInApps] evidence enrichment exceeded its ${APP_EVIDENCE_TIME_BUDGET_MS}ms budget ` +
          `after ${enrichedCount}/${toEnrich.length} app(s) - stopping early.`
      );
      break;
    }
    const batch = toEnrich.slice(i, i + EVIDENCE_BATCH_SIZE);
    const results = await Promise.allSettled(
      batch.map(async (app) => {
        const deadline = enrichmentStart + APP_EVIDENCE_TIME_BUDGET_MS;
        const { lookupFailed, ...evidence } = app.lastSeen ? {} : await fetchAppEvidence(client, app.appId, windowStart, deadline);
        const displayName = evidence.displayName || app.displayName ||
          (!lookupFailed ? await fetchAppRegistrationName(client, app.appId, deadline) : undefined);
        return { ...evidence, displayName };
      })
    );
    results.forEach((result, index) => {
      if (result.status === "fulfilled") {
        Object.assign(batch[index], result.value);
      } else {
        console.warn("[fetchUnregisteredSignInApps] app enrichment failed:", result.reason);
      }
    });
    enrichedCount += batch.length;
  }

  return {
    apps,
    truncated: summary.length >= APP_SUMMARY_MAX_ROWS,
    evidenceCapped: apps.filter((app) => !app.lastSeen).length,
    windowStart,
  };
}

/** Start with the production page size so useful matches arrive before a slow continuation. */
const POLICY_SIGNIN_PAGE_SIZE = 50;
/** Floor for the retry-with-smaller-page-size fallback - below this it's not
 * worth halving again, just let the timeout end the scan. */
const POLICY_SIGNIN_MIN_PAGE_SIZE = 10;
/** Cap on matches kept per policy - the UI only needs a representative sample. */
const POLICY_SIGNIN_MATCHES_PER_POLICY_CAP = 25;
/** Bound each individual request without limiting the requested history. */
const POLICY_SIGNIN_REQUEST_TIMEOUT_MS = 25_000;
const POLICY_SIGNIN_CONTINUATION_TIMEOUT_MS = 40_000;

/** Rejects if `promise` hasn't settled within `ms` - bounds a single Graph call. */
function withTimeout<T>(promise: Promise<T>, ms: number, onTimeout?: () => void): Promise<T> {
  return new Promise<T>((resolve, reject) => {
    const timer = setTimeout(() => {
      onTimeout?.();
      reject(new Error(`Request timed out after ${ms}ms`));
    }, ms);
    promise.then(
      (value) => {
        clearTimeout(timer);
        resolve(value);
      },
      (error) => {
        clearTimeout(timer);
        reject(error);
      }
    );
  });
}

/** True for the specific timeout error `withTimeout` throws (not a real Graph
 * error/400) - only this case is worth retrying with a smaller page. */
function isTimeoutError(error: unknown): boolean {
  return error instanceof Error && /timed out after \d+ms/.test(error.message);
}

/** Rewrites `$top` only on the initial request, before Graph issues a skip token. */
function withPageSize(url: string, pageSize: number): string {
  if (/([?&])\$top=\d+/.test(url)) {
    return url.replace(/([?&])\$top=\d+/, `$1$top=${pageSize}`);
  }
  return `${url}${url.includes("?") ? "&" : "?"}$top=${pageSize}`;
}

interface SignInPageResponse {
  value?: Array<Record<string, unknown>>;
  "@odata.nextLink"?: string;
}

/**
 * Fetches one page of sign-ins, halving `pageSize` and retrying on a timeout
 * instead of giving up immediately. `appliedConditionalAccessPolicies` cost
 * scales with how many CA policies a tenant has, so a page size tuned for
 * most tenants can still be too slow for a heavier one - this lets that case
 * degrade to smaller/slower pages rather than reporting zero matches.
 * A continuation URL must be sent unchanged, including on retry.
 */
async function fetchSignInPageWithRetry(
  client: Client,
  url: string,
  isFirstPage: boolean
): Promise<SignInPageResponse> {
  let currentPageSize = POLICY_SIGNIN_PAGE_SIZE;
  let continuationRetries = 0;
  while (true) {
    const timeout = isFirstPage ? POLICY_SIGNIN_REQUEST_TIMEOUT_MS : POLICY_SIGNIN_CONTINUATION_TIMEOUT_MS;
    const controller = new AbortController();
    try {
      const request = client
        .api(isFirstPage ? withPageSize(url, currentPageSize) : url)
        .version("beta")
        .header("Prefer", "include-unknown-enum-members")
        .option("signal", controller.signal)
        .get();
      return await withTimeout(request, timeout, () => controller.abort());
    } catch (error) {
      if (isTimeoutError(error) && isFirstPage &&
          currentPageSize > POLICY_SIGNIN_MIN_PAGE_SIZE) {
        const halved = Math.max(POLICY_SIGNIN_MIN_PAGE_SIZE, Math.floor(currentPageSize / 2));
        console.warn(
          `[fetchPolicySignInMatches] page of ${currentPageSize} timed out after ` +
            `${timeout}ms - retrying at ${halved} rows`
        );
        currentPageSize = halved;
        continue;
      }
      if (isTimeoutError(error) && !isFirstPage && continuationRetries < 1) {
        console.warn("[fetchPolicySignInMatches] continuation timed out - retrying the same URL.");
        continuationRetries++;
        continue;
      }
      throw error;
    }
  }
}

const POLICY_SIGNIN_SELECT = [
  "id",
  "createdDateTime",
  "userPrincipalName",
  "ipAddress",
  "location",
  "clientAppUsed",
  "appId",
  "appDisplayName",
  "signInEventTypes",
  "resourceId",
  "conditionalAccessStatus",
  "status",
  "resourceDisplayName",
  "appliedConditionalAccessPolicies",
].join(",");

/**
 * Entra's own display name for the Windows Azure AD Graph resource
 * (00000002-0000-0000-c000-000000000000) - the audience the Low-Privilege
 * Scope Enforcement ("baseline scopes") change re-routes low-privilege
 * requests to. Matched case-insensitively against `resourceDisplayName`.
 */
const WINDOWS_AZURE_AD_RESOURCE_DISPLAY_NAME = "windows azure active directory";

/** A policy actually evaluated the sign-in - not skipped as notApplied/notEnabled/unknown. */
function policyWasEvaluated(result: string): boolean {
  return (
    result === "success" ||
    result === "failure" ||
    result === "reportOnlySuccess" ||
    result === "reportOnlyFailure"
  );
}

function formatSignInLocation(location: unknown): string | undefined {
  const loc = location as
    | { city?: string; state?: string; countryOrRegion?: string }
    | undefined;
  if (!loc) return undefined;
  const parts = [loc.city, loc.state, loc.countryOrRegion].filter(Boolean);
  return parts.length > 0 ? parts.join(", ") : undefined;
}

/** Best-effort friendly reason from the enum fields Entra records. */
function describeFailureReason(
  applied: AppliedCaPolicy
): { reason?: string; detail?: string } {
  if (applied.conditionsNotSatisfied && applied.conditionsNotSatisfied.toLowerCase() !== "none") {
    const first = applied.conditionsNotSatisfied.split(",")[0]?.trim();
    return {
      reason: first ? `${first} condition not satisfied` : undefined,
      detail: `conditionsNotSatisfied: ${applied.conditionsNotSatisfied}`,
    };
  }
  if (applied.enforcedGrantControls?.length) {
    return {
      reason: "Blocked by Conditional Access",
      detail: `Enforced grant controls: ${applied.enforcedGrantControls.join(", ")}`,
    };
  }
  return {};
}

/**
 * Attributes sign-in rows to the policies they evaluated. Shared by the live
 * scan and by offline imports, which replay the rows the export script kept.
 */
export function createPolicySignInAccumulator(policies: ConditionalAccessPolicy[]) {
  const knownPolicyIds = new Set(policies.map((p) => p.id));
  const byPolicy = new Map<string, PolicySignInMatches>();
  const baselineAudienceEvidence = new Map<string, string>();

  /** Returns false when the row carries no Conditional Access data. */
  const add = (row: Record<string, unknown>): boolean => {
    const applied = normalizeAppliedPolicies(row.appliedConditionalAccessPolicies);
    if (!applied) return false;

    const isBaselineAudience =
      typeof row.resourceDisplayName === "string" &&
      row.resourceDisplayName.trim().toLowerCase() ===
        WINDOWS_AZURE_AD_RESOURCE_DISPLAY_NAME;

    for (const ap of applied) {
      if (!ap.id || !knownPolicyIds.has(ap.id)) continue;

      // Evidence collection: regardless of match status, if this policy was
      // actually evaluated (not notApplied/notEnabled) against a sign-in
      // whose resource was Windows Azure AD Graph, that's proof the tenant
      // is already routing baseline-scope requests through this policy -
      // even if advancedSettings.baselineScopes still reads null/unset.
      if (isBaselineAudience && policyWasEvaluated(ap.result)) {
        const existing = baselineAudienceEvidence.get(ap.id);
        const createdDateTime = row.createdDateTime as string;
        if (!existing || createdDateTime > existing) {
          baselineAudienceEvidence.set(ap.id, createdDateTime);
        }
      }

      const status: "blocked" | "wouldBlock" | null =
        ap.result === "failure"
          ? "blocked"
          : ap.result === "reportOnlyFailure"
          ? "wouldBlock"
          : null;
      if (!status) continue;

      let entry = byPolicy.get(ap.id);
      if (!entry) {
        entry = { matches: [], truncated: false };
        byPolicy.set(ap.id, entry);
      }
      if (entry.matches.length >= POLICY_SIGNIN_MATCHES_PER_POLICY_CAP) {
        entry.truncated = true;
        continue;
      }

      const { reason, detail } = describeFailureReason(ap);
      entry.matches.push({
        id: `${row.id}-${ap.id}`,
        createdDateTime: row.createdDateTime as string,
        userPrincipalName: (row.userPrincipalName as string) || undefined,
        ipAddress: (row.ipAddress as string) || undefined,
        location: formatSignInLocation(row.location),
        clientAppUsed: (row.clientAppUsed as string) || undefined,
        status,
        failureReason: reason,
        failureDetail: detail,
      });
    }
    return true;
  };

  return { byPolicy, baselineAudienceEvidence, add };
}

/**
 * Scans recent sign-ins and attributes each to the Conditional Access
 * policies it matched, keeping only the ones a policy blocked (enabled) or
 * would have blocked (report-only). Requires `AuditLog.Read.All`.
 *
 * `appliedConditionalAccessPolicies` is a documented-expensive field to
 * include in `$select` - Microsoft Graph evaluates every applicable policy
 * per row to populate it, so this endpoint can be materially slower per page
 * than a typical sign-in log query, especially in tenants with heavy sign-in
 * volume. Each request is bounded and retried on timeout; if it still fails,
 * the scan returns the collected results with `scanTruncated` set.
 */
export async function fetchPolicySignInMatches(
  client: Client,
  policies: ConditionalAccessPolicy[],
  options?: { onProgress?: (progress: { rowsScanned: number; recentWindowComplete: boolean }) => void }
): Promise<PolicySignInLogResult> {
  const scanStart = Date.now();
  const windowStart = new Date(scanStart - POLICY_SIGNIN_WINDOW_DAYS * 24 * 60 * 60 * 1000)
    .toISOString()
    .replace(/\.\d{3}Z$/, ".000Z");
  const windowEnd = new Date(scanStart).toISOString();
  const recentWindowStart = new Date(scanStart - 7 * 24 * 60 * 60 * 1000)
    .toISOString().replace(/\.\d{3}Z$/, ".000Z");

  const { byPolicy, baselineAudienceEvidence, add } = createPolicySignInAccumulator(policies);
  const appEvidence = new Map<string, SignInAppEvidence>();
  let scanTruncated = false;
  let scanError: string | undefined;
  let rowsScanned = 0;
  // Rows where appliedConditionalAccessPolicies came back missing or invalid -
  // per Microsoft's docs this happens when the caller has AuditLog.Read.All
  // (can read sign-ins) but not Policy.Read.All/Policy.Read.ConditionalAccess
  // (can't read CA data), in which case Graph *silently omits* the field
  // instead of erroring. If this equals rowsScanned, that's the real story
  // behind an all-zero result, not a logic bug in this scan.
  let rowsMissingCaData = 0;
  let recentWindowComplete = false;
  const seenBoundaryIds = new Set<string>();
  const firstPage = (start: string, end: string) =>
    `/auditLogs/signIns?$filter=${encodeURIComponent(
      `createdDateTime ge ${start} and createdDateTime le ${end}`
    )}&$select=${POLICY_SIGNIN_SELECT}&$top=${POLICY_SIGNIN_PAGE_SIZE}`;
  let nextLink: string | undefined = firstPage(recentWindowStart, windowEnd);
  let isFirstPage = true;
  let scanningRecent = true;
  const reportProgress = () => options?.onProgress?.({ rowsScanned, recentWindowComplete });
  reportProgress();

  while (nextLink) {
    let response: SignInPageResponse | undefined;
    try {
      const currentLink = nextLink;
      response = await fetchSignInPageWithRetry(client, currentLink, isFirstPage);
      if (!Array.isArray(response.value)) {
        throw new Error("Microsoft Graph returned a sign-in page without a value array.");
      }
    } catch (error) {
      // Either a real error (e.g. an unsupported $filter clause returning
      // 400) or a timeout after retry - stop rather than hang; whatever
      // was collected so far is still valid. Logged (not swallowed) so this
      // is visible in the console instead of silently producing a scan that
      // looks like "zero matches everywhere".
      console.warn("[fetchPolicySignInMatches] request failed:", error);
      scanError = error instanceof Error ? error.message : String(error);
      scanTruncated = true;
      break;
    }


    const rows: Array<Record<string, unknown>> = response?.value ?? [];
    for (const row of rows) {
      const id = typeof row.id === "string" ? row.id : undefined;
      const onBoundary = typeof row.createdDateTime === "string" &&
        Date.parse(row.createdDateTime) === Date.parse(recentWindowStart);
      if (id && onBoundary) {
        if (seenBoundaryIds.has(id)) continue;
        seenBoundaryIds.add(id);
      }
      rowsScanned++;
      if (typeof row.appId === "string" && row.appId !== NULL_GUID) {
        const key = row.appId.toLowerCase();
        const evidence = extractSignInAppEvidence(row);
        const previous = appEvidence.get(key);
        const priority = appEvidencePriority(evidence);
        const previousPriority = previous ? appEvidencePriority(previous) : 0;
        if (!previous || priority > previousPriority ||
            (priority === previousPriority && (evidence.lastSeen ?? "") > (previous.lastSeen ?? ""))) {
          appEvidence.set(key, { ...evidence, displayName: evidence.displayName || previous?.displayName });
        } else if (!previous.displayName && evidence.displayName) {
          previous.displayName = evidence.displayName;
        }
      }
      if (!add(row)) rowsMissingCaData++;
    }

    nextLink = response?.["@odata.nextLink"];
    isFirstPage = false;
    if (!nextLink && scanningRecent) {
      recentWindowComplete = true;
      scanningRecent = false;
      nextLink = firstPage(windowStart, recentWindowStart);
      isFirstPage = true;
    }
    reportProgress();
  }

  if (nextLink) scanTruncated = true;
  // Always logged (not just on error) so a "why is everything 0" report can
  // be diagnosed from the browser console without adding instrumentation
  // after the fact - this step has broken silently more than once.
  console.info(
    `[fetchPolicySignInMatches] scanned ${rowsScanned} row(s), ` +
      `${rowsMissingCaData} missing CA data, ${byPolicy.size} policy(ies) with matches, ` +
      `truncated=${scanTruncated}` +
      (scanError ? `, error="${scanError}"` : "")
  );
  if (rowsScanned > 0 && rowsMissingCaData === rowsScanned) {
    console.warn(
      "[fetchPolicySignInMatches] every scanned sign-in was missing appliedConditionalAccessPolicies. " +
        "Per Microsoft's docs, Graph omits this field (rather than erroring) when the caller can read " +
        "sign-in logs (AuditLog.Read.All) but not Conditional Access data (Policy.Read.All / " +
        "Policy.Read.ConditionalAccess). If sign-ins are showing 0 matches for every policy, check that " +
        "the signed-in account still holds a supported Entra role (Global Reader, Security Reader, " +
        "Security Administrator, or Conditional Access Administrator) - this can silently regress if a " +
        "role assignment is removed or expires, even though the sign-in itself keeps working."
    );
  }

  return {
    byPolicy, windowStart, scanTruncated, recentWindowComplete, rowsScanned,
    rowsMissingCaData, scanError, baselineAudienceEvidence, appEvidence,
  };
}

/**
 * GET /identity/conditionalAccess/settings (beta) - returns a single $entity
 * describing tenant-wide baseline enforcement (Low-Privilege Scope
 * Enforcement) status. The documented beta settings permission is
 * Policy.Read.ConditionalAccess. No query params/paging.
 */
export async function fetchConditionalAccessSettings(
  client: Client
): Promise<ConditionalAccessSettings> {
  return client.api("/identity/conditionalAccess/settings").version("beta").get();
}

async function resolveDirectoryObject(
  client: Client,
  id: string
): Promise<DirectoryObject | null> {
  try {
    const obj = await client.api(`/directoryObjects/${id}`).get();
    return {
      id: obj.id,
      displayName: obj.displayName ?? id,
      "@odata.type": obj["@odata.type"] ?? "unknown",
    };
  } catch {
    return null;
  }
}

// ─── Batch Resolution ────────────────────────────────────────────────────────

function collectObjectIds(policies: ConditionalAccessPolicy[]): Set<string> {
  const ids = new Set<string>();
  const guidPattern = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

  for (const policy of policies) {
    const { users } = policy.conditions;
    [
      ...users.includeUsers,
      ...users.excludeUsers,
      ...users.includeGroups,
      ...users.excludeGroups,
      ...users.includeRoles,
      ...users.excludeRoles,
    ].forEach((id) => {
      if (guidPattern.test(id)) ids.add(id);
    });
  }

  return ids;
}

export function collectPlanUserIds(plans: ConditionalAccessPolicyPlanWithRules[]): string[] {
  const ids: string[] = [];
  for (const plan of plans) {
    for (const conditions of [plan.sharedConditions, ...plan.rules.map((rule) => rule.conditions)]) {
      const users = conditions?.users;
      if (!users) continue;
      ids.push(...(users.includeUsers ?? []), ...(users.excludeUsers ?? []),
        ...(users.includeGroups ?? []), ...(users.excludeGroups ?? []),
        ...(users.includeRoles ?? []), ...(users.excludeRoles ?? []));
    }
  }
  return ids;
}

export async function resolveDirectoryObjects(
  client: Client,
  policies: ConditionalAccessPolicy[],
  extraIds?: Iterable<string>
): Promise<Map<string, DirectoryObject>> {
  const objectIds = collectObjectIds(policies);
  if (extraIds) {
    const guidPattern = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
    for (const id of extraIds) {
      if (guidPattern.test(id)) objectIds.add(id);
    }
  }
  const map = new Map<string, DirectoryObject>();

  // Resolve in batches of 20
  const idArray = [...objectIds];
  for (let i = 0; i < idArray.length; i += 20) {
    const batch = idArray.slice(i, i + 20);
    const results = await Promise.allSettled(
      batch.map((id) => resolveDirectoryObject(client, id))
    );
    results.forEach((result, index) => {
      if (result.status === "fulfilled" && result.value) {
        map.set(batch[index], result.value);
      }
    });
  }

  const deviceCodeGroupIds = new Set(
    policies.filter((policy) =>
      policy.state !== "disabled" && targetsDeviceCodeFlow(policy)
    ).flatMap((policy) => [...policy.conditions.users.includeGroups, ...policy.conditions.users.excludeGroups])
      .filter((id) => /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(id))
  );
  const groups = [...deviceCodeGroupIds];
  for (let i = 0; i < groups.length; i += 20) {
    await Promise.all(groups.slice(i, i + 20).map(async (id) => {
      try {
        const group = await client.api(`/groups/${id}`)
          .select("id,displayName,groupTypes,membershipRule,membershipRuleProcessingState").get();
        const existing = map.get(id);
        map.set(id, {
          id,
          displayName: group.displayName ?? existing?.displayName ?? id,
          "@odata.type": "#microsoft.graph.group",
          groupTypes: Array.isArray(group.groupTypes) ? group.groupTypes : undefined,
          membershipRule: typeof group.membershipRule === "string" || group.membershipRule === null
            ? group.membershipRule : undefined,
          membershipRuleProcessingState: typeof group.membershipRuleProcessingState === "string" || group.membershipRuleProcessingState === null
            ? group.membershipRuleProcessingState : undefined,
        });
      } catch (error) {
        console.warn(`Could not read dynamic membership metadata for device-code policy group ${id}; group verification is unavailable.`, error);
      }
    }));
  }

  return map;
}

// ─── License Detection ───────────────────────────────────────────────────────

/** Shared by live Graph reads and offline exports. IDs are from Microsoft's licensing reference. */
export function inferLicensesFromSubscribedSkus(skus: readonly unknown[]): TenantLicenses {
  const allPlanIds = new Set<string>();
  let hasAgent365 = false;
  let hasMicrosoft365E7 = false;
  for (const sku of skus) {
    if (typeof sku !== "object" || sku === null) continue;
    const record = sku as Record<string, unknown>;
    const partNumber = typeof record.skuPartNumber === "string" ? record.skuPartNumber.toUpperCase() : "";
    const skuId = typeof record.skuId === "string" ? record.skuId.toLowerCase() : "";
    const status = typeof record.capabilityStatus === "string" ? record.capabilityStatus.toLowerCase() : undefined;
    const active = status === undefined || status === "enabled" || status === "warning";
    const e7 = partNumber === "MICROSOFT_365_E7" || skuId === "9a18296a-025f-4e37-9ffa-30bf8d1ce775";
    if (active && e7) hasMicrosoft365E7 = true;
    if (active && (e7 || partNumber === "AGENT_365" || skuId === "796a6fb4-740b-4d36-bf56-9c12ca7fa069")) {
      hasAgent365 = true;
    }
    if (!Array.isArray(record.servicePlans)) continue;
    for (const plan of record.servicePlans) {
      if (typeof plan !== "object" || plan === null) continue;
      const servicePlan = plan as Record<string, unknown>;
      const id = typeof servicePlan.servicePlanId === "string" ? servicePlan.servicePlanId.toLowerCase() : "";
      if (active) allPlanIds.add(id);
      if (active && id === SERVICE_PLAN_IDS.agent365) hasAgent365 = true;
    }
  }
  return {
    hasEntraIdP1: hasMicrosoft365E7 || allPlanIds.has(SERVICE_PLAN_IDS.entraIdP1) || allPlanIds.has(SERVICE_PLAN_IDS.entraIdP2),
    hasEntraIdP2: hasMicrosoft365E7 || allPlanIds.has(SERVICE_PLAN_IDS.entraIdP2),
    hasIntunePlan1: allPlanIds.has(SERVICE_PLAN_IDS.intunePlan1),
    hasWorkloadIdPremium: allPlanIds.has(SERVICE_PLAN_IDS.workloadIdPremiumP1) || allPlanIds.has(SERVICE_PLAN_IDS.workloadIdPremiumP2),
    hasAgent365,
  };
}

async function fetchSubscribedSkus(
  client: Client
): Promise<TenantLicenses> {
  try {
    const skus = await fetchAllPages<{
      skuPartNumber: string;
      skuId: string;
      capabilityStatus: string;
      servicePlans: { servicePlanId: string; servicePlanName: string; appliesTo: string }[];
    }>(client, "/subscribedSkus");

    return inferLicensesFromSubscribedSkus(skus);
  } catch (e) {
    console.warn(
      "Could not fetch subscribedSkus - falling back to policy-based inference.",
      e
    );
    throw e; // caller infers from the tenant's policies and marks the source as inferred
  }
}

/**
 * Fallback: infer licenses from the policies already present in the tenant.
 * If a tenant has risk-based policies, they very likely have P2.
 * If a tenant has compliantDevice policies, they likely have Intune.
 */
export function inferLicensesFromPolicies(
  policies: ConditionalAccessPolicy[]
): TenantLicenses {
  const enabled = policies.filter(
    (p) => p.state === "enabled" || p.state === "enabledForReportingButNotEnforced"
  );

  const hasP2 = enabled.some(
    (p) =>
      (p.conditions.signInRiskLevels?.length ?? 0) > 0 ||
      (p.conditions.userRiskLevels?.length ?? 0) > 0
  );

  const hasIntune = enabled.some((p) =>
    p.grantControls?.builtInControls.includes("compliantDevice")
  );

  const hasWorkloadIdPremium = enabled.some(
    (p) =>
      p.conditions.clientApplications?.includeServicePrincipals?.length !== undefined &&
      (p.conditions.clientApplications?.includeServicePrincipals?.length ?? 0) > 0
  );

  return {
    hasEntraIdP1: true, // CA itself requires P1
    hasEntraIdP2: hasP2,
    hasIntunePlan1: hasIntune,
    hasWorkloadIdPremium,
  };
}

/** Check whether a specific license requirement is met */
export function isLicensed(
  licenses: TenantLicenses,
  req?: LicenseRequirement
): boolean {
  if (!req) return true;
  switch (req) {
    case "entraIdP1":
      return licenses.hasEntraIdP1;
    case "entraIdP2":
      return licenses.hasEntraIdP2;
    case "intunePlan1":
      return licenses.hasIntunePlan1;
    case "workloadIdPremium":
      return licenses.hasWorkloadIdPremium;
    case "agent365":
      return licenses.hasAgent365 === true && (licenses.hasEntraIdP1 || licenses.hasEntraIdP2);
    default:
      return true;
  }
}

// ─── Normalization ───────────────────────────────────────────────────────────

/** Ensure all expected array fields exist - beta API may return null/undefined */
// eslint-disable-next-line @typescript-eslint/no-explicit-any
function normalizePolicy(p: any): ConditionalAccessPolicy {
  const raw = p as Partial<ConditionalAccessPolicy> & { id: string; displayName: string; state: string };
  const users = (raw.conditions as Record<string, unknown>)?.users as Record<string, unknown> | undefined;
  const apps = (raw.conditions as Record<string, unknown>)?.applications as Record<string, unknown> | undefined;
  const cond = raw.conditions ?? {} as Record<string, unknown>;

  return {
    id: raw.id,
    templateId: raw.templateId ?? null,
    displayName: raw.displayName,
    state: (raw.state as ConditionalAccessPolicy["state"]) ?? "disabled",
    createdDateTime: raw.createdDateTime ?? "",
    modifiedDateTime: raw.modifiedDateTime ?? "",
    conditions: {
      users: {
        includeUsers: (users?.includeUsers as string[]) ?? [],
        excludeUsers: (users?.excludeUsers as string[]) ?? [],
        includeGroups: (users?.includeGroups as string[]) ?? [],
        excludeGroups: (users?.excludeGroups as string[]) ?? [],
        includeRoles: (users?.includeRoles as string[]) ?? [],
        excludeRoles: (users?.excludeRoles as string[]) ?? [],
        includeGuestsOrExternalUsers: users?.includeGuestsOrExternalUsers,
        excludeGuestsOrExternalUsers: users?.excludeGuestsOrExternalUsers,
      },
      applications: {
        includeApplications: (apps?.includeApplications as string[]) ?? [],
        excludeApplications: (apps?.excludeApplications as string[]) ?? [],
        includeUserActions: (apps?.includeUserActions as string[]) ?? [],
        includeAuthenticationContextClassReferences:
          (apps?.includeAuthenticationContextClassReferences as string[]) ?? [],
        applicationFilter: apps?.applicationFilter as ConditionalAccessPolicy["conditions"]["applications"]["applicationFilter"],
      },
      clientAppTypes: ((cond as Record<string, unknown>).clientAppTypes as string[]) ?? [],
      platforms: (cond as Record<string, unknown>).platforms as ConditionalAccessPolicy["conditions"]["platforms"],
      locations: (cond as Record<string, unknown>).locations as ConditionalAccessPolicy["conditions"]["locations"],
      userRiskLevels: ((cond as Record<string, unknown>).userRiskLevels as string[]) ?? [],
      signInRiskLevels: ((cond as Record<string, unknown>).signInRiskLevels as string[]) ?? [],
      servicePrincipalRiskLevels: (cond as Record<string, unknown>).servicePrincipalRiskLevels as string[] | undefined,
      devices: (cond as Record<string, unknown>).devices as ConditionalAccessPolicy["conditions"]["devices"],
      clientApplications: (cond as Record<string, unknown>).clientApplications as ConditionalAccessPolicy["conditions"]["clientApplications"],
      agentIdRiskLevels: (cond as Record<string, unknown>).agentIdRiskLevels as string | undefined,
      agentContext: (cond as Record<string, unknown>).agentContext as ConditionalAccessPolicy["conditions"]["agentContext"],
      insiderRiskLevels: (cond as Record<string, unknown>).insiderRiskLevels as string | undefined,
      authenticationFlows: (cond as Record<string, unknown>).authenticationFlows as ConditionalAccessPolicy["conditions"]["authenticationFlows"],
    },
    grantControls: raw.grantControls
      ? {
          operator: raw.grantControls.operator ?? "OR",
          builtInControls: raw.grantControls.builtInControls ?? [],
          customAuthenticationFactors: raw.grantControls.customAuthenticationFactors ?? [],
          termsOfUse: raw.grantControls.termsOfUse ?? [],
          authenticationStrength: raw.grantControls.authenticationStrength,
        }
      : undefined,
    sessionControls: raw.sessionControls,
  };
}

// ─── Main Loader ─────────────────────────────────────────────────────────────

export async function loadTenantContext(
  msalInstance: IPublicClientApplication,
  account: AccountInfo,
  onProgress?: (step: string) => void,
  options?: {
    includeSignInLogs?: boolean;
    onSignInProgress?: (progress: { rowsScanned: number; recentWindowComplete: boolean }) => void;
  }
): Promise<TenantContext> {
  const includeSignInLogs = options?.includeSignInLogs ?? false;
  const client = createGraphClient(
    msalInstance,
    account,
    scopesFor(includeSignInLogs)
  );

  onProgress?.(RUN_STEPS.policies);
  const rawPolicies = await fetchConditionalAccessPolicies(client);
  // Normalize: beta API may return null for fields we expect as arrays
  const policies = rawPolicies.map(normalizePolicy);

  onProgress?.(RUN_STEPS.namedLocations);
  const namedLocations = await fetchNamedLocations(client);

  onProgress?.(RUN_STEPS.servicePrincipals);
  const spList = await fetchServicePrincipals(client);
  const servicePrincipals = new Map<string, ServicePrincipal>(
    spList.map((sp) => [sp.appId.toLowerCase(), sp])
  );

  onProgress?.(RUN_STEPS.authStrength);
  let authStrengthPolicies = new Map<string, AuthenticationStrengthPolicy>();
  try {
    const aspList = await fetchAuthenticationStrengthPolicies(client);
    authStrengthPolicies = new Map(aspList.map((asp) => [asp.id, asp]));
  } catch {
    // Permission may not be granted - degrade gracefully
  }

  onProgress?.(RUN_STEPS.adminRoles);
  const adminRoles = await fetchAdminRoles(client);

  onProgress?.(RUN_STEPS.caSettings);
  let conditionalAccessSettings: ConditionalAccessSettings | null = null;
  try {
    conditionalAccessSettings = await fetchConditionalAccessSettings(client);
  } catch (error) {
    // The preview endpoint may be unavailable even with consent.
    console.warn("Conditional Access settings could not be read; exclusion status is unverified.", error);
  }

  onProgress?.(RUN_STEPS.policyPlans);
  let policyPlans: ConditionalAccessPolicyPlanWithRules[] | undefined;
  try {
    policyPlans = await fetchConditionalAccessPolicyPlansWithRules(client);
  } catch {
    // Preview feature - 404/400 in tenants where it isn't enabled yet, or
    // missing permission. Degrade to "not scanned" rather than fail the run.
    policyPlans = undefined;
  }

  onProgress?.(RUN_STEPS.eamState);
  // fetchEamTenantState already catches its own errors and returns
  // { state: "unknown" } rather than throwing - no try/catch needed here.
  const eamState = await fetchEamTenantState(client);

  // The heaviest step, and the only one needing AuditLog.Read.All. Downstream
  // already treats an absent result as "not scanned".
  //
  // Sequential, not concurrent - this WAS made concurrent via Promise.allSettled
  // as a perf attempt, but every single Graph request from this client calls
  // acquireTokenSilent through its authProvider (see createGraphClient) - there
  // is no separate up-front token fetch. Firing both scans' paged requests at
  // once meant dozens of concurrent silent token acquisitions racing each
  // other; MSAL can reject overlapping silent calls in that pattern, and a
  // rejection here is caught by fetchPolicySignInMatches's own try/catch and
  // treated as "request failed, stop scanning" - which looks identical to
  // "zero matches found" in the UI. Reverted to sequential to stop that
  // regression; parallelizing safely would require pre-warming the token
  // once before either scan starts, which isn't done today.
  let unregisteredSignInApps: UnregisteredSignInAppsResult | undefined;
  let policySignInMatches: PolicySignInLogResult | undefined;
  if (includeSignInLogs) {
    onProgress?.(RUN_STEPS.signInPolicyMatches);
    try {
      policySignInMatches = await fetchPolicySignInMatches(client, policies, { onProgress: options?.onSignInProgress });
    } catch (e) {
      // Needs AuditLog.Read.All - degrade, don't fail the run
      console.warn(
        "Could not scan sign-in logs for per-policy matches - skipping that check.",
        e
      );
    }
    onProgress?.(RUN_STEPS.signInLogs);
    try {
      unregisteredSignInApps = await fetchUnregisteredSignInApps(
        client,
        servicePrincipals,
        policySignInMatches?.appEvidence
      );
    } catch (e) {
      // Needs AuditLog.Read.All and Entra ID P1 - degrade, don't fail the run
      console.warn(
        "Could not scan sign-in logs for unregistered service principals - skipping that check.",
        e
      );
    }
  }

  onProgress?.(RUN_STEPS.directoryObjects);
  const planOwnerIds = (policyPlans ?? []).flatMap((p) => p.owners ?? []);
  const directoryObjects = await resolveDirectoryObjects(client, policies, [
    ...planOwnerIds, ...collectPlanUserIds(policyPlans ?? []),
  ]);

  onProgress?.(RUN_STEPS.licenses);
  let licenses: TenantLicenses;
  let licenseSource: LicenseSource = "subscribedSkus";
  try {
    licenses = await fetchSubscribedSkus(client);
  } catch {
    // Fall back to policy-based inference if the API call fails
    licenses = inferLicensesFromPolicies(policies);
    licenseSource = "inferred";
  }

  // Fetch tenant identity (display name + tenant ID)
  onProgress?.(RUN_STEPS.tenantIdentity);
  let tenantDisplayName = account.tenantId ?? "Unknown Tenant";
  const tenantId = account.tenantId ?? "";
  try {
    const orgResponse = await client.api("/organization").select("displayName").top(1).get();
    const orgs = orgResponse?.value;
    if (Array.isArray(orgs) && orgs.length > 0 && orgs[0].displayName) {
      tenantDisplayName = orgs[0].displayName;
    }
  } catch {
    // Fall back to account username domain or tenant ID
    const domain = account.username?.split("@")[1];
    if (domain) tenantDisplayName = domain;
  }

  return { tenantDisplayName, tenantId, policies, namedLocations, servicePrincipals, directoryObjects, licenses, licenseSource, authStrengthPolicies, eamState, unregisteredSignInApps, policySignInMatches, conditionalAccessSettings, policyPlans, adminRoles };
}
