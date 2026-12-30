import {
  AuthenticationStrengthPolicy,
  ConditionalAccessPolicy,
  ConditionalAccessSettings,
  DirectoryObject,
  NamedLocation,
  ServicePrincipal,
  TenantContext,
  TermsOfUseAgreement,
  TenantLicenses,
  LicenseSource,
  UnregisteredSignInApp,
  UnregisteredSignInAppsResult,
  SignInEventType,
  SIGNIN_EVENT_TYPE_LABELS,
  buildSignInLogQueryUrl,
  buildAdminRoles,
  inferLicensesFromPolicies,
  inferLicensesFromSubscribedSkus,
  isAppIdGuid,
  parseEamTenantState,
  createPolicySignInAccumulator,
  ConditionalAccessPolicyPlanWithRules,
  EamTenantState,
  PolicySignInLogResult,
} from "./graph-client";

type UnknownRecord = Record<string, unknown>;

export interface OfflineExportPayload {
  tenantId?: string;
  tenantDisplayName?: string;
  conditionalAccessPolicies?: unknown[];
  policies?: unknown[];
  namedLocations?: unknown[];
  servicePrincipals?: unknown[];
  directoryObjects?: unknown[];
  authenticationStrengthPolicies?: unknown[];
  authStrengthPolicies?: unknown[];
  termsOfUseAgreements?: unknown[];
  licenses?: Partial<TenantLicenses>;
  subscribedSkus?: unknown[];
  conditionalAccessSettings?: unknown;
  /** Absent in exports predating the CIS v8 admin role checks. */
  roleDefinitions?: unknown[];
  roleAssignments?: unknown[];
  /** Omitted when eligibility could not be read; [] when there is none. */
  roleEligibilitySchedules?: unknown[];
  /** Absent in exports predating the sign-in block - the analyzer then reports
   * the check as unavailable rather than silently showing nothing. */
  signInApps?: unknown[];
  signInAppsTruncated?: boolean;
  /** Absent in exports predating policy plans, or when they could not be read. */
  policyPlans?: unknown[];
  /** External provider entries only; absent means EAM state was not collected. */
  authenticationMethodsPolicy?: unknown;
  /** Sign-in rows the export script kept for per-policy matches. */
  policySignInLog?: unknown;
}

export function isAnalysisResultsExport(value: OfflineExportPayload): boolean {
  const record = value as Record<string, unknown>;
  return record.policyResults !== undefined || record.findings !== undefined || record.overallScore !== undefined;
}

function asArray(value: unknown): unknown[] {
  return Array.isArray(value) ? value : [];
}

function asStringArray(value: unknown): string[] {
  if (!Array.isArray(value)) return [];
  return value.filter((v): v is string => typeof v === "string");
}

function toRecord(value: unknown): UnknownRecord {
  return (value && typeof value === "object" ? value : {}) as UnknownRecord;
}

function normalizeConditionalAccessSettings(value: unknown): ConditionalAccessSettings | undefined {
  if (!value || typeof value !== "object" || Array.isArray(value)) return undefined;
  const raw = toRecord(value);
  const settings: ConditionalAccessSettings = {};
  if (raw.advancedSettings === null) {
    settings.advancedSettings = null;
  } else if (raw.advancedSettings && typeof raw.advancedSettings === "object") {
    const advanced = toRecord(raw.advancedSettings);
    const baseline = toRecord(advanced.baselineScopes);
    settings.advancedSettings = {
      baselineScopes: typeof baseline.resourceAppId === "string"
        ? { resourceAppId: baseline.resourceAppId }
        : null,
    };
  }
  const exclusions = toRecord(raw.exclusions);
  const allResources = toRecord(exclusions.allResourcesExclusions);
  if (Array.isArray(allResources.userActionExclusions)) {
    settings.exclusions = {
      allResourcesExclusions: {
        userActionExclusions: allResources.userActionExclusions.flatMap((entry: unknown) => {
          const item = toRecord(entry);
          return typeof item.userAction === "string" && typeof item.state === "string"
            ? [{ userAction: item.userAction, state: item.state }]
            : [];
        }),
      },
    };
  }
  return settings;
}

function isMeaningfulGuestExternalUsers(value: unknown): boolean {
  const record = toRecord(value);
  if (Object.keys(record).length === 0) return false;
  const guestTypes = record.guestOrExternalUserTypes;
  if (typeof guestTypes === "string" && guestTypes.trim().length > 0) return true;
  const externalTenants = toRecord(record.externalTenants);
  const membershipKind = externalTenants.membershipKind;
  return typeof membershipKind === "string" && membershipKind.trim().length > 0;
}

function normalizeGrantAuthStrength(
  value: unknown
): { id: string; displayName: string; allowedCombinations?: string[] } | undefined {
  const record = toRecord(value);
  const id = typeof record.id === "string" ? record.id : "";
  const displayName =
    typeof record.displayName === "string" ? record.displayName : "";
  if (!id && !displayName) return undefined;
  return {
    id,
    displayName,
    allowedCombinations: Array.isArray(record.allowedCombinations)
      ? asStringArray(record.allowedCombinations)
      : undefined,
  };
}

function toCamelKey(key: string): string {
  if (!key) return key;
  if (key.startsWith("@") || key.startsWith("$")) return key;
  return key[0].toLowerCase() + key.slice(1);
}

const MAX_NORMALIZE_DEPTH = 40;

function normalizeKeysDeep(value: unknown, depth = 0): unknown {
  if (depth > MAX_NORMALIZE_DEPTH) {
    throw new Error(
      `Offline export nesting exceeds safe limit (${MAX_NORMALIZE_DEPTH}).`
    );
  }
  if (Array.isArray(value)) {
    return value.map((v) => normalizeKeysDeep(v, depth + 1));
  }
  if (!value || typeof value !== "object") return value;
  const input = value as UnknownRecord;
  const out: UnknownRecord = {};
  for (const [key, v] of Object.entries(input)) {
    out[toCamelKey(key)] = normalizeKeysDeep(v, depth + 1);
  }
  return out;
}

function unwrapCollection(value: unknown): unknown[] {
  if (Array.isArray(value)) return value;
  const record = toRecord(value);
  if (Array.isArray(record.value)) return record.value;
  // PowerShell exports may emit a single object rather than an array.
  if (Object.keys(record).length > 0) return [record];
  return [];
}

function normalizePolicy(input: unknown): ConditionalAccessPolicy | null {
  const raw = toRecord(input);
  const additionalProperties = toRecord(raw.additionalProperties);
  const id = typeof raw.id === "string" ? raw.id : "";
  const displayName = typeof raw.displayName === "string" ? raw.displayName : "";
  if (!id || !displayName) return null;

  const conditions = toRecord(raw.conditions);
  const users = toRecord(conditions.users);
  const applications = toRecord(conditions.applications);
  const platforms = toRecord(conditions.platforms);
  const locations = toRecord(conditions.locations);
  const clientApplications = toRecord(conditions.clientApplications);
  const authenticationFlows = toRecord(conditions.authenticationFlows);
  const agentContext = toRecord(conditions.agentContext);
  const grantControls = toRecord(raw.grantControls);
  const sessionControls = toRecord(raw.sessionControls);

  return {
    id,
    templateId:
      typeof raw.templateId === "string"
        ? raw.templateId
        : typeof additionalProperties.templateId === "string"
          ? additionalProperties.templateId
          : null,
    displayName,
    state:
      raw.state === "enabled" ||
      raw.state === "disabled" ||
      raw.state === "enabledForReportingButNotEnforced"
        ? raw.state
        : "disabled",
    createdDateTime:
      typeof raw.createdDateTime === "string" ? raw.createdDateTime : "",
    modifiedDateTime:
      typeof raw.modifiedDateTime === "string" ? raw.modifiedDateTime : "",
    conditions: {
      users: {
        includeUsers: asStringArray(users.includeUsers),
        excludeUsers: asStringArray(users.excludeUsers),
        includeGroups: asStringArray(users.includeGroups),
        excludeGroups: asStringArray(users.excludeGroups),
        includeRoles: asStringArray(users.includeRoles),
        excludeRoles: asStringArray(users.excludeRoles),
        includeGuestsOrExternalUsers: isMeaningfulGuestExternalUsers(
          users.includeGuestsOrExternalUsers
        )
          ? users.includeGuestsOrExternalUsers
          : undefined,
        excludeGuestsOrExternalUsers: isMeaningfulGuestExternalUsers(
          users.excludeGuestsOrExternalUsers
        )
          ? users.excludeGuestsOrExternalUsers
          : undefined,
      },
      applications: {
        includeApplications: asStringArray(applications.includeApplications),
        excludeApplications: asStringArray(applications.excludeApplications),
        includeUserActions: asStringArray(applications.includeUserActions),
        includeAuthenticationContextClassReferences: asStringArray(
          applications.includeAuthenticationContextClassReferences
        ),
        applicationFilter: applications.applicationFilter as
          | { mode: string; rule: string }
          | undefined,
      },
      clientAppTypes: asStringArray(conditions.clientAppTypes),
      platforms:
        Object.keys(platforms).length > 0
          ? {
              includePlatforms: asStringArray(platforms.includePlatforms),
              excludePlatforms: asStringArray(platforms.excludePlatforms),
            }
          : undefined,
      locations:
        Object.keys(locations).length > 0
          ? {
              includeLocations: asStringArray(locations.includeLocations),
              excludeLocations: asStringArray(locations.excludeLocations),
            }
          : undefined,
      userRiskLevels: asStringArray(conditions.userRiskLevels),
      signInRiskLevels: asStringArray(conditions.signInRiskLevels),
      servicePrincipalRiskLevels: asStringArray(
        conditions.servicePrincipalRiskLevels
      ),
      devices: conditions.devices as
        | { deviceFilter?: { mode: string; rule: string } }
        | undefined,
      clientApplications:
        Object.keys(clientApplications).length > 0
          ? {
              includeServicePrincipals: asStringArray(
                clientApplications.includeServicePrincipals
              ),
              excludeServicePrincipals: asStringArray(
                clientApplications.excludeServicePrincipals
              ),
              includeAgentIdServicePrincipals: asStringArray(
                clientApplications.includeAgentIdServicePrincipals
              ),
              excludeAgentIdServicePrincipals: asStringArray(
                clientApplications.excludeAgentIdServicePrincipals
              ),
              agentIdServicePrincipalFilter: clientApplications.agentIdServicePrincipalFilter as
                | { mode: string; rule: string }
                | undefined,
              servicePrincipalFilter: clientApplications.servicePrincipalFilter as
                | { mode: string; rule: string }
                | undefined,
            }
          : undefined,
      insiderRiskLevels:
        typeof conditions.insiderRiskLevels === "string"
          ? conditions.insiderRiskLevels
          : undefined,
      agentIdRiskLevels:
        typeof conditions.agentIdRiskLevels === "string"
          ? conditions.agentIdRiskLevels
          : undefined,
      agentContext:
        Object.keys(agentContext).length > 0
          ? {
              includeAgentContexts: asStringArray(agentContext.includeAgentContexts),
              excludeAgentContexts: asStringArray(agentContext.excludeAgentContexts),
            }
          : undefined,
      authenticationFlows:
        Object.keys(authenticationFlows).length > 0
          ? {
              transferMethods:
                typeof authenticationFlows.transferMethods === "string"
                  ? authenticationFlows.transferMethods
                  : undefined,
            }
          : undefined,
    },
    grantControls:
      Object.keys(grantControls).length > 0
        ? {
            operator:
              grantControls.operator === "AND" ? "AND" : "OR",
            builtInControls: asStringArray(grantControls.builtInControls),
            customAuthenticationFactors: asStringArray(
              grantControls.customAuthenticationFactors
            ),
            termsOfUse: asStringArray(grantControls.termsOfUse),
            authenticationStrength: normalizeGrantAuthStrength(
              grantControls.authenticationStrength
            ),
          }
        : undefined,
    sessionControls:
      Object.keys(sessionControls).length > 0
        ? (sessionControls as ConditionalAccessPolicy["sessionControls"])
        : undefined,
  };
}

function normalizeNamedLocation(input: unknown): NamedLocation | null {
  const raw = toRecord(input);
  const additional = toRecord(raw.additionalProperties);
  const id = typeof raw.id === "string" ? raw.id : "";
  const displayName = typeof raw.displayName === "string" ? raw.displayName : "";
  const odataType =
    typeof raw["@odata.type"] === "string"
      ? raw["@odata.type"]
      : typeof additional["@odata.type"] === "string"
        ? additional["@odata.type"]
        : "#microsoft.graph.countryNamedLocation";
  if (!id || !displayName) return null;
  return {
    id,
    displayName,
    "@odata.type": odataType,
    isTrusted:
      typeof raw.isTrusted === "boolean"
        ? raw.isTrusted
        : typeof additional.isTrusted === "boolean"
          ? additional.isTrusted
          : undefined,
    ipRanges: Array.isArray(raw.ipRanges)
      ? (raw.ipRanges as { cidrAddress: string }[])
      : Array.isArray(additional.ipRanges)
        ? (additional.ipRanges as { cidrAddress: string }[])
      : undefined,
    countriesAndRegions:
      asStringArray(raw.countriesAndRegions).length > 0
        ? asStringArray(raw.countriesAndRegions)
        : asStringArray(additional.countriesAndRegions),
    countryLookupMethod:
      typeof raw.countryLookupMethod === "string"
        ? raw.countryLookupMethod
        : typeof additional.countryLookupMethod === "string"
          ? additional.countryLookupMethod
        : undefined,
    includeUnknownCountriesAndRegions:
      typeof raw.includeUnknownCountriesAndRegions === "boolean"
        ? raw.includeUnknownCountriesAndRegions
        : typeof additional.includeUnknownCountriesAndRegions === "boolean"
          ? additional.includeUnknownCountriesAndRegions
        : undefined,
  };
}

function normalizeServicePrincipal(input: unknown): ServicePrincipal | null {
  const raw = toRecord(input);
  const id = typeof raw.id === "string" ? raw.id : "";
  const appId = typeof raw.appId === "string" ? raw.appId : "";
  const displayName = typeof raw.displayName === "string" ? raw.displayName : appId;
  if (!id || !appId) return null;
  return {
    id,
    appId,
    displayName,
    servicePrincipalType:
      typeof raw.servicePrincipalType === "string"
        ? raw.servicePrincipalType
        : "Application",
    appOwnerOrganizationId:
      typeof raw.appOwnerOrganizationId === "string"
        ? raw.appOwnerOrganizationId
        : undefined,
    tags: asStringArray(raw.tags),
  };
}

function normalizeDirectoryObject(input: unknown): DirectoryObject | null {
  const raw = toRecord(input);
  const additional = toRecord(raw.additionalProperties);
  const id = typeof raw.id === "string" ? raw.id : "";
  if (!id) return null;
  return {
    id,
    displayName:
      typeof raw.displayName === "string"
        ? raw.displayName
        : typeof additional.displayName === "string"
          ? additional.displayName
          : id,
    "@odata.type":
      typeof raw["@odata.type"] === "string"
        ? raw["@odata.type"]
        : typeof additional["@odata.type"] === "string"
          ? additional["@odata.type"]
        : "unknown",
    groupTypes: Array.isArray(raw.groupTypes)
      ? asStringArray(raw.groupTypes)
      : Array.isArray(additional.groupTypes) ? asStringArray(additional.groupTypes) : undefined,
    membershipRule: typeof raw.membershipRule === "string" || raw.membershipRule === null
      ? raw.membershipRule
      : typeof additional.membershipRule === "string" || additional.membershipRule === null
        ? additional.membershipRule : undefined,
    membershipRuleProcessingState: typeof raw.membershipRuleProcessingState === "string" || raw.membershipRuleProcessingState === null
      ? raw.membershipRuleProcessingState
      : typeof additional.membershipRuleProcessingState === "string" || additional.membershipRuleProcessingState === null
        ? additional.membershipRuleProcessingState : undefined,
  };
}

function normalizeAuthStrength(input: unknown): AuthenticationStrengthPolicy | null {
  const raw = toRecord(input);
  const id = typeof raw.id === "string" ? raw.id : "";
  const displayName = typeof raw.displayName === "string" ? raw.displayName : "";
  if (!id || !displayName) return null;
  return {
    id,
    displayName,
    description: typeof raw.description === "string" ? raw.description : "",
    policyType:
      raw.policyType === "builtIn" ||
      raw.policyType === "custom" ||
      raw.policyType === "unknownFutureValue"
        ? raw.policyType
        : "unknownFutureValue",
    allowedCombinations: asStringArray(raw.allowedCombinations),
    requirementsSatisfied:
      raw.requirementsSatisfied === "none" ||
      raw.requirementsSatisfied === "mfa" ||
      raw.requirementsSatisfied === "unknownFutureValue"
        ? raw.requirementsSatisfied
        : "unknownFutureValue",
  };
}

/** Accepts the raw Graph value or its "Seen in" label. Unknown input returns
 * undefined, leaving the query unqualified rather than guessing "interactive". */
function resolveSignInEventType(value?: string): SignInEventType | undefined {
  if (!value) return undefined;
  const known: Record<string, SignInEventType> = {
    interactiveuser: "interactiveUser",
    interactive: "interactiveUser",
    noninteractiveuser: "nonInteractiveUser",
    noninteractive: "nonInteractiveUser",
    serviceprincipal: "servicePrincipal",
    managedidentity: "managedIdentity",
  };
  return known[value.replace(/[\s-]/g, "").toLowerCase()];
}

/**
 * Liberal about field names - a hand-rolled export may return the raw Graph
 * property (`id`, `createdDateTime`) rather than ours. The service-principal
 * diff is redone here regardless of whether the export did it, so an export
 * dumping every app still yields the right list.
 */
function normalizeSignInApps(
  raw: unknown[],
  servicePrincipals: Map<string, ServicePrincipal>,
  truncated: boolean
): UnregisteredSignInAppsResult | undefined {
  const windowStart = new Date(Date.now() - 30 * 24 * 60 * 60 * 1000)
    .toISOString()
    .replace(/\.\d{3}Z$/, ".000Z");

  const apps: UnregisteredSignInApp[] = [];
  let evidenceCapped = 0;

  for (const entry of raw) {
    const record = toRecord(entry);
    const appId = typeof record.appId === "string" ? record.appId : "";
    if (!isAppIdGuid(appId) || appId === "00000000-0000-0000-0000-000000000000") continue;
    if (servicePrincipals.has(appId.toLowerCase())) continue;

    const str = (...keys: string[]): string | undefined => {
      for (const key of keys) {
        const value = record[key];
        if (typeof value === "string" && value.length > 0) return value;
      }
      return undefined;
    };

    const lastSeen = str("lastSeen", "createdDateTime", "firstSignInDateTime");
    if (!lastSeen) evidenceCapped += 1;

    const appliedRaw = record.appliedPolicies ?? record.appliedConditionalAccessPolicies;
    const appliedPolicies = Array.isArray(appliedRaw)
      ? appliedRaw.map((p) => {
          const policy = toRecord(p);
          return {
            id: typeof policy.id === "string" ? policy.id : "",
            displayName:
              typeof policy.displayName === "string"
                ? policy.displayName
                : "(unnamed policy)",
            result: typeof policy.result === "string" ? policy.result : "unknown",
            enforcedGrantControls: asStringArray(policy.enforcedGrantControls),
            enforcedSessionControls: asStringArray(policy.enforcedSessionControls),
            conditionsSatisfied:
              typeof policy.conditionsSatisfied === "string"
                ? policy.conditionsSatisfied
                : undefined,
            conditionsNotSatisfied:
              typeof policy.conditionsNotSatisfied === "string"
                ? policy.conditionsNotSatisfied
                : undefined,
          };
        })
      : undefined;

    const userPrincipalName = str("userPrincipalName", "userDisplayName");
    const seenIn = str("seenIn");
    const eventType = resolveSignInEventType(str("signInEventType") ?? seenIn);
    const status = toRecord(record.status);

    apps.push({
      appId,
      signInCount:
        typeof record.signInCount === "number" ? record.signInCount : 0,
      displayName: str("displayName", "appDisplayName"),
      seenIn: seenIn ?? (eventType ? SIGNIN_EVENT_TYPE_LABELS[eventType] : undefined),
      lastSeen,
      requestId: str("requestId", "id"),
      userPrincipalName,
      ipAddress: str("ipAddress"),
      clientAppUsed: str("clientAppUsed"),
      resourceId: str("resourceId"),
      resourceDisplayName: str("resourceDisplayName"),
      conditionalAccessStatus: str("conditionalAccessStatus"),
      errorCode: typeof record.errorCode === "number" ? record.errorCode
        : typeof status.errorCode === "number" ? status.errorCode : undefined,
      failureReason: str("failureReason") ?? (
        typeof status.failureReason === "string" ? status.failureReason : undefined
      ),
      appliedPolicies: appliedPolicies?.length ? appliedPolicies : undefined,
      isWorkloadIdentity:
        eventType === "servicePrincipal" ||
        eventType === "managedIdentity" ||
        (Boolean(lastSeen) && !userPrincipalName),
      signInEventType: eventType,
      logQueryUrl:
        str("logQueryUrl") ?? buildSignInLogQueryUrl(appId, windowStart, eventType),
    });
  }

  // An empty result is a valid scan outcome. Only a missing `signInApps`
  // property means "not scanned", and the caller already handles that.
  apps.sort((a, b) => b.signInCount - a.signInCount);
  return { apps, truncated, evidenceCapped, windowStart };
}

/** Unlike unwrapCollection, keeps "not collected" distinct from empty. */
function optionalCollection(value: unknown): unknown[] | undefined {
  return Array.isArray(value) || Array.isArray(toRecord(value).value) ? unwrapCollection(value) : undefined;
}

function normalizePolicyPlans(value: unknown): ConditionalAccessPolicyPlanWithRules[] | undefined {
  return optionalCollection(value)
    ?.map(toRecord)
    .filter((plan) => typeof plan.id === "string" && plan.id)
    .map((plan) => ({
      ...plan,
      displayName: typeof plan.displayName === "string" ? plan.displayName : "(unnamed plan)",
      rules: unwrapCollection(plan.rules),
    }) as unknown as ConditionalAccessPolicyPlanWithRules);
}

function normalizeEamState(value: unknown): EamTenantState | undefined {
  return Array.isArray(toRecord(value).authenticationMethodConfigurations)
    ? parseEamTenantState(value)
    : undefined;
}

function normalizePolicySignInLog(
  value: unknown,
  policies: ConditionalAccessPolicy[]
): PolicySignInLogResult | undefined {
  const log = toRecord(value);
  if (!Array.isArray(log.rows)) return undefined;
  const { byPolicy, baselineAudienceEvidence, add } = createPolicySignInAccumulator(policies);
  for (const row of log.rows) add(toRecord(row));
  const count = (input: unknown) => (typeof input === "number" ? input : 0);
  return {
    byPolicy,
    baselineAudienceEvidence,
    appEvidence: new Map(),
    windowStart: typeof log.windowStart === "string" ? log.windowStart : "",
    scanTruncated: log.scanTruncated === true,
    recentWindowComplete: log.recentWindowComplete === true,
    rowsScanned: count(log.rowsScanned),
    rowsMissingCaData: count(log.rowsMissingCaData),
    scanError: typeof log.scanError === "string" ? log.scanError : undefined,
  };
}

export function buildTenantContextFromOfflineExport(
  payload: OfflineExportPayload
): TenantContext {
  const normalized = normalizeKeysDeep(payload) as OfflineExportPayload;

  const policiesRaw =
    normalized.conditionalAccessPolicies ?? normalized.policies ?? [];
  const policies = unwrapCollection(policiesRaw)
    .map(normalizePolicy)
    .filter((p): p is ConditionalAccessPolicy => p !== null);

  const namedLocations = unwrapCollection(normalized.namedLocations)
    .map(normalizeNamedLocation)
    .filter((v): v is NamedLocation => v !== null);

  const servicePrincipalsList = unwrapCollection(normalized.servicePrincipals)
    .map(normalizeServicePrincipal)
    .filter((v): v is ServicePrincipal => v !== null);
  const servicePrincipals = new Map<string, ServicePrincipal>(
    servicePrincipalsList.map((sp) => [sp.appId.toLowerCase(), sp])
  );

  const directoryObjectList = unwrapCollection(normalized.directoryObjects)
    .map(normalizeDirectoryObject)
    .filter((v): v is DirectoryObject => v !== null);
  const directoryObjects = new Map<string, DirectoryObject>(
    directoryObjectList.map((obj) => [obj.id, obj])
  );

  const authStrengthList = asArray(
    normalized.authenticationStrengthPolicies ?? normalized.authStrengthPolicies
  )
    .map(normalizeAuthStrength)
    .filter((v): v is AuthenticationStrengthPolicy => v !== null);
  const authStrengthPolicies = new Map<string, AuthenticationStrengthPolicy>(
    authStrengthList.map((a) => [a.id, a])
  );

  const tenantId = normalized.tenantId ?? "";
  let termsOfUseAgreements: Map<string, TermsOfUseAgreement> | undefined;
  if (normalized.termsOfUseAgreements !== undefined) {
    if (!Array.isArray(normalized.termsOfUseAgreements) &&
        !Array.isArray(toRecord(normalized.termsOfUseAgreements).value)) {
      throw new Error("Terms-of-use agreements must be a collection. Fix the export or omit uncollected data.");
    }
    termsOfUseAgreements = new Map();
    for (const entry of unwrapCollection(normalized.termsOfUseAgreements)) {
      const agreement = toRecord(entry);
      if (typeof agreement.id !== "string" || !agreement.id.trim()) {
        throw new Error("A terms-of-use agreement is missing its ID. Fix the export or omit incomplete agreement data.");
      }
      if (agreement.isPerDeviceAcceptanceRequired != null && typeof agreement.isPerDeviceAcceptanceRequired !== "boolean") {
        throw new Error("Terms-of-use per-device acceptance must be a boolean when supplied.");
      }
      const key = agreement.id.toLowerCase();
      if (termsOfUseAgreements.has(key)) throw new Error("The terms-of-use agreement collection contains duplicate IDs.");
      termsOfUseAgreements.set(key, {
        id: agreement.id,
        displayName: typeof agreement.displayName === "string" ? agreement.displayName : undefined,
        isPerDeviceAcceptanceRequired: typeof agreement.isPerDeviceAcceptanceRequired === "boolean"
          ? agreement.isPerDeviceAcceptanceRequired : undefined,
      });
    }
  }
  const tenantDisplayName =
    normalized.tenantDisplayName ??
    (tenantId ? `Offline Tenant (${tenantId})` : "Offline Tenant");

  const skus = unwrapCollection(normalized.subscribedSkus);
  const licenseSource: LicenseSource = normalized.licenses ? "exportFlags" : skus.length > 0 ? "subscribedSkus" : "inferred";
  const licenses: TenantLicenses = normalized.licenses
    ? {
        hasEntraIdP1: Boolean(normalized.licenses.hasEntraIdP1),
        hasEntraIdP2: Boolean(normalized.licenses.hasEntraIdP2),
        hasIntunePlan1: Boolean(normalized.licenses.hasIntunePlan1),
        hasWorkloadIdPremium: Boolean(normalized.licenses.hasWorkloadIdPremium),
        hasAgent365: typeof normalized.licenses.hasAgent365 === "boolean" &&
          (!normalized.licenses.hasAgent365 || typeof normalized.licenses.hasEntraIdP1 === "boolean" || normalized.licenses.hasEntraIdP2 === true)
          ? normalized.licenses.hasAgent365 : undefined,
      }
    : licenseSource === "subscribedSkus"
      ? inferLicensesFromSubscribedSkus(skus)
      : inferLicensesFromPolicies(policies);

  const signInAppsRaw = normalized.signInApps;
  const unregisteredSignInApps = Array.isArray(signInAppsRaw)
    ? normalizeSignInApps(
        unwrapCollection(signInAppsRaw),
        servicePrincipals,
        Boolean(normalized.signInAppsTruncated)
      )
    : undefined;

  return {
    tenantDisplayName,
    tenantId,
    policies,
    namedLocations,
    servicePrincipals,
    directoryObjects,
    licenses,
    licenseSource,
    authStrengthPolicies,
    termsOfUseAgreements,
    unregisteredSignInApps,
    conditionalAccessSettings: normalizeConditionalAccessSettings(normalized.conditionalAccessSettings),
    policyPlans: normalizePolicyPlans(normalized.policyPlans),
    eamState: normalizeEamState(normalized.authenticationMethodsPolicy),
    policySignInMatches: normalizePolicySignInLog(normalized.policySignInLog, policies),
    adminRoles: buildAdminRoles(
      optionalCollection(normalized.roleDefinitions),
      optionalCollection(normalized.roleAssignments),
      optionalCollection(normalized.roleEligibilitySchedules)
    ),
  };
}
