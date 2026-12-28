// Discovered apps -> findings + a PowerShell script to register them. Pure and
// synchronous; every Graph call already happened during context load.

import { ConditionalAccessPolicy, TenantContext, UnregisteredSignInApp, isConfirmedCaBlock } from "./graph-client";
import { DiscoveredAppDetail, Finding, Severity } from "./analyzer";
import {
  PolicyAppImpact,
  evaluateAppImpact,
  couldBlock,
} from "./policy-app-impact";
import { TemplateAnalysisResult } from "./template-matcher";
import { APP_DESCRIPTION_MAP } from "@/data/app-descriptions";
import { CA_BYPASS_APPS, WELL_KNOWN_APP_MAP } from "@/data/ca-bypass-database";
import { getFociApp } from "@/data/foci-families";
import { getFirstPartyAppName } from "@/data/first-party-apps";

const plural = (n: number, one: string, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;

export const SIGNIN_APP_GAP_CATEGORY = "Missing Service Principals";

export interface SignInAppGapSummary {
  total: number;
  observedBlocked: number;
  wouldBlock: number;
  wouldEnforce: number;
  mayApply: number;
  phantomExclusions: number;
  knownBypass: number;
  stillUncovered: number;
}

export interface SignInAppGapResult {
  findings: Finding[];
  apps: DiscoveredAppDetail[];
  summary: SignInAppGapSummary;
  truncated: boolean;
  evidenceCapped: number;
  scanUnavailable: boolean;
}

const CA_BYPASS_APP_MAP = new Map(
  CA_BYPASS_APPS.map((a) => [a.appId.toLowerCase(), a])
);

// NetSPI's three historically affected nested clients, not a complete BroCI catalog.
const HISTORICAL_BROCI_CLIENTS = new Set([
  "74658136-14ec-4630-ad9b-26e160ff0fc6",
  "f52f5287-0be2-4052-83e8-e69620aa67cc",
  "5926fc8e-304e-4f59-8bed-58ca97cc39a4",
]);
const BROCI_RESEARCH_URL =
  "https://www.netspi.com/blog/technical-blog/cloud-pentesting/bypassing-microsoft-entra-conditional-access-policies-via-nested-app-authentication/";

const SEVERITY_RANK: Record<Severity, number> = {
  critical: 0,
  high: 1,
  medium: 2,
  low: 3,
  info: 4,
};

let gapFindingCounter = 0;
function nextGapFindingId(): string {
  return `SIA-${String(++gapFindingCounter).padStart(4, "0")}`;
}

// ─── Name resolution ─────────────────────────────────────────────────────────

function resolveDisplayName(app: UnregisteredSignInApp): string {
  if (app.displayName?.trim()) return app.displayName.trim();
  const id = app.appId.toLowerCase();
  return (
    APP_DESCRIPTION_MAP.get(id)?.displayName ??
    WELL_KNOWN_APP_MAP.get(id)?.displayName ??
    getFociApp(id)?.displayName ??
    getFirstPartyAppName(id) ??
    "Unknown app"
  );
}

// ─── Cross-references ────────────────────────────────────────────────────────

function buildBypassNote(appId: string): string | undefined {
  const id = appId.toLowerCase();

  const bypass = CA_BYPASS_APP_MAP.get(id);
  if (bypass) {
    return (
      `Documented Conditional Access bypass app: ${bypass.description}` +
      (bypass.isPublicClient ? " It is a public client, so it can never be targeted individually - only All resources reaches it." : "")
    );
  }

  const foci = getFociApp(id);
  if (foci) {
    return (
      `FOCI client catalog match (${foci.description}). Family membership alone does not establish ` +
      "token redemption, a Conditional Access bypass, or the effective scope of any policy."
    );
  }

  return undefined;
}

function buildBaselineNote(
  appId: string,
  templateResult?: TemplateAnalysisResult
): string | undefined {
  if (!templateResult) return undefined;
  const id = appId.toLowerCase();
  const hits: string[] = [];

  for (const match of templateResult.matches) {
    const tpl = match.template;
    const fingerprintApps = (tpl.fingerprint.includeApps ?? []).map((a) =>
      a.toLowerCase()
    );
    const deployApps = tpl.deploymentJson?.conditions?.applications;
    const deployIds = [
      ...(deployApps?.includeApplications ?? []),
      ...(deployApps?.excludeApplications ?? []),
    ].map((a) => a.toLowerCase());

    if (fingerprintApps.includes(id) || deployIds.includes(id)) {
      hits.push(tpl.displayName);
    }
  }

  if (hits.length === 0) return undefined;
  return (
    `Your baseline references this app by ID in ${hits.length} template(s): ` +
    `${hits.slice(0, 3).join(", ")}${hits.length > 3 ? `, +${hits.length - 3} more` : ""}. ` +
    "The baseline assumes the app exists in the tenant."
  );
}

// ─── Severity ────────────────────────────────────────────────────────────────

function gradeApp(
  app: UnregisteredSignInApp,
  impact: PolicyAppImpact[],
  policies: ConditionalAccessPolicy[]
): { severity: Severity; evidenceNote?: string } {
  if (isConfirmedCaBlock(app)) {
    const ids = [app.appId, app.resourceId].filter((id): id is string => Boolean(id))
      .map((id) => id.toLowerCase());
    const failed = new Set(app.appliedPolicies?.filter((p) => p.result === "failure")
      .map((p) => p.id.toLowerCase()));
    const registrationMayHelp = policies.some((policy) => {
      if (policy.state !== "enabled" || !failed.has(policy.id.toLowerCase()) ||
          !policy.grantControls?.builtInControls.includes("block")) return false;
      const { applications, locations, platforms, devices, authenticationFlows, clientAppTypes,
        userRiskLevels, signInRiskLevels, servicePrincipalRiskLevels, insiderRiskLevels } = policy.conditions;
      if (locations || platforms || devices || authenticationFlows || insiderRiskLevels ||
          userRiskLevels.length || signInRiskLevels.length || servicePrincipalRiskLevels?.length ||
          clientAppTypes.some((type) => type.toLowerCase() !== "all")) return false;
      const exclusions = applications.excludeApplications.map((id) => id.toLowerCase());
      const excludedId = ids.some((id) => exclusions.includes(id));
      const allowList = applications.includeApplications.some((id) => id.toLowerCase() === "all") &&
        exclusions.length > 0 && !applications.applicationFilter;
      return excludedId || allowList;
    });
    return {
      severity: registrationMayHelp ? "high" : "low",
      evidenceNote: `Observed CA block: the evidence sign-in recorded Conditional Access failure, ` +
        `error ${app.errorCode}, and a failed CA policy. ` +
        (registrationMayHelp
          ? "A failed block policy has an application exclusion or allow-list; registration may make the exclusion effective. This is a scope-based judgment, not a confirmed cause."
          : "The evidence does not establish that registering the app would change this block. Review the recorded policy and reached resource."),
    };
  }
  if (app.lastSeen && app.appliedPolicies?.some((policy) => policy.result === "reportOnlyFailure")) {
    return {
      severity: "info",
      evidenceNote: "Potential future block: a policy recorded reportOnlyFailure on this sign-in. " +
        "It did not enforce that denial; enabling the policy could block equivalent sign-ins.",
    };
  }
  if (app.lastSeen && impact.some((i) =>
    (i.state === "disabled" || i.state === "enabledForReportingButNotEnforced") &&
    i.blocks && i.verdict === "willApply"
  )) {
    return {
      severity: "info",
      evidenceNote: "Potential future block: an inactive block policy matches the scope preview. " +
        "No CA block is confirmed in the collected evidence. Enabling the policy could block access " +
        "if its user, device, location and risk conditions also match.",
    };
  }
  return {
    severity: "info",
    evidenceNote: !app.lastSeen
      ? "Impact unverified: no detailed sign-in event was retrieved. Counts and policy predictions " +
        "do not establish a CA block."
      : app.errorCode === 0
        ? `No observed block on this evidence sign-in: error code 0 (successful), ` +
          `Conditional Access ${app.conditionalAccessStatus ?? "status unavailable"}. ` +
          "Missing a service principal does not prove an enforcement gap. Other sign-ins may differ."
        : "No confirmed CA block in the collected evidence. A missing principal, catalog match, " +
          "policy prediction or unsuccessful sign-in alone does not prove CA blocked access.",
  };
}

function highestSeverity(apps: DiscoveredAppDetail[]): Severity {
  return apps.reduce<Severity>(
    (worst, app) =>
      SEVERITY_RANK[app.severity] < SEVERITY_RANK[worst] ? app.severity : worst,
    "info"
  );
}

// ─── Main analyzer ───────────────────────────────────────────────────────────

export function analyzeSignInAppGap(
  context: TenantContext,
  templateResult?: TemplateAnalysisResult
): SignInAppGapResult {
  gapFindingCounter = 0;
  const scan = context.unregisteredSignInApps;

  if (!scan) {
    return {
      findings: [
        {
          id: nextGapFindingId(),
          policyId: "tenant-wide",
          policyName: "Tenant-Wide Analysis",
          severity: "info",
          category: SIGNIN_APP_GAP_CATEGORY,
          title: "Sign-in log scan for unregistered service principals was not available",
          description:
            "This check compares the apps in your sign-in logs against the service principals " +
            "in your tenant. Missing a client app's service principal does not prove its sign-ins " +
            "bypass Conditional Access: policies evaluate the resources it requests. No sign-in " +
            "data was available for this run.",
          recommendation:
            "For a live tenant connection, switch the \"Scan sign-in logs\" option on and re-scan. " +
            "It needs AuditLog.Read.All (admin consent) and Entra ID P1 or higher, since sign-in " +
            "logs are a P1 feature. For offline mode, re-run the export script from the Offline " +
            "Export Guide - the sign-in app dataset was added to it and older exports don't " +
            "contain it.",
        },
      ],
      apps: [],
      summary: {
        total: 0,
        observedBlocked: 0,
        wouldBlock: 0,
        wouldEnforce: 0,
        mayApply: 0,
        phantomExclusions: 0,
        knownBypass: 0,
        stillUncovered: 0,
      },
      truncated: false,
      evidenceCapped: 0,
      scanUnavailable: true,
    };
  }

  const ownedByName = new Map<string, { appId: string; displayName: string }[]>();
  const normalizeName = (name: string) => name.toLowerCase().replace(/[-_]/g, " ").replace(/\s+/g, " ").trim();
  if (context.tenantId) {
    for (const sp of context.servicePrincipals.values()) {
      if (!sp.appOwnerOrganizationId || sp.appOwnerOrganizationId.toLowerCase() !== context.tenantId.toLowerCase()) continue;
      const name = normalizeName(sp.displayName);
      if (!name) continue;
      const sameName = ownedByName.get(name) ?? [];
      sameName.push({ appId: sp.appId, displayName: sp.displayName });
      ownedByName.set(name, sameName);
    }
  }

  const apps: DiscoveredAppDetail[] = scan.apps.map((app) => {
    const impact = evaluateAppImpact(
      {
        appId: app.resourceId ?? app.appId,
        clientAppUsed: app.clientAppUsed,
        userPrincipalName: app.userPrincipalName,
        isWorkloadIdentity: app.isWorkloadIdentity,
      },
      context
    );

    const phantomExclusionPolicies = context.policies
      .filter((policy) => policy.conditions.applications.excludeApplications
        .some((id) => id.toLowerCase() === app.appId.toLowerCase()))
      .map((policy) => policy.displayName);
    const bypassNote = buildBypassNote(app.appId);
    const grade = gradeApp(app, impact, context.policies);

    return {
      appId: app.appId,
      displayName: resolveDisplayName(app),
      signInCount: app.signInCount,
      seenIn: app.seenIn,
      lastSeen: app.lastSeen,
      requestId: app.requestId,
      userPrincipalName: app.userPrincipalName,
      ipAddress: app.ipAddress,
      clientAppUsed: app.clientAppUsed,
      resourceId: app.resourceId,
      resourceDisplayName: app.resourceDisplayName,
      conditionalAccessStatus: app.conditionalAccessStatus,
      errorCode: app.errorCode,
      failureReason: app.failureReason,
      observedBlocked: isConfirmedCaBlock(app),
      isWorkloadIdentity: app.isWorkloadIdentity,
      logQueryUrl: app.logQueryUrl,
      observedPolicies: app.appliedPolicies,
      predictedImpact: impact,
      severity: grade.severity,
      evidenceNote: grade.evidenceNote,
      bypassNote,
      baselineNote: buildBaselineNote(app.appId, templateResult),
      phantomExclusionPolicies,
      evidenceMissing: !app.lastSeen,
      sameNameServicePrincipals: app.displayName
        ? ownedByName.get(normalizeName(app.displayName))?.filter((sp) => sp.appId.toLowerCase() !== app.appId.toLowerCase())
        : undefined,
    };
  });

  const summary: SignInAppGapSummary = {
    total: apps.length,
    observedBlocked: apps.filter((a) => a.observedBlocked).length,
    wouldBlock: apps.filter((a) => a.predictedImpact.some(couldBlock)).length,
    wouldEnforce: apps.filter((a) =>
      a.predictedImpact.some(
        (i) => i.state === "enabled" && i.verdict === "willApply" && !i.blocks
      )
    ).length,
    mayApply: apps.filter((a) =>
      a.predictedImpact.some(
        (i) => i.state === "enabled" && i.verdict === "mayApply"
      )
    ).length,
    phantomExclusions: apps.filter((a) => a.phantomExclusionPolicies.length > 0)
      .length,
    knownBypass: apps.filter((a) => a.bypassNote).length,
    stillUncovered: apps.filter(
      (a) =>
        !a.predictedImpact.some(
          (i) => i.state === "enabled" && i.verdict !== "willNotApply"
        )
    ).length,
  };

  const findings: Finding[] = [];

  if (apps.length > 0) {
    const notes: string[] = [];
    if (scan.truncated) {
      notes.push(
        "The discovery endpoint returned its maximum of 1000 apps, so this list may be incomplete."
      );
    }
    if (scan.evidenceCapped > 0) {
      notes.push(
        `${scan.evidenceCapped} app(s) are listed by ID and sign-in count only - evidence lookups ` +
          "may be limited by the 60-app cap, timeouts, or unavailable sign-in details."
      );
    }
    if (summary.stillUncovered > 0) {
      notes.push(
        `${summary.stillUncovered} app(s) have no enabled policy scope match in the preview. ` +
          "This prediction is not proof of an observed coverage gap."
      );
    }

    findings.push({
      id: nextGapFindingId(),
      policyId: "tenant-wide",
      policyName: "Tenant-Wide Analysis",
      severity: highestSeverity(apps),
      category: SIGNIN_APP_GAP_CATEGORY,
      title: `${plural(apps.length, "enterprise app")} signed in over the last 30 days without a service principal`,
      description:
        `${apps.length} app(s) signed in over the last 30 days with no service principal in this ` +
        "tenant. The client app ID and reached resource are distinct: missing a client principal " +
        "does not prove its resource requests bypass CA. High indicates a recorded block where registration may affect an exclusion; " +
        "Low indicates another recorded block; Info indicates inventory or a potential future block. " +
        `Apps: ${apps.map((app) => app.displayName).join(", ")}. ` +
        notes.join(" "),
      recommendation:
        "Review the app ID, recorded resource and sign-in outcome before deciding whether registration is needed. The generated registration script is optional.",
      relatedIds: apps.map((a) => a.appId),
      discoveredApps: apps,
    });
  }

  const bypassApps = apps.filter((a) => a.bypassNote);
  if (bypassApps.length > 0) {
    findings.push({
      id: nextGapFindingId(),
      policyId: "tenant-wide",
      policyName: "Tenant-Wide Analysis",
      severity: highestSeverity(bypassApps),
      category: SIGNIN_APP_GAP_CATEGORY,
      title: `${plural(bypassApps.length, "unregistered app")} ${bypassApps.length === 1 ? "matches" : "match"} FOCI or historical bypass research`,
      description:
        `${bypassApps.map((a) => a.displayName).join(", ")} - these are in the known CA-bypass or ` +
        "FOCI token-sharing databases and have no service principal in this tenant. A catalog match " +
        "alone does not establish exploitation, a CA bypass or blocked sign-ins in this tenant. " +
        "Recorded impact and full app IDs are in the app list above.",
      recommendation:
        "Review the actual resource requests, recorded CA decisions and business use. Do not register " +
        "an app solely because it appears in a bypass catalog.",
      relatedIds: bypassApps.map((a) => a.appId),
    });
  }

  const brociApps = apps.filter((app) => HISTORICAL_BROCI_CLIENTS.has(app.appId.toLowerCase()));
  if (brociApps.length > 0) {
    findings.push({
      id: nextGapFindingId(),
      policyId: "tenant-wide",
      policyName: "Tenant-Wide Analysis",
      severity: "info",
      category: "Nested App Authentication",
      title: `${plural(brociApps.length, "unregistered sign-in app")} ${brociApps.length === 1 ? "matches" : "match"} historical BroCI research`,
      description:
        `${brociApps.map((app) => app.displayName).join(", ")} match nested clients in NetSPI's 2026 research. ` +
        "NetSPI reported that Microsoft fixed the specific Microsoft Graph bypass and its retests were blocked. " +
        "An app ID match does not establish that nested authentication was used, a bypass occurred, or the tenant is vulnerable. " +
        "This scan covers only unregistered sign-in apps and these three historical clients, not all BroCI usage.",
      recommendation:
        "Review the recorded sign-in, requested resource and Conditional Access result in context. " +
        "Do not block or register an app solely because of this historical catalog match.",
      documentationUrl: BROCI_RESEARCH_URL,
      relatedIds: brociApps.map((app) => app.appId),
    });
  }

  const phantomApps = apps.filter((a) => a.phantomExclusionPolicies.length > 0);
  if (phantomApps.length > 0) {
    findings.push({
      id: nextGapFindingId(),
      policyId: "tenant-wide",
      policyName: "Tenant-Wide Analysis",
      severity: highestSeverity(phantomApps),
      category: SIGNIN_APP_GAP_CATEGORY,
      title: `${plural(phantomApps.length, "policy exclusion")} ${phantomApps.length === 1 ? "points" : "point"} at an app that does not exist`,
      description:
        phantomApps
          .map(
            (a) =>
              `"${a.displayName}" is excluded by ${a.phantomExclusionPolicies.join(" and ")}`
          )
          .join("; ") +
        ". These app IDs have no service principal in the collected tenant inventory. This is a " +
        "configuration review, not evidence that a sign-in was blocked or bypassed CA.",
      recommendation:
        "Decide deliberately for each one: if the exclusion is still wanted, create the service " +
        "principal so the exclusion is real and reviewable. If it is not, remove the stale exclusion " +
        "so the policy stops carrying a hole nobody is tracking.",
      relatedIds: phantomApps.map((a) => a.appId),
    });
  }

  return {
    findings,
    apps,
    summary,
    truncated: scan.truncated,
    evidenceCapped: scan.evidenceCapped,
    scanUnavailable: false,
  };
}

// ─── PowerShell generator ────────────────────────────────────────────────────

/** Single-quoted PowerShell string literal - doubles any embedded quote. */
function psQuote(value: string): string {
  return `'${value.replace(/'/g, "''")}'`;
}

export function buildCreateServicePrincipalsScript(
  apps: DiscoveredAppDetail[],
  options: { tenantDisplayName?: string; tenantId?: string; generatedAt?: string } = {}
): string {
  const stamp = options.generatedAt ?? new Date().toISOString();
  const blockedCount = apps.filter((a) => a.predictedImpact.some(couldBlock)).length;

  const lines: string[] = [];

  lines.push("<#");
  lines.push("    Register missing Entra ID enterprise applications (service principals)");
  lines.push("");
  lines.push("    Generated by CA Policy Analyzer");
  lines.push(`    Generated on : ${stamp}`);
  if (options.tenantDisplayName) {
    lines.push(
      `    Tenant       : ${options.tenantDisplayName}${options.tenantId ? ` (${options.tenantId})` : ""}`
    );
  }
  lines.push(`    Apps found   : ${apps.length}${blockedCount > 0 ? ` (${blockedCount} potential block-policy scope matches)` : ""}`);
  lines.push("");
  lines.push("    READ THIS FIRST");
  lines.push("");
  lines.push("    Each app in $appsToCreate appeared in your sign-in logs over the last 30 days");
  lines.push("    but has no service principal in the collected tenant inventory.");
  lines.push("    This does not prove those sign-ins bypassed Conditional Access.");
  lines.push("");
  lines.push("    Conditional Access evaluates requested resources, not just the client app ID.");
  lines.push("    Registration makes an enterprise app available for configuration; it does not");
  lines.push("    establish effective CA coverage. Review resource scope and policy conditions.");
  lines.push("");
  lines.push("    Run with -WhatIf first. Create in waves, not all at once.");
  if (blockedCount > 0) {
    lines.push("");
    lines.push(`    ${blockedCount} app(s) below are marked "POTENTIAL BLOCK": scope predictions,`);
    lines.push("    not observed blocks. Inactive policies do not enforce access until enabled;");
    lines.push("    user, device, location and risk conditions must also match. Validate first");
    lines.push("    or remove those lines from $appsToCreate to leave them for later.");
  }
  lines.push("");
  lines.push("    Requires: Microsoft.Graph.Authentication, Application.ReadWrite.All");
  lines.push("");
  lines.push("    .EXAMPLE");
  lines.push("        .\\Register-MissingServicePrincipals.ps1 -WhatIf");
  lines.push("    .EXAMPLE");
  lines.push("        .\\Register-MissingServicePrincipals.ps1");
  lines.push("#>");
  lines.push("");
  lines.push("[CmdletBinding(SupportsShouldProcess)]");
  lines.push("param(");
  lines.push("    [string]$TenantId");
  lines.push(")");
  lines.push("");
  lines.push("Import-Module Microsoft.Graph.Authentication -ErrorAction Stop");
  lines.push("");
  lines.push("$connectParams = @{ Scopes = 'Application.ReadWrite.All'; NoWelcome = $true; ErrorAction = 'Stop' }");
  lines.push("if ($TenantId) { $connectParams.TenantId = $TenantId }");
  lines.push("Connect-MgGraph @connectParams");
  lines.push("");
  lines.push("$graphBase = 'https://graph.microsoft.com/v1.0'");
  lines.push("");
  lines.push("# Every app found in the sign-in logs without a service principal.");
  lines.push("$appsToCreate = @(");

  if (apps.length === 0) {
    lines.push("    # Nothing found - no unregistered service principals in the last 30 days of sign-in logs.");
  }
  for (const app of apps) {
    const blockers = app.predictedImpact
      .filter(couldBlock)
      .map((i) => `${i.policyName} (${i.state})`)
      .join("; ");
    lines.push(
      "    @{ AppId = " +
        psQuote(app.appId) +
        "; Name = " +
        psQuote(app.displayName) +
        " }" +
        (blockers ? `   # POTENTIAL BLOCK: ${blockers}` : "")
    );
  }

  lines.push(")");
  lines.push("");
  lines.push("Write-Host \"Processing $($appsToCreate.Count) app(s)\" -ForegroundColor Cyan");
  lines.push("Write-Host ''");
  lines.push("");
  lines.push("$created = 0; $existing = 0; $skipped = 0; $failed = 0");
  lines.push("$results = [System.Collections.Generic.List[pscustomobject]]::new()");
  lines.push("");
  lines.push("foreach ($app in $appsToCreate) {");
  lines.push("    try {");
  lines.push("        $filter = [uri]::EscapeDataString(\"appId eq '$($app.AppId)'\")");
  lines.push("        $lookup = Invoke-MgGraphRequest -Method GET \`");
  lines.push("            -Uri \"$graphBase/servicePrincipals?`$filter=$filter&`$select=id,appId,displayName\" \`");
  lines.push("            -ErrorAction Stop");
  lines.push("");
  lines.push("        if (@($lookup.value).Count -gt 0) {");
  lines.push("            Write-Host \"[OK]      $($app.Name) already exists\" -ForegroundColor DarkGray -NoNewline");
  lines.push("            Write-Host \" [$($app.AppId)]\" -ForegroundColor DarkGray");
  lines.push("            $existing++");
  lines.push("            $results.Add([pscustomobject]@{ AppId = $app.AppId; Name = $app.Name; Status = 'AlreadyExisting'; Detail = $null })");
  lines.push("            continue");
  lines.push("        }");
  lines.push("");
  lines.push("        if ($PSCmdlet.ShouldProcess(\"$($app.Name) [$($app.AppId)]\", 'Create service principal')) {");
  lines.push("            $new = Invoke-MgGraphRequest -Method POST \`");
  lines.push("                -Uri \"$graphBase/servicePrincipals\" \`");
  lines.push("                -Body @{ appId = $app.AppId } \`");
  lines.push("                -ContentType 'application/json' \`");
  lines.push("                -ErrorAction Stop");
  lines.push("");
  lines.push("            Write-Host \"[CREATED] $($new.displayName)\" -ForegroundColor Green -NoNewline");
  lines.push("            Write-Host \" [$($app.AppId)]\" -ForegroundColor DarkGray");
  lines.push("            $created++");
  lines.push("            $results.Add([pscustomobject]@{ AppId = $app.AppId; Name = $new.displayName; Status = 'Created' })");
  lines.push("        }");
  lines.push("    }");
  lines.push("    catch {");
  lines.push("        $message = $_.Exception.Message");
  lines.push("        if ($message -match 'does not reference a valid application object' -or");
  lines.push("            $message -match 'Request_BadRequest') {");
  lines.push("            # Some Microsoft first-party app IDs cannot be instantiated in a tenant");
  lines.push("            Write-Host \"[SKIP]    $($app.Name) cannot be instantiated\" -ForegroundColor Yellow -NoNewline");
  lines.push("            Write-Host \" [$($app.AppId)]\" -ForegroundColor DarkYellow");
  lines.push("            $skipped++");
  lines.push("            $results.Add([pscustomobject]@{ AppId = $app.AppId; Name = $app.Name; Status = 'Skipped'; Detail = $message })");
  lines.push("        }");
  lines.push("        elseif ($message -match 'already in use' -or");
  lines.push("                $message -match 'MultipleObjectsWithSameKeyValue') {");
  lines.push("            # 409 - created by a parallel run between the lookup and the POST");
  lines.push("            Write-Host \"[OK]      $($app.Name) already exists\" -ForegroundColor DarkGray -NoNewline");
  lines.push("            Write-Host \" [$($app.AppId)]\" -ForegroundColor DarkGray");
  lines.push("            $existing++");
  lines.push("            $results.Add([pscustomobject]@{ AppId = $app.AppId; Name = $app.Name; Status = 'AlreadyExisting'; Detail = $null })");
  lines.push("        }");
  lines.push("        else {");
  lines.push("            Write-Host \"[ERROR]   $($app.Name)\" -ForegroundColor Red -NoNewline");
  lines.push("            Write-Host \" [$($app.AppId)]: $message\" -ForegroundColor DarkRed");
  lines.push("            $failed++");
  lines.push("            $results.Add([pscustomobject]@{ AppId = $app.AppId; Name = $app.Name; Status = 'Failed'; Detail = $message })");
  lines.push("        }");
  lines.push("    }");
  lines.push("}");
  lines.push("");
  lines.push("Write-Host ''");
  lines.push("Write-Host \"Created: $created  Already existing: $existing  Skipped: $skipped  Failed: $failed\" -ForegroundColor Cyan");
  lines.push("if ($created -gt 0) {");
  lines.push("    Write-Host 'Watch your sign-in logs for newly blocked sign-ins over the next 24 hours.' -ForegroundColor Yellow");
  lines.push("}");
  lines.push("");
  lines.push("# Uncomment to keep a record of what this run did");
  lines.push("# $results | Export-Csv -Path './service-principal-run.csv' -NoTypeInformation -Encoding UTF8");
  lines.push("");
  return lines.join("\n");
}

