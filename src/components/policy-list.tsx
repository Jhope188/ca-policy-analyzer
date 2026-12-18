"use client";

import { PolicyResult, Finding, ExcludedAppDetail } from "@/lib/analyzer";
import { type ConditionalAccessPolicy, PolicySignInLogResult, PolicySignInMatch, POLICY_SIGNIN_WINDOW_DAYS, buildPolicySignInLogQueryUrl, buildSignInMatchLogQueryUrl } from "@/lib/graph-client";
import { Chips, SeverityBadge, Card } from "./ui-primitives";
import { cn } from "@/lib/utils";
import { type GuidResolverMaps } from "@/lib/role-names";
import { plain, plainAll } from "./plain-text";
import { PolicyConfigGrid, sessionLines, userRows } from "./policy-config";
import { IssueFix } from "./issue-fix";
import { DEPLOY_STATES } from "./template-config";
import { describeAuthenticationFlows } from "@/lib/condition-labels";
import {
  ChevronRight,
  AlertCircle,
  Info,
  ShieldAlert,
  Search,
  X,
  History,
  ExternalLink,
} from "lucide-react";
import { useState } from "react";

// ─── Risk badge for excluded app details ─────────────────────────────────────

function RiskBadge({ risk }: { risk: string }) {
  const colors: Record<string, string> = {
    critical: "bg-red-500/10 text-red-400",
    high: "bg-orange-500/10 text-orange-400",
    medium: "bg-yellow-500/10 text-yellow-400",
    low: "bg-gray-800 text-gray-400",
  };
  return (
    <span className={cn("text-[10px] font-medium rounded px-1.5 py-0.5 uppercase", colors[risk] ?? colors.low)}>
      {risk} risk
    </span>
  );
}

// ─── Single excluded app detail card ─────────────────────────────────────────

function ExcludedAppCard({ app }: { app: ExcludedAppDetail }) {
  return (
    <div className="rounded-lg border border-gray-800 bg-gray-900/50 p-3 space-y-1.5">
      <div className="flex flex-wrap items-center gap-2">
        <span className="text-sm font-medium text-white">{app.displayName}</span>
        <RiskBadge risk={app.risk} />
      </div>
      <div className="space-y-1">
        <div>
          <span className="text-[10px] font-medium uppercase text-gray-500">What it does</span>
          <p className="text-xs text-gray-400">{app.purpose}</p>
        </div>
        <div>
          <span className="text-[10px] font-medium uppercase text-gray-500">Why it&apos;s excluded</span>
          <p className="text-xs text-gray-400">{app.exclusionReason}</p>
        </div>
      </div>
      <p className="text-[10px] text-gray-500 font-mono">{app.appId}</p>
    </div>
  );
}

// ─── Collapsible finding row ─────────────────────────────────────────────────

function FindingRow({ finding }: { finding: Finding }) {
  const [open, setOpen] = useState(false);
  const hasDetails = finding.excludedApps && finding.excludedApps.length > 0;

  return (
    <div className="rounded-lg bg-gray-950/50 overflow-hidden">
      <button
        onClick={() => setOpen(!open)}
        aria-expanded={open}
        className="flex w-full items-start gap-2 px-3 py-2 text-left hover:bg-gray-950/80 transition-colors"
      >
        <SeverityBadge severity={finding.severity} />
        <div className="flex-1 min-w-0">
          <p className="text-sm text-gray-300">{plain(finding.title)}</p>
        </div>
        <div className="shrink-0 mt-0.5">
          <ChevronRight aria-hidden="true" className={cn("h-4 w-4 text-gray-500 transition-transform", open && "rotate-90")} />
        </div>
      </button>

      {open && (
        <div className="border-t border-gray-800/50 p-3 space-y-3">
          <IssueFix description={finding.description} recommendation={finding.recommendation} isCoverage={finding.kind === "coverage"} />

          {/* Excluded app details with per-app descriptions */}
          {hasDetails && (
            <div className="space-y-2">
              <div className="flex items-center gap-1.5">
                <ShieldAlert className="h-3.5 w-3.5 text-gray-500" />
                <span className="text-[10px] font-medium uppercase text-gray-500">
                  Excluded apps ({finding.excludedApps!.length})
                </span>
              </div>
              <div className="grid gap-2 sm:grid-cols-2">
                {finding.excludedApps!.map((app) => (
                  <ExcludedAppCard key={app.appId} app={app} />
                ))}
              </div>
            </div>
          )}
        </div>
      )}
    </div>
  );
}

// ─── Group findings by severity ──────────────────────────────────────────────

type SeverityGroup = { severity: string; label: string; findings: Finding[]; color: string };

function FindingsGrouped({ findings }: { findings: Finding[] }) {
  const [openGroups, setOpenGroups] = useState<Set<string>>(new Set(["critical", "high"]));

  const groups: SeverityGroup[] = [
    { severity: "critical", label: "Critical", findings: [], color: "text-red-400" },
    { severity: "high", label: "High", findings: [], color: "text-orange-400" },
    { severity: "medium", label: "Medium", findings: [], color: "text-yellow-400" },
    { severity: "low", label: "Low", findings: [], color: "text-gray-400" },
    { severity: "info", label: "Info", findings: [], color: "text-blue-400" },
  ];

  for (const f of findings) {
    const g = groups.find((g) => g.severity === f.severity);
    if (g) g.findings.push(f);
  }

  const nonEmpty = groups.filter((g) => g.findings.length > 0);

  // If 3 or fewer total findings, just show them flat (no grouping needed)
  if (findings.length <= 3) {
    return (
      <div className="space-y-2">
        {findings.map((f) => (
          <FindingRow key={f.id} finding={f} />
        ))}
      </div>
    );
  }

  const toggle = (sev: string) => {
    setOpenGroups((prev) => {
      const next = new Set(prev);
      if (next.has(sev)) next.delete(sev);
      else next.add(sev);
      return next;
    });
  };

  return (
    <div className="space-y-1.5">
      {nonEmpty.map((g) => (
        <div key={g.severity}>
          <button
            type="button"
            aria-expanded={openGroups.has(g.severity)}
            onClick={() => toggle(g.severity)}
            className="flex w-full items-center gap-2 rounded-md px-2 py-1.5 text-left hover:bg-gray-950/50 transition-colors"
          >
            <ChevronRight aria-hidden="true" className={cn("h-3.5 w-3.5 text-gray-500 transition-transform", openGroups.has(g.severity) && "rotate-90")} />
            <span className={cn("text-xs font-medium", g.color)}>
              {g.label}
            </span>
            <span className="text-xs text-gray-500">
              ({g.findings.length})
            </span>
          </button>
          {openGroups.has(g.severity) && (
            <div className="ml-2 space-y-1.5 mt-1">
              {g.findings.map((f) => (
                <FindingRow key={f.id} finding={f} />
              ))}
            </div>
          )}
        </div>
      ))}
    </div>
  );
}

export function PolicySignInMatchesSection({ policyId, policyName, result }: { policyId: string; policyName: string; result?: PolicySignInLogResult }) {
  // Default collapsed when there's nothing to see - most policies in a
  // healthy tenant show zero matches, and expanding all of them by
  // default made cards taller than they needed to be. Policies that DID
  // catch something (blocked/would-block matches) still open by default so
  // the finding is visible without an extra click.
  const hasAnyMatches = (result?.byPolicy.get(policyId)?.matches.length ?? 0) > 0;
  const [open, setOpen] = useState(hasAnyMatches);

  // Sign-in log scan wasn't run for this analysis (no AuditLog.Read.All / P1,
  // or an offline export that predates this dataset).
  if (!result) {
    return (
      <p className="mt-4 flex items-start gap-1.5 text-xs text-gray-500">
        <Info aria-hidden="true" className="mt-0.5 h-3.5 w-3.5 shrink-0" />
        <span>
          Sign-in log matches not scanned — turn on{" "}
          <strong className="text-gray-400">Scan sign-in logs</strong> and
          re-run the analysis to see this.
        </span>
      </p>
    );
  }

  const entry = result.byPolicy.get(policyId);
  const matches = entry?.matches ?? [];
  const blockedCount = matches.filter((m) => m.status === "blocked").length;
  const wouldBlockCount = matches.filter((m) => m.status === "wouldBlock").length;
  const totalCount = matches.length;
  const incomplete = result.scanTruncated || !!result.scanError || result.rowsMissingCaData > 0;

  // The scan already caps matches per policy (POLICY_SIGNIN_MATCHES_PER_POLICY_CAP
  // = 25), and this trims the inline view further so a noisy policy doesn't
  // dominate the card - "view the rest in the sign-in logs" covers the gap.
  const VISIBLE_MATCHES_LIMIT = 10;
  const visibleMatches = matches.slice(0, VISIBLE_MATCHES_LIMIT);
  const hiddenCount = totalCount - visibleMatches.length;
  const hasMoreToSee = hiddenCount > 0 || entry?.truncated;
  const logQueryUrl = buildPolicySignInLogQueryUrl(policyName, result.windowStart);

  return (
    <div className="mt-4 border-t border-gray-800 pt-4">
      <button
        type="button"
        aria-expanded={open}
        onClick={() => setOpen(!open)}
        className={cn(
          "flex w-full items-center justify-between rounded-lg border px-3 py-2.5 text-left transition-colors",
          "border-gray-700 bg-gray-800/60 hover:bg-gray-800"
        )}
      >
        <div className="flex items-center gap-2 text-xs font-semibold text-gray-200">
          <History className="h-3.5 w-3.5 text-gray-400" />
          Sign-in log matches
          {totalCount > 0 ? (
            <span
              className={cn(
                "rounded-full px-2 py-0.5 text-[11px] font-bold",
                blockedCount > 0
                  ? "bg-red-500/15 text-red-400"
                  : "bg-amber-500/15 text-amber-400"
              )}
            >
              {blockedCount > 0
                ? `${blockedCount} blocked`
                : `${wouldBlockCount} would be blocked`}
            </span>
          ) : incomplete ? (
            <span className="rounded-full bg-amber-500/15 px-2 py-0.5 text-[11px] font-bold text-amber-400">
              Scan incomplete
            </span>
          ) : (
            <span className="rounded-full bg-green-500/10 px-2 py-0.5 text-[11px] font-bold text-green-400">
              0 in last {POLICY_SIGNIN_WINDOW_DAYS} days
            </span>
          )}
        </div>
        <ChevronRight aria-hidden="true" className={cn("h-4 w-4 text-gray-500 transition-transform", open && "rotate-90")} />
      </button>

      {open && (
        <div className="mt-2">
          {totalCount === 0 ? (
            <div className="rounded-lg border border-gray-800 py-4 text-center">
              <p className="text-xs italic text-gray-500">
                {incomplete
                  ? "No matches were found in the available scan results; the full period was not verified."
                  : `No blocked or report-only-flagged sign-ins found for this policy in the last ${POLICY_SIGNIN_WINDOW_DAYS} days.`}
              </p>
              {result.scanError ? (
                <p className="mt-1.5 px-3 text-[11px] text-amber-400">
                  The scan hit an error and stopped early - this result may be incomplete: {result.scanError}
                </p>
              ) : result.rowsMissingCaData > 0 ? (
                <p className="mt-1.5 px-3 text-[11px] text-amber-400">
                  {result.rowsMissingCaData} of {result.rowsScanned} scanned sign-ins lacked Conditional Access data -
                  Graph may omit it when the signed-in account lacks a supported Entra role (Global Reader,
                  Security Reader, Security Administrator, or Conditional Access Administrator). This affects
                  every policy, not just this one.
                </p>
              ) : result.scanTruncated ? (
                <p className="mt-1.5 px-3 text-[11px] text-amber-400">
                  The scan stopped early after {result.rowsScanned} sign-ins.
                </p>
              ) : result.rowsScanned === 0 ? (
                <p className="mt-1.5 px-3 text-[11px] text-gray-500">
                  No sign-ins at all were returned for the last {POLICY_SIGNIN_WINDOW_DAYS} days - if you expect activity, check the account still has
                  AuditLog.Read.All consent and try again.
                </p>
              ) : null}
            </div>
          ) : (
            <>
              <p className="mb-2 px-1 text-[11px] text-gray-500">
                Last {POLICY_SIGNIN_WINDOW_DAYS} days · <strong className="text-gray-400">{totalCount}</strong> matching sign-in{totalCount !== 1 ? "s" : ""}
                {hiddenCount > 0 ? ` · showing first ${visibleMatches.length}` : ""}
                {entry?.truncated ? " (sample - more exist beyond the scan cap)" : ""}
              </p>
              {incomplete && (
                <p className="mb-2 px-1 text-[11px] text-amber-400">
                  The scan is incomplete; these matches are only a sample.
                  {result.scanError ? ` ${result.scanError}` : ""}
                  {result.rowsMissingCaData > 0
                    ? ` Conditional Access data was unavailable for ${result.rowsMissingCaData} of ${result.rowsScanned} sign-ins.`
                    : ""}
                </p>
              )}
              <div className="overflow-x-auto rounded-lg border border-gray-800">
                <table className="w-full text-xs">
                  <thead>
                    <tr className="border-b border-gray-800 bg-gray-900/50 text-left text-gray-500">
                      <th className="px-3 py-1.5 font-medium">User</th>
                      <th className="px-3 py-1.5 font-medium">Date / Time</th>
                      <th className="px-3 py-1.5 font-medium">Location</th>
                      <th className="px-3 py-1.5 font-medium">Client App</th>
                      <th className="px-3 py-1.5 font-medium">Status</th>
                      <th className="px-3 py-1.5 font-medium">Failure Reason</th>
                      <th className="px-3 py-1.5 font-medium">
                        <span className="sr-only">View in Graph Explorer</span>
                      </th>
                    </tr>
                  </thead>
                  <tbody>
                    {visibleMatches.map((m) => (
                      <SignInMatchRow key={m.id} match={m} fallbackLogQueryUrl={logQueryUrl} />
                    ))}
                  </tbody>
                </table>
              </div>
            </>
          )}
          {(hasMoreToSee || incomplete) && (
            <a
              href={logQueryUrl}
              target="_blank"
              rel="noopener noreferrer"
              className="mt-2 flex items-center gap-1.5 rounded-lg border border-gray-800 px-3 py-2 text-[11px] text-blue-400 hover:border-gray-700 hover:bg-gray-800/40"
            >
              <ExternalLink className="h-3 w-3 shrink-0" />
              {hiddenCount > 0
                ? `View ${hiddenCount} more in Microsoft Graph Explorer`
                : "View full sign-in logs in Microsoft Graph Explorer"}
              <span className="text-gray-500">
                — search for &ldquo;{policyName}&rdquo; in the results
              </span>
            </a>
          )}
        </div>
      )}
    </div>
  );
}

function SignInMatchRow({ match, fallbackLogQueryUrl }: { match: PolicySignInMatch; fallbackLogQueryUrl: string }) {
  // Prefers a link scoped to this exact user + a narrow (+/-2h) time window -
  // both userPrincipalName and createdDateTime are documented as filterable
  // on /auditLogs/signIns, unlike policy attribution. Falls back to the
  // date-only, policy-wide link for matches with no userPrincipalName (e.g.
  // workload identity sign-ins), where the narrow filter can't be built.
  const matchUrl = buildSignInMatchLogQueryUrl(match) ?? fallbackLogQueryUrl;

  return (
    <tr className="border-b border-gray-800 last:border-0">
      <td className="px-3 py-1.5 text-gray-300">{match.userPrincipalName ?? "—"}</td>
      <td className="px-3 py-1.5 font-mono text-gray-400 whitespace-nowrap">
        {new Date(match.createdDateTime).toISOString().replace("T", " ").slice(0, 16)} UTC
      </td>
      <td className="px-3 py-1.5 text-gray-400">{match.location ?? "—"}</td>
      <td className="px-3 py-1.5 text-gray-400">{match.clientAppUsed ?? "—"}</td>
      <td className="px-3 py-1.5">
        <span
          className={cn(
            "rounded px-1.5 py-0.5 text-[10px] font-semibold uppercase",
            match.status === "blocked"
              ? "bg-red-500/10 text-red-400"
              : "bg-amber-500/10 text-amber-400"
          )}
        >
          {match.status === "blocked" ? "Blocked" : "Would block"}
        </span>
      </td>
      <td className="px-3 py-1.5 text-gray-400">
        {match.failureReason ?? "—"}
        {match.failureDetail && (
          <div className="mt-0.5 text-[10px] text-gray-500">{match.failureDetail}</div>
        )}
      </td>
      <td className="px-3 py-1.5">
        <a
          href={matchUrl}
          target="_blank"
          rel="noopener noreferrer"
          title="View this sign-in in Microsoft Graph Explorer"
          className="inline-flex items-center gap-1 text-blue-400 hover:text-blue-300"
        >
          <ExternalLink className="h-3.5 w-3.5" />
        </a>
      </td>
    </tr>
  );
}

function PolicyCard({ result, resolverMaps, policySignInMatches, initiallyExpanded = false }: { result: PolicyResult; resolverMaps?: GuidResolverMaps; policySignInMatches?: PolicySignInLogResult; initiallyExpanded?: boolean }) {
  const [expanded, setExpanded] = useState(initiallyExpanded);
  const { policy, findings } = result;
  const visualization = plainAll(result.visualization);

  const hasCritical = findings.some((f) => f.severity === "critical");
  const hasHigh = findings.some((f) => f.severity === "high");

  return (
    <div
      className={cn(
        "rounded-xl border transition-colors",
        hasCritical
          ? "border-red-500/30 bg-red-500/5"
          : hasHigh
          ? "border-orange-500/20 bg-orange-500/5"
          : "border-gray-800 bg-gray-900"
      )}
    >
      {/* Header */}
      <button
        type="button"
        aria-expanded={expanded}
        onClick={() => setExpanded(!expanded)}
        className="flex w-full items-center gap-3 p-4 text-left"
      >
        <div>
          <ChevronRight aria-hidden="true" className={cn("h-5 w-5 text-gray-500 transition-transform", expanded && "rotate-90")} />
        </div>
        <div className="flex-1 min-w-0">
          <div className="flex flex-wrap items-center gap-2">
            <span
              className={cn(
                "text-xs font-medium rounded px-1.5 py-0.5",
                policy.state === "enabled"
                  ? "bg-green-500/10 text-green-400"
                  : policy.state === "enabledForReportingButNotEnforced"
                  ? "bg-yellow-500/10 text-yellow-400"
                  : "bg-gray-800 text-gray-500"
              )}
            >
              {visualization.state}
            </span>
            <h3 className="text-sm font-semibold text-white min-w-0">
              {policy.displayName}
            </h3>
          </div>
          <div className="mt-1 flex flex-wrap gap-3 text-xs text-gray-500">
            <span>{visualization.targetUsers}</span>
            <span>→</span>
            <span>{visualization.targetApps}</span>
            <span>→</span>
            {describeAuthenticationFlows(policy.conditions.authenticationFlows) && (
              <>
                <span>{describeAuthenticationFlows(policy.conditions.authenticationFlows)}</span>
                <span>→</span>
              </>
            )}
            <span>
              {visualization.grantControls.length > 0
                ? visualization.grantControls.join(", ")
                : "No grant controls"}
            </span>
          </div>
        </div>
        {findings.length > 0 && (
          <div className="flex items-center gap-1.5 shrink-0">
            <AlertCircle
              className={cn(
                "h-4 w-4",
                hasCritical
                  ? "text-red-400"
                  : hasHigh
                  ? "text-orange-400"
                  : "text-yellow-400"
              )}
            />
            <span className="text-xs text-gray-400">
              {findings.length} finding{findings.length !== 1 ? "s" : ""}
            </span>
          </div>
        )}
      </button>

      {/* Expanded Detail */}
      {expanded && (
        <div className="border-t border-gray-800 p-4">
          <div className="rounded-lg bg-gray-950 p-3">
            <PolicyConfigGrid
              users={visualization.targetUsers}
              rows={userRows(policy.conditions.users, resolverMaps, visualization.targetUsers)}
              apps={visualization.targetApps}
              conditions={visualization.conditions}
              grant={visualization.grantControls}
              session={sessionLines(policy.sessionControls, visualization.sessionControls, false)}
            />
          </div>

          {/* Policy Findings - grouped by severity with dropdowns */}
            {findings.length > 0 && (
              <div className="mt-4 space-y-2">
                <h4 className="text-xs font-medium text-gray-500 uppercase tracking-wider">
                  Findings for this policy
                </h4>
                <FindingsGrouped findings={findings} />
            </div>
          )}

          {/* Sign-in log matches - blocked / would-block sign-ins attributed to this policy */}
          <PolicySignInMatchesSection policyId={policy.id} policyName={policy.displayName} result={policySignInMatches} />

          {/* Raw Policy ID */}
          <p className="mt-1 text-xs text-gray-500 font-mono">
            ID: {policy.id}
          </p>
        </div>
      )}
    </div>
  );
}

/** Detect Microsoft-managed / built-in policies */
function isMicrosoftManaged(result: PolicyResult): boolean {
  const p = result.policy;
  // Graph sets templateId on Microsoft-managed policies
  if (p.templateId && p.templateId !== "00000000-0000-0000-0000-000000000000") return true;
  // Fallback: naming convention
  const name = p.displayName.toLowerCase();
  return name.startsWith("microsoft-managed") || name.startsWith("[microsoft");
}

export function PolicyList({
  results,
  hideMicrosoft,
  onToggleHideMicrosoft,
  resolverMaps,
  policySignInMatches,
  initialPolicyId,
}: {
  results: PolicyResult[];
  hideMicrosoft: boolean;
  onToggleHideMicrosoft: (val: boolean) => void;
  resolverMaps?: GuidResolverMaps;
  policySignInMatches?: PolicySignInLogResult;
  initialPolicyId?: string;
}) {
  const [sortBy, setSortBy] = useState<"findings" | "name" | "state">("findings");
  const [search, setSearch] = useState("");
  const [stateFilter, setStateFilter] = useState<"all" | ConditionalAccessPolicy["state"]>("all");
  const [selectedPolicyId, setSelectedPolicyId] = useState(initialPolicyId);

  const microsoftCount = results.filter(isMicrosoftManaged).length;

  const filtered = results.filter((r) => {
    if (selectedPolicyId && r.policy.id.toLowerCase() !== selectedPolicyId.toLowerCase()) return false;
    if (!selectedPolicyId && hideMicrosoft && isMicrosoftManaged(r)) return false;
    if (stateFilter !== "all" && r.policy.state !== stateFilter) return false;
    if (search.trim()) {
      const q = search.toLowerCase();
      const p = r.policy;
      const v = r.visualization;
      return (
        p.displayName.toLowerCase().includes(q) ||
        p.id.toLowerCase().includes(q) ||
        v.targetUsers.toLowerCase().includes(q) ||
        v.targetApps.toLowerCase().includes(q) ||
        v.grantControls.some((c) => c.toLowerCase().includes(q)) ||
        v.conditions.some((c) => c.toLowerCase().includes(q)) ||
        p.state.toLowerCase().includes(q)
      );
    }
    return true;
  });

  const sorted = [...filtered].sort((a, b) => {
    switch (sortBy) {
      case "findings":
        return b.findings.length - a.findings.length;
      case "name":
        return a.policy.displayName.localeCompare(b.policy.displayName);
      case "state":
        return a.policy.state.localeCompare(b.policy.state);
      default:
        return 0;
    }
  });

  return (
    <Card>
      <div className="flex flex-wrap items-center justify-between gap-3 mb-4">
        <h3 className="text-lg font-semibold text-white">
          Policies{" "}
          <span className="text-gray-500 font-normal">
            ({filtered.length}{selectedPolicyId || hideMicrosoft || search || stateFilter !== "all" ? ` of ${results.length}` : ""})
          </span>
        </h3>
        <div className="flex flex-wrap items-center gap-2">
          {/* Hide Microsoft-managed toggle */}
          {microsoftCount > 0 && (
            <button
              type="button"
              onClick={() => onToggleHideMicrosoft(!hideMicrosoft)}
              className={cn(
                "rounded-lg px-3 py-1.5 text-xs font-medium transition-colors",
                hideMicrosoft
                  ? "bg-acc text-onacc"
                  : "bg-gray-800 text-gray-400 hover:text-white"
              )}
            >
              {hideMicrosoft ? `Show Microsoft (${microsoftCount})` : "Hide Microsoft"}
            </button>
          )}

          {/* Sort buttons */}
          <Chips label="Sort" value={sortBy} onChange={setSortBy} options={[["findings", "Most Findings"], ["name", <span key="n" className="capitalize">name</span>], ["state", <span key="s" className="capitalize">state</span>]]} />
        </div>
      </div>

      <div className="mb-3">
        {selectedPolicyId && (
          <div className="mb-3 flex flex-wrap items-center gap-2 text-sm text-gray-300">
            Showing the selected policy.
            <button type="button" onClick={() => setSelectedPolicyId(undefined)}
              className="text-blue-400 underline underline-offset-2 hover:text-blue-300">
              Show all policies
            </button>
          </div>
        )}
        <Chips
          label="Policy state"
          added="state-filter"
          value={stateFilter}
          onChange={setStateFilter}
          options={([["all", "All"], ...DEPLOY_STATES] as const)
            .map(([key, label]) => [key, label, key === "all" ? results.length : results.filter((r) => r.policy.state === key).length] as const)
            .filter(([key, , n]) => key === "all" || n > 0)
            .map(([key, label, n]) => [key, `${label} (${n})`] as const)}
        />
      </div>

      {/* Search */}
      <div className="relative mb-4">
        <Search className="absolute left-3 top-1/2 -translate-y-1/2 h-4 w-4 text-gray-500" />
        <input
          type="text"
          value={search}
          onChange={(e) => setSearch(e.target.value)}
          placeholder="Search policies by name, state, users, apps, controls…"
          className="w-full rounded-lg border border-gray-700 bg-gray-800/50 py-2 pl-9 pr-9 text-sm text-gray-200 placeholder:text-gray-500 focus:border-blue-500 focus:outline-none focus:ring-1 focus:ring-blue-500 transition-colors"
        />
        {search && (
          <button
            onClick={() => setSearch("")}
            className="absolute right-3 top-1/2 -translate-y-1/2 text-gray-500 hover:text-gray-300"
          >
            <X className="h-4 w-4" />
          </button>
        )}
      </div>

      <div className="space-y-2">
        {sorted.map((result) => (
          <PolicyCard key={result.policy.id} result={result} resolverMaps={resolverMaps} policySignInMatches={policySignInMatches} initiallyExpanded={Boolean(initialPolicyId && result.policy.id.toLowerCase() === initialPolicyId.toLowerCase())} />
        ))}
        {sorted.length === 0 && (
          <p className="py-8 text-center text-sm text-gray-500">
            No policies to display.
          </p>
        )}
      </div>
    </Card>
  );
}
