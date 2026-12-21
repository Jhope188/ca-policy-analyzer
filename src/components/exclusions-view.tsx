/**
 * MS Learn Exclusions View
 *
 * Displays documented Microsoft Learn exclusion findings -
 * policies that are missing required exclusions or have misconfigurations
 * per official MS documentation.
 *
 * Findings are GROUPED by check type so that duplicate findings
 * (e.g. "Defender Mobile" flagged on 6 policies) appear as a single
 * card with the affected policies listed underneath.
 */

"use client";

import { useState, useMemo } from "react";
import { ExclusionFinding } from "@/data/known-exclusions";
import type { ImpactSeverity, DocumentedExclusion, ExclusionCheckResult } from "@/data/known-exclusions";
import { Chips, Card, PageSummary, SeverityBadge } from "./ui-primitives";
import { cn } from "@/lib/utils";
import {
  ExternalLink,
  ChevronRight,
  XCircle,
  CheckCircle2,
  BookOpen,
  Filter,
  Shield,
} from "lucide-react";

// ─── Grouped finding type ────────────────────────────────────────────────────

interface GroupedFinding {
  exclusion: DocumentedExclusion;
  policies: Array<{
    policyId: string;
    policyName: string;
    result: ExclusionCheckResult;
  }>;
}

function groupFindings(findings: ExclusionFinding[]): GroupedFinding[] {
  const map = new Map<string, GroupedFinding>();
  for (const f of findings) {
    const existing = map.get(f.exclusion.id);
    if (existing) {
      existing.policies.push({
        policyId: f.policyId,
        policyName: f.policyName,
        result: f.result,
      });
    } else {
      map.set(f.exclusion.id, {
        exclusion: f.exclusion,
        policies: [
          {
            policyId: f.policyId,
            policyName: f.policyName,
            result: f.result,
          },
        ],
      });
    }
  }
  return Array.from(map.values());
}

// ─── Component ───────────────────────────────────────────────────────────────

interface ExclusionsViewProps {
  findings: ExclusionFinding[];
  policyIds?: Set<string>;
  onOpenPolicy?: (policyId: string) => void;
}

const SEVERITY_ORDER: ImpactSeverity[] = ["critical", "high", "medium", "info"];

export function ExclusionsView({ findings, policyIds, onOpenPolicy }: ExclusionsViewProps) {
  const [severityFilter, setSeverityFilter] = useState<
    ImpactSeverity | "all"
  >("all");
  const [expandedIds, setExpandedIds] = useState<Set<string>>(new Set());

  // Group all findings by check type
  const allGroups = useMemo(() => groupFindings(findings), [findings]);

  const filtered =
    severityFilter === "all"
      ? allGroups
      : allGroups.filter((g) => g.exclusion.severity === severityFilter);

  const grouped = SEVERITY_ORDER.map((sev) => ({
    severity: sev,
    items: filtered.filter((g) => g.exclusion.severity === sev),
  })).filter((g) => g.items.length > 0);

  const toggle = (id: string) =>
    setExpandedIds((prev) => {
      const next = new Set(prev);
      if (!next.delete(id)) next.add(id);
      return next;
    });

  // Severity counts by unique check (not per-policy)
  const sevCounts = {
    critical: allGroups.filter((g) => g.exclusion.severity === "critical").length,
    high: allGroups.filter((g) => g.exclusion.severity === "high").length,
    medium: allGroups.filter((g) => g.exclusion.severity === "medium").length,
    info: allGroups.filter((g) => g.exclusion.severity === "info").length,
  };

  const totalPoliciesAffected = allGroups.reduce(
    (sum, g) => sum + g.policies.length,
    0
  );

  if (findings.length === 0) {
    return (
      <Card>
        <div className="flex flex-col items-center justify-center py-12 text-center">
          <CheckCircle2 className="h-12 w-12 text-green-400 mb-4" />
          <h3 className="text-xl font-bold text-white mb-2">No documented exclusion issues</h3>
          <p className="text-gray-400 max-w-md">
            No issues were detected by the implemented checks using the available data.
            This is not a complete compatibility assessment; passkey profiles, verification
            journeys, GSA traffic configuration and device readiness still require review.
          </p>
        </div>
      </Card>
    );
  }

  return (
    <div className="space-y-6">
      <PageSummary
        lead={
          <span className="flex h-16 w-16 shrink-0 items-center justify-center rounded-full bg-gray-800">
            <BookOpen aria-hidden="true" className="h-6 w-6 text-acc" />
          </span>
        }
        title="Documented exclusions"
        sub={
          <>
            <p className="max-w-2xl">
              Exclusions and settings Microsoft Learn documents as required. Without them, policies can cause outages, lockouts and device sign-in failures.
            </p>
            <p className="mt-0.5 font-medium text-gray-400">
              {allGroups.length} {allGroups.length === 1 ? "check" : "checks"} across {totalPoliciesAffected}{" "}
              {totalPoliciesAffected === 1 ? "policy" : "policies"}
            </p>
          </>
        }
        stats={(
          [
            ["Critical", sevCounts.critical, "bg-fill-bad"],
            ["High", sevCounts.high, "bg-fill-high"],
            ["Medium", sevCounts.medium, "bg-fill-warn"],
            ["Info", sevCounts.info, "bg-fill-low"],
          ] as const
        ).filter(([, n]) => n > 0)}
      >
      <div className="flex flex-wrap items-center gap-2">
        <Filter aria-hidden="true" className="h-4 w-4 text-gray-500" />
        <Chips
          label="Severity"
          value={severityFilter}
          onChange={setSeverityFilter}
          options={([["all", "All"], ["critical", "Critical"], ["high", "High"], ["medium", "Medium"], ["info", "Info"]] as const).filter(
            ([k]) => k === "all" || sevCounts[k] > 0
          )}
        />
      </div>

      </PageSummary>

      {/* Grouped findings list */}
      {grouped.map((section) => (
        <div key={section.severity} className="space-y-2">
          <h4 className="text-xs font-semibold capitalize text-gray-400">
            {section.severity} ({section.items.length})
          </h4>

          {section.items.map((group) => {
            const uid = group.exclusion.id;
            const isOpen = expandedIds.has(uid);
            const policyCount = group.policies.length;

            // Deduplicate impacted resources across all policies
            const allResources = [
              ...new Set(
                group.policies.flatMap(
                  (p) => p.result.impactedResources ?? []
                )
              ),
            ];

            return (
              <div key={uid} className="rounded-xl border border-gray-800 bg-gray-900">
                <button
                  onClick={() => toggle(uid)}
                  aria-expanded={isOpen}
                  className="flex w-full items-start gap-3 px-4 py-3 text-left"
                >
                  <ChevronRight aria-hidden="true" className={cn("h-4 w-4 mt-0.5 text-gray-500 shrink-0 transition-transform", isOpen && "rotate-90")} />

                  <div className="flex-1 min-w-0">
                    <div className="flex flex-wrap items-center gap-2 mb-1">
                      <SeverityBadge severity={group.exclusion.severity} />
                      <span className="text-sm font-semibold text-white">
                        {group.exclusion.title}
                      </span>
                    </div>
                    <p className="text-xs text-gray-500">
                      {policyCount === 1 ? (
                        <>
                          Policy:{" "}
                          <span className="text-gray-400">
                            {group.policies[0].policyName}
                          </span>
                        </>
                      ) : (
                        <>
                          <span className="text-gray-400">
                            {group.policies[0].policyName}
                          </span>
                          <span className="text-gray-500">
                            {" "}+{policyCount - 1} more affected
                          </span>
                        </>
                      )}
                    </p>
                  </div>
                </button>

                {isOpen && (
                  <div className="grid gap-x-6 gap-y-4 border-t border-gray-800 p-4 lg:grid-cols-2">
                    <div className="min-w-0 space-y-4">
                      <div>
                        <h5 className="text-xs font-semibold text-gray-400 mb-1">
                          Assessment
                        </h5>
                        <p className="flex items-start gap-2 text-sm text-gray-200">
                          <XCircle aria-hidden="true" className="mt-0.5 h-4 w-4 shrink-0 text-fill-bad" />
                          <span className="min-w-0">{group.policies[0].result.detail}</span>
                        </p>
                      </div>

                      <div>
                        <h5 className="text-xs font-semibold text-gray-400 mb-1.5">
                          <Shield aria-hidden="true" className="inline h-3.5 w-3.5 mr-1 -mt-0.5" />
                          Affected {policyCount === 1 ? "Policy" : `Policies (${policyCount})`}
                        </h5>
                        <ul className="flex flex-wrap gap-1.5">
                          {group.policies.map((p, i) => (
                            <li key={`${p.policyId}-${i}`}>
                              {onOpenPolicy && policyIds?.has(p.policyId.toLowerCase()) ? (
                                <button type="button" onClick={() => onOpenPolicy(p.policyId)}
                                  aria-label={`Open ${p.policyName} in Policies`}
                                  className="rounded-md bg-gray-800 px-2 py-1 text-left text-xs text-blue-400 underline underline-offset-2 hover:text-blue-300 focus-visible:outline focus-visible:outline-2 focus-visible:outline-blue-400">
                                  {p.policyName}
                                </button>
                              ) : (
                                <span className="rounded-md bg-gray-800 px-2 py-1 text-xs text-gray-300">{p.policyName}</span>
                              )}
                            </li>
                          ))}
                        </ul>
                      </div>

                      {allResources.length > 0 && (
                        <div>
                          <h5 className="text-xs font-semibold text-gray-400 mb-1.5">
                            Impacted resources
                          </h5>
                          <ul className="flex flex-wrap gap-1.5">
                            {allResources.map((r, i) => (
                              <li key={i} className="rounded-md border border-gray-700 px-2 py-1 text-xs text-gray-300">
                                {r}
                              </li>
                            ))}
                          </ul>
                        </div>
                      )}
                    </div>

                    <div className="min-w-0 space-y-4">
                      <div>
                        <h5 className="text-xs font-semibold text-gray-400 mb-1">
                          MS Learn Requirement
                        </h5>
                        <p className="text-sm text-gray-400">
                          {group.exclusion.requirement}
                        </p>
                      </div>

                      <div>
                        <h5 className="text-xs font-semibold text-gray-400 mb-1">
                          Remediation
                        </h5>
                        <p className="flex items-start gap-2 rounded-lg bg-gray-800 p-3 text-sm text-gray-200">
                          <CheckCircle2 aria-hidden="true" className="mt-0.5 h-4 w-4 shrink-0 text-fill-good" />
                          <span className="min-w-0">{group.exclusion.remediation}</span>
                        </p>
                      </div>

                      <a
                        href={group.exclusion.docUrl}
                        target="_blank"
                        rel="noopener noreferrer"
                        className="inline-flex min-h-11 items-center gap-1.5 text-xs text-acc underline-offset-2 hover:underline"
                      >
                        <ExternalLink aria-hidden="true" className="h-3.5 w-3.5" />
                        View Microsoft Learn Documentation
                      </a>
                    </div>
                  </div>
                )}
              </div>
            );
          })}
        </div>
      ))}
    </div>
  );
}
