"use client";

import { useState } from "react";
import {
  CISAlignmentResult,
  CISControlResult,
  CISStatus,
  CISLevel,
} from "@/data/cis-benchmarks";
import { downloadText, Chips, PageSummary } from "./ui-primitives";
import {
  CheckCircle2,
  XCircle,
  HelpCircle,
  ChevronRight,
  Filter,
  ClipboardList,
  AlertTriangle,
  BookOpen,
  Info,
  ExternalLink,
  Download,
} from "lucide-react";
import { cn } from "@/lib/utils";
import { planRuleGuidance, type GuidanceStep } from "@/lib/policy-plan-naming";
import { splitPlanRuleName } from "@/lib/plan-rules";
import { usePlanPrefix } from "./use-plan-prefix";

// ─── Props ───────────────────────────────────────────────────────────────────

interface CISViewProps {
  result: CISAlignmentResult;
  /** Status filter to open with (dashboard deep links). */
  initialStatus?: CISStatus | "all";
}

// ─── Status Badge ────────────────────────────────────────────────────────────

function CISStatusBadge({ status }: { status: CISStatus }) {
  const map: Record<
    CISStatus,
    { label: string; color: string; Icon: typeof CheckCircle2 }
  > = {
    pass: { label: "Pass", color: "text-emerald-400 bg-emerald-400/10", Icon: CheckCircle2 },
    fail: { label: "Fail", color: "text-red-400 bg-red-400/10", Icon: XCircle },
    manual: { label: "Manual", color: "text-amber-400 bg-amber-400/10", Icon: HelpCircle },
    "not-applicable": { label: "Not licensed", color: "text-gray-400 bg-gray-400/10", Icon: HelpCircle },
  };
  const { label, color, Icon } = map[status];
  return (
    <span className={cn("inline-flex items-center gap-1.5 rounded-full px-2.5 py-1 text-xs font-medium", color)}>
      <Icon className="h-3.5 w-3.5" />
      {label}
    </span>
  );
}

function LevelBadge({ level }: { level: CISLevel }) {
  return (
    <span
      className={cn(
        "rounded px-1.5 py-0.5 text-xs font-mono font-bold",
        level === "L1"
          ? "text-amber-300 bg-amber-400/10"
          : "text-blue-300 bg-blue-400/10"
      )}
    >
      {level}
    </span>
  );
}

// ─── Control Card ────────────────────────────────────────────────────────────

/** A policy or plan-rule name, labelled with where to find it in Entra. */
function SourceName({ name }: { name: string }) {
  const planRule = splitPlanRuleName(name);
  return (
    <span className="min-w-0">
      <span className="flex flex-wrap items-center gap-1.5">
        <span className={cn(
          "rounded px-1.5 py-0.5 text-[10px] font-medium",
          planRule ? "bg-blue-500/12 text-blue-300" : "bg-gray-800 text-gray-300"
        )}>
          {planRule ? "Plan rule" : "Policy"}
        </span>
        <span className="[overflow-wrap:anywhere]">{planRule?.rule ?? name}</span>
      </span>
      <span className="mt-0.5 block text-[11px] font-normal text-gray-500">
        Conditional Access → {planRule ? `Policy plans → ${planRule.plan}` : "Policies"}
      </span>
    </span>
  );
}

function DesignCard({ title, names, path, steps, className }: {
  title: string;
  names: [string, string][];
  path: string;
  steps: GuidanceStep[];
  className?: string;
}) {
  return (
    <section aria-label={title} tabIndex={0} className={cn("min-w-0 space-y-3 rounded-lg bg-raised p-3", className)}>
      <h6 className="text-sm font-semibold text-white">{title}</h6>
      {names.map(([label, value]) => (
        <div key={label} className="flex flex-wrap items-center gap-2">
          <span className="text-xs text-gray-400">{label}</span>
          <code className="rounded bg-gray-900 px-2 py-1 font-mono text-xs text-gray-200 [overflow-wrap:anywhere]">
            {value}
          </code>
        </div>
      ))}
      <div>
        <span className="text-xs text-gray-400">{path}</span>
        <ol className="mt-2 divide-y divide-gray-700">
          {steps.map((step, i) => (
            <li key={i} className="grid grid-cols-[1.25rem_minmax(0,1fr)] gap-x-2.5 py-1.5 sm:grid-cols-[1.25rem_7rem_minmax(0,1fr)]">
              <span className="mt-px flex h-5 w-5 items-center justify-center rounded-full bg-gray-900 text-[11px] font-semibold tabular-nums text-gray-400">
                {i + 1}
              </span>
              <span className="text-sm font-semibold text-white">{step.tab}</span>
              <ul className="col-start-2 space-y-0.5 sm:col-start-3">
                {step.instructions.map((inst, j) => (
                  <li key={j} className="text-sm text-gray-300 [overflow-wrap:anywhere]">
                    {inst}
                  </li>
                ))}
              </ul>
            </li>
          ))}
        </ol>
      </div>
    </section>
  );
}

function ControlCard({ controlResult }: { controlResult: CISControlResult }) {
  const [expanded, setExpanded] = useState(false);
  const { control, result } = controlResult;
  const [prefix] = usePlanPrefix();
  const planRule = control.policyGuidance ? planRuleGuidance(control.policyGuidance, prefix) : null;

  return (
    <div>
      {/* Header */}
      <button
        type="button"
        aria-expanded={expanded}
        onClick={() => setExpanded(!expanded)}
        className="flex min-h-12 w-full items-center justify-between gap-3 px-4 py-2.5 text-left hover:bg-raised"
      >
        <div className="flex items-center gap-3 min-w-0">
          <ChevronRight aria-hidden="true" className={cn("h-4 w-4 shrink-0 text-gray-500 transition-transform", expanded && "rotate-90")} />
          <div className="min-w-0">
            <div className="flex items-center gap-2 flex-wrap">
              <span className="text-xs font-mono text-gray-500">
                {control.id}
              </span>
              <LevelBadge level={control.level} />
              <h4 className="text-sm text-white">
                {control.title}
              </h4>
            </div>
          </div>
        </div>
        <span className="flex shrink-0 items-center gap-2">
          {result.warning && <span className="rounded bg-amber-400/10 px-1.5 py-0.5 text-xs text-amber-300">Warning</span>}
          <CISStatusBadge status={result.status} />
        </span>
      </button>

      {/* Expanded Content */}
      {expanded && (
        <div className="grid gap-y-4 px-4 pb-4 pl-11 pt-1">
          <div className="min-w-0 space-y-4">
          {/* Result Detail */}
          <div>
            <h5 className="text-xs font-medium text-gray-400 mb-1">
              Assessment result
            </h5>
            <p className="flex items-start gap-2 text-sm text-gray-200">
              {result.status === "pass" ? (
                <CheckCircle2 aria-hidden="true" className="mt-0.5 h-4 w-4 shrink-0 text-fill-good" />
              ) : result.status === "fail" ? (
                <XCircle aria-hidden="true" className="mt-0.5 h-4 w-4 shrink-0 text-fill-bad" />
              ) : (
                <HelpCircle aria-hidden="true" className="mt-0.5 h-4 w-4 shrink-0 text-fill-warn" />
              )}
              <span className="min-w-0">{result.detail}</span>
            </p>
            {result.warning && <p className="mt-2 rounded-lg bg-amber-400/10 p-3 text-sm text-amber-300">{result.warning}</p>}
            {result.excludedResources && (
              <ul className="mt-2 space-y-1">
                {result.excludedResources.map((resource) => (
                  <li key={resource.name} className="text-xs text-gray-400">
                    <span className={cn("font-medium", resource.needsReview ? "text-amber-300" : "text-gray-200")}>
                      {resource.name}{resource.needsReview && " (review)"}:
                    </span>{" "}
                    {resource.reason}
                  </li>
                ))}
              </ul>
            )}
          </div>

          {/* Remediation */}
          {result.status === "fail" && result.remediation && (
            <div>
              <h5 className="text-xs font-medium text-gray-400 mb-1">
                Remediation
              </h5>
              <p className="rounded-lg bg-raised p-3 text-sm text-gray-200">{result.remediation}</p>
            </div>
          )}

          {/* Description */}
          <details>
            <summary className="cursor-pointer text-xs font-medium text-gray-400 hover:text-white">
              CIS Requirement
            </summary>
            <p className="mt-1 text-sm text-gray-400">{control.description}</p>
          </details>

          {/* Matching Policies */}
          {result.matchingPolicies.length > 0 && (
            <div>
              <h5 className="text-xs font-medium text-gray-400 mb-1">
                Satisfying policies
              </h5>
              <ul className="space-y-1.5">
                {result.matchingPolicies.map((name, i) => (
                  <li
                    key={i}
                    className="flex items-start gap-1.5 rounded-md bg-raised px-2 py-1.5 text-xs text-gray-300"
                  >
                    <CheckCircle2 aria-hidden="true" className="mt-0.5 h-3.5 w-3.5 shrink-0 text-fill-good" />
                    <SourceName name={name} />
                  </li>
                ))}
              </ul>
            </div>
          )}

          {/* Near-Miss Policies */}
          {result.nearMissPolicies && result.nearMissPolicies.length > 0 && (
            <div>
              <h5 className="text-xs font-medium text-amber-400 mb-1 flex items-center gap-1.5">
                <AlertTriangle className="h-3.5 w-3.5" />
                Near-Miss Policies
              </h5>
              <p className="text-xs text-gray-500 mb-2">
                These policies are close to satisfying this control but need modifications:
              </p>
              <div className="space-y-2">
                {result.nearMissPolicies.map((nm, i) => (
                  <div
                    key={i}
                    className="rounded bg-amber-400/5 border border-amber-800/30 p-3 space-y-1.5"
                  >
                    <div className="flex items-center gap-2 text-sm font-medium text-amber-300">
                      <SourceName name={nm.policyName} />
                      <span className="text-[10px] px-1.5 py-0.5 rounded bg-gray-800 text-gray-400 font-normal">
                        {nm.state === "disabled"
                          ? "Disabled"
                          : nm.state === "enabledForReportingButNotEnforced"
                            ? "Report-only"
                            : "Enabled"}
                      </span>
                      {nm.ready && (
                        <span className="text-[10px] px-1.5 py-0.5 rounded bg-emerald-400/10 text-emerald-400">
                          100% match, turn On
                        </span>
                      )}
                    </div>
                    {nm.met.map((m, j) => (
                      <div
                        key={`met-${j}`}
                        className="flex items-start gap-2 text-xs text-emerald-400"
                      >
                        <CheckCircle2 className="h-3 w-3 mt-0.5 shrink-0" />
                        {m}
                      </div>
                    ))}
                    {nm.gaps.map((g, j) => (
                      <div
                        key={`gap-${j}`}
                        className="flex items-start gap-2 text-xs text-red-400"
                      >
                        <XCircle className="h-3 w-3 mt-0.5 shrink-0" />
                        {g}
                      </div>
                    ))}
                  </div>
                ))}
              </div>
            </div>
          )}

          {/* Advisories */}
          {control.advisories && control.advisories.length > 0 && (
            <div>
              <h5 className="text-xs font-medium text-orange-400 mb-1 flex items-center gap-1.5">
                <Info className="h-3.5 w-3.5" />
                Active advisories
              </h5>
              <div className="space-y-2">
                {control.advisories.map((adv, i) => (
                  <div
                    key={i}
                    className={cn(
                      "rounded p-3 border space-y-1",
                      adv.severity === "critical"
                        ? "bg-red-400/5 border-red-800/30"
                        : adv.severity === "warning"
                          ? "bg-orange-400/5 border-orange-800/30"
                          : "bg-blue-400/5 border-blue-800/30"
                    )}
                  >
                    <div className="flex items-start justify-between gap-2">
                      <div className="flex items-center gap-2">
                        <span
                          className={cn(
                            "text-[10px] px-1.5 py-0.5 rounded font-medium",
                            adv.severity === "critical"
                              ? "bg-red-500/12 text-red-300"
                              : adv.severity === "warning"
                                ? "bg-orange-500/12 text-orange-300"
                                : "bg-blue-500/12 text-blue-300"
                          )}
                        >
                          {adv.severity}
                        </span>
                        <span className="text-xs font-medium text-gray-300">
                          {adv.id}
                        </span>
                      </div>
                      {adv.effectiveDate && (
                        <span className="text-[10px] text-gray-500 shrink-0">
                          Effective: {adv.effectiveDate}
                        </span>
                      )}
                    </div>
                    <p className="text-sm font-medium text-gray-200">
                      {adv.title}
                    </p>
                    <p className="text-xs text-gray-400">{adv.summary}</p>
                    {adv.url && (
                      <a
                        href={adv.url}
                        target="_blank"
                        rel="noopener noreferrer"
                        className="mt-1 inline-flex min-h-11 items-center gap-1 text-xs text-orange-400 hover:text-orange-300"
                      >
                        <ExternalLink className="h-3 w-3" />
                        View on DeltaPulse
                      </a>
                    )}
                  </div>
                ))}
              </div>
            </div>
          )}

          {/* MS Learn References */}
          {control.msLearnLinks && control.msLearnLinks.length > 0 && (
            <div>
              <h5 className="text-xs font-medium text-gray-400 flex items-center gap-1.5">
                <BookOpen aria-hidden="true" className="h-3.5 w-3.5" />
                MS Learn References
              </h5>
              <div className="flex flex-wrap gap-x-4">
                {control.msLearnLinks.map((link, i) => (
                  <a
                    key={i}
                    href={link.url}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="inline-flex min-h-11 items-center gap-1.5 text-xs text-acc underline-offset-2 hover:underline"
                  >
                    <ExternalLink className="h-3 w-3 shrink-0" />
                    {link.label}
                  </a>
                ))}
              </div>
            </div>
          )}

          </div>

          {/* Policy Creation Guidance */}
          {(result.status === "fail" || result.status === "manual") && control.policyGuidance && (
            <div className="min-w-0 space-y-4">
              {/* Prerequisite Steps (e.g. Intune App Protection Policies) */}
              {control.policyGuidance.prerequisiteSteps && control.policyGuidance.prerequisiteSteps.length > 0 && (
                control.policyGuidance.prerequisiteSteps.map((section, si) => (
                  <div key={si}>
                    <h5 className="text-xs font-medium text-gray-400 mb-2 flex items-center gap-1.5">
                      <ClipboardList aria-hidden="true" className="h-3.5 w-3.5" />
                      {section.title}
                    </h5>
                    <div className="rounded-lg bg-raised p-3 space-y-3">
                      {section.steps.map((step, stepIdx) => (
                        <div key={stepIdx}>
                          <div className="flex items-center gap-2 mb-2">
                            <span className="flex h-5 w-5 shrink-0 items-center justify-center rounded-full bg-gray-900 text-[11px] font-semibold text-gray-400">
                              {stepIdx + 1}
                            </span>
                            <span className="text-sm font-semibold text-white">
                              {step.label}
                            </span>
                          </div>
                          <ul className="ml-7 space-y-0.5">
                            {step.instructions.map((inst, j) => (
                              <li
                                key={j}
                                className="text-sm text-gray-300"
                              >
                                {inst}
                              </li>
                            ))}
                          </ul>
                        </div>
                      ))}
                    </div>
                  </div>
                ))
              )}

              {/* Part 2: CA Policy Creation, as a policy and as a plan rule */}
              <div>
                <h5 className="text-xs font-medium text-gray-400 mb-2 flex items-center gap-1.5">
                  <ClipboardList aria-hidden="true" className="h-3.5 w-3.5" />
                  {control.policyGuidance.prerequisiteSteps && control.policyGuidance.prerequisiteSteps.length > 0
                    ? "Part 2: Create Conditional Access Policy"
                    : planRule ? "Recommended design: choose one" : "Recommended Policy"}
                </h5>
                <div className={cn("grid gap-3", planRule && "xl:grid-cols-2")}>
                  <DesignCard
                    title="New policy"
                    names={[["Suggested name:", control.policyGuidance.suggestedName]]}
                    path="Entra Admin Center → Protection → Conditional Access → + New policy:"
                    steps={control.policyGuidance.portalSteps}
                  />
                  {planRule && (
                    // Out of flow when side by side, so the policy card sets the height and this one scrolls.
                    <div className="relative min-w-0">
                      <DesignCard
                        title="Rule in a policy plan (preview)"
                        names={[["Plan:", planRule.planName], ["Rule:", planRule.ruleName]]}
                        path="Entra Admin Center → Protection → Conditional Access → Policy plans:"
                        steps={planRule.steps}
                        className="xl:absolute xl:inset-0 xl:overflow-y-auto"
                      />
                    </div>
                  )}
                </div>
              </div>

              {/* Sample JSON Template - Download + Repo */}
              {control.policyGuidance.sampleJson && (
                <div className="flex gap-2 pt-2">
                  <button
                    onClick={() =>
                      downloadText(`${control.id.replace(/\./g, "-")}-sample-policy.json`, JSON.stringify(control.policyGuidance?.sampleJson, null, 2))
                    }
                    className="flex items-center gap-1.5 rounded-md border border-gray-700 px-3 py-1.5 text-xs text-gray-300 hover:bg-gray-800 transition-colors"
                  >
                    <Download className="h-3.5 w-3.5" />
                    Download JSON
                  </button>
                  <a
                    href="https://github.com/Jhope188/ConditionalAccessPolicies"
                    target="_blank"
                    rel="noopener noreferrer"
                    className="flex items-center gap-1.5 rounded-md border border-gray-700 px-3 py-1.5 text-xs text-gray-300 hover:bg-gray-800 transition-colors"
                  >
                    <ExternalLink className="h-3.5 w-3.5" />
                    View Repo
                  </a>
                </div>
              )}
            </div>
          )}
        </div>
      )}
    </div>
  );
}

// ─── Main View ───────────────────────────────────────────────────────────────

export function CISView({ result, initialStatus = "all" }: CISViewProps) {
  const [statusFilter, setStatusFilter] = useState<CISStatus | "all">(initialStatus);
  const [levelFilter, setLevelFilter] = useState<CISLevel | "all">("all");

  // Sort controls by their CIS id numerically (so 5.2.2.2 < 5.2.2.10) and keep
  // supplementary controls (SUP-n ids) grouped after the official set.
  const compareCisId = (a: string, b: string) => {
    const supplementary = Number(a.startsWith("SUP")) - Number(b.startsWith("SUP"));
    if (supplementary) return supplementary;
    const pa = a.replace("SUP-", "").split(".").map((n) => parseInt(n, 10));
    const pb = b.replace("SUP-", "").split(".").map((n) => parseInt(n, 10));
    for (let i = 0; i < Math.max(pa.length, pb.length); i++) {
      const x = pa[i] ?? 0;
      const y = pb[i] ?? 0;
      if (x !== y) return x - y;
    }
    return 0;
  };
  const sortedControls = [...result.controls].sort((a, b) =>
    compareCisId(a.control.id, b.control.id)
  );

  const filtered = sortedControls.filter((c) => {
    if (statusFilter !== "all" && c.result.status !== statusFilter) return false;
    if (levelFilter !== "all" && c.control.level !== levelFilter) return false;
    return true;
  });

  // Group by section (order follows the sorted control order)
  const sections = [...new Set(sortedControls.map((c) => c.control.section))];

  // L1/L2 breakdown reflects only the official CIS v8 §5.2.2 + §1.3.2 scope,
  // excluding supplementary CA hardening controls.
  const officialControls = sortedControls.filter((c) => !c.control.supplementary);
  const l1Controls = officialControls.filter((c) => c.control.level === "L1" && c.result.status !== "not-applicable");
  const l2Controls = officialControls.filter((c) => c.control.level === "L2" && c.result.status !== "not-applicable");
  const l1Pass = l1Controls.filter((c) => c.result.status === "pass").length;
  const l2Pass = l2Controls.filter((c) => c.result.status === "pass").length;
  // Chips show what a filter opens: the scored count first, so "Pass (16)" matches the
  // header and the dashboard, then "+5" for the supplementary controls listed under
  // their own "Not scored" heading.
  const countOf = (f: CISStatus | "all", supplementary: boolean) =>
    sortedControls.filter(
      (c) =>
        !!c.control.supplementary === supplementary &&
        (f === "all" || c.result.status === f) &&
        (levelFilter === "all" || c.control.level === levelFilter)
    ).length;
  const chipLabel = (f: CISStatus | "all", label: string) => {
    const extra = countOf(f, true);
    return (
      <>
        {label} ({countOf(f, false)})
        {extra > 0 && (
          <>
            <span className="ml-1 opacity-70">+{extra} unscored</span>
          </>
        )}
      </>
    );
  };

  return (
    <div className="space-y-6">
      <PageSummary
        score={result.alignmentScore}
        title="CIS alignment"
        sub={
          <>
            <p>CIS Microsoft 365 Foundations Benchmark v{result.benchmarkVersion ?? "8.0.0"}</p>
            {result.checked && (
              <p>
                {result.checked.planRules === null
                  ? `Checked ${result.checked.policies} policies. Policy plans could not be read.`
                  : `Checked ${result.checked.policies} policies and ${result.checked.planRules} policy plan rules.`}
              </p>
            )}
            {result.notApplicableCount > 0 && (
              <p>
                {result.notApplicableCount} control{result.notApplicableCount > 1 ? "s" : ""} not licensed
              </p>
            )}
          </>
        }
        stats={[
          ["Passing", result.passCount, "bg-b-on"],
          ["Failing", result.failCount, "bg-b-off"],
          ["Manual", result.manualCount, "bg-b-ro"],
        ]}
        actions={
          <div className="grid w-full gap-x-6 gap-y-2 sm:w-auto sm:grid-cols-2">
            {([
              ["Level 1, essential", l1Pass, l1Controls.length],
              ["Level 2, defense in depth", l2Pass, l2Controls.length],
            ] as const).map(([label, pass, total]) => (
              <div key={label} className="min-w-44">
                <div className="flex items-baseline justify-between gap-3 text-xs">
                  <span className="font-medium text-white">{label}</span>
                  <span className="tabular-nums text-white">
                    {pass} of {total}
                  </span>
                </div>
                <div className="mt-1 h-1.5 overflow-hidden rounded-full bg-gray-800">
                  <div className="h-full rounded-full bg-acc" style={{ width: `${total > 0 ? (pass / total) * 100 : 0}%` }} />
                </div>
              </div>
            ))}
          </div>
        }
      >
      <div className="flex flex-wrap items-center gap-x-4 gap-y-2">
        <div className="flex flex-wrap items-center gap-2">
          <Filter aria-hidden="true" className="h-4 w-4 text-gray-500" />
          <Chips
            label="Status"
            value={statusFilter}
            onChange={setStatusFilter}
            options={([["all", "All"], ["pass", "Pass"], ["fail", "Fail"], ["manual", "Manual"], ["not-applicable", "Not licensed"]] as const).map(
              ([f, label]) => [f, chipLabel(f, label)] as const
            )}
          />
        </div>
        <div className="flex items-center gap-2">
          <Chips label="Level" value={levelFilter} onChange={setLevelFilter} options={[["all", "All levels"], ["L1", "Level 1"], ["L2", "Level 2"]]} />
        </div>
      </div>

      </PageSummary>

      {/* Control Cards by Section */}
      {sections.map((section) => {
        const sectionControls = filtered.filter(
          (c) => c.control.section === section
        );
        if (sectionControls.length === 0) return null;

        return (
          <div key={section} className="space-y-2">
            <h3 className="flex flex-wrap items-center gap-2 text-sm font-semibold text-gray-300">
              {section}
              <span className="font-normal tabular-nums text-gray-500">{sectionControls.length}</span>
              {sectionControls.every((c) => c.control.supplementary) && (
                <span className="rounded-full bg-gray-800 px-2 py-0.5 text-[11px] font-medium text-gray-400">Not scored</span>
              )}
            </h3>
            <div className="divide-y divide-gray-800 overflow-hidden rounded-xl border border-gray-800 bg-gray-900">
              {sectionControls.map((cr) => (
                <ControlCard key={cr.control.id} controlResult={cr} />
              ))}
            </div>
          </div>
        );
      })}
    </div>
  );
}
