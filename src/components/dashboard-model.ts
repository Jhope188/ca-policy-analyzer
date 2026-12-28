/**
 * View model for the guided dashboard. Pure: every number and sentence here is
 * derived from engine output (analyzer, CIS, templates, personas, Zero Trust,
 * baseline gap, licenses) or reuses copy that already lives in the repo. The
 * only computation of its own is the "fix first" order, and that calls the
 * engine's calculateCompositeScore for every candidate step.
 */
import {
  calculateCompositeScore,
  type AnalysisResult,
  type CompositeScoreResult,
  type Severity,
} from "@/lib/analyzer";
import type { CISAlignmentResult, CISStatus } from "@/data/cis-benchmarks";
import type { LicenseSource, TenantLicenses } from "@/lib/graph-client";
import type { MatchStatus, TemplateAnalysisResult } from "@/lib/template-matcher";
import type { PersonaCoverageResult } from "@/lib/persona-coverage";
import type { ZeroTrustScorecard } from "@/lib/zero-trust-scorecard";
import type { BaselineGapResult } from "@/lib/baseline-gap";
import { PERSONA_META } from "@/lib/personas";

export type DashTab = "policies" | "findings" | "templates" | "baseline" | "cis" | "personas" | "ms-learn";

/** Where a dashboard row leads: a tab, optionally with that tab's filter preset. */
export type DashLink =
  | { tab: "findings"; filter?: Severity }
  | { tab: "cis"; filter?: CISStatus }
  | { tab: "templates"; filter?: MatchStatus }
  | { tab: Exclude<DashTab, "findings" | "cis" | "templates">; filter?: undefined };

export interface DashRow {
  label: string;
  value: string;
  link?: DashLink;
}

export interface FixStep {
  kind: "severity" | "cis";
  key: string;
  title: string;
  note: string;
  gain: number;
  score: number;
  grade: string;
  link: DashLink;
}

export interface AlsoItem {
  title: string;
  detail: string;
  link: DashLink;
}

export interface LicenseLight {
  key: keyof TenantLicenses;
  name: string;
  on: boolean;
  status: string;
  /** Short label/value lines for the tooltip. */
  rows: [string, string][];
  naNames: string[];
}

export interface DashInput {
  result: AnalysisResult;
  composite: CompositeScoreResult | null;
  cis: CISAlignmentResult | null;
  templates: TemplateAnalysisResult | null;
  personas: PersonaCoverageResult | null;
  scorecard: ZeroTrustScorecard | null;
  baseline: BaselineGapResult | null;
  licenses: TenantLicenses | null | undefined;
  licenseSource: LicenseSource | undefined;
  /** Same category filter the baseline gap view uses (null = built-in set). */
  baselineCategory?: string | null;
}

const SEVS: Severity[] = ["critical", "high", "medium", "low", "info"];
export const SEV_LABEL: Record<Severity, string> = {
  critical: "Critical",
  high: "High",
  medium: "Medium",
  low: "Low",
  info: "Info",
};

export const plural = (n: number, one: string, many = one + "s") => `${n} ${n === 1 ? one : many}`;
export const pct = (n: number, total: number) => (total > 0 ? Math.round((n / total) * 100) : 0);
export const tone = (n: number) => (n >= 80 ? "good" : n >= 50 ? "warn" : "bad");

// Same thresholds as calculateCompositeScore.
export const GRADES: [string, string][] = [
  ["A", "90+"],
  ["B", "80–89"],
  ["C", "65–79"],
  ["D", "50–64"],
  ["F", "<50"],
];

const shortPersona = (label: string) => label.replace(/\s*\(.*\)\s*/, "");

function zeroBucket(result: AnalysisResult, sev: Severity): AnalysisResult {
  const key = `${sev}Findings` as const;
  return { ...result, tenantSummary: { ...result.tenantSummary, [key]: 0 } };
}

function passControl(cis: CISAlignmentResult, id: string): CISAlignmentResult {
  return {
    ...cis,
    controls: cis.controls.map((c) =>
      c.control.id === id ? { ...c, result: { ...c.result, status: "pass" as const } } : c
    ),
  };
}

/**
 * Greedy what-if on the engine's own posture score: each step tries every
 * remaining action (clear one severity bucket, or make one failing / report-
 * only CIS control pass), recalculates with calculateCompositeScore, and takes
 * the largest gain. Stops when nothing raises the score. The chosen steps are
 * then listed by criticality.
 */
export function fixFirstPlan(input: DashInput, maxSteps = 6): FixStep[] {
  const { result, cis, templates } = input;
  if (!cis || !templates) return [];
  let curResult = result;
  let curCis = cis;
  let current = calculateCompositeScore(curResult, curCis, templates).overall;
  const steps: FixStep[] = [];

  while (steps.length < maxSteps) {
    let best: { step: FixStep; nextResult: AnalysisResult; nextCis: CISAlignmentResult } | null = null;

    for (const sev of SEVS.slice(0, 4)) {
      const count = curResult.tenantSummary[`${sev}Findings`];
      if (!count) continue;
      const nextResult = zeroBucket(curResult, sev);
      const next = calculateCompositeScore(nextResult, curCis, templates);
      const gain = next.overall - current;
      if (gain > 0 && (!best || gain > best.step.gain)) {
        const cats = [...new Set(result.findings.filter((f) => f.severity === sev).map((f) => f.category))];
        best = {
          nextResult,
          nextCis: curCis,
          step: {
            kind: "severity",
            key: sev,
            title: `Fix the ${plural(count, `${sev} finding`)}`,
            note: cats.join(" · "),
            gain,
            score: next.overall,
            grade: next.grade,
            link: { tab: "findings", filter: sev },
          },
        };
      }
    }

    for (const c of curCis.controls) {
      if ((c.result.status !== "fail" && c.result.status !== "manual")) continue;
      const nextCis = passControl(curCis, c.control.id);
      const next = calculateCompositeScore(curResult, nextCis, templates);
      const gain = next.overall - current;
      if (gain > 0 && (!best || gain > best.step.gain)) {
        best = {
          nextResult: curResult,
          nextCis,
          step: {
            kind: "cis",
            key: c.control.id,
            title: `Make CIS ${c.control.id} pass`,
            note: `${c.control.title}. ${c.result.detail}`,
            gain,
            score: next.overall,
            grade: next.grade,
            link: { tab: "cis", filter: c.result.status },
          },
        };
      }
    }

    if (!best) break;
    steps.push(best.step);
    curResult = best.nextResult;
    curCis = best.nextCis;
    current = best.step.score;
  }

  // Show the chosen steps by criticality (critical, high, medium, low, then CIS
  // controls in gain order) and replay the score in that order.
  const rank = (st: FixStep) => (st.kind === "severity" ? SEVS.indexOf(st.key as Severity) : SEVS.length);
  const ordered = [...steps].sort((a, b) => rank(a) - rank(b));
  curResult = result;
  curCis = cis;
  current = calculateCompositeScore(curResult, curCis, templates).overall;
  const replayed: FixStep[] = [];
  for (const st of ordered) {
    if (st.kind === "severity") curResult = zeroBucket(curResult, st.key as Severity);
    else curCis = passControl(curCis, st.key);
    const next = calculateCompositeScore(curResult, curCis, templates);
    const gain = next.overall - current;
    current = next.overall;
    if (gain > 0) replayed.push({ ...st, gain, score: next.overall, grade: next.grade });
  }
  return replayed;
}

const LICENSES: { key: keyof TenantLicenses; req?: string; name: string }[] = [
  { key: "hasEntraIdP1", name: "Entra ID P1" },
  { key: "hasEntraIdP2", req: "entraIdP2", name: "Entra ID P2" },
  { key: "hasIntunePlan1", req: "intunePlan1", name: "Intune Plan 1" },
  { key: "hasWorkloadIdPremium", req: "workloadIdPremium", name: "Workload ID Premium" },
  { key: "hasAgent365", req: "agent365", name: "Agent 365" },
];

export const LICENSE_SOURCE_LABEL: Record<LicenseSource, string> = {
  subscribedSkus: "Subscribed SKUs",
  exportFlags: "License list in the export",
  inferred: "Inferred from policies",
};

export function licenseLights(input: DashInput): LicenseLight[] {
  const { licenses, licenseSource, templates, cis } = input;
  if (!licenses) return [];
  const inferred = licenseSource === "inferred";
  const scored = (templates?.matches ?? []).filter((m) => m.template.category !== "lewis-barry");
  return LICENSES.map(({ key, req, name }) => {
    const on = licenses[key] === true;
    const unknownAgent = key === "hasAgent365" && (inferred || licenses.hasAgent365 === undefined);
    const status = unknownAgent ? "Unverified" : on ? (inferred ? "Inferred" : "Detected") : "Not detected";
    if (key === "hasAgent365") {
      return {
        key, name, on: !unknownAgent && on, status,
        rows: [
          ["Needed for", "Conditional Access for agent identities"],
          ["Included with", "Microsoft 365 E7"],
          ["Prerequisite", "Entra ID P1 or higher (included in Microsoft 365 E3/E7)"],
          ["Scope", "Tenant subscription presence; assignment is not verified"],
        ] as [string, string][],
        naNames: [],
      };
    }
    // inferLicensesFromPolicies: "CA itself requires P1".
    if (!req) return { key, name, on, status, rows: [["Needed for", "Conditional Access"]] as [string, string][], naNames: [] };
    const tpl = scored.filter((m) => m.template.licenseRequirement === req);
    const ctl = (cis?.controls ?? []).filter((c) => c.control.licenseRequirement === req);
    const both = (t: string, c: string) => [tpl.length ? t : "", ctl.length ? c : ""].filter(Boolean).join(" · ");
    const rows: [string, string][] = [
      ["Used by", tpl.length + ctl.length ? both(plural(tpl.length, "template"), plural(ctl.length, "CIS control")) : "No check here"],
    ];
    if (tpl.length + ctl.length && on) {
      const tOk = tpl.filter((m) => m.status === "present").length;
      const cOk = ctl.filter((c) => c.result.status === "pass").length;
      rows.push(["Met", both(`${tOk}/${tpl.length} templates`, `${cOk}/${ctl.length} CIS`)]);
    } else if (tpl.length + ctl.length) {
      const na = tpl.filter((m) => m.status === "not-applicable").length + ctl.filter((c) => c.result.status === "not-applicable").length;
      rows.push(["N/A", `${plural(na, "check")}, not scored`]);
    }
    return { key, name, on, status, rows, naNames: on ? [] : tpl.map((m) => m.template.displayName) };
  });
}

export function buildDashboard(input: DashInput) {
  const { result, composite, cis, templates: T, personas, scorecard, baseline: B } = input;
  const s = result.tenantSummary;
  const total = s.totalPolicies;
  const row = (label: string, value: string, link?: DashLink): DashRow => ({ label, value, link });

  const statusRows = [
    { key: "on" as const, label: "Enabled", n: s.enabledPolicies },
    { key: "ro" as const, label: "Report-only", n: s.reportOnlyPolicies },
    { key: "off" as const, label: "Disabled", n: s.disabledPolicies },
  ].map((r) => ({ ...r, pct: pct(r.n, total) }));

  const sevRows = SEVS.map((k) => ({ key: k, label: SEV_LABEL[k], n: s[`${k}Findings`], pct: pct(s[`${k}Findings`], s.totalFindings) }));

  const parts = composite
    ? [
        { label: "CIS alignment", v: composite.cisScore, max: composite.cisMax },
        { label: "Template coverage", v: composite.templateScore, max: composite.templateMax },
        {
          label: "Configuration quality",
          v: composite.configScore,
          max: composite.configMax,
          note: `${s.criticalFindings} critical, ${s.highFindings} high, ${s.mediumFindings} medium, ${s.lowFindings} low`,
        },
      ].map((p) => ({ ...p, pct: pct(p.v, p.max) }))
    : [];

  // ── What holds up / where the risk is: every measure split into the part
  // the engine reports as passing and the part it reports as a gap.
  const strong: DashRow[] = [];
  const atRisk: DashRow[] = [];

  if (total > 0) {
    if (s.enabledPolicies) strong.push(row("Policies enforced", `${s.enabledPolicies} of ${total}`, { tab: "policies" }));
    if (s.reportOnlyPolicies + s.disabledPolicies)
      atRisk.push(row("Policies not enforced", `${s.reportOnlyPolicies} report-only · ${s.disabledPolicies} disabled`, { tab: "policies" }));
  } else {
    atRisk.push(row("Conditional Access policies", "None found", { tab: "policies" }));
  }

  if (composite && composite.configScore < composite.configMax)
    atRisk.push(row("Configuration quality", `${composite.configScore} / ${composite.configMax}`, { tab: "findings" }));

  if (cis) {
    const scoredCis = cis.totalControls - cis.notApplicableCount;
    if (cis.passCount) strong.push(row("CIS controls passing", `${cis.passCount} of ${scoredCis}`, { tab: "cis", filter: "pass" }));
    if (cis.failCount) atRisk.push(row("CIS controls failing", `${cis.failCount} of ${scoredCis}`, { tab: "cis", filter: "fail" }));
    if (cis.manualCount)
      atRisk.push(row("CIS controls met only by report-only policies", `${cis.manualCount} of ${scoredCis}`, { tab: "cis", filter: "manual" }));
  }

  if (T) {
    const scoredT = T.presentCount + T.partialCount + T.missingCount;
    if (T.presentCount) strong.push(row("Templates in place", `${T.presentCount} of ${scoredT}`, { tab: "templates", filter: "present" }));
    if (T.missingCount + T.partialCount)
      atRisk.push(
        row("Templates missing or partial", `${T.missingCount} missing · ${T.partialCount} partial`, {
          tab: "templates",
          filter: T.missingCount ? "missing" : "partial",
        })
      );
  }

  if (B && T) {
    // Same applicable set as analyzeBaselineGaps: license-N/A templates are not
    // matches, so they count on neither side.
    const applicable = T.matches.filter(
      (m) =>
        m.status !== "not-applicable" &&
        (input.baselineCategory ? m.template.category === input.baselineCategory : m.template.category !== "lewis-barry")
    );
    const matched = applicable.filter((m) => m.status === "present").length;
    if (matched > 0) strong.push(row("Baseline templates matched", `${matched} of ${applicable.length}`, { tab: "baseline" }));
    if (B.missing + B.drift) atRisk.push(row("Baseline gaps", `${B.missing} missing · ${B.drift} drift`, { tab: "baseline" }));
  }

  const signals = (scorecard?.pillars ?? []).flatMap((p) => p.signals).filter((g) => g.status !== "n/a");
  const good = signals.filter((g) => g.status === "good").length;
  if (good) strong.push(row("Zero Trust signals met", `${good} of ${signals.length}`));
  if (signals.length - good) {
    const warn = signals.filter((g) => g.status === "warn").length;
    const bad = signals.filter((g) => g.status === "bad").length;
    atRisk.push(row("Zero Trust signals not met", `${warn} partly · ${bad} not met`));
  }

  const personaRows = (personas?.rows ?? []).filter((r) => r.status !== "n/a");
  const fullPersonas = personaRows.filter((r) => r.status === "present").length;
  if (fullPersonas) strong.push(row("Personas fully covered", `${fullPersonas} of ${personaRows.length}`, { tab: "personas" }));
  // One row for the gap; the persona grid under step 3 already lists each one.
  if (personaRows.length - fullPersonas)
    atRisk.push(row("Personas not fully covered", `${personaRows.length - fullPersonas} of ${personaRows.length}`, { tab: "personas" }));

  const learnChecks = new Set(result.exclusionFindings.map((e) => e.exclusion.id)).size;
  if (learnChecks) atRisk.push(row("Documented exclusions", plural(learnChecks, "check"), { tab: "ms-learn" }));

  const fix = fixFirstPlan(input);

  const also: AlsoItem[] = [
    ...(T?.matches ?? [])
      .filter((m) => m.template.category !== "lewis-barry" && (m.status === "missing" || m.status === "partial"))
      .map((m) => ({
        title: `${m.status === "missing" ? "Add" : "Complete"} ${m.template.displayName}`,
        detail: `Template coverage · ${m.status === "missing" ? "missing" : `partial, ${m.confidence}% match`}`,
        link: { tab: "templates" as const, filter: m.status },
      })),
    ...personaRows
      .filter((r) => r.status !== "present")
      .map((r) => ({
        title: `Cover ${shortPersona(PERSONA_META[r.persona].label)} (${r.score}%)`,
        detail: "Persona coverage, not part of the posture score",
        link: { tab: "personas" as const },
      })),
  ];

  const pillars = scorecard?.pillars ?? [];

  const personaMini = (personas?.rows ?? []).map((r) => ({
    key: r.persona,
    name: shortPersona(PERSONA_META[r.persona].label),
    score: r.score,
    na: r.status === "n/a",
  }));

  // Name the kind of policy (the template's own summary) rather than a template name
  // the tenant has never seen.
  const tplSummary = new Map((T?.matches ?? []).map((m) => [m.template.id, m.template.summary]));
  const baseTop = (B?.entries ?? [])
    .filter((e) => e.kind !== "tenant-only")
    .slice(0, 3)
    .map((e) => ({ id: e.id, kind: e.kind, what: (e.templateId && tplSummary.get(e.templateId)) || e.label }));

  return {
    total,
    statusRows,
    findingTotal: s.totalFindings,
    sevRows,
    score: composite?.overall ?? result.overallScore,
    grade: composite?.grade ?? null,
    parts,
    strong,
    atRisk,
    fix,
    also,
    pillars,
    ztScore: scorecard?.overall ?? null,
    personaMini,
    personaScore: personas?.overallScore ?? null,
    baseline: B ? { missing: B.missing, drift: B.drift, tenantOnly: B.tenantOnly, top: baseTop } : null,
    cisCounts: cis ? { pass: cis.passCount, fail: cis.failCount, scored: cis.totalControls - cis.notApplicableCount } : null,
    templateCounts: T
      ? { present: T.presentCount, missing: T.missingCount, partial: T.partialCount, scored: T.presentCount + T.partialCount + T.missingCount }
      : null,
    exclusionChecks: learnChecks,
    licenses: licenseLights(input),
    licenseSourceLabel: input.licenseSource ? LICENSE_SOURCE_LABEL[input.licenseSource] : null,
  };
}

export type DashModel = ReturnType<typeof buildDashboard>;
