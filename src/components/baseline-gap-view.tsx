"use client";

import { createContext, useContext, useMemo, useState } from "react";
import {
  BaselineGapResult,
  BaselineGapEntry,
  PersonaGapBucket,
  GapKind,
} from "@/lib/baseline-gap";
import { TemplateAnalysisResult } from "@/lib/template-matcher";
import { buildDeploymentPlan, downloadDeploymentBundle } from "@/lib/deployment-plan";
import {
  ChevronRight,
  Download,
  Check,
} from "lucide-react";
import { cn } from "@/lib/utils";
import { PageSummary } from "./ui-primitives";
import { DiffList } from "./diff-list";

interface Props {
  result: BaselineGapResult;
  baselineLabel?: string | null;
  templateResult?: TemplateAnalysisResult | null;
}

const KIND_META: Record<
  GapKind,
  { label: string; tone: string; bg: string }
> = {
  missing: {
    label: "Missing",
    tone: "text-rose-400",
    bg: "bg-rose-500/10",
  },
  drift: {
    label: "Drift",
    tone: "text-amber-400",
    bg: "bg-amber-500/10",
  },
  "tenant-only": {
    label: "Tenant only",
    tone: "text-sky-400",
    bg: "bg-sky-500/10",
  },
};

const SEVERITY_TONE: Record<BaselineGapEntry["severity"], string> = {
  critical: "bg-rose-500/15 text-rose-400",
  high: "bg-orange-500/15 text-orange-400",
  medium: "bg-amber-500/15 text-amber-400",
  low: "bg-gray-700 text-gray-200",
};

// Template summary and match confidence per template id, so a gap names the kind of
// policy (not only a template name the tenant has never seen) and shows how close it is.
const TemplateFacts = createContext<Map<string, { summary: string; confidence: number }>>(new Map());

function GapEntryRow({ entry }: { entry: BaselineGapEntry }) {
  const [open, setOpen] = useState(false);
  const facts = useContext(TemplateFacts);
  const meta = KIND_META[entry.kind];
  const fact = entry.templateId ? facts.get(entry.templateId) : undefined;
  return (
    <div>
      <button
        onClick={() => setOpen((o) => !o)}
        aria-expanded={open}
        className="flex min-h-12 w-full items-center gap-3 px-4 py-2.5 text-left hover:bg-raised"
      >
        <ChevronRight aria-hidden="true" className={cn("h-4 w-4 shrink-0 text-gray-500 transition-transform", open && "rotate-90")} />
        <span data-added="kind-label" className={cn("w-[5.5rem] shrink-0 text-xs font-semibold", meta.tone)}>{meta.label}</span>
        <span data-added="template-summary" className="min-w-0 flex-1 text-sm text-gray-100">{fact?.summary ?? entry.label}</span>
        {entry.kind === "drift" && fact && (
          <span data-added="match-meter" className="hidden shrink-0 text-xs tabular-nums text-gray-500 sm:block">{fact.confidence}% match</span>
        )}
        <span className={cn("shrink-0 rounded px-1.5 py-0.5 text-[11px] font-semibold capitalize", SEVERITY_TONE[entry.severity])}>
          {entry.severity}
        </span>
      </button>
      {open && (
        <div className="space-y-2 px-4 pb-4 pl-11">
          {fact?.summary && <p className="font-mono text-[11px] text-gray-500">{entry.label}</p>}
          <p className="text-xs text-gray-400">{entry.summary}</p>
          {entry.details.length > 0 && <DiffList items={entry.details} />}
        </div>
      )}
    </div>
  );
}

function PersonaBucketCard({
  bucket,
  filter,
}: {
  bucket: PersonaGapBucket;
  filter: Set<GapKind>;
}) {
  const [open, setOpen] = useState(true);
  const visible = bucket.entries.filter((e) => filter.has(e.kind));
  if (visible.length === 0) return null;

  return (
    <div className="overflow-hidden rounded-xl border border-gray-800 bg-gray-900">
      <button
        onClick={() => setOpen((o) => !o)}
        aria-expanded={open}
        className="flex w-full flex-wrap items-center justify-between gap-3 px-4 py-3 text-left hover:bg-raised"
      >
        <div className="flex items-center gap-3">
          <ChevronRight aria-hidden="true" className={cn("h-4 w-4 text-gray-500 transition-transform", open && "rotate-90")} />
          <div>
            <h3 className="text-sm font-semibold text-white">{bucket.label}</h3>
          </div>
        </div>
        <span className="text-xs tabular-nums text-gray-500">
          {[
            bucket.missingCount > 0 && `${bucket.missingCount} missing`,
            bucket.driftCount > 0 && `${bucket.driftCount} drift`,
            bucket.tenantOnlyCount > 0 && `${bucket.tenantOnlyCount} tenant only`,
          ]
            .filter(Boolean)
            .join(", ")}
        </span>
      </button>
      {open && (
        <div className="divide-y divide-gray-800 border-t border-gray-800">
          {visible.map((e) => (
            <GapEntryRow key={e.id} entry={e} />
          ))}
        </div>
      )}
    </div>
  );
}

export function BaselineGapView({ result, baselineLabel, templateResult }: Props) {
  const [active, setActive] = useState<Set<GapKind>>(
    new Set<GapKind>(["missing", "drift", "tenant-only"])
  );

  const deployableCount = result.missing + result.drift;

  const handleDownloadPlan = async () => {
    if (!templateResult) return;
    const plan = buildDeploymentPlan(
      result,
      templateResult,
      baselineLabel ?? "baseline"
    );
    await downloadDeploymentBundle(plan);
  };

  // At least one kind stays on: switching off the last one is ignored.
  const toggle = (k: GapKind) =>
    setActive((prev) => {
      const next = new Set(prev);
      if (!next.delete(k)) next.add(k);
      return next.size ? next : prev;
    });
  const visibleTotal = result.entries.filter((e) => active.has(e.kind)).length;

  const facts = useMemo(
    () => new Map((templateResult?.matches ?? []).map((m) => [m.template.id, { summary: m.template.summary, confidence: m.confidence }])),
    [templateResult]
  );
  return (
    <TemplateFacts.Provider value={facts}>
    <div className="space-y-6">
      <PageSummary
        score={result.coverageScore}
        title="Baseline gap"
        sub={
          <p className="max-w-2xl">
            {result.tenantPolicyCount} tenant policies against {result.baselineTemplateCount} templates in{" "}
            <span className="font-medium text-gray-200">{baselineLabel ?? "the loaded baseline"}</span>
          </p>
        }
        actions={
          templateResult && deployableCount > 0 ? (
            <button
              type="button"
              onClick={handleDownloadPlan}
              title="Download Graph-ready deployment plan (JSON)"
              className="flex items-center gap-1.5 rounded-lg border border-gray-700 px-3 py-1.5 text-xs font-medium text-gray-300 transition-colors hover:bg-gray-800"
            >
              <Download aria-hidden="true" className="h-3.5 w-3.5" />
              Download deployment bundle ({deployableCount})
            </button>
          ) : undefined
        }
      >
        <div className="flex flex-wrap items-center justify-between gap-x-4 gap-y-2">
          <div role="group" aria-label="Gap kinds" className="flex flex-wrap items-center gap-1">
            {([
              ["missing", result.missing, "bg-b-off"],
              ["drift", result.drift, "bg-b-ro"],
              ["tenant-only", result.tenantOnly, "bg-fill-low"],
            ] as const).map(([k, n, dot]) => (
              <button
                key={k}
                type="button"
                aria-pressed={active.has(k)}
                onClick={() => toggle(k)}
                className={cn(
                  "inline-flex items-center gap-2 whitespace-nowrap rounded-lg border px-3 text-xs font-medium transition-colors",
                  active.has(k)
                    ? "border-gray-600 bg-gray-800 text-white"
                    : "border-dashed border-gray-700 text-gray-500 hover:text-white"
                )}
              >
                <span
                  aria-hidden="true"
                  className={cn(
                    "flex h-3.5 w-3.5 items-center justify-center rounded-[4px] border",
                    active.has(k) ? "border-transparent bg-acc text-onacc" : "border-gray-600"
                  )}
                >
                  {active.has(k) && <Check className="h-2.5 w-2.5" strokeWidth={3} />}
                </span>
                <span aria-hidden="true" className={cn("h-2 w-2 rounded-[3px]", dot)} />
                <span className="tabular-nums">{n}</span>
                {KIND_META[k].label}
              </button>
            ))}
          </div>
          <p className="max-w-xl text-xs text-gray-500">
            Missing: in the baseline, not in the tenant. Drift: in both, with differences. Tenant only: an enabled policy with no baseline match.
          </p>
        </div>
      </PageSummary>

      {/* Buckets */}
      {visibleTotal === 0 ? (
        <div className="rounded-xl border border-emerald-500/30 bg-emerald-500/5 p-6 text-center">
          <p className="text-sm text-emerald-300">
            No gaps in the selected categories. The tenant aligns with the
            baseline for these filters.
          </p>
        </div>
      ) : (
        <div className="space-y-3">
          {result.buckets.map((b) => (
            <PersonaBucketCard key={b.persona} bucket={b} filter={active} />
          ))}
        </div>
      )}
    </div>
    </TemplateFacts.Provider>
  );
}
