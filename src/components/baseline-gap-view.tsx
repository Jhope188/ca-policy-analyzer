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
  ChevronDown,
  ChevronRight,
  AlertOctagon,
  GitBranch,
  PackageOpen,
  Download,
} from "lucide-react";
import { cn } from "@/lib/utils";
import { PageSummary } from "./ui-primitives";

interface Props {
  result: BaselineGapResult;
  baselineLabel?: string | null;
  templateResult?: TemplateAnalysisResult | null;
}

const KIND_META: Record<
  GapKind,
  { label: string; icon: typeof AlertOctagon; tone: string; bg: string; border: string }
> = {
  missing: {
    label: "Missing",
    icon: AlertOctagon,
    tone: "text-rose-400",
    bg: "bg-rose-500/10",
    border: "border-rose-500/30",
  },
  drift: {
    label: "Drift",
    icon: GitBranch,
    tone: "text-amber-400",
    bg: "bg-amber-500/10",
    border: "border-amber-500/30",
  },
  "tenant-only": {
    label: "Tenant-only",
    icon: PackageOpen,
    tone: "text-sky-400",
    bg: "bg-sky-500/10",
    border: "border-sky-500/30",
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
    <div className="rounded-lg bg-gray-950">
      <button
        onClick={() => setOpen((o) => !o)}
        aria-expanded={open}
        className="flex w-full items-start gap-3 px-3 py-2.5 text-left"
      >
        <ChevronRight aria-hidden="true" className={cn("mt-1 h-3.5 w-3.5 shrink-0 text-gray-500 transition-transform", open && "rotate-90")} />
        <span className="min-w-0 flex-1">
          <span className="flex flex-wrap items-center gap-2">
            <span data-added="kind-label" className={cn("rounded px-1.5 py-0.5 text-[10px] font-bold uppercase tracking-wider", meta.bg, meta.tone)}>{meta.label}</span>
            {fact?.summary && (
              <span data-added="template-summary" className="text-sm font-medium text-gray-100">{fact.summary}</span>
            )}
          </span>
          <span className={cn("mt-0.5 block", fact?.summary ? "font-mono text-[11px] text-gray-500" : "text-sm font-medium text-gray-100")}>
            {entry.label}
          </span>
          <span className="mt-0.5 block text-xs text-gray-400">{entry.summary}</span>
          {entry.kind === "drift" && fact && (
            <span data-added="match-meter" className="mt-1.5 flex items-center gap-2 text-[11px] text-gray-500">
              <span className="h-1 w-24 overflow-hidden rounded-full bg-gray-800">
                <span className="block h-1 bg-amber-500" style={{ width: `${fact.confidence}%` }} />
              </span>
              {fact.confidence}% match
            </span>
          )}
        </span>
        <span className={cn("shrink-0 rounded px-1.5 py-0.5 text-[10px] font-bold uppercase tracking-wider", SEVERITY_TONE[entry.severity])}>
          {entry.severity}
        </span>
      </button>
      {open && entry.details.length > 0 && (
        <dl className="mb-3 ml-9 mr-3 grid gap-x-3 gap-y-1 rounded-md bg-gray-900 px-3 py-2 text-xs sm:grid-cols-[auto_minmax(0,1fr)]">
          {entry.details.map((d, i) => {
            // "Label: value" lines read as a two-column diff; anything else spans both columns.
            const at = d.indexOf(": ");
            return at > 0 && at < 40 ? (
              <div key={i} className="contents">
                <dt className="text-gray-500">{d.slice(0, at)}</dt>
                <dd className="min-w-0 text-gray-200">{d.slice(at + 2)}</dd>
              </div>
            ) : (
              <p key={i} className="text-gray-200 sm:col-span-2">{d}</p>
            );
          })}
        </dl>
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
    <div className="rounded-xl border border-gray-800 bg-gray-900">
      <button
        onClick={() => setOpen((o) => !o)}
        aria-expanded={open}
        className="flex w-full flex-wrap items-center justify-between gap-3 px-4 py-3 text-left"
      >
        <div className="flex items-center gap-3">
          {open ? (
            <ChevronDown className="h-4 w-4 text-gray-500" />
          ) : (
            <ChevronRight className="h-4 w-4 text-gray-500" />
          )}
          <div>
            <h3 className="text-sm font-semibold text-white">{bucket.label}</h3>
            <p className="text-xs text-gray-500">
              {visible.length} gap{visible.length === 1 ? "" : "s"} for this persona
            </p>
          </div>
        </div>
        <div className="flex flex-wrap items-center gap-2 text-xs">
          {bucket.missingCount > 0 && (
            <span className="rounded bg-rose-500/10 px-2 py-0.5 text-rose-300">
              {bucket.missingCount} missing
            </span>
          )}
          {bucket.driftCount > 0 && (
            <span className="rounded bg-amber-500/10 px-2 py-0.5 text-amber-300">
              {bucket.driftCount} drift
            </span>
          )}
          {bucket.tenantOnlyCount > 0 && (
            <span className="rounded bg-sky-500/10 px-2 py-0.5 text-sky-300">
              {bucket.tenantOnlyCount} tenant-only
            </span>
          )}
        </div>
      </button>
      {open && (
        <div className="space-y-1.5 px-3 pb-3">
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

  const toggle = (k: GapKind) => {
    const next = new Set(active);
    if (next.has(k)) {
      next.delete(k);
    } else {
      next.add(k);
    }
    if (next.size === 0) {
      // Don't allow zero filters - re-add the one being toggled
      next.add(k);
    }
    setActive(next);
  };

  const visibleTotal = useMemo(
    () => result.entries.filter((e) => active.has(e.kind)).length,
    [result.entries, active]
  );

  const facts = new Map((templateResult?.matches ?? []).map((m) => [m.template.id, { summary: m.template.summary, confidence: m.confidence }]));
  return (
    <TemplateFacts.Provider value={facts}>
    <div className="space-y-6">
      <PageSummary
        score={result.coverageScore}
        title="Baseline Gap Analysis"
        sub={
          <p className="max-w-2xl">
            Tenant policies compared against{" "}
            <span className="font-medium text-gray-200">
              {baselineLabel ?? "the loaded baseline"}
            </span>
            . <span className="text-rose-400">Missing</span> = the baseline
            has it, the tenant doesn&apos;t.{" "}
            <span className="text-amber-400">Drift</span> = both have it but
            they differ. <span className="text-sky-400">Tenant-only</span> =
            an enabled tenant policy with no baseline equivalent.
          </p>
        }
        actions={
          templateResult && deployableCount > 0 ? (
            <button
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
                  "inline-flex items-center gap-2 whitespace-nowrap rounded-lg px-3 text-xs font-medium transition-colors",
                  active.has(k) ? "bg-acc text-onacc" : "bg-gray-800 text-gray-400 hover:text-white"
                )}
              >
                <span aria-hidden="true" className={cn("h-2 w-2 rounded-[3px]", dot)} />
                <span className="tabular-nums">{n}</span>
                {KIND_META[k].label}
              </button>
            ))}
          </div>
          <p className="text-xs text-gray-500">
            <span className="tabular-nums">{result.baselineTemplateCount}</span> Baseline templates · {result.tenantPolicyCount} tenant policies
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
