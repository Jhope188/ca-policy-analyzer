"use client";

import { useState } from "react";
import {
  PersonaCoverageResult,
  PersonaCoverageRow,
  ControlCoverage,
  ControlStatus,
} from "@/lib/persona-coverage";
import { PERSONA_META } from "@/lib/personas";
import { ScoreRing, Card } from "./ui-primitives";
import {
  CheckCircle2,
  XCircle,
  AlertTriangle,
  ChevronRight,
  MinusCircle,
  Users,
} from "lucide-react";
import { cn } from "@/lib/utils";

interface PersonaViewProps {
  result: PersonaCoverageResult;
}

const STATUS_META: Record<
  ControlStatus,
  { label: string; cls: string; Icon: React.ComponentType<{ className?: string }> }
> = {
  present: {
    label: "Present",
    cls: "bg-emerald-500/10 text-emerald-300 border-emerald-500/30",
    Icon: CheckCircle2,
  },
  partial: {
    label: "Report-only",
    cls: "bg-amber-500/10 text-amber-300 border-amber-500/30",
    Icon: AlertTriangle,
  },
  missing: {
    label: "Missing",
    cls: "bg-rose-500/10 text-rose-300 border-rose-500/30",
    Icon: XCircle,
  },
  "n/a": {
    label: "N/A",
    cls: "bg-gray-700/40 text-gray-400 border-gray-600/40",
    Icon: MinusCircle,
  },
};

function StatusBadge({ status }: { status: ControlStatus }) {
  const m = STATUS_META[status];
  const Icon = m.Icon;
  return (
    <span
      className={cn(
        "inline-flex items-center gap-1 rounded-full border px-2 py-0.5 text-xs font-medium",
        m.cls
      )}
    >
      <Icon className="h-3 w-3" />
      {m.label}
    </span>
  );
}

const STATE_LABEL: Record<string, [string, string]> = {
  enabled: ["Enabled", "bg-emerald-500/12 text-emerald-400"],
  enabledForReportingButNotEnforced: ["Report-only", "bg-amber-500/12 text-amber-400"],
  disabled: ["Disabled", "bg-gray-800 text-gray-400"],
};

// Badges sit in one fixed right-hand column, so persona and control statuses line up.
const BADGE_COL = "flex w-[7.5rem] shrink-0 justify-end";

function ControlRow({ ctrl }: { ctrl: ControlCoverage }) {
  const [open, setOpen] = useState(false);
  const hasPolicies =
    ctrl.satisfyingPolicies.length > 0 || ctrl.reportOnlyPolicies.length > 0;
  return (
    <li>
      <button
        onClick={() => hasPolicies && setOpen((o) => !o)}
        disabled={!hasPolicies}
        aria-expanded={hasPolicies ? open : undefined}
        className={cn(
          "flex w-full items-start gap-3 rounded-md py-2 text-left",
          hasPolicies && "hover:bg-gray-800/60"
        )}
      >
        <span className="mt-0.5 w-4 shrink-0">
          {hasPolicies && (
            <ChevronRight aria-hidden="true" className={cn("h-3.5 w-3.5 text-gray-500 transition-transform", open && "rotate-90")} />
          )}
        </span>
        <span className="min-w-0 flex-1">
          <span className="block text-sm font-medium text-gray-200">{ctrl.label}</span>
          <span className="block text-xs text-gray-500">{ctrl.description}</span>
        </span>
        <span className={BADGE_COL}>
          <StatusBadge status={ctrl.status} />
        </span>
      </button>
      {open && hasPolicies && (
        <div className="pb-2 pl-7 text-xs">
          {ctrl.satisfyingPolicies.length > 0 && (
            <div className="mb-1.5">
              <p className="mb-1 text-gray-400">Enforced by:</p>
              <ul className="space-y-0.5 text-gray-300">
                {ctrl.satisfyingPolicies.map((p) => (
                  <li key={p.id}>{p.displayName}</li>
                ))}
              </ul>
            </div>
          )}
          {ctrl.reportOnlyPolicies.length > 0 && (
            <div>
              <p className="mb-1 text-gray-400">Report-only:</p>
              <ul className="space-y-0.5 text-gray-300">
                {ctrl.reportOnlyPolicies.map((p) => (
                  <li key={p.id}>{p.displayName}</li>
                ))}
              </ul>
            </div>
          )}
        </div>
      )}
    </li>
  );
}

function PersonaCard({ row, only }: { row: PersonaCoverageRow; only: ControlStatus | "all" }) {
  const [open, setOpen] = useState(row.status !== "present");
  const [showPolicies, setShowPolicies] = useState(false);
  const meta = PERSONA_META[row.persona];
  const controls = only === "all" ? row.controls : row.controls.filter((c) => c.status === only);
  const n = row.assignedPolicies.length;

  const scoreColor = row.score >= 90 ? "bg-emerald-500" : row.score >= 60 ? "bg-amber-500" : "bg-rose-500";

  return (
    <Card className="py-3">
      <button
        onClick={() => setOpen((o) => !o)}
        aria-expanded={open}
        className="flex w-full items-center gap-3 text-left"
      >
        <ChevronRight aria-hidden="true" className={cn("h-4 w-4 shrink-0 text-gray-500 transition-transform", open && "rotate-90")} />
        <span className="min-w-0 flex-1">
          <span className="block text-base font-semibold text-white">{meta.label}</span>
          <span className="block text-xs text-gray-400">{meta.description}</span>
        </span>
        <span className="hidden w-[5.5rem] shrink-0 text-right sm:block">
          <span className="flex items-center justify-end gap-1.5 text-lg font-bold tabular-nums text-white">
            <span aria-hidden="true" className={cn("h-2 w-2 rounded-full", scoreColor)} />
            {row.score}%
          </span>
          <span className="block text-[10px] uppercase tracking-wider text-gray-500">
            {row.controls.filter((c) => c.status === "present").length}/{row.controls.length} controls
          </span>
        </span>
        <span className={BADGE_COL}>
          <StatusBadge status={row.status} />
        </span>
      </button>

      {open && (
        <div className="mt-2 border-t border-gray-800 pt-2">
          <p className="flex items-center gap-2 py-1 text-xs text-gray-400">
            <Users aria-hidden="true" className="h-3.5 w-3.5" />
            {row.enabledCount} enabled / {n} total {n === 1 ? "policy" : "policies"} matched to this persona
          </p>

          {row.controls.length === 0 ? (
            <p className="py-1 text-xs text-gray-500">No required controls defined for this persona.</p>
          ) : (
            <ul className="divide-y divide-gray-800">
              {controls.map((c) => (
                <ControlRow key={c.control} ctrl={c} />
              ))}
            </ul>
          )}

          {n > 0 && (
            <div className="mt-1 border-t border-gray-800 pt-1">
              <button
                type="button"
                aria-expanded={showPolicies}
                onClick={() => setShowPolicies(!showPolicies)}
                className="flex min-h-11 items-center gap-2 text-xs font-medium text-gray-400 hover:text-white"
              >
                <ChevronRight aria-hidden="true" className={cn("h-3.5 w-3.5 transition-transform", showPolicies && "rotate-90")} />
                Show {n} matched {n === 1 ? "policy" : "policies"}
              </button>
              {showPolicies && (
                <ul tabIndex={0} aria-label="Matched policies" className="max-h-72 divide-y divide-gray-800 overflow-y-auto overscroll-contain rounded-lg border border-gray-800 bg-gray-950">
                  {row.assignedPolicies.map((p) => {
                    const [label, cls] = STATE_LABEL[p.state] ?? [p.state, "bg-gray-800 text-gray-400"];
                    return (
                      <li key={p.id} className="flex items-center justify-between gap-3 px-3 py-1.5 text-xs">
                        <span className="min-w-0 text-gray-300">{p.displayName}</span>
                        <span className={cn("shrink-0 rounded-full px-2 py-0.5 text-[11px] font-medium", cls)}>{label}</span>
                      </li>
                    );
                  })}
                </ul>
              )}
            </div>
          )}
        </div>
      )}
    </Card>
  );
}

const FILTERS: [ControlStatus | "all", string][] = [
  ["all", "All"],
  ["missing", "Missing"],
  ["partial", "Report-only"],
  ["present", "Present"],
  ["n/a", "N/A"],
];

export function PersonaView({ result }: PersonaViewProps) {
  const [only, setOnly] = useState<ControlStatus | "all">("all");
  const countOf = (f: ControlStatus | "all") =>
    result.rows.reduce((n, r) => n + (f === "all" ? r.controls.length : r.controls.filter((c) => c.status === f).length), 0);
  const rows = only === "all" ? result.rows : result.rows.filter((r) => r.controls.some((c) => c.status === only));
  const presentCount = result.rows.reduce(
    (n, r) => n + r.controls.filter((c) => c.status === "present").length,
    0
  );
  const partialCount = result.rows.reduce(
    (n, r) => n + r.controls.filter((c) => c.status === "partial").length,
    0
  );
  const missingCount = result.rows.reduce(
    (n, r) => n + r.controls.filter((c) => c.status === "missing").length,
    0
  );

  return (
    <div className="space-y-6">
      {/* Summary: one strip */}
      <Card className="flex flex-wrap items-center gap-x-8 gap-y-4">
        <div className="flex min-w-0 flex-[1_1_24rem] items-center gap-4">
          <ScoreRing score={result.overallScore} size={76} />
          <div className="min-w-0">
            <h2 className="text-sm font-semibold text-white">Persona × Control Coverage</h2>
            <p className="max-w-xl text-xs text-gray-500">
              Required controls per Zero Trust persona, scored against the
              tenant&apos;s enabled CA policies. Aligned with{" "}
              <a
                href="https://github.com/microsoft/ConditionalAccessforZeroTrustResources"
                target="_blank"
                rel="noreferrer"
                className="text-acc underline underline-offset-2 hover:text-acc2"
              >
                Claus Jespersen&apos;s persona framework
              </a>
              .
            </p>
          </div>
        </div>
        <dl className="flex flex-wrap gap-x-8 gap-y-2">
          {([
            ["Present", presentCount, "bg-b-on"],
            ["Report-only", partialCount, "bg-b-ro"],
            ["Missing", missingCount, "bg-b-off"],
          ] as const).map(([label, n, dot]) => (
            <div key={label} className="flex items-baseline gap-2">
              <span aria-hidden="true" className={cn("h-2.5 w-2.5 self-center rounded-[3px]", dot)} />
              <dd className="text-2xl font-semibold tabular-nums text-white">{n}</dd>
              <dt className="whitespace-nowrap text-xs text-gray-400">{label}</dt>
            </div>
          ))}
        </dl>
      </Card>

      {/* Filter by control status, e.g. only what is missing */}
      <div role="group" aria-label="Control status" data-added="persona-filter" className="flex flex-wrap items-center gap-1">
        {FILTERS.filter(([f]) => f === "all" || countOf(f) > 0).map(([f, label]) => (
          <button
            key={f}
            type="button"
            aria-pressed={only === f}
            onClick={() => setOnly(f)}
            className={cn(
              "whitespace-nowrap rounded-lg px-3 text-xs font-medium transition-colors",
              only === f ? "bg-acc text-onacc" : "bg-gray-800 text-gray-400 hover:text-white"
            )}
          >
            {label} ({countOf(f)})
          </button>
        ))}
      </div>

      {/* Per-persona cards */}
      <div className="space-y-2">
        {rows.map((row) => (
          <PersonaCard key={row.persona} row={row} only={only} />
        ))}
      </div>
    </div>
  );
}
