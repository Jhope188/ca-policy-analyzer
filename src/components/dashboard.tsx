"use client";

import { useEffect, useRef, useState } from "react";
import { ChevronRight, CircleHelp } from "lucide-react";
import { cn } from "@/lib/utils";
import { GRADES, plural, tone, type DashLink, type DashModel, type DashRow } from "./dashboard-model";

const TONE_FILL = { good: "bg-fill-good", warn: "bg-fill-warn", bad: "bg-fill-bad" } as const;
// Large numbers count as large text (3:1), so they take the brighter fill colors.
const TONE_BIG = { good: "text-fill-good", warn: "text-fill-warn", bad: "text-fill-bad" } as const;
const SEV_FILL: Record<string, string> = {
  critical: "bg-fill-bad",
  high: "bg-fill-high",
  medium: "bg-fill-warn",
  low: "bg-fill-low",
  info: "bg-line2",
};
const STATUS_FILL = { on: "bg-b-on", ro: "bg-b-ro", off: "bg-b-off" } as const;
const SIGNAL_LABEL: Record<string, [string, string]> = {
  good: ["Met", "bg-good/12 text-good"],
  warn: ["Partly met", "bg-sev-medium/12 text-sev-medium"],
  bad: ["Not met", "bg-sev-critical/12 text-sev-critical"],
  "n/a": ["N/A", "bg-raised text-muted"],
};
const GAP_LABEL: Record<string, [string, string]> = {
  missing: ["Missing", "bg-sev-critical/12 text-sev-critical"],
  drift: ["Drift", "bg-sev-medium/12 text-sev-medium"],
};

const cap = "text-[0.68rem] font-bold uppercase tracking-[0.12em] text-muted";
const pill = "inline-block whitespace-nowrap rounded-full px-2.5 py-0.5 text-[11px] font-semibold";

type Nav = (link: DashLink) => void;

const Chevron = ({ open }: { open: boolean }) => (
  <ChevronRight aria-hidden="true" className={cn("h-3.5 w-3.5 shrink-0 transition-transform", open && "rotate-90")} />
);

function QuietRow({ row, onNavigate }: { row: DashRow; onNavigate: Nav }) {
  const body = (
    <>
      <span>{row.label}</span>
      <span className="whitespace-nowrap text-[15px] font-semibold tabular-nums">{row.value}</span>
    </>
  );
  const cls =
    "-mx-2 flex min-h-11 w-[calc(100%+1rem)] items-baseline justify-between gap-3 rounded-md border-b border-line px-2 py-2.5 text-left text-sm";
  const { link } = row;
  return link ? (
    <button type="button" className={cn(cls, "hover:bg-raised")} onClick={() => onNavigate(link)}>
      {body}
    </button>
  ) : (
    <div className={cls}>{body}</div>
  );
}

function Step({
  n,
  title,
  sub,
  index,
  dest,
  children,
}: {
  n: string;
  title: string;
  sub?: string;
  index: number;
  dest?: boolean;
  children: React.ReactNode;
}) {
  return (
    <section
      aria-labelledby={`step-${n}`}
      className={cn(
        "relative min-w-0 px-5 py-6 sm:px-6",
        index > 0 && "border-t border-line",
        index === 1 && "md:border-l md:border-t-0",
        index === 2 && "xl:border-l xl:border-t-0",
        index === 3 && "md:border-l xl:border-t-0",
        dest && "bg-panel"
      )}
    >
      {dest && <span aria-hidden="true" className="absolute inset-x-6 -top-px h-[3px] bg-acc" />}
      {index < 3 && (
        <span
          aria-hidden="true"
          className="absolute -right-[7px] top-[30px] z-[1] hidden h-[13px] w-[13px] rotate-45 border-r border-t border-line2 bg-bg xl:block"
        />
      )}
      <div className="flex items-baseline gap-2.5">
        <span className="w-6 text-[13px] font-bold tabular-nums text-acc">{n}</span>
        <h2 id={`step-${n}`} className="text-[19px] font-semibold tracking-[-0.03em]">
          {title}
        </h2>
      </div>
      {sub ? <p className="mb-4 ml-[34px] mt-1 text-[13px] text-muted">{sub}</p> : <div className="mb-4" />}
      {children}
    </section>
  );
}

function LicenseLights({ model }: { model: DashModel }) {
  // One floating tooltip at a time. Hover or focus opens it on desktop, a tap opens it
  // on touch; it closes on pointer leave (unless focused), blur, Escape or a click elsewhere.
  const [open, setOpen] = useState<string | null>(null);
  const wrap = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (!open) return;
    const onDown = (e: PointerEvent) => {
      if (wrap.current && !wrap.current.contains(e.target as Node)) setOpen(null);
    };
    const onKey = (e: KeyboardEvent) => e.key === "Escape" && setOpen(null);
    document.addEventListener("pointerdown", onDown);
    document.addEventListener("keydown", onKey);
    return () => {
      document.removeEventListener("pointerdown", onDown);
      document.removeEventListener("keydown", onKey);
    };
  }, [open]);
  if (model.licenses.length === 0) return null;
  return (
    <div ref={wrap} className="relative flex flex-wrap items-center gap-x-1 gap-y-1">
      <span className={cn(cap, "mr-2")}>Licenses</span>
      {model.licenses.map((l) => (
        <div
          key={l.key}
          // Phones anchor the tooltip to the whole row so it stays on screen.
          className="sm:relative"
          onMouseEnter={() => setOpen(l.key)}
          // A clicked or focused badge stays open after the pointer leaves.
          onMouseLeave={(e) => !e.currentTarget.contains(document.activeElement) && setOpen((o) => (o === l.key ? null : o))}
        >
          <button
            type="button"
            aria-describedby={open === l.key ? `lic-${l.key}` : undefined}
            onFocus={() => setOpen(l.key)}
            onBlur={() => setOpen((o) => (o === l.key ? null : o))}
            // Always open: focus already opened it on click, so a toggle would close it again.
            onClick={() => setOpen(l.key)}
            className="inline-flex min-h-11 items-center gap-2 rounded-full px-3 text-[13px] font-medium hover:bg-raised"
          >
            <span
              aria-hidden="true"
              className={cn(
                "h-2.5 w-2.5 shrink-0 rounded-full",
                l.on
                  ? "bg-b-on shadow-[0_0_0_3px_color-mix(in_srgb,var(--b-on)_28%,transparent)]"
                  : "border-[1.5px] border-line2"
              )}
            />
            <span>{l.name}</span>
            <span className="sr-only">: {l.status}</span>
          </button>
          {open === l.key && (
            // pt-1, not a margin: the pointer can cross into the tooltip without leaving it.
            <div id={`lic-${l.key}`} role="tooltip" className="absolute left-0 top-full z-50 w-72 max-w-full pt-1 sm:left-auto sm:right-0 sm:max-w-[calc(100vw-2rem)]">
              <div className="rounded-xl border border-line bg-panel p-3.5 text-left shadow-[0_12px_32px_-12px_rgb(0_0_0/0.45)]">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="text-[15px] font-semibold">{l.name}</span>
                  <span className={cn(pill, l.on ? "bg-good/12 text-good" : "bg-raised text-muted")}>{l.status}</span>
                </div>
                <dl className="mt-2 grid grid-cols-[auto_minmax(0,1fr)] gap-x-3 gap-y-1 text-[13px]">
                  {[...l.rows, ...(model.licenseSourceLabel ? [["Source", model.licenseSourceLabel]] : [])].map(([k, v]) => (
                    <div key={k} className="contents">
                      <dt className="text-muted">{k}</dt>
                      <dd>{v}</dd>
                    </div>
                  ))}
                </dl>
                {l.naNames.length > 0 && (
                  <ul className="mt-2.5 space-y-1 border-t border-line pt-2.5 text-xs text-ink2">
                    {l.naNames.map((name, i) => (
                      <li key={i} className="flex gap-2">
                        <span aria-hidden="true" className="mt-[5px] h-1.5 w-1.5 shrink-0 rounded-full border border-line2" />
                        {name}
                      </li>
                    ))}
                  </ul>
                )}
              </div>
            </div>
          )}
        </div>
      ))}
    </div>
  );
}

export function Dashboard({
  model: m,
  tenantName,
  onNavigate,
}: {
  model: DashModel;
  tenantName: string;
  onNavigate: Nav;
}) {
  const [showCalc, setShowCalc] = useState(false);
  // Independent toggles, so several pillars or steps can be read side by side.
  const [openPillars, setOpenPillars] = useState<Set<string>>(new Set());
  const [openFixes, setOpenFixes] = useState<Set<number>>(new Set([0]));
  const toggle = <T,>(set: Set<T>, key: T) => {
    const next = new Set(set);
    if (next.has(key)) next.delete(key);
    else next.add(key);
    return next;
  };
  const [showAlso, setShowAlso] = useState(false);
  const scoreTone = tone(m.score);

  return (
    <div>
      <div className="flex flex-wrap items-center justify-between gap-x-6 gap-y-2">
        <h1 className="text-sm font-semibold text-acc">{tenantName} · Overview</h1>
        <LicenseLights model={m} />
      </div>

      <div className="mt-4 grid grid-cols-1 border-y border-line md:grid-cols-2 xl:grid-cols-4">
        <Step n="01" title="Where you stand" index={0}>
          <div className="rounded-xl border border-line2 bg-panel px-4 py-4">
            <div className={cn(cap, "mb-3")}>Posture score</div>
            <div className="flex flex-wrap items-end gap-3.5">
              <span className={cn("text-[80px] font-semibold leading-[0.86] tracking-[-0.06em]", TONE_BIG[scoreTone])}>
                {m.score}
              </span>
              <span className="pb-1">
                <span className="block text-[13px] text-muted">out of 100</span>
                {m.grade && <span className="block text-[22px] font-bold">Grade {m.grade}</span>}
              </span>
            </div>
          </div>
          {m.grade && (
            <ul aria-label="Grade scale" className="mt-3 flex flex-wrap gap-1">
              {GRADES.map(([g, r]) => (
                <li
                  key={g}
                  aria-current={g === m.grade ? "true" : undefined}
                  className={cn(
                    "inline-flex items-baseline gap-1 rounded-full px-2.5 py-0.5 text-xs font-bold",
                    g === m.grade ? "bg-acc text-onacc" : "bg-raised text-muted"
                  )}
                >
                  {g}
                  <span className="text-[11px] font-medium">{r}</span>
                </li>
              ))}
            </ul>
          )}

          {m.parts.length > 0 && (
            <>
              <h3 className="mb-1 mt-5 text-sm font-semibold">Why this score</h3>
              <p className="mb-3 text-xs text-muted">Points earned in each part of your posture score.</p>
              <div className="flex flex-col gap-2.5">
                {m.parts.map((p) => (
                  <div key={p.label}>
                    <div className="flex justify-between gap-2.5 text-[13px]">
                      <span>{p.label}</span>
                      <span className="whitespace-nowrap font-semibold tabular-nums">
                        {p.v} / {p.max}
                      </span>
                    </div>
                    <div className="mt-1 h-1 overflow-hidden rounded-sm bg-raised">
                      <div className={cn("h-1", TONE_FILL[tone(p.pct)])} style={{ width: `${p.pct}%` }} />
                    </div>
                    {p.note && <div className="mt-1 text-xs text-muted">{p.note}</div>}
                  </div>
                ))}
              </div>
              <button
                type="button"
                aria-expanded={showCalc}
                onClick={() => setShowCalc(!showCalc)}
                className="mt-1.5 inline-flex min-h-11 items-center gap-1.5 px-1 text-[13px] font-semibold text-muted hover:text-ink"
              >
                <CircleHelp aria-hidden="true" className="h-[15px] w-[15px]" />
                How is this calculated?
              </button>
              {showCalc && (
                <div className="flex flex-col gap-1.5 rounded-xl bg-raised px-3.5 py-3 text-[13px] leading-relaxed">
                  <p>
                    Posture adds up three parts, 100 points in total. Grade: A from 90, B from 80, C from 65, D from 50, F below that.
                  </p>
                  <p>
                    <strong>CIS alignment, 50.</strong> Passing CIS Conditional Access controls. Level 1 weighs three times level 2; a
                    manual check counts half; N/A controls are left out.
                  </p>
                  <p>
                    <strong>Template coverage, 25.</strong> Priority-weighted coverage of the template library: critical 3, recommended
                    2, optional 1; a partial match counts half.
                  </p>
                  <p>
                    <strong>Configuration quality, 25.</strong> Starts at 25. Minus 5 per critical (at most 15), 1.5 per high (at most
                    10), 0.5 per medium (at most 8), 0.25 per low (at most 3).
                  </p>
                </div>
              )}
            </>
          )}

          <div className={cn(cap, "mb-2 mt-5")}>In this tenant</div>
          <details className="group border-b border-line">
            <summary className="cursor-pointer list-none rounded-md py-3 hover:bg-raised [&::-webkit-details-marker]:hidden">
              <span className="flex items-center justify-between gap-2">
                <span className="text-sm font-semibold">{plural(m.total, "policy", "policies")}</span>
                <ChevronRight aria-hidden="true" className="h-4 w-4 shrink-0 text-muted transition-transform group-open:rotate-90" />
              </span>
              <span className="mt-1 block text-xs text-muted">
                {m.statusRows.map((r) => `${r.n} ${r.label.toLowerCase()}`).join(" · ")}
              </span>
              {m.total > 0 && (
                <span aria-hidden="true" className="mt-2 flex h-1.5 overflow-hidden rounded-sm bg-raised">
                  {m.statusRows.map((r) => (
                    <span key={r.key} className={cn("block h-1.5", STATUS_FILL[r.key])} style={{ width: `${r.pct}%` }} />
                  ))}
                </span>
              )}
            </summary>
            <div className="pb-2">
              {m.statusRows.map((r) => (
                <div key={r.key} className="flex min-h-8 items-center gap-2.5 border-b border-line text-[13px]">
                  <span aria-hidden="true" className={cn("h-2.5 w-2.5 shrink-0 rounded-[3px]", STATUS_FILL[r.key])} />
                  <span className="flex-1">{r.label}</span>
                  <span className="font-semibold tabular-nums">{r.n}</span>
                  <span className="w-10 text-right text-muted tabular-nums">{r.pct}%</span>
                </div>
              ))}
            </div>
          </details>

          <details className="group border-b border-line">
            <summary className="cursor-pointer list-none rounded-md py-3 hover:bg-raised [&::-webkit-details-marker]:hidden">
              <span className="flex items-center justify-between gap-2">
                <span className="text-sm font-semibold">{plural(m.findingTotal, "finding")}</span>
                <ChevronRight aria-hidden="true" className="h-4 w-4 shrink-0 text-muted transition-transform group-open:rotate-90" />
              </span>
              <span className="mt-1 block text-xs text-muted">
                {m.sevRows.map((r) => `${r.n} ${r.label.toLowerCase()}`).join(" · ")}
              </span>
              {m.findingTotal > 0 && (
                <span aria-hidden="true" className="mt-2 flex h-1.5 overflow-hidden rounded-sm bg-raised">
                  {m.sevRows.map((r) => (
                    <span key={r.key} className={cn("block h-1.5", SEV_FILL[r.key])} style={{ width: `${r.pct}%` }} />
                  ))}
                </span>
              )}
            </summary>
            <div role="group" aria-label="Open findings by severity" className="grid grid-cols-[repeat(auto-fill,minmax(7.5rem,1fr))] gap-x-4 pb-2">
              {m.sevRows.map((r) => (
                <button
                  key={r.key}
                  type="button"
                  disabled={!r.n}
                  onClick={() => onNavigate({ tab: "findings", filter: r.key })}
                  className="-mx-1.5 flex min-h-11 items-center gap-2.5 rounded-md border-b border-line px-1.5 text-left text-[13px] enabled:hover:bg-raised disabled:text-muted"
                >
                  <span aria-hidden="true" className={cn("h-2.5 w-2.5 shrink-0 rounded-[3px]", SEV_FILL[r.key])} />
                  <span className="flex-1">{r.label}</span>
                  <span className="font-semibold tabular-nums">{r.n}</span>
                </button>
              ))}
            </div>
          </details>
        </Step>

        <Step n="02" title="What holds up" index={1}>
          {m.strong.length === 0 && <p className="text-sm text-muted">Nothing passes yet.</p>}
          {m.strong.map((r) => (
            <QuietRow key={r.label} row={r} onNavigate={onNavigate} />
          ))}
          {m.ztScore !== null && (
            <>
              <div className={cn(cap, "mb-2 mt-5")}>Zero Trust · {m.ztScore} of 100</div>
              {m.pillars.map((p) => {
                const open = openPillars.has(p.pillar);
                return (
                  <div key={p.pillar} className="border-b border-line">
                    <button
                      type="button"
                      aria-expanded={open}
                      onClick={() => setOpenPillars((s) => toggle(s, p.pillar))}
                      className="-mx-2 flex min-h-11 w-[calc(100%+1rem)] flex-col gap-1 rounded-md px-2 py-2.5 text-left text-sm hover:bg-raised"
                    >
                      <span className="flex justify-between gap-2.5">
                        <span className="flex items-center gap-1.5">
                          <Chevron open={open} />
                          {p.label}
                        </span>
                        <span className="flex items-center gap-2 text-[15px] font-semibold tabular-nums">
                          <span aria-hidden="true" className={cn("h-2 w-2 rounded-full", TONE_FILL[tone(p.score)])} />
                          {p.score}
                        </span>
                      </span>
                      <span className="block h-1 overflow-hidden rounded-sm bg-raised">
                        <span className={cn("block h-1", TONE_FILL[tone(p.score)])} style={{ width: `${p.score}%` }} />
                      </span>
                    </button>
                    {open && (
                      <ul
                        tabIndex={0}
                        aria-label={`${p.label} signals`}
                        className="mb-2.5 max-h-80 overflow-y-auto overscroll-contain rounded-md pr-1"
                      >
                        <li className="pb-2 text-xs text-muted">{p.description}</li>
                        {p.signals.map((g) => (
                          <li
                            key={g.label}
                            className="flex items-start justify-between gap-2.5 border-t border-dashed border-line py-2 text-xs"
                          >
                            <span>
                              <span className="block text-[13px] font-semibold">{g.label}</span>
                              <span className="block text-muted">{g.description}</span>
                              <span className="block">{g.evidence}</span>
                            </span>
                            <span className="flex shrink-0 flex-col items-end gap-1">
                              <span className={cn(pill, SIGNAL_LABEL[g.status][1])}>{SIGNAL_LABEL[g.status][0]}</span>
                              {g.status !== "n/a" && (
                                <span className="whitespace-nowrap text-right">
                                  <span className="block text-[13px] font-bold tabular-nums">{g.score}</span>
                                  <span className="block text-[10px] uppercase tracking-wider text-muted">weight {g.weight}</span>
                                </span>
                              )}
                            </span>
                          </li>
                        ))}
                      </ul>
                    )}
                  </div>
                );
              })}
              <p className="mt-2 text-xs text-muted">
                Posture against{" "}
                <a
                  href="https://learn.microsoft.com/security/zero-trust/zero-trust-overview"
                  target="_blank"
                  rel="noreferrer"
                  className="font-semibold text-acc underline underline-offset-2 hover:text-acc2"
                >
                  Microsoft&apos;s three Zero Trust principles
                </a>
                . Each pillar rolls up 4–5 weighted signals from existing analyzer evidence.
              </p>
            </>
          )}
        </Step>

        <Step n="03" title="Where the risk is" index={2}>
          {m.atRisk.map((r) => (
            <QuietRow key={r.label} row={r} onNavigate={onNavigate} />
          ))}
          {m.personaScore !== null && m.personaMini.length > 0 && (
            <details className="group mt-5 border-y border-line">
              <summary className="flex min-h-11 cursor-pointer list-none items-center justify-between gap-3 rounded-md py-2 text-sm hover:bg-raised [&::-webkit-details-marker]:hidden">
                <span className="font-semibold">Persona coverage</span>
                <span className="flex items-center gap-2 font-semibold tabular-nums">
                  {m.personaScore}%
                  <ChevronRight aria-hidden="true" className="h-4 w-4 text-muted transition-transform group-open:rotate-90" />
                </span>
              </summary>
              <div className="grid grid-cols-[repeat(auto-fill,minmax(170px,1fr))] gap-x-4 gap-y-1.5 pb-3">
                {m.personaMini.map((p) => (
                  <div key={p.key} className="flex items-baseline justify-between gap-2 text-xs">
                    <span className="text-muted">{p.name}</span>
                    <span className={cn("flex items-center gap-1.5 whitespace-nowrap font-semibold", p.na && "text-muted")}>
                      {!p.na && <span aria-hidden="true" className={cn("h-1.5 w-1.5 rounded-full", TONE_FILL[tone(p.score)])} />}
                      {p.na ? "N/A" : `${p.score}%`}
                    </span>
                  </div>
                ))}
              </div>
            </details>
          )}
          {m.baseline && (
            <details className="group border-b border-line">
              <summary className="cursor-pointer list-none rounded-md py-3 hover:bg-raised [&::-webkit-details-marker]:hidden">
                <span className="flex items-center justify-between gap-2">
                  <span className="text-sm font-semibold">Baseline gap</span>
                  <ChevronRight aria-hidden="true" className="h-4 w-4 shrink-0 text-muted transition-transform group-open:rotate-90" />
                </span>
                <span className="mt-1 block text-xs text-muted">
                  {m.baseline.missing} missing · {m.baseline.drift} drift · {m.baseline.tenantOnly} tenant only
                </span>
              </summary>
              <ul className="flex flex-col gap-1.5 pb-3">
                {m.baseline.top.map((e) => (
                  <li key={e.id} className="flex items-baseline gap-2">
                    <span className={cn(pill, "shrink-0", GAP_LABEL[e.kind]?.[1])}>{GAP_LABEL[e.kind]?.[0]}</span>
                    <span className="text-[13px]">{e.what}</span>
                  </li>
                ))}
              </ul>
            </details>
          )}
        </Step>

        <Step n="04" title="What to fix first" sub="Prioritized actions and their projected impact on your score." index={3} dest>
          {m.fix.length === 0 && (
            <p className="text-sm">
              No scored action raises the posture further.{m.also.length > 0 && " The items below still close gaps."}
            </p>
          )}
          <ol>
            {m.fix.map((f, i) => {
              const open = openFixes.has(i);
              return (
                <li key={f.kind + f.key} className={cn(i === 0 ? "-mx-3 rounded-xl border border-acc/30 bg-soft px-3" : "border-b border-line")}>
                  <button
                    type="button"
                    aria-expanded={open}
                    onClick={() => setOpenFixes((s) => toggle(s, i))}
                    className="flex min-h-11 w-full items-start gap-3 py-2.5 text-left"
                  >
                    <span
                      className={cn(
                        "flex h-[22px] w-[22px] shrink-0 items-center justify-center rounded-full border text-xs font-bold",
                        i === 0 ? "border-acc bg-acc text-onacc" : "border-line2"
                      )}
                    >
                      {i + 1}
                    </span>
                    <span className="min-w-0 flex-1">
                      {i === 0 && <span className="mb-1 block text-[11px] font-bold uppercase tracking-wider text-acc">Next step</span>}
                      <span className="block text-sm font-semibold">{f.title}</span>
                      <span className="mt-0.5 block text-xs font-semibold text-acc">
                        +{plural(f.gain, "point")}, then {f.score} · grade {f.grade}
                      </span>
                    </span>
                    <Chevron open={open} />
                  </button>
                  {open && (
                    <div className="pb-3 pl-[34px]">
                      {f.note && <p className="mb-2 text-[13px] leading-relaxed text-muted">{f.note}</p>}
                      <button
                        type="button"
                        onClick={() => onNavigate(f.link)}
                        className={cn(
                          "inline-flex min-h-11 items-center gap-1.5 rounded-[10px] px-3.5 text-[13px] font-semibold",
                          i === 0 ? "bg-acc text-onacc hover:opacity-90" : "border border-line bg-panel hover:border-line2"
                        )}
                      >
                        {f.kind === "severity" ? `Open ${f.key} findings` : "Open CIS"} →
                      </button>
                    </div>
                  )}
                </li>
              );
            })}
          </ol>
          {m.fix.length > 0 && (
            <p className="mt-3 text-xs text-muted">Points: posture score after each step.</p>
          )}
          {m.also.length > 0 && (
            <div className="mt-3.5 border-t border-line">
              <button
                type="button"
                aria-expanded={showAlso}
                onClick={() => setShowAlso(!showAlso)}
                className="-mx-2 flex min-h-11 w-[calc(100%+1rem)] items-center justify-between gap-3 rounded-md px-2 py-2.5 text-left text-sm hover:bg-raised"
              >
                <span className="flex items-center gap-2">
                  <Chevron open={showAlso} />
                  Also on the list
                </span>
                <span className="text-[15px] font-semibold tabular-nums">{plural(m.also.length, "item")}</span>
              </button>
              {showAlso && (
                <>
                  <p className="mb-1.5 text-xs text-muted">Not scored here.</p>
                  {m.also.map((x, i) => (
                    <button
                      key={i}
                      type="button"
                      onClick={() => onNavigate(x.link)}
                      className="-mx-2 flex min-h-11 w-[calc(100%+1rem)] flex-col gap-0.5 rounded-md border-b border-line px-2 py-2.5 text-left text-sm hover:bg-raised"
                    >
                      <span className="font-semibold">{x.title}</span>
                      <span className="text-xs text-muted">{x.detail}</span>
                    </button>
                  ))}
                </>
              )}
            </div>
          )}
        </Step>
      </div>
    </div>
  );
}
