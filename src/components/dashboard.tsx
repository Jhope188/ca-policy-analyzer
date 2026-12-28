"use client";

import { useEffect, useRef, useState } from "react";
import { ArrowRight, ChevronRight } from "lucide-react";
import { cn } from "@/lib/utils";
import { pct, plural, tone, type DashLink, type DashModel } from "./dashboard-model";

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

const pill = "inline-block whitespace-nowrap rounded-full px-2.5 py-0.5 text-[11px] font-semibold";

type Nav = (link: DashLink) => void;

const Chevron = ({ open }: { open: boolean }) => (
  <ChevronRight aria-hidden="true" className={cn("h-3.5 w-3.5 shrink-0 transition-transform", open && "rotate-90")} />
);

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
      <span className="mr-1 text-[13px] text-muted">Licenses</span>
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

const card = "rounded-2xl border border-line bg-panel";

/** One collapsible detail section: the summary row carries the headline figure. */
function Section({ title, value, children }: { title: string; value?: string; children: React.ReactNode }) {
  const [open, setOpen] = useState(false);
  return (
    <div className="border-b border-line last:border-b-0">
      <button
        type="button"
        aria-expanded={open}
        onClick={() => setOpen(!open)}
        className="flex min-h-14 w-full items-center justify-between gap-3 px-5 text-left hover:bg-raised"
      >
        <span className="flex items-center gap-2 text-[15px] font-semibold">
          <Chevron open={open} />
          {title}
        </span>
        {value && <span className="text-sm tabular-nums text-muted">{value}</span>}
      </button>
      {open && <div className="px-5 pb-5 pl-[42px]">{children}</div>}
    </div>
  );
}

function Bar({ parts, label }: { parts: { key: string; pct: number; fill: string }[]; label: string }) {
  return (
    <div role="img" aria-label={label} className="flex h-1.5 overflow-hidden rounded-full bg-raised">
      {parts.map((p) => (
        <span key={p.key} className={cn("block h-1.5", p.fill)} style={{ width: `${p.pct}%` }} />
      ))}
    </div>
  );
}

function Tile({
  title,
  value,
  sub,
  bar,
  onClick,
}: {
  title: string;
  value: string;
  sub?: string;
  bar?: React.ReactNode;
  onClick: () => void;
}) {
  return (
    <button type="button" onClick={onClick} className={cn(card, "flex flex-col gap-1.5 p-5 text-left hover:border-line2")}>
      <span className="text-[13px] text-muted">{title}</span>
      <span className="text-[26px] font-semibold tracking-[-0.03em] tabular-nums">{value}</span>
      {bar}
      {sub && <span className="text-[13px] text-ink2">{sub}</span>}
    </button>
  );
}

const fixAction = (kind: string, key: string) => (kind === "severity" ? `Open ${key} findings` : "Open CIS controls");

export function Dashboard({
  model: m,
  tenantName,
  onNavigate,
}: {
  model: DashModel;
  tenantName: string;
  onNavigate: Nav;
}) {
  const [openPillars, setOpenPillars] = useState<Set<string>>(new Set());
  const togglePillar = (key: string) =>
    setOpenPillars((s) => {
      const next = new Set(s);
      if (next.has(key)) next.delete(key);
      else next.add(key);
      return next;
    });
  const scoreTone = tone(m.score);
  const next = m.fix[0];
  const sev = Object.fromEntries(m.sevRows.map((r) => [r.key, r.n]));
  const actionable = m.sevRows.filter((r) => r.key !== "info");
  const notEnforced = m.statusRows.filter((r) => r.key !== "on" && r.n > 0);
  const urgent = [sev.critical && `${sev.critical} critical`, sev.high && `${sev.high} high`].filter(Boolean).join(", ");

  return (
    <div className="mx-auto flex max-w-5xl flex-col gap-6">
      <div className="flex flex-wrap items-center justify-between gap-x-6 gap-y-2">
        <h1 className="text-2xl font-semibold tracking-[-0.02em]">{tenantName}</h1>
        <LicenseLights model={m} />
      </div>

      {/* Score and the single highest-value next step */}
      <div className="grid gap-4 md:grid-cols-[minmax(0,2fr)_minmax(0,3fr)]">
        <section aria-labelledby="dash-score" className={cn(card, "flex flex-col justify-center p-6")}>
          <h2 id="dash-score" className="text-[13px] text-muted">
            Posture score
          </h2>
          <div className="mt-2 flex items-end gap-3">
            <span className={cn("text-[80px] font-semibold leading-[0.85] tracking-[-0.06em]", TONE_BIG[scoreTone])}>{m.score}</span>
            <span className="pb-1">
              <span className="block text-[13px] text-muted">out of 100</span>
              {m.grade && <span className="block text-xl font-bold">Grade {m.grade}</span>}
            </span>
          </div>
        </section>

        <section aria-labelledby="dash-next" className="flex flex-col gap-3 rounded-2xl bg-soft p-6">
          <h2 id="dash-next" className="flex items-center gap-2 text-[13px] text-muted">
            {next && (
              <span className="flex h-5 w-5 items-center justify-center rounded-full bg-acc text-[11px] font-bold text-onacc">1</span>
            )}
            Next step{m.fix.length > 1 ? `, 1 of ${m.fix.length}` : ""}
          </h2>
          {next ? (
            <>
              <div>
                <p className="text-xl font-semibold tracking-[-0.02em]">{next.title}</p>
                <p className="mt-1 text-sm font-semibold text-acc">
                  +{plural(next.gain, "point")}, score {next.score}, grade {next.grade}
                </p>
              </div>
              {next.note && <p className="line-clamp-2 text-[13px] leading-relaxed text-ink2">{next.note}</p>}
              <button
                type="button"
                onClick={() => onNavigate(next.link)}
                className="mt-1 inline-flex min-h-11 w-fit items-center gap-2 rounded-xl bg-acc px-4 text-sm font-semibold text-onacc hover:opacity-90"
              >
                {fixAction(next.kind, next.key)}
                <ArrowRight aria-hidden="true" className="h-4 w-4" />
              </button>
            </>
          ) : (
            <p className="text-sm">No scored step raises the score further.</p>
          )}
        </section>
      </div>

      {/* Headline measures, each opening its own tab */}
      <div className="grid grid-cols-2 gap-4 lg:grid-cols-4">
        <Tile
          title="Policies enforced"
          value={`${m.statusRows[0].n} of ${m.total}`}
          sub={notEnforced.length ? notEnforced.map((r) => `${r.n} ${r.label.toLowerCase()}`).join(", ") : "All enforced"}
          bar={
            <Bar
              label={m.statusRows.map((r) => `${r.n} ${r.label.toLowerCase()}`).join(", ")}
              parts={m.statusRows.map((r) => ({ key: r.key, pct: r.pct, fill: STATUS_FILL[r.key] }))}
            />
          }
          onClick={() => onNavigate({ tab: "policies" })}
        />
        <Tile
          title="Findings needing action"
          value={String(actionable.reduce((n, r) => n + r.n, 0))}
          sub={urgent || "No critical or high"}
          bar={
            <Bar
              label={actionable.map((r) => `${r.n} ${r.key}`).join(", ")}
              parts={actionable.map((r) => ({ key: r.key, pct: pct(r.n, actionable.reduce((n, x) => n + x.n, 0)), fill: SEV_FILL[r.key] }))}
            />
          }
          onClick={() => onNavigate({ tab: "findings" })}
        />
        {m.cisCounts && (
          <Tile
            title="CIS controls passing"
            value={`${m.cisCounts.pass} of ${m.cisCounts.scored}`}
            sub={m.cisCounts.fail ? `${m.cisCounts.fail} failing` : "None failing"}
            onClick={() => onNavigate({ tab: "cis", filter: m.cisCounts!.fail ? "fail" : undefined })}
          />
        )}
        {m.templateCounts && (
          <Tile
            title="Templates in place"
            value={`${m.templateCounts.present} of ${m.templateCounts.scored}`}
            sub={`${m.templateCounts.missing} missing, ${m.templateCounts.partial} partial`}
            onClick={() => onNavigate({ tab: "templates", filter: m.templateCounts!.missing ? "missing" : undefined })}
          />
        )}
      </div>

      {m.fix.length > 1 && (
        <section aria-labelledby="dash-plan" className={card}>
          <h2 id="dash-plan" className="px-5 pb-1 pt-5 text-[15px] font-semibold">
            Fix plan
          </h2>
          <ol className="px-2 pb-2">
            {m.fix.map((f, i) => (
              <li key={f.kind + f.key}>
                <button
                  type="button"
                  onClick={() => onNavigate(f.link)}
                  aria-label={`${f.title}: ${fixAction(f.kind, f.key)}`}
                  className="flex min-h-12 w-full items-center gap-3 rounded-lg px-3 text-left hover:bg-raised"
                >
                  <span
                    className={cn(
                      "flex h-6 w-6 shrink-0 items-center justify-center rounded-full border text-xs font-bold",
                      i === 0 ? "border-acc bg-acc text-onacc" : "border-line2"
                    )}
                  >
                    {i + 1}
                  </span>
                  <span className="min-w-0 flex-1 text-sm">
                    {f.title}
                    {i === 0 && <span className="ml-2 rounded-full bg-soft px-2 py-0.5 text-[11px] font-semibold text-acc">Next</span>}
                  </span>
                  <span className="whitespace-nowrap text-[13px] font-semibold tabular-nums text-acc">
                    +{plural(f.gain, "point")}
                  </span>
                  <ChevronRight aria-hidden="true" className="h-4 w-4 shrink-0 text-muted" />
                </button>
              </li>
            ))}
          </ol>
        </section>
      )}

      {/* Detail behind the score, closed by default */}
      <div className={card}>
        {m.parts.length > 0 && (
          <Section title="Score breakdown" value={`${m.score} of 100`}>
            <div className="flex flex-col gap-3">
              {m.parts.map((p) => (
                <div key={p.label}>
                  <div className="flex justify-between gap-2.5 text-[13px]">
                    <span>{p.label}</span>
                    <span className="font-semibold tabular-nums">
                      {p.v} of {p.max}
                    </span>
                  </div>
                  <div className="mt-1 h-1 overflow-hidden rounded-full bg-raised">
                    <div className={cn("h-1", TONE_FILL[tone(p.pct)])} style={{ width: `${p.pct}%` }} />
                  </div>
                </div>
              ))}
            </div>
            <div className="mt-4 flex flex-col gap-1.5 text-[13px] leading-relaxed text-ink2">
              <p>Grade A from 90, B from 80, C from 65, D from 50, F below 50.</p>
              <p>
                <strong>CIS alignment, 50 points.</strong> Passing CIS Conditional Access controls. Level 1 weighs three times level 2,
                a manual check counts half, and N/A controls are left out.
              </p>
              <p>
                <strong>Template coverage, 25 points.</strong> Priority-weighted coverage of the template library: critical 3,
                recommended 2, optional 1. A partial match counts half.
              </p>
              <p>
                <strong>Configuration quality, 25 points.</strong> Starts at 25. Each critical finding takes 5 (at most 15), high 1.5
                (at most 10), medium 0.5 (at most 8) and low 0.25 (at most 3).
              </p>
            </div>
          </Section>
        )}

        {m.ztScore !== null && (
          <Section title="Zero Trust pillars" value={`${m.ztScore} of 100`}>
            {m.pillars.map((p) => {
              const open = openPillars.has(p.pillar);
              return (
                <div key={p.pillar} className="border-b border-line last:border-b-0">
                  <button
                    type="button"
                    aria-expanded={open}
                    onClick={() => togglePillar(p.pillar)}
                    className="flex min-h-11 w-full items-center justify-between gap-2.5 py-2 text-left text-sm hover:text-acc"
                  >
                    <span className="flex items-center gap-1.5">
                      <Chevron open={open} />
                      {p.label}
                    </span>
                    <span className="flex items-center gap-2 font-semibold tabular-nums">
                      <span aria-hidden="true" className={cn("h-2 w-2 rounded-full", TONE_FILL[tone(p.score)])} />
                      {p.score}
                    </span>
                  </button>
                  {open && (
                    <ul aria-label={`${p.label} signals`} className="mb-2.5 pl-5">
                      <li className="pb-2 text-xs text-muted">{p.description}</li>
                      {p.signals.map((g) => (
                        <li key={g.label} className="flex items-start justify-between gap-2.5 border-t border-line py-2 text-xs">
                          <span>
                            <span className="block text-[13px] font-semibold">{g.label}</span>
                            <span className="block text-muted">{g.evidence}</span>
                          </span>
                          <span className={cn(pill, "shrink-0", SIGNAL_LABEL[g.status][1])}>{SIGNAL_LABEL[g.status][0]}</span>
                        </li>
                      ))}
                    </ul>
                  )}
                </div>
              );
            })}
            <p className="mt-2 text-xs text-muted">
              Scored against{" "}
              <a
                href="https://learn.microsoft.com/security/zero-trust/zero-trust-overview"
                target="_blank"
                rel="noreferrer"
                className="font-semibold text-acc underline underline-offset-2 hover:text-acc2"
              >
                Microsoft&apos;s Zero Trust principles
              </a>
              .
            </p>
          </Section>
        )}

        {m.personaScore !== null && m.personaMini.length > 0 && (
          <Section title="Persona coverage" value={`${m.personaScore}%`}>
            <div className="grid grid-cols-[repeat(auto-fill,minmax(200px,1fr))] gap-x-6 gap-y-2">
              {m.personaMini.map((p) => (
                <div key={p.key} className="flex items-baseline justify-between gap-2 text-[13px]">
                  <span>{p.name}</span>
                  <span className={cn("flex items-center gap-1.5 whitespace-nowrap font-semibold tabular-nums", p.na && "text-muted")}>
                    {!p.na && <span aria-hidden="true" className={cn("h-1.5 w-1.5 rounded-full", TONE_FILL[tone(p.score)])} />}
                    {p.na ? "N/A" : `${p.score}%`}
                  </span>
                </div>
              ))}
            </div>
            <button type="button" onClick={() => onNavigate({ tab: "personas" })} className="mt-3 text-[13px] font-semibold text-acc hover:underline">
              Open personas
            </button>
          </Section>
        )}

        {m.baseline && (
          <Section title="Baseline gap" value={`${m.baseline.missing} missing, ${m.baseline.drift} drift`}>
            <ul className="flex flex-col gap-2">
              {m.baseline.top.map((e) => (
                <li key={e.id} className="flex items-baseline gap-2">
                  <span className={cn(pill, "shrink-0", GAP_LABEL[e.kind]?.[1])}>{GAP_LABEL[e.kind]?.[0]}</span>
                  <span className="text-[13px]">{e.what}</span>
                </li>
              ))}
            </ul>
            <button type="button" onClick={() => onNavigate({ tab: "baseline" })} className="mt-3 text-[13px] font-semibold text-acc hover:underline">
              Open baseline gap
            </button>
          </Section>
        )}

        {m.also.length > 0 && (
          <Section title="Unscored gaps" value={plural(m.also.length, "item")}>
            {m.also.map((x, i) => (
              <button
                key={i}
                type="button"
                onClick={() => onNavigate(x.link)}
                className="flex min-h-11 w-full flex-col gap-0.5 border-b border-line py-2 text-left text-sm last:border-b-0 hover:text-acc"
              >
                <span className="font-semibold">{x.title}</span>
                <span className="text-xs text-muted">{x.detail}</span>
              </button>
            ))}
          </Section>
        )}

        {m.exclusionChecks > 0 && (
          <button
            type="button"
            onClick={() => onNavigate({ tab: "ms-learn" })}
            className="flex min-h-14 w-full items-center justify-between gap-3 px-5 text-left hover:bg-raised"
          >
            <span className="flex items-center gap-2 text-[15px] font-semibold">
              <ChevronRight aria-hidden="true" className="h-3.5 w-3.5 shrink-0" />
              Documented exclusions
            </span>
            <span className="text-sm tabular-nums text-muted">{plural(m.exclusionChecks, "check")}</span>
          </button>
        )}
      </div>
    </div>
  );
}
