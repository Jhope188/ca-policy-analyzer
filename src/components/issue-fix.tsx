import { CheckCircle2, XCircle } from "lucide-react";
import { plain } from "./plain-text";

// First sentence, then the rest. Splits only before a capital, so "e.g. foo" stays whole.
function lead(text: string): [string, string] {
  const m = text.match(/^(.+?[.!?])\s+(?=[A-Z"(])/);
  return m ? [m[1], text.slice(m[0].length)] : [text, ""];
}

// "Intro: 1) do a, 2) do b. Outro" -> intro, steps, outro. Fewer than two steps -> null.
function steps(text: string): { intro: string; items: string[]; outro: string } | null {
  const parts = text.split(/\s(?=\d\)\s)/);
  if (parts.length < 3) return null;
  const items = parts.slice(1).map((p) => p.replace(/^\d\)\s+/, "").replace(/,\s*$/, ""));
  const [last, outro] = lead(items[items.length - 1]);
  items[items.length - 1] = last;
  return { intro: parts[0], items, outro };
}

// Engine text marks a few names as **bold**.
function rich(text: string) {
  return text.split(/\*\*(.+?)\*\*/g).map((t, i) => (i % 2 ? <strong key={i} className="font-semibold text-ink">{t}</strong> : t));
}

/** A finding's description and recommendation, with positive indicators for coverage. */
export function IssueFix({ description, recommendation, isCoverage = false }: { description: string; recommendation: string; isCoverage?: boolean }) {
  const [first, rest] = lead(plain(description));
  const rec = plain(recommendation);
  const list = steps(rec);
  return (
    <div className="grid gap-2 md:grid-cols-2">
      <div className="flex min-w-0 gap-2.5 rounded-lg bg-raised p-3">
        {isCoverage
          ? <CheckCircle2 aria-label="Coverage" className="mt-0.5 h-4 w-4 shrink-0 text-fill-good" />
          : <XCircle aria-label="Issue" className="mt-0.5 h-4 w-4 shrink-0 text-fill-bad" />}
        <div className="min-w-0 text-sm text-ink2">
          <p>{rich(first)}</p>
          {rest && (
            <details className="mt-1 text-[13px] text-muted">
              <summary data-added="details-toggle" className="cursor-pointer text-xs font-medium text-acc">Details</summary>
              <p className="mt-1">{rich(rest)}</p>
            </details>
          )}
        </div>
      </div>
      <div className="flex min-w-0 gap-2.5 rounded-lg bg-raised p-3">
        <CheckCircle2 aria-label={isCoverage ? "Guidance" : "Fix"} className="mt-0.5 h-4 w-4 shrink-0 text-fill-good" />
        <div className="min-w-0 text-sm text-ink2 [overflow-wrap:anywhere]">
          {list ? (
            <>
              <p>{rich(list.intro)}</p>
              <ol className="mt-1.5 space-y-1">
                {list.items.map((s, i) => (
                  <li key={i} className="flex gap-2">
                    <span className="mt-px inline-flex h-5 w-5 shrink-0 items-center justify-center rounded-full bg-panel text-[11px] font-semibold tabular-nums text-muted">
                      {i + 1}
                    </span>
                    <span>{rich(s)}</span>
                  </li>
                ))}
              </ol>
              {list.outro && <p className="mt-1.5 text-[13px] text-muted">{rich(list.outro)}</p>}
            </>
          ) : (
            <p>{rich(rec)}</p>
          )}
        </div>
      </div>
    </div>
  );
}
