import { CheckCircle2, Info } from "lucide-react";
import { plain } from "./plain-text";

// Keep quoted names, code, parentheticals and common abbreviations together.
function sentences(text: string): string[] {
  const result: string[] = [];
  let start = 0;
  let quoted = false;
  let code = false;
  let bold = false;
  let parentheses = 0;
  for (let i = 0; i < text.length; i++) {
    const char = text[i];
    if (text.slice(i, i + 2) === "**") { bold = !bold; i++; continue; }
    if (char === "`") { code = !code; continue; }
    if (code) continue;
    if (char === '"') { quoted = !quoted; continue; }
    if (quoted) continue;
    if (char === "(") { parentheses++; continue; }
    if (char === ")") { parentheses = Math.max(0, parentheses - 1); continue; }
    if (bold || parentheses || !/[.!?]/.test(char) || !/\s/.test(text[i + 1] ?? "")) continue;
    if (!/^\s+["(]?[A-Z]/.test(text.slice(i + 1))) continue;
    const segment = text.slice(start, i + 1).trim();
    if (/\b(?:e\.g|i\.e|etc|vs|Mr|Mrs|Ms|Dr|Inc|Ltd|No)\.$/i.test(segment) ||
        /(?:\b[A-Z]\.){2,}$/i.test(segment)) continue;
    result.push(segment);
    start = i + 1;
  }
  const tail = text.slice(start).trim();
  if (tail) result.push(tail);
  return result;
}

function guidanceItems(text: string): string[] {
  return sentences(text).flatMap((sentence) =>
    /(?:^|\s)1\)\s/.test(sentence) && /(?:^|\s)2\)\s/.test(sentence)
      ? sentence.split(/\s+(?=\d+\)\s)/)
      : [sentence]
  );
}

// Engine text marks a few names as **bold**.
function rich(text: string) {
  return text.split(/\*\*(.+?)\*\*/g).map((t, i) => (i % 2 ? <strong key={i} className="font-semibold text-ink">{t}</strong> : t));
}

/** A finding's description and recommendation, with positive indicators for coverage. */
export function IssueFix({ description, recommendation, isCoverage = false }: { description: string; recommendation: string; isCoverage?: boolean }) {
  const evidence = sentences(plain(description));
  const guidance = guidanceItems(plain(recommendation));
  const [summary, ...details] = evidence;
  return (
    <div className="space-y-3">
      {summary && details.length > 0 && (
        <div className="flex gap-2.5 rounded-lg border border-line bg-raised p-3">
          {isCoverage
            ? <CheckCircle2 aria-label="Coverage" className="mt-0.5 h-4 w-4 shrink-0 text-fill-good" />
            : <Info aria-label="Issue" className="mt-0.5 h-4 w-4 shrink-0 text-sev-medium" />}
          <div className="min-w-0 text-sm text-ink2 [overflow-wrap:anywhere]">
            <p className="mb-1 font-semibold text-ink">{isCoverage ? "Coverage" : "Why this needs a review"}</p>
            <p>{rich(summary)}</p>
          </div>
        </div>
      )}
      <div className="grid gap-3 md:grid-cols-2">
        <div className="min-w-0 rounded-lg border border-line bg-panel p-4">
          <div className="mb-3 flex items-center gap-2 text-sm font-semibold text-ink">
            {details.length === 0 && (isCoverage
              ? <CheckCircle2 aria-label="Coverage" className="h-4 w-4 shrink-0 text-fill-good" />
              : <Info aria-label="Issue" className="h-4 w-4 shrink-0 text-sev-medium" />)}
            {isCoverage ? "Coverage details" : "What we found"}
          </div>
          <ul className="list-disc space-y-2 pl-5 text-sm text-ink2 [overflow-wrap:anywhere] marker:text-muted">
            {(details.length ? details : evidence).map((item, i) => <li key={i}>{rich(item)}</li>)}
          </ul>
        </div>
        <div className="min-w-0 rounded-lg border border-line bg-panel p-4">
          <div className="mb-3 flex items-center gap-2 text-sm font-semibold text-ink">
            <CheckCircle2 aria-label={isCoverage ? "Guidance" : "Fix"} className="h-4 w-4 shrink-0 text-fill-good" />
            {isCoverage ? "Guidance" : "Recommended next steps"}
          </div>
          <ul className="list-disc space-y-2 pl-5 text-sm text-ink2 [overflow-wrap:anywhere] marker:text-muted">
            {guidance.map((item, i) => <li key={i}>{rich(item)}</li>)}
          </ul>
        </div>
      </div>
    </div>
  );
}
