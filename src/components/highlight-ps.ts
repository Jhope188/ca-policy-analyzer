// Minimal PowerShell highlighter for the script preview. It only wraps the source in
// tokens and never drops or changes a character (scripts/check-ps-highlight.ts checks
// that against the real script).
// ponytail: regex tokenizer, not a parser; nested quotes inside "$( )" may color oddly.
// Swap for shiki at build time if the preview ever needs exact PowerShell grammar.

export type PsToken = { text: string; kind?: "comment" | "string" | "variable" | "cmdlet" | "keyword" | "parameter" | "type" | "number" };

const TOKEN = new RegExp(
  [
    String.raw`(?<comment><#[\s\S]*?#>|#[^\n]*)`,
    String.raw`(?<string>'(?:[^']|'')*'|"(?:[^"\x60]|\x60[\s\S])*")`,
    String.raw`(?<variable>\$(?:\{[^}]*\}|[A-Za-z_][\w:]*|[$?^_]))`,
    String.raw`(?<cmdlet>\b[A-Z][a-z]+-[A-Z][A-Za-z]+\b)`,
    String.raw`(?<keyword>\b(?:function|param|if|elseif|else|foreach|for|while|try|catch|finally|throw|return|continue|break|in)\b)`,
    String.raw`(?<parameter>(?<![\w-])-[A-Za-z]\w*)`,
    String.raw`(?<type>\[[A-Za-z][\w.]*(?:\[[\w.,\s]*\])?\])`,
    String.raw`(?<number>\b\d+\b)`,
  ].join("|"),
  "g"
);

export function highlightPowerShell(source: string): PsToken[] {
  const tokens: PsToken[] = [];
  let last = 0;
  for (const m of source.matchAll(TOKEN)) {
    if (m.index > last) tokens.push({ text: source.slice(last, m.index) });
    const kind = Object.entries(m.groups ?? {}).find(([, v]) => v !== undefined)?.[0] as PsToken["kind"];
    tokens.push({ text: m[0], kind });
    last = m.index + m[0].length;
  }
  if (last < source.length) tokens.push({ text: source.slice(last) });
  return tokens;
}
