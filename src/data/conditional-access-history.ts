import history from "./conditional-access-history.json";

export interface ConditionalAccessHistoryEntry {
  year: number;
  feature: string;
  suppliedStatus: string;
  sourceUrl?: string;
  evidenceDate?: string;
  dateMeaning?: string;
}

export const CONDITIONAL_ACCESS_HISTORY: readonly ConditionalAccessHistoryEntry[] = [
  ...history,
  {
    year: 2026,
    feature: "Assistive agent protections for Conditional Access",
    suppliedStatus: "Preview documented by Microsoft; preview launch and GA dates unverified.",
    sourceUrl: "https://learn.microsoft.com/en-us/entra/identity/conditional-access/policy-assistive-agents",
    evidenceDate: "2026-12-15",
    dateMeaning: "Microsoft documentation first committed on this date; not a verified feature release date.",
  },
];

export function searchConditionalAccessHistory(query: string, year?: number, limit = 10) {
  if (year !== undefined && (!Number.isInteger(year) || year < 2016 || year > 2026)) {
    throw new Error("History year must be an integer from 2016 through 2026.");
  }
  if (!Number.isInteger(limit) || limit < 1 || limit > 50) {
    throw new Error("History result limit must be an integer from 1 through 50.");
  }
  const normalize = (value: string) => value.toLowerCase().replace(/[^a-z0-9]+/g, " ").trim();
  const keyword = normalize(query);
  const matches = CONDITIONAL_ACCESS_HISTORY.filter((entry) => (year === undefined || entry.year === year) &&
    normalize(`${entry.feature} ${entry.suppliedStatus}`).includes(keyword));
  return {
    total: matches.length,
    entries: matches.slice(0, limit),
    source: "CA History: supplied presentation conversion, July 29, 2026, plus individually sourced entries where identified.",
    evidenceBoundary: "Presentation years are speaker recollection, not official release dates. Individually sourced entries explain their evidence date; documentation dates are not launch dates. Current Microsoft guidance takes precedence. No policy grading is changed.",
  };
}
