"use client";

import { useMemo, useSyncExternalStore } from "react";
import { applyConfirmations, type AnalysisResult, type Finding } from "@/lib/analyzer";
import type { TenantContext } from "@/lib/graph-client";
import { CONFIRMED_PROTECTIONS_KEY } from "./storage-keys";

const listeners = new Set<() => void>();
let value: string | null = null;

function read(): string {
  if (value === null) {
    try {
      value = localStorage.getItem(CONFIRMED_PROTECTIONS_KEY) ?? "[]";
    } catch {
      value = "[]";
    }
  }
  return value;
}

function parse(stored: string): string[] {
  try {
    const parsed: unknown = JSON.parse(stored);
    return Array.isArray(parsed) ? parsed.filter((k): k is string => typeof k === "string") : [];
  } catch {
    return [];
  }
}

function toggle(key: string) {
  const keys = parse(read());
  value = JSON.stringify(keys.includes(key) ? keys.filter((k) => k !== key) : [...keys, key]);
  try {
    localStorage.setItem(CONFIRMED_PROTECTIONS_KEY, value);
  } catch {
    // Storage can be blocked; confirmations then last for this page only.
  }
  listeners.forEach((listener) => listener());
}

function subscribe(listener: () => void) {
  listeners.add(listener);
  return () => void listeners.delete(listener);
}

/** The analysis re-scored with the protection policies the user confirmed. */
export function useConfirmedResult(context: TenantContext | null, result: AnalysisResult | null): AnalysisResult | null {
  const stored = useSyncExternalStore(subscribe, read, () => "[]");
  return useMemo(
    () => (context && result ? applyConfirmations(context, result, parse(stored)) : result),
    [context, result, stored]
  );
}

export function ConfirmProtection({ finding, label }: { finding: Finding; label?: string }) {
  const { confirmKey, confirmed } = finding;
  if (!confirmKey) return null;
  return (
    <button
      type="button"
      onClick={() => toggle(confirmKey)}
      className="inline-flex min-h-11 items-center rounded-full border border-line bg-panel px-4 text-xs font-semibold text-ink transition-colors hover:border-line2"
    >
      {confirmed ? "Undo confirmation" : "Confirm intentional"}
      {label && `: ${label}`}
    </button>
  );
}
