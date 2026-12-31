"use client";

import { useSyncExternalStore } from "react";
import { PLAN_PREFIX_KEY } from "./storage-keys";

const listeners = new Set<() => void>();
let value: string | null = null;

function read(): string {
  if (value === null) {
    try {
      value = localStorage.getItem(PLAN_PREFIX_KEY) ?? "";
    } catch {
      value = "";
    }
  }
  return value;
}

function write(next: string) {
  value = next;
  try {
    localStorage.setItem(PLAN_PREFIX_KEY, next);
  } catch {
    // Storage can be blocked; the prefix then lasts for this page only.
  }
  listeners.forEach((listener) => listener());
}

function subscribe(listener: () => void) {
  listeners.add(listener);
  return () => void listeners.delete(listener);
}

/** The company prefix the user puts in front of suggested plan names. */
export function usePlanPrefix(): [string, (next: string) => void] {
  return [useSyncExternalStore(subscribe, read, () => ""), write];
}
