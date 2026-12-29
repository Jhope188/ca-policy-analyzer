"use client";

import { useEffect, useState } from "react";
import { Moon, Shield, Sun, type LucideIcon } from "lucide-react";
import { cn } from "@/lib/utils";
import { THEME_KEY } from "./storage-keys";

type Theme = "system" | "light" | "dark";

function handleStorageError(error: unknown) {
  if (!(error instanceof DOMException) || !["SecurityError", "QuotaExceededError"].includes(error.name)) {
    throw error;
  }
  console.warn("Theme preferences cannot be saved. Using the current page only.");
}

// Same key and rule as the pre-paint script in app/layout.tsx.

function applyTheme(theme: Theme) {
  const dark =
    theme === "dark" ||
    (theme === "system" && window.matchMedia("(prefers-color-scheme: dark)").matches);
  const c = document.documentElement.classList;
  c.toggle("dark", dark);
  c.toggle("light", !dark);
}

const OPTIONS: [Theme, string, LucideIcon][] = [
  ["system", "Auto", Shield],
  ["dark", "Dark", Moon],
  ["light", "Light", Sun],
];

export function ThemeToggle() {
  // null until mounted: the page is statically exported, so there is no
  // localStorage while it prerenders and no pressed state to show yet.
  const [theme, setTheme] = useState<Theme | null>(null);

  useEffect(() => {
    let saved: string | null = null;
    try {
      saved = localStorage.getItem(THEME_KEY);
    } catch (error) {
      handleStorageError(error);
    }
    const initial = saved === "light" || saved === "dark" ? saved : "system";
    applyTheme(initial);
    // eslint-disable-next-line react-hooks/set-state-in-effect -- storage is client-only; read once after mount
    setTheme(initial);
  }, []);

  useEffect(() => {
    if (theme !== "system") return;
    const mq = window.matchMedia("(prefers-color-scheme: dark)");
    const onChange = () => applyTheme("system");
    mq.addEventListener("change", onChange);
    return () => mq.removeEventListener("change", onChange);
  }, [theme]);

  const pick = (next: Theme) => {
    setTheme(next);
    applyTheme(next);
    try {
      localStorage.setItem(THEME_KEY, next);
    } catch (error) {
      handleStorageError(error);
    }
  };

  return (
    <div role="group" aria-label="Theme" className="inline-flex shrink-0 items-center gap-1 rounded-xl border border-line bg-panel p-1">
      {OPTIONS.map(([key, label, Icon]) => (
        <button
          key={key}
          type="button"
          aria-label={label}
          title={key === "system" ? "Auto: follow device theme" : label}
          aria-pressed={theme === key}
          onClick={() => pick(key)}
          className={cn(
            "inline-flex h-[45px] w-[45px] shrink-0 items-center justify-center rounded-lg transition-colors focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-acc",
            theme === key
              ? "bg-bg text-ink shadow-sm"
              : "text-muted hover:bg-bg hover:text-ink"
          )}
        >
          <Icon className="h-5 w-5" aria-hidden="true" />
        </button>
      ))}
    </div>
  );
}
