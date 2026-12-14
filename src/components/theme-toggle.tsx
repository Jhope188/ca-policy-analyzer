"use client";

import { useEffect, useState } from "react";
import { cn } from "@/lib/utils";
import { THEME_KEY } from "./storage-keys";

type Theme = "system" | "light" | "dark";

// Same key and rule as the pre-paint script in app/layout.tsx.

function applyTheme(theme: Theme) {
  const dark =
    theme === "dark" ||
    (theme === "system" && window.matchMedia("(prefers-color-scheme: dark)").matches);
  const c = document.documentElement.classList;
  c.toggle("dark", dark);
  c.toggle("light", !dark);
}

const OPTIONS: [Theme, string][] = [
  ["system", "Auto"],
  ["light", "Light"],
  ["dark", "Dark"],
];

export function ThemeToggle() {
  // null until mounted: the page is statically exported, so there is no
  // localStorage while it prerenders and no pressed state to show yet.
  const [theme, setTheme] = useState<Theme | null>(null);

  useEffect(() => {
    const saved = localStorage.getItem(THEME_KEY);
    // eslint-disable-next-line react-hooks/set-state-in-effect -- storage is client-only; read once after mount
    setTheme(saved === "light" || saved === "dark" ? saved : "system");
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
    localStorage.setItem(THEME_KEY, next);
    applyTheme(next);
  };

  return (
    <div role="group" aria-label="Theme" className="flex gap-1">
      {OPTIONS.map(([key, label]) => (
        <button
          key={key}
          type="button"
          aria-pressed={theme === key}
          onClick={() => pick(key)}
          className={cn(
            "min-h-11 rounded-full border px-3.5 text-[13px] font-semibold transition-colors",
            theme === key
              ? "border-acc bg-acc text-onacc"
              : "border-line bg-panel text-ink hover:border-line2"
          )}
        >
          {label}
        </button>
      ))}
    </div>
  );
}
