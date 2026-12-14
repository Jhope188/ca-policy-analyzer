"use client";

import { Check, Loader2 } from "lucide-react";
import { cn } from "@/lib/utils";

interface RunProgressProps {
  steps: string[];
  current: string;
  /** Optional line under the bar, e.g. which step was skipped and why. */
  note?: string;
}

export function RunProgress({ steps, current, note }: RunProgressProps) {
  const activeIndex = steps.indexOf(current);
  // ponytail: an unlisted label gets its own trailing line rather than us
  // reconciling the two lists.
  const unlisted = current !== "" && activeIndex === -1;
  const done = activeIndex < 0 ? 0 : activeIndex;
  const percent = Math.round((done / steps.length) * 100);

  return (
    <div className="mx-auto w-full max-w-lg text-left">
      {/* Only the counter and the current step are announced, not the whole list on every change. */}
      <div role="status">
        <p className="mb-1 text-sm font-semibold text-acc">
          Step {Math.min(done + 1, steps.length)} of {steps.length}
        </p>
        <p className="mb-5 text-[22px] font-semibold leading-tight tracking-[-0.03em]">{unlisted || activeIndex >= 0 ? current : steps[0]}</p>
      </div>
      <ul className="space-y-2">
        {steps.map((step, i) => {
          const isDone = i < done;
          const isActive = i === activeIndex;
          return (
            <li
              key={step}
              className={cn(
                "flex items-center gap-2.5 text-sm",
                isDone && "text-gray-400",
                isActive && "text-white",
                !isDone && !isActive && "text-gray-500"
              )}
            >
              <span className="flex h-4 w-4 shrink-0 items-center justify-center">
                {isDone ? (
                  <Check className="h-3.5 w-3.5 text-green-400" />
                ) : isActive ? (
                  <Loader2 className="h-3.5 w-3.5 animate-spin text-acc" />
                ) : (
                  <span className="h-1.5 w-1.5 rounded-full bg-gray-700" />
                )}
              </span>
              <span>{step}</span>
            </li>
          );
        })}
        {unlisted && (
          <li className="flex items-center gap-2.5 text-sm text-white">
            <span className="flex h-4 w-4 shrink-0 items-center justify-center">
              <Loader2 className="h-3.5 w-3.5 animate-spin text-acc" />
            </span>
            <span>{current}</span>
          </li>
        )}
      </ul>

      <div className="mt-4 h-1.5 overflow-hidden rounded-full bg-gray-800">
        <div
          className="h-full rounded-full bg-acc transition-all duration-300"
          style={{ width: `${percent}%` }}
        />
      </div>
      {note && <p className="mt-2 text-xs text-gray-500">{note}</p>}
    </div>
  );
}
