"use client";

import { Severity } from "@/lib/analyzer";
import { cn } from "@/lib/utils";
import {
  AlertCircle,
  AlertTriangle,
  Info,
  ShieldAlert,
  ShieldCheck,
} from "lucide-react";

// ─── Severity Badge ──────────────────────────────────────────────────────────

const severityConfig: Record<
  Severity,
  { icon: typeof AlertCircle; label: string; className: string }
> = {
  critical: {
    icon: ShieldAlert,
    label: "Critical",
    className: "bg-red-500/10 text-red-400 border-red-500/30",
  },
  high: {
    icon: AlertCircle,
    label: "High",
    className: "bg-orange-500/10 text-orange-400 border-orange-500/30",
  },
  medium: {
    icon: AlertTriangle,
    label: "Medium",
    className: "bg-yellow-500/10 text-yellow-400 border-yellow-500/30",
  },
  low: {
    icon: Info,
    label: "Low",
    className: "bg-blue-500/10 text-blue-400 border-blue-500/30",
  },
  info: {
    icon: Info,
    label: "Info",
    className: "bg-gray-500/10 text-gray-400 border-gray-500/30",
  },
};

export function SeverityBadge({ severity }: { severity: Severity }) {
  const config = severityConfig[severity];
  const Icon = config.icon;

  return (
    <span
      className={cn(
        "inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 text-xs font-medium",
        config.className
      )}
    >
      <Icon className="h-3 w-3" />
      {config.label}
    </span>
  );
}

// ─── Score Ring ──────────────────────────────────────────────────────────────

export function ScoreRing({
  score,
  size = 120,
}: {
  score: number;
  size?: number;
}) {
  const radius = (size - 12) / 2;
  const circumference = 2 * Math.PI * radius;
  const progress = (score / 100) * circumference;

  // Fill colors: the ring is a graphic and its number is large text (3:1).
  const color =
    score >= 80
      ? "text-green-500"
      : score >= 60
      ? "text-yellow-500"
      : score >= 40
      ? "text-orange-500"
      : "text-red-500";

  const bgColor =
    score >= 80
      ? "stroke-green-500/20"
      : score >= 60
      ? "stroke-yellow-500/20"
      : score >= 40
      ? "stroke-orange-500/20"
      : "stroke-red-500/20";

  return (
    <div className="relative inline-flex items-center justify-center">
      <svg width={size} height={size} className="-rotate-90">
        <circle
          cx={size / 2}
          cy={size / 2}
          r={radius}
          fill="none"
          strokeWidth={size < 90 ? 6 : 8}
          className={bgColor}
        />
        <circle
          cx={size / 2}
          cy={size / 2}
          r={radius}
          fill="none"
          strokeWidth={size < 90 ? 6 : 8}
          strokeDasharray={circumference}
          strokeDashoffset={circumference - progress}
          strokeLinecap="round"
          className={cn("transition-all duration-1000", color.replace("text-", "stroke-"))}
        />
      </svg>
      <div className="absolute flex flex-col items-center">
        <span className={cn(size < 90 ? "text-xl leading-none" : "text-3xl", "font-bold", color)}>{score}</span>
        <span className={cn(size < 90 ? "text-[10px]" : "text-xs", "text-gray-500")}>/ 100</span>
      </div>
    </div>
  );
}

// ─── Stat Card ───────────────────────────────────────────────────────────────

export function StatCard({
  label,
  value,
  icon: Icon,
  variant = "default",
}: {
  label: string;
  value: number | string;
  icon: typeof ShieldCheck;
  variant?: "default" | "success" | "danger";
}) {
  const variantClasses = {
    default: "border-gray-800 bg-gray-900",
    success: "border-green-500/30 bg-green-500/5",
    danger: "border-red-500/30 bg-red-500/5",
  };

  const iconClasses = {
    default: "text-gray-400",
    success: "text-green-400",
    danger: "text-red-400",
  };

  return (
    <div
      className={cn(
        "rounded-xl border p-4 transition-colors",
        variantClasses[variant]
      )}
    >
      <div className="flex items-center gap-3">
        <Icon className={cn("h-5 w-5", iconClasses[variant])} />
        <div>
          <p className="text-2xl font-bold text-white">{value}</p>
          <p className="text-xs text-gray-500">{label}</p>
        </div>
      </div>
    </div>
  );
}

// ─── Card Container ──────────────────────────────────────────────────────────

export function Card({
  children,
  className,
}: {
  children: React.ReactNode;
  className?: string;
}) {
  return (
    <div className={cn("min-w-0 rounded-2xl border border-gray-800 bg-gray-900 p-4 sm:p-5", className)}>
      {children}
    </div>
  );
}

// ─── Page summary ────────────────────────────────────────────────────────────

/**
 * The one header card a results view starts with: score, counts and actions on one
 * line, filters and source underneath. Same shape on every view.
 */
export function PageSummary({
  score,
  lead,
  title,
  sub,
  stats,
  actions,
  children,
}: {
  /** Score ring; or pass lead for a view without a score. */
  score?: number;
  lead?: React.ReactNode;
  title: React.ReactNode;
  sub?: React.ReactNode;
  stats?: readonly (readonly [string, number, string])[];
  actions?: React.ReactNode;
  children?: React.ReactNode;
}) {
  return (
    <Card className="space-y-3 p-3 sm:p-4">
      <div className="flex flex-wrap items-center gap-x-6 gap-y-3">
        <div className="flex min-w-0 max-w-xl items-center gap-3">
          {score !== undefined ? <ScoreRing score={score} size={64} /> : lead}
          <div className="min-w-0">
            <p className="text-sm font-semibold text-white">{title}</p>
            {sub && <div className="text-xs text-gray-500">{sub}</div>}
          </div>
        </div>
        {stats && (
          <ul className="flex flex-wrap gap-x-6 gap-y-1">
            {stats.map(([label, n, dot]) => (
              <li key={label} className="flex items-baseline gap-1.5">
                <span aria-hidden="true" className={cn("h-2.5 w-2.5 self-center rounded-[3px]", dot)} />
                <span className="text-xl font-semibold tabular-nums text-white">{n}</span>
                <span className="text-xs text-gray-400">{label}</span>
              </li>
            ))}
          </ul>
        )}
        {actions && <div className="flex flex-wrap gap-2 lg:ml-auto">{actions}</div>}
      </div>
      {children && <div className="space-y-3 border-t border-gray-800 pt-3">{children}</div>}
    </Card>
  );
}

// ─── Filter chips ────────────────────────────────────────────────────────────

/** One-of-several filter buttons, the same on every view. */
export function Chips<T extends string>({
  value,
  options,
  onChange,
  label,
  added,
}: {
  value: T;
  options: readonly (readonly [T, React.ReactNode])[];
  onChange: (value: T) => void;
  label?: string;
  /** Parity-test tag for chips main did not have. */
  added?: string;
}) {
  return (
    <div role="group" aria-label={label} data-added={added} className="flex flex-wrap items-center gap-1">
      {options.map(([k, text]) => (
        <button
          key={k}
          type="button"
          aria-pressed={value === k}
          onClick={() => onChange(k)}
          className={cn(
            "whitespace-nowrap rounded-lg px-3 py-1.5 text-xs font-medium transition-colors",
            value === k ? "bg-acc text-onacc" : "bg-gray-800 text-gray-400 hover:text-white"
          )}
        >
          {text}
        </button>
      ))}
    </div>
  );
}

/** Save text as a file (appended to the page first so Firefox follows the click). */
export function downloadText(name: string, text: string, type = "application/json") {
  const a = document.createElement("a");
  a.href = URL.createObjectURL(new Blob([text], { type }));
  a.download = name;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(a.href), 1000);
}
