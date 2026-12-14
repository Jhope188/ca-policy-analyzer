"use client";

import { useState } from "react";
import { ChevronRight, Copy, Check } from "lucide-react";
import type { DeploymentPolicy } from "@/data/policy-templates";
import type { ConditionalAccessConditionSet, ConditionalAccessPolicyRuleControls } from "@/lib/graph-client";
import { summarizeConditionSet, summarizeControls, type PlanVisualizerContext } from "@/lib/policy-plan-visualizer";
import type { GuidResolverMaps } from "@/lib/role-names";
import { cn } from "@/lib/utils";
import { plainAll } from "./plain-text";
import { PolicyConfigGrid, sessionLines, userRows } from "./policy-config";

type Json = Record<string, unknown>;

export type DeployState = "enabled" | "enabledForReportingButNotEnforced" | "disabled";
export const DEPLOY_STATES: [DeployState, string][] = [
  ["enabled", "Enabled"],
  ["enabledForReportingButNotEnforced", "Report-only"],
  ["disabled", "Disabled"],
];

// Colors JSON.stringify output: keys, strings, numbers, booleans/null.
const JSON_TOKEN = /("(?:\\u[0-9a-fA-F]{4}|\\[^u]|[^\\"])*"(?:\s*:)?|\b(?:true|false|null)\b|-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?)/g;
function highlightJson(json: string) {
  const out: React.ReactNode[] = [];
  let last = 0;
  for (const m of json.matchAll(JSON_TOKEN)) {
    const t = m[0], at = m.index ?? 0;
    if (at > last) out.push(json.slice(last, at));
    const cls = t.startsWith('"') ? (t.trimEnd().endsWith(":") ? "text-acc" : "text-good") : /^(true|false|null)$/.test(t) ? "text-[var(--violet)]" : "text-sev-medium";
    out.push(<span key={at} className={cls}>{t}</span>);
    last = at + t.length;
  }
  out.push(json.slice(last));
  return out;
}

/**
 * Shows how a template policy is configured, using the same summaries as the
 * Policies and Policy plans tabs, with the full deployment JSON one click away.
 */
export function TemplateConfig({
  policy: template,
  context,
  resolverMaps,
  state,
  onStateChange,
}: {
  policy: DeploymentPolicy;
  context: PlanVisualizerContext;
  resolverMaps?: GuidResolverMaps;
  /** State the JSON is shown, copied and downloaded with. */
  state: DeployState;
  onStateChange: (state: DeployState) => void;
}) {
  const [showJson, setShowJson] = useState(false);
  const [copied, setCopied] = useState(false);
  const policy = { ...template, state };
  const json = JSON.stringify(policy, null, 2);

  // Templates from a custom repo are user-supplied JSON: guard the shapes the
  // shared summaries assume.
  const raw = policy as unknown as Json;
  const conditions = (raw.conditions ?? undefined) as ConditionalAccessConditionSet | undefined;
  const grant = raw.grantControls as Json | undefined;
  const session = raw.sessionControls as Json | undefined;
  const summary = plainAll(summarizeConditionSet(conditions, context));
  const controls = plainAll(summarizeControls({
    grantControls: grant && Array.isArray(grant.builtInControls) ? grant : undefined,
    sessionControls: session,
  } as ConditionalAccessPolicyRuleControls));
  const copy = async () => {
    try {
      await navigator.clipboard.writeText(json);
      setCopied(true);
      setTimeout(() => setCopied(false), 1500);
    } catch {
      setCopied(false);
    }
  };

  return (
    <div data-template-config>
      <h5 className="mb-2 text-xs font-medium uppercase text-gray-400">Template configuration</h5>
      <div className="rounded-lg border border-gray-800 bg-gray-950 p-3">
        <PolicyConfigGrid
          users={summary.targetUsers}
          rows={userRows(conditions?.users, resolverMaps, summary.targetUsers)}
          apps={summary.targetApps}
          conditions={summary.conditions}
          grant={controls.grantControls}
          session={sessionLines(session, controls.sessionControls)}
        />

        <div className="mt-3 flex flex-wrap items-center gap-x-4 gap-y-2 border-t border-gray-800 pt-3">
          <div className="flex items-center gap-2">
            <span id={`state-${template.displayName}`} className="text-xs font-medium text-gray-400">
              State
            </span>
            <div role="radiogroup" aria-labelledby={`state-${template.displayName}`} className="inline-flex rounded-lg bg-gray-900 p-0.5">
              {DEPLOY_STATES.map(([value, label]) => (
                <button
                  key={value}
                  type="button"
                  role="radio"
                  aria-checked={state === value}
                  onClick={() => onStateChange(value)}
                  className={cn(
                    "whitespace-nowrap rounded-md px-3 text-xs font-medium transition-colors",
                    state === value ? "bg-raised text-ink shadow-sm ring-1 ring-line2" : "text-gray-400 hover:text-white"
                  )}
                >
                  {label}
                </button>
              ))}
            </div>
          </div>
          <div className="flex flex-wrap gap-2 sm:ml-auto">
            <button
              type="button"
              aria-expanded={showJson}
              onClick={() => setShowJson(!showJson)}
              className="inline-flex items-center gap-1.5 rounded-md border border-gray-700 px-3 text-xs text-gray-300 transition-colors hover:bg-gray-800"
            >
              <ChevronRight aria-hidden="true" className={cn("h-3.5 w-3.5 transition-transform", showJson && "rotate-90")} />
              {showJson ? "Hide JSON" : "Show JSON"}
            </button>
            {showJson && (
              <button
                type="button"
                onClick={copy}
                className="inline-flex items-center gap-1.5 rounded-md border border-gray-700 px-3 text-xs text-gray-300 transition-colors hover:bg-gray-800"
              >
                {copied ? <Check aria-hidden="true" className="h-3.5 w-3.5" /> : <Copy aria-hidden="true" className="h-3.5 w-3.5" />}
                {copied ? "Copied" : "Copy JSON"}
              </button>
            )}
          </div>
        </div>
        {showJson && (
          <pre className="mt-2 max-h-[28rem] overflow-auto whitespace-pre-wrap rounded-md border border-gray-800 bg-gray-900 p-3 font-mono text-[11px] leading-relaxed text-gray-300">
            {highlightJson(json)}
          </pre>
        )}
      </div>
    </div>
  );
}
