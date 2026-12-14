"use client";

import { useState } from "react";
import { ChevronDown, ChevronRight, Copy, Check } from "lucide-react";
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
    const cls = t.startsWith('"') ? (t.trimEnd().endsWith(":") ? "text-acc" : "text-good") : /^(true|false|null)$/.test(t) ? "text-purple-400" : "text-sev-medium";
    out.push(<span key={at} className={cls}>{t}</span>);
    last = at + t.length;
  }
  out.push(json.slice(last));
  return out;
}

// Templates from a custom repo are user-supplied JSON, and the shared summaries assume
// Graph's shapes (arrays, objects). A shape they can't read falls back to the JSON.
type TemplateJson = { conditions?: unknown; grantControls?: unknown; sessionControls?: unknown };

function summarize(policy: TemplateJson, context: PlanVisualizerContext, resolverMaps?: GuidResolverMaps) {
  const conditions = policy.conditions as ConditionalAccessConditionSet | undefined;
  const grant = policy.grantControls as Json | undefined;
  const session = policy.sessionControls as Json | undefined;
  try {
    const summary = plainAll(summarizeConditionSet(conditions, context));
    const controls = plainAll(summarizeControls({
      grantControls: grant ? { ...grant, builtInControls: Array.isArray(grant.builtInControls) ? grant.builtInControls : [] } : undefined,
      sessionControls: session,
    } as ConditionalAccessPolicyRuleControls));
    return {
      users: summary.targetUsers,
      rows: userRows(conditions?.users, resolverMaps, summary.targetUsers),
      apps: summary.targetApps,
      conditions: summary.conditions,
      grant: controls.grantControls,
      session: sessionLines(session, controls.sessionControls),
    };
  } catch {
    return null;
  }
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

  const readable = summarize(policy, context, resolverMaps);
  const copy = async () => {
    try {
      await navigator.clipboard.writeText(json);
      setCopied(true);
      setTimeout(() => setCopied(false), 1500);
    } catch {
      // No clipboard (insecure context): the JSON stays on screen to copy by hand.
    }
  };

  return (
    <div data-template-config>
      <div className="mb-2 flex flex-wrap items-center justify-between gap-x-4 gap-y-2">
        <h5 className="text-xs font-medium uppercase text-gray-400">Template configuration</h5>
        <div className="flex flex-wrap items-center gap-2">
          <label className="relative inline-flex items-center">
            <span className="sr-only">State</span>
            <span aria-hidden="true" className="pointer-events-none absolute left-3 text-xs text-gray-500">State</span>
            <select
              value={state}
              onChange={(e) => onStateChange(e.target.value as DeployState)}
              className="min-h-11 appearance-none rounded-md border border-gray-700 bg-gray-900 py-0 pl-[3.25rem] pr-8 text-xs font-medium text-gray-200 transition-colors hover:bg-gray-800"
            >
              {DEPLOY_STATES.map(([value, label]) => (
                <option key={value} value={value}>
                  {label}
                </option>
              ))}
            </select>
            <ChevronDown aria-hidden="true" className="pointer-events-none absolute right-2.5 h-3.5 w-3.5 text-gray-500" />
          </label>
          <button
            type="button"
            aria-expanded={showJson}
            onClick={() => setShowJson(!showJson)}
            className="inline-flex items-center gap-1.5 rounded-md border border-gray-700 bg-gray-900 px-3 text-xs text-gray-300 transition-colors hover:bg-gray-800"
          >
            <ChevronRight aria-hidden="true" className={cn("h-3.5 w-3.5 transition-transform", showJson && "rotate-90")} />
            {showJson ? "Hide JSON" : "Show JSON"}
          </button>
          {showJson && (
            <button
              type="button"
              onClick={copy}
              className="inline-flex items-center gap-1.5 rounded-md border border-gray-700 bg-gray-900 px-3 text-xs text-gray-300 transition-colors hover:bg-gray-800"
            >
              {copied ? <Check aria-hidden="true" className="h-3.5 w-3.5" /> : <Copy aria-hidden="true" className="h-3.5 w-3.5" />}
              {copied ? "Copied" : "Copy JSON"}
            </button>
          )}
        </div>
      </div>
      <div className="rounded-lg border border-gray-800 bg-gray-950 p-3">
        {readable ? (
          <PolicyConfigGrid {...readable} />
        ) : (
          <p className="text-sm text-gray-400">This template&apos;s shape can&apos;t be summarized. Show JSON to see its configuration.</p>
        )}
        {showJson && (
          <pre className="mt-2 max-h-[28rem] overflow-auto whitespace-pre-wrap rounded-md border border-gray-800 bg-gray-900 p-3 font-mono text-[11px] leading-relaxed text-gray-300">
            {highlightJson(json)}
          </pre>
        )}
      </div>
    </div>
  );
}
