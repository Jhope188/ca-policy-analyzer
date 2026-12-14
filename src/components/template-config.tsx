"use client";

import { useState } from "react";
import { ChevronRight, Clock, Cloud, Copy, Check, Filter, Power, ShieldCheck, Users } from "lucide-react";
import type { DeploymentPolicy } from "@/data/policy-templates";
import type { ConditionalAccessConditionSet, ConditionalAccessPolicyRuleControls } from "@/lib/graph-client";
import {
  buildUserConditionRows,
  summarizeConditionSet,
  summarizeControls,
  type PlanVisualizerContext,
} from "@/lib/policy-plan-visualizer";
import type { GuidResolverMaps } from "@/lib/role-names";
import { cn } from "@/lib/utils";
import { plainAll } from "./plain-text";

// Session controls summarizeControls() already describes. Anything else that is set
// in the template is listed by name below, so the readable view never hides a control
// the JSON contains.
const SUMMARISED_SESSION_KEYS = new Set([
  "signInFrequency",
  "persistentBrowser",
  "cloudAppSecurity",
  "globalSecureAccessFilteringProfile",
  "continuousAccessEvaluation",
  "disableResilienceDefaults",
]);

const SESSION_LABELS: Record<string, string> = {
  applicationEnforcedRestrictions: "App enforced restrictions",
  secureSignInSession: "Secure sign-in session (token protection)",
};

type Json = Record<string, unknown>;

export type DeployState = "enabled" | "enabledForReportingButNotEnforced" | "disabled";
export const DEPLOY_STATES: [DeployState, string][] = [
  ["enabled", "Enabled"],
  ["enabledForReportingButNotEnforced", "Report-only"],
  ["disabled", "Disabled"],
];

// Colours JSON.stringify output: keys, strings, numbers, booleans/null.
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

function sessionLines(session: Json | undefined, summarised: string[]): string[] {
  if (!session) return summarised;
  const lines = summarised.filter((l) => !l.startsWith("Sign-in frequency:"));
  const sif = session.signInFrequency as Json | undefined;
  if (sif?.isEnabled) {
    // The shared summary prints value + type, which is "null null" for "every time".
    lines.unshift(
      sif.frequencyInterval === "everyTime"
        ? "Sign-in frequency: every time"
        : `Sign-in frequency: ${String(sif.value)} ${String(sif.type)}`
    );
  }
  // The shared summary drops the Cloud App Security mode (e.g. blockDownloads).
  const cas = session.cloudAppSecurity as Json | undefined;
  const casAt = lines.indexOf("Cloud App Security");
  if (cas?.isEnabled && cas.cloudAppSecurityType && casAt >= 0) lines[casAt] = `Cloud App Security: ${String(cas.cloudAppSecurityType)}`;
  for (const [key, value] of Object.entries(session)) {
    if (SUMMARISED_SESSION_KEYS.has(key) || value == null) continue;
    const enabled = typeof value === "object" ? (value as Json).isEnabled !== false : Boolean(value);
    if (enabled) lines.push(SESSION_LABELS[key] ?? key);
  }
  return lines;
}

function Column({ icon: Icon, label, items, empty }: { icon: typeof Users; label: string; items: string[]; empty: string }) {
  return (
    <div className="flex min-w-0 items-start gap-2">
      <Icon aria-hidden="true" className="mt-0.5 h-4 w-4 shrink-0 text-gray-500" />
      <div className="min-w-0">
        <p className="text-xs font-medium text-gray-400">{label}</p>
        {items.length ? (
          <ul className="mt-0.5 space-y-0.5">
            {items.map((item, i) => (
              <li key={i} className="text-sm text-gray-300">
                {item}
              </li>
            ))}
          </ul>
        ) : (
          <p className="text-sm text-gray-500">{empty}</p>
        )}
      </div>
    </div>
  );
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
  // Detail rows only where they add something the Users column does not already say.
  const userRows = buildUserConditionRows(conditions?.users, resolverMaps).filter(
    ([k, v]) => !(k === "Include Users" && v === "All users" && summary.targetUsers?.startsWith("All users"))
  );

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
        <div className="grid grid-cols-[repeat(auto-fit,minmax(11rem,1fr))] gap-4">
          <Column icon={Users} label="Users" items={summary.targetUsers ? [summary.targetUsers] : []} empty="None" />
          <Column icon={Cloud} label="Target resources" items={summary.targetApps ? [summary.targetApps] : []} empty="None" />
          <Column icon={Filter} label="Conditions" items={summary.conditions} empty="No conditions" />
          <Column icon={ShieldCheck} label="Grant controls" items={controls.grantControls} empty="No grant controls" />
          <Column icon={Clock} label="Session controls" items={sessionLines(session, controls.sessionControls)} empty="No session controls" />
          <div className="flex min-w-0 items-start gap-2">
            <Power aria-hidden="true" className="mt-0.5 h-4 w-4 shrink-0 text-gray-500" />
            <div className="min-w-0">
              <p id={`state-${template.displayName}`} className="text-xs font-medium text-gray-400">
                State
              </p>
              <div role="radiogroup" aria-labelledby={`state-${template.displayName}`} className="mt-1 inline-flex flex-wrap gap-0.5 rounded-lg border border-gray-800 p-0.5">
                {DEPLOY_STATES.map(([value, label]) => (
                  <button
                    key={value}
                    type="button"
                    role="radio"
                    aria-checked={state === value}
                    onClick={() => onStateChange(value)}
                    className={cn(
                      "rounded-md px-2.5 text-xs font-medium transition-colors",
                      state === value ? "bg-acc text-onacc" : "text-gray-400 hover:text-white"
                    )}
                  >
                    {label}
                  </button>
                ))}
              </div>
            </div>
          </div>
        </div>

        {userRows.length > 0 && (
          <dl className="mt-4 grid grid-cols-1 gap-x-4 gap-y-1 border-t border-gray-800 pt-3 text-xs sm:grid-cols-[10rem_minmax(0,1fr)]">
            {userRows.map(([k, v], i) => (
              <div key={i} className="contents">
                <dt className="font-medium text-gray-400">{k}</dt>
                <dd className="text-gray-300">{v}</dd>
              </div>
            ))}
          </dl>
        )}

        <div className="mt-3 flex flex-wrap gap-2 border-t border-gray-800 pt-3">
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
        {showJson && (
          <pre className="mt-2 max-h-[28rem] overflow-auto whitespace-pre-wrap rounded-md border border-gray-800 bg-gray-900 p-3 font-mono text-[11px] leading-relaxed text-gray-300">
            {highlightJson(json)}
          </pre>
        )}
      </div>
    </div>
  );
}
