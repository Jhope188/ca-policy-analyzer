"use client";

/**
 * Shared rendering for a Conditional Access policy plan (real or draft) and
 * its rules - used by the "Plans in this tenant" list and by the
 * "Recommended plan migrations" drafts in the Policy Plans tab. Split out
 * from `policy-plans-view.tsx` so `recommended-plan-migrations.tsx` can
 * reuse `PlanCard` without a circular import between the two view files.
 */

import { useEffect, useRef, useState } from "react";
import {
  ConditionalAccessConditionSet,
  ConditionalAccessPolicyPlanWithRules,
  ConditionalAccessPolicyRule,
} from "@/lib/graph-client";
import {
  summarizeConditionSet,
  summarizeControls,
  buildUserConditionRows,
  PLAN_RULE_STATE_LABEL,
  type PlanVisualizerContext,
} from "@/lib/policy-plan-visualizer";
import { type PlanRulePolicyConflict } from "@/lib/policy-plan-conflict-detector";
import type { Finding } from "@/lib/analyzer";
import { SeverityBadge } from "@/components/ui-primitives";
import { resolveGuidList, type GuidResolverMaps } from "@/lib/role-names";
import { cn } from "@/lib/utils";
import { plain, plainAll } from "./plain-text";
import { ConfirmProtection } from "./use-confirmed-protections";
import { describeAuthenticationFlows } from "@/lib/condition-labels";
import {
  ChevronRight,
  Users,
  Cloud,
  Filter,
  ShieldCheck,
  Clock,
  Tags,
  AlertTriangle,
} from "lucide-react";

export function SummaryRow({
  icon: Icon,
  label,
  value,
  emptyText = "Not set",
}: {
  icon: typeof Users;
  label: string;
  value: string | string[] | null;
  emptyText?: string;
}) {
  const items = Array.isArray(value) ? value : value ? [value] : [];
  return (
    <div className="flex items-start gap-2">
      <Icon className="mt-0.5 h-4 w-4 shrink-0 text-gray-500" />
      <div>
        <p className="text-xs font-medium text-gray-400">{label}</p>
        {items.length > 0 ? (
          <ul className="mt-0.5">
            {items.map((item, i) => (
              <li key={i} className="text-sm text-gray-300">
                {item}
              </li>
            ))}
          </ul>
        ) : (
          <p className="text-sm text-gray-500">{emptyText}</p>
        )}
      </div>
    </div>
  );
}

function UserConditions({
  users,
  resolverMaps,
}: {
  users: ConditionalAccessConditionSet["users"];
  resolverMaps?: GuidResolverMaps;
}) {
  if (!users) return null;
  const rows = buildUserConditionRows(users, resolverMaps);
  if (rows.length === 0) return null;
  return (
    <div className="mt-3 overflow-hidden rounded-lg border border-gray-800">
      <table className="w-full text-xs"><tbody>
        {rows.map(([label, value], index) => (
          <tr key={`${label}-${index}`} className="border-b border-gray-800 last:border-0">
            <td className="w-[40%] sm:w-36 sm:whitespace-nowrap bg-gray-900/50 px-3 py-1.5 font-medium text-gray-500">{label}</td>
            <td className="[overflow-wrap:anywhere] px-3 py-1.5 text-gray-300">{value}</td>
          </tr>
        ))}
      </tbody></table>
    </div>
  );
}

const CONFLICT_BOX_CLASS: Record<PlanRulePolicyConflict["severity"], string> = {
  critical: "border-red-500/30 bg-red-500/5",
  high: "border-orange-500/30 bg-orange-500/5",
  medium: "border-yellow-500/30 bg-yellow-500/5",
  low: "border-blue-500/30 bg-blue-500/5",
  info: "border-gray-700 bg-gray-800/30",
};

/**
 * Flags a possible overlap with an active policy. Collapsed to a single line by default - with this on every rule
 * that has a match, the full explanation for each one made it hard to scan a plan at a glance.
 */
function ConflictNotice({ conflict }: { conflict: PlanRulePolicyConflict }) {
  const [open, setOpen] = useState(false);

  return (
    <div className={cn("mt-3 rounded-lg border", CONFLICT_BOX_CLASS[conflict.severity])}>
      <button
        aria-expanded={open}
        type="button"
        onClick={() => setOpen(!open)}
        className="flex w-full flex-wrap items-center gap-2 p-2.5 text-left"
      >
        <ChevronRight aria-hidden="true" className={cn("h-3.5 w-3.5 shrink-0 text-gray-500 transition-transform", open && "rotate-90")} />
        <SeverityBadge severity={conflict.severity} />
        <span className="min-w-0 text-xs font-medium text-white">{conflict.title}</span>
        <span className="ml-auto min-w-0 pl-2 text-right text-xs text-gray-500">
          {conflict.matchedPolicyDisplayName}
        </span>
      </button>
      {open && (
        <div className="border-t border-gray-800/60 p-3 pt-2">
          <p className="text-xs text-gray-300">{conflict.description}</p>
          <p className="mt-2 text-xs font-medium text-gray-100">{conflict.recommendation}</p>
          <p className="mt-2 text-xs text-gray-500">
            Matched policy: <span className="font-mono text-gray-400">{conflict.matchedPolicyDisplayName}</span> (
            {plain(PLAN_RULE_STATE_LABEL[conflict.matchedPolicyState] ?? conflict.matchedPolicyState)}) ·{" "}
            {conflict.matchType === "exact-name" ? "same name" : `~${conflict.confidence}% field match`}
          </p>
        </div>
      )}
    </div>
  );
}

function useScrollIntoView(active: boolean) {
  const ref = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (active) ref.current?.scrollIntoView({ block: "start" });
  }, [active]);
  return ref;
}

function RuleCard({
  rule,
  context,
  conflict,
  resolverMaps,
  sharedConditions,
  focused = false,
}: {
  focused?: boolean;
  rule: ConditionalAccessPolicyRule;
  context: PlanVisualizerContext;
  conflict?: PlanRulePolicyConflict;
  resolverMaps?: GuidResolverMaps;
  sharedConditions?: ConditionalAccessConditionSet;
}) {
  const [expanded, setExpanded] = useState(focused);
  const ref = useScrollIntoView(focused);
  const conditionSummary = plainAll(summarizeConditionSet(rule.conditions, context));
  const controlsSummary = plainAll(summarizeControls(rule.controls));
  const authFlows = describeAuthenticationFlows(rule.conditions?.authenticationFlows ?? sharedConditions?.authenticationFlows);

  return (
    <div ref={ref} className={cn("scroll-mt-16 rounded-lg border bg-gray-950/40", focused ? "border-blue-400" : "border-gray-800")}>
      <button
        type="button"
        aria-expanded={expanded}
        onClick={() => setExpanded(!expanded)}
        className="flex w-full items-center gap-3 p-3 text-left"
      >
        <ChevronRight aria-hidden="true" className={cn("h-4 w-4 shrink-0 text-gray-500 transition-transform", expanded && "rotate-90")} />
        <div className="min-w-0 flex-1">
          <div className="flex flex-wrap items-center gap-2">
            <span
              className={cn(
                "text-xs font-medium rounded px-1.5 py-0.5",
                rule.state === "enabled"
                  ? "bg-green-500/10 text-green-400"
                  : rule.state === "enabledForReportingButNotEnforced"
                  ? "bg-yellow-500/10 text-yellow-400"
                  : "bg-gray-800 text-gray-500"
              )}
            >
              {plain(PLAN_RULE_STATE_LABEL[rule.state] ?? rule.state)}
            </span>
            <h4 className="text-sm font-semibold text-white min-w-0">
              {rule.displayName}
            </h4>
            {conflict && (
              <span title={conflict.title}>
                <AlertTriangle className="h-4 w-4 shrink-0 text-orange-400" />
              </span>
            )}
          </div>
          {rule.id.startsWith("draft:") && rule.description && (
            <p className="mt-1 text-xs text-gray-400">{rule.description}</p>
          )}
          <div className="mt-1 flex flex-wrap gap-3 text-xs text-gray-500">
            <span>{conditionSummary.targetUsers ?? "Inherited from plan"}</span>
            <span>→</span>
            <span>{conditionSummary.targetApps ?? "Inherited from plan"}</span>
            <span>→</span>
            {authFlows && (
              <>
                <span>{authFlows}</span>
                <span>→</span>
              </>
            )}
            <span>
              {controlsSummary.grantControls.length > 0
                ? controlsSummary.grantControls.join(", ")
                : "No grant controls"}
            </span>
          </div>
        </div>
      </button>

      {expanded && (
        <div className="border-t border-gray-800 p-3">
          {rule.description && !rule.id.startsWith("draft:") && (
            <p className="mb-3 text-xs text-gray-400">{rule.description}</p>
          )}
          <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-5">
            <SummaryRow icon={Users} label="Identities (rule-level)" value={conditionSummary.targetUsers} emptyText="None added - plan's shared targeting applies" />
            <SummaryRow icon={Cloud} label="Target resources (rule-level)" value={conditionSummary.targetApps} emptyText="None added - plan's shared targeting applies" />
            <SummaryRow icon={Filter} label="Conditions (rule-level)" value={conditionSummary.conditions} emptyText="None" />
            <SummaryRow icon={ShieldCheck} label="Grant Controls" value={controlsSummary.grantControls} emptyText="No grant controls" />
            <SummaryRow icon={Clock} label="Session Controls" value={controlsSummary.sessionControls} emptyText="No session controls" />
          </div>
          <UserConditions users={rule.conditions?.users} resolverMaps={resolverMaps} />
          {conflict && <ConflictNotice conflict={conflict} />}
          <p className="mt-3 text-xs text-gray-500 font-mono">ID: {rule.id}</p>
        </div>
      )}
      {!expanded && conflict && (
        <div className="border-t border-gray-800 p-3">
          <ConflictNotice conflict={conflict} />
        </div>
      )}
    </div>
  );
}

/** The same checks standalone policies get, for this plan's shared conditions and rules. */
function PlanFindings({ findings }: { findings: Finding[] }) {
  if (findings.length === 0) return null;
  return (
    <div>
      <h4 className="mb-2 text-xs font-medium text-gray-500">Issues found in this plan</h4>
      <ul className="divide-y divide-gray-800 rounded-lg border border-gray-800">
        {findings.map((finding) => (
          <li key={finding.id}>
            <details open={finding.severity === "critical"}>
              <summary className="flex min-h-11 cursor-pointer flex-wrap items-center gap-2 p-2.5">
                <SeverityBadge severity={finding.severity} />
                <span className="text-xs font-medium text-white">{finding.title}</span>
                <span className="ml-auto text-right text-xs text-gray-500">{finding.policyName}</span>
              </summary>
              <div className="space-y-2 px-2.5 pb-2.5 text-xs">
                <p className="text-gray-300">{finding.description.replaceAll("**", "")}</p>
                <p className="font-medium text-gray-100">{finding.recommendation.replaceAll("**", "")}</p>
                <ConfirmProtection finding={finding} />
              </div>
            </details>
          </li>
        ))}
      </ul>
    </div>
  );
}

const SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"];

export function PlanCard({
  plan,
  context,
  resolverMaps,
  conflictsByRuleId,
  findings = [],
  embedded = false,
  focusId,
}: {
  /** A plan ID or "planId/ruleId" to scroll to and open. */
  focusId?: string;
  plan: ConditionalAccessPolicyPlanWithRules;
  context: PlanVisualizerContext;
  resolverMaps?: GuidResolverMaps;
  conflictsByRuleId: Map<string, PlanRulePolicyConflict>;
  /** Analysis findings; those belonging to this plan are listed on it. */
  findings?: Finding[];
  /** Inside a recommendation row that already shows the plan name and description. */
  embedded?: boolean;
}) {
  const planFindings = findings
    .filter((f) => f.severity !== "info" && (f.policyId === plan.id || f.policyId.startsWith(`${plan.id}/`)))
    .sort((a, b) => SEVERITY_ORDER.indexOf(a.severity) - SEVERITY_ORDER.indexOf(b.severity));
  const urgentCount = planFindings.filter((f) => f.severity === "critical" || f.severity === "high").length;
  const [expandedState, setExpanded] = useState(true);
  const expanded = embedded || expandedState;
  const ref = useScrollIntoView(focusId === plan.id);
  const sharedSummary = plainAll(summarizeConditionSet(plan.sharedConditions, context));
  const planConflictCount = plan.rules.filter((r) => conflictsByRuleId.has(r.id)).length;

  return (
    <div ref={ref} className={embedded ? "" : "scroll-mt-16 rounded-xl border border-gray-800 bg-gray-900"}>
      {embedded ? (
        <p className="flex flex-wrap items-center gap-2 pb-2 text-xs text-gray-500">
          {plan.rules.length} rule{plan.rules.length !== 1 ? "s" : ""}
          {planConflictCount > 0 && (
            <span className="inline-flex items-center gap-1 rounded-full border border-orange-500/30 bg-orange-500/10 px-2 py-0.5 text-xs font-medium text-orange-400">
              <AlertTriangle aria-hidden="true" className="h-3 w-3" />
              {planConflictCount} possible policy overlap{planConflictCount === 1 ? "" : "s"}
            </span>
          )}
        </p>
      ) : (
      <button
        type="button"
        aria-expanded={expanded}
        onClick={() => setExpanded(!expanded)}
        className="flex w-full items-center gap-3 p-4 text-left"
      >
        <ChevronRight aria-hidden="true" className={cn("h-5 w-5 shrink-0 text-gray-500 transition-transform", expanded && "rotate-90")} />
        <div className="min-w-0 flex-1">
          <div className="flex flex-wrap items-center gap-2">
            <h3 className="text-sm font-semibold text-white min-w-0">
              {plan.displayName}
            </h3>
            <span className="text-xs text-gray-500">
              {plan.rules.length} rule{plan.rules.length !== 1 ? "s" : ""}
            </span>
            {urgentCount > 0 && (
              <span className="inline-flex items-center gap-1 rounded-full border border-red-500/30 bg-red-500/10 px-2 py-0.5 text-xs font-medium text-red-400">
                <AlertTriangle aria-hidden="true" className="h-3 w-3" />
                {urgentCount} critical or high issue{urgentCount === 1 ? "" : "s"}
              </span>
            )}
            {planConflictCount > 0 && (
              <span className="inline-flex items-center gap-1 rounded-full border border-orange-500/30 bg-orange-500/10 px-2 py-0.5 text-xs font-medium text-orange-400">
                <AlertTriangle className="h-3 w-3" />
                {planConflictCount} possible policy overlap{planConflictCount === 1 ? "" : "s"}
              </span>
            )}
          </div>
          {plan.description && (
            <p className="mt-1 text-xs text-gray-500">{plan.description}</p>
          )}
        </div>
      </button>
      )}

      {expanded && (
        <div className="border-t border-gray-800 p-4 space-y-4">
          <PlanFindings findings={planFindings} />
          <div className="grid gap-3 sm:grid-cols-2">
            <SummaryRow icon={Users} label="Owners" value={plan.owners?.length ? resolveGuidList(plan.owners, resolverMaps) : null} emptyText={plan.owners ? "None configured" : "Not provided"} />
            <SummaryRow icon={Tags} label="Tags" value={plan.tags ?? null} emptyText={plan.tags ? "None configured" : "Not provided"} />
          </div>

          <div>
            <h4 className="text-xs font-medium text-gray-500 mb-2">
              Shared conditions (apply to every rule below)
            </h4>
            <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-3 rounded-lg border border-gray-800 bg-gray-950/40 p-3">
              <SummaryRow icon={Users} label="Identities" value={sharedSummary.targetUsers} emptyText="Left to each rule" />
              <SummaryRow icon={Cloud} label="Target resources" value={sharedSummary.targetApps} emptyText="Left to each rule" />
              <SummaryRow icon={Filter} label="Other conditions" value={sharedSummary.conditions} emptyText="None" />
            </div>
            <UserConditions users={plan.sharedConditions?.users} resolverMaps={resolverMaps} />
          </div>

          <div>
            <h4 className="text-xs font-medium text-gray-500 mb-2">
              Rules
            </h4>
            <div className="space-y-2">
              {plan.rules.length === 0 ? (
                <p className="text-sm text-gray-500">This plan has no rules yet.</p>
              ) : (
                plan.rules.map((rule) => (
                  <RuleCard key={rule.id} focused={focusId === `${plan.id}/${rule.id}`} rule={rule} context={context} conflict={conflictsByRuleId.get(rule.id)} resolverMaps={resolverMaps} sharedConditions={plan.sharedConditions} />
                ))
              )}
            </div>
          </div>

          <p className="text-xs text-gray-500 font-mono">
            ID: {plan.id}
            {plan.version != null ? ` · v${plan.version}` : ""}
            {plan.templateId ? ` · template: ${plan.templateId}` : ""}
          </p>
        </div>
      )}
    </div>
  );
}
