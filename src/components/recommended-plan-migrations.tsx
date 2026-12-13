"use client";

/**
 * "Recommended plan migrations" section for the Policy Plans tab - buckets
 * standalone policies by auto-cascading through Zero Trust personas, tier
 * archetypes, and a structural fallback chain (or either lens alone, picked
 * manually - see `policy-plan-migration-recommender.ts`) and previews each
 * group as a draft plan, reusing the same `PlanCard` used for real tenant
 * plans. Entirely client-side and read-only: nothing here calls Graph to
 * create anything, it only renders a draft and offers a copyable Graph API
 * request payload for the admin to run themselves.
 */

import { useMemo, useState } from "react";
import {
  ConditionalAccessPolicy,
  ConditionalAccessPolicyPlanWithRules,
} from "@/lib/graph-client";
import {
  recommendPolicyPlanMigrations,
  buildDraftPlanGraphPayload,
  type PlanMigrationRecommendation,
  type GroupingMode,
} from "@/lib/policy-plan-migration-recommender";
import { PlanCard } from "@/components/plan-card";
import type { PlanVisualizerContext } from "@/lib/policy-plan-visualizer";
import type { PlanRulePolicyConflict } from "@/lib/policy-plan-conflict-detector";
import type { GuidResolverMaps } from "@/lib/role-names";
import { cn } from "@/lib/utils";
import {
  ChevronDown,
  ChevronRight,
  Workflow,
  Copy,
  Check,
  Info,
  Users,
  AlertTriangle,
  ListChecks,
  ShieldAlert,
} from "lucide-react";

const NO_CONFLICTS = new Map<string, PlanRulePolicyConflict>();

const MODE_LABEL: Record<GroupingMode, string> = {
  auto: "Auto (recommended)",
  tier: "By Tier",
  persona: "By Persona",
};

const STRATEGY_LABEL: Record<PlanMigrationRecommendation["strategy"], string> = {
  existing: "Matched an existing plan rule by name",
  tier: "Detected via your tier/archetype signals",
  persona: "Detected via Zero Trust persona naming",
  fallback: "Detected via structural fallback (global / auth strength / block / grant)",
};

function CopyJsonButton({ recommendation }: { recommendation: PlanMigrationRecommendation }) {
  const [copied, setCopied] = useState(false);

  return (
    <button
      type="button"
      onClick={async () => {
        const payload = buildDraftPlanGraphPayload(recommendation);
        await navigator.clipboard.writeText(JSON.stringify(payload, null, 2));
        setCopied(true);
        setTimeout(() => setCopied(false), 2000);
      }}
      className="inline-flex shrink-0 items-center gap-1.5 rounded-lg border border-gray-700 bg-gray-900 px-2.5 py-1.5 text-xs font-medium text-gray-300 hover:border-gray-600 hover:text-white"
      title="Copy advisory Graph beta request bodies for review (nothing is created automatically)"
    >
      {copied ? <Check className="h-3.5 w-3.5 text-green-400" /> : <Copy className="h-3.5 w-3.5" />}
      {copied ? "Copied" : "Copy Graph API JSON"}
    </button>
  );
}

function DuplicatesNotice({ recommendation }: { recommendation: PlanMigrationRecommendation }) {
  const [open, setOpen] = useState(false);
  if (recommendation.duplicates.length === 0) return null;

  return (
    <div className="mx-4 mt-3 rounded-lg border border-orange-500/30 bg-orange-500/5">
      <button
        type="button"
        onClick={() => setOpen(!open)}
        className="flex w-full items-start gap-2 p-2.5 text-left"
      >
        {open ? (
          <ChevronDown className="mt-0.5 h-3.5 w-3.5 shrink-0 text-gray-500" />
        ) : (
          <ChevronRight className="mt-0.5 h-3.5 w-3.5 shrink-0 text-gray-500" />
        )}
        <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0 text-orange-400" />
        <span className="text-xs font-medium text-white">
          {recommendation.duplicates.length} likely duplicate{recommendation.duplicates.length !== 1 ? "s" : ""}{" "}
          in this group
        </span>
      </button>
      {open && (
        <div className="space-y-2 border-t border-orange-500/20 p-3 pt-2">
          {recommendation.duplicates.map((dup) => (
            <div key={`${dup.policyAId}:${dup.policyBId}`} className="text-xs text-gray-300">
              <p>
                <span className="font-medium text-white">{dup.policyADisplayName}</span>
                {dup.policyAManaged && <span className="ml-1 text-gray-500">(Microsoft-managed)</span>}
                {" vs. "}
                <span className="font-medium text-white">{dup.policyBDisplayName}</span>
                {dup.policyBManaged && <span className="ml-1 text-gray-500">(Microsoft-managed)</span>}
                <span className="ml-1 text-gray-500">- {dup.similarity}% match</span>
              </p>
              <p className="mt-0.5 text-gray-400">{dup.reason}</p>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}

function RolloutPanel({ recommendation }: { recommendation: PlanMigrationRecommendation }) {
  const [open, setOpen] = useState(false);

  return (
    <div className="mx-4 mt-3 rounded-lg border border-gray-800 bg-gray-950/40">
      <button
        type="button"
        onClick={() => setOpen(!open)}
        className="flex w-full flex-wrap items-center gap-2 p-2.5 text-left"
      >
        {open ? (
          <ChevronDown className="h-3.5 w-3.5 shrink-0 text-gray-500" />
        ) : (
          <ChevronRight className="h-3.5 w-3.5 shrink-0 text-gray-500" />
        )}
        <ListChecks className="h-3.5 w-3.5 shrink-0 text-gray-500" />
        <span className="text-xs font-medium text-white">
          Suggested rollout ({recommendation.rollout.length} phases)
        </span>
      </button>
      {open && (
        <ol className="space-y-2.5 border-t border-gray-800 p-3 pt-2">
          {recommendation.rollout.map((phase, i) => (
            <li key={phase.title} className="text-xs text-gray-300">
              <span className="font-medium text-white">
                {i + 1}. {phase.title}
              </span>
              <p className="mt-0.5 text-gray-400">{phase.description}</p>
            </li>
          ))}
        </ol>
      )}
    </div>
  );
}

function RecommendationCard({
  recommendation,
  context,
  resolverMaps,
  showStrategyBadge,
}: {
  recommendation: PlanMigrationRecommendation;
  context: PlanVisualizerContext;
  resolverMaps?: GuidResolverMaps;
  showStrategyBadge: boolean;
}) {
  const alreadyMigratedCount = recommendation.members.filter((m) => m.alreadyInAPlan).length;
  const matchedIds = new Set(recommendation.existingRuleMatches.map((m) => m.matchedPolicyId));
  const additionCandidates = recommendation.members.filter((m) => !matchedIds.has(m.policy.id));

  return (
    <div className="rounded-xl border border-indigo-500/20 bg-indigo-500/[0.03]">
      <div className="flex flex-wrap items-start justify-between gap-3 p-4 pb-0">
        <div className="flex min-w-0 flex-wrap items-start gap-2">
          <span className="mt-0.5 inline-flex shrink-0 items-center gap-1 rounded-full border border-indigo-500/30 bg-indigo-500/10 px-2 py-0.5 text-xs font-medium text-indigo-300">
            <Workflow className="h-3 w-3" />
            Recommended · {recommendation.members.length} polic{recommendation.members.length === 1 ? "y" : "ies"}
          </span>
          {showStrategyBadge && (
            <span className="mt-0.5 inline-flex max-w-full items-center rounded-full border border-gray-700 bg-gray-900 px-2 py-0.5 text-xs font-medium text-gray-400">
              {STRATEGY_LABEL[recommendation.strategy]}
            </span>
          )}
          <p className="text-xs text-gray-400 max-w-2xl">{recommendation.archetype.rationale}</p>
        </div>
        {!recommendation.existingPlan && <CopyJsonButton recommendation={recommendation} />}
      </div>

      {recommendation.existingPlan && (
        <div className="mx-4 mt-3 rounded-lg border border-indigo-500/30 bg-indigo-500/5 p-2.5 text-xs text-gray-300">
          <p>
            Review candidates against existing plan <span className="font-medium text-white">{recommendation.existingPlan.displayName}</span>.
            This is not an append-ready payload: compare its shared conditions and exclusions with every source policy before adding a rule.
          </p>
          <p className="mt-1">
            {additionCandidates.length} {additionCandidates.length === 1 ? "candidate has" : "candidates have"} no detected existing-rule match:
            {" "}{additionCandidates.length ? additionCandidates.map((m) => m.policy.displayName).join("; ") : "none"}.
          </p>
        </div>
      )}
      {recommendation.existingRuleMatches.length > 0 && (
        <div className="mx-4 mt-3 rounded-lg border border-yellow-500/20 bg-yellow-500/5 p-2.5 text-xs text-gray-300">
          <p className="font-medium text-white">Possible existing rules — verify before adding</p>
          <ul className="mt-1 space-y-1">
            {recommendation.existingRuleMatches.map((match) => (
              <li key={`${match.planId}:${match.ruleId}`}>
                {match.matchedPolicyDisplayName} → {match.planDisplayName} / {match.ruleDisplayName}
                {" "}({match.matchType === "exact-name" ? "same name" : `possible ${match.confidence}% structural match`})
              </li>
            ))}
          </ul>
        </div>
      )}
      {alreadyMigratedCount > 0 && (
        <div className="mx-4 mt-3 flex items-start gap-2 rounded-lg border border-yellow-500/20 bg-yellow-500/5 p-2.5 text-xs text-gray-300">
          <Info className="mt-0.5 h-3.5 w-3.5 shrink-0 text-yellow-400" />
          <span>
            {alreadyMigratedCount} of these policies already have a same-named rule in an existing
            plan - likely already migrated. They&apos;re still shown here for completeness.
          </span>
        </div>
      )}

      <DuplicatesNotice recommendation={recommendation} />
      <RolloutPanel recommendation={recommendation} />

      <div className="p-4">
        <PlanCard
          plan={recommendation.draftPlan}
          context={context}
          resolverMaps={resolverMaps}
          conflictsByRuleId={NO_CONFLICTS}
        />
      </div>
    </div>
  );
}

function UngroupedSection({
  policies,
  modeLabel,
}: {
  policies: { policy: ConditionalAccessPolicy; alreadyInAPlan: boolean }[];
  modeLabel: string;
}) {
  const [expanded, setExpanded] = useState(false);
  if (policies.length === 0) return null;

  return (
    <div className="rounded-xl border border-gray-800 bg-gray-900">
      <button
        onClick={() => setExpanded(!expanded)}
        className="flex w-full items-center gap-2 p-3 text-left text-sm text-gray-400"
      >
        {expanded ? <ChevronDown className="h-4 w-4 shrink-0" /> : <ChevronRight className="h-4 w-4 shrink-0" />}
        <Users className="h-4 w-4 shrink-0" />
        {policies.length} polic{policies.length === 1 ? "y" : "ies"} didn&apos;t fit a {modeLabel} -
        scoped narrowly enough to review individually
      </button>
      {expanded && (
        <ul className="space-y-1 border-t border-gray-800 p-3">
          {policies.map(({ policy, alreadyInAPlan }) => (
            <li key={policy.id} className="flex items-center gap-2 text-xs text-gray-400">
              <span className="min-w-0">{policy.displayName}</span>
              <span className="text-gray-500">·</span>
              <span>{policy.state}</span>
              {alreadyInAPlan && <span className="text-yellow-500">· likely already migrated</span>}
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}

/**
 * Microsoft-managed policies (Security Defaults, "Baseline Security Mode", etc.) are never
 * folded into a recommended plan in any mode - Microsoft owns their lifecycle - but they're
 * always listed here so they're surfaced, never silently dropped from view. See the
 * "never ignore, never regroup" rule in `policy-plan-migration-recommender.ts`'s doc comment.
 */
function MicrosoftManagedSection({
  policies,
}: {
  policies: { policy: ConditionalAccessPolicy; alreadyInAPlan: boolean }[];
}) {
  const [expanded, setExpanded] = useState(false);
  if (policies.length === 0) return null;

  return (
    <div className="rounded-xl border border-gray-800 bg-gray-900">
      <button
        onClick={() => setExpanded(!expanded)}
        className="flex w-full items-center gap-2 p-3 text-left text-sm text-gray-400"
      >
        {expanded ? <ChevronDown className="h-4 w-4 shrink-0" /> : <ChevronRight className="h-4 w-4 shrink-0" />}
        <ShieldAlert className="h-4 w-4 shrink-0" />
        {policies.length} potentially Microsoft-managed polic{policies.length === 1 ? "y" : "ies"} kept as-is - never
        folded into a recommended plan
      </button>
      {expanded && (
        <ul className="space-y-1 border-t border-gray-800 p-3">
          {policies.map(({ policy, alreadyInAPlan }) => (
            <li key={policy.id} className="flex items-center gap-2 text-xs text-gray-400">
              <span className="min-w-0">{policy.displayName}</span>
              <span className="text-gray-500">·</span>
              <span>{policy.state}</span>
              {alreadyInAPlan && <span className="text-yellow-500">· likely already migrated</span>}
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}

function ModeToggle({ mode, onChange }: { mode: GroupingMode; onChange: (mode: GroupingMode) => void }) {
  return (
    <div className="inline-flex flex-wrap items-center gap-1 rounded-lg border border-gray-800 bg-gray-900 p-1">
      {(Object.keys(MODE_LABEL) as GroupingMode[]).map((m) => (
        <button
          key={m}
          type="button"
          onClick={() => onChange(m)}
          className={cn(
            "whitespace-nowrap rounded-md px-2.5 py-1 text-xs font-medium transition-colors",
            mode === m ? "bg-indigo-500/20 text-indigo-300" : "text-gray-500 hover:text-gray-300"
          )}
        >
          {MODE_LABEL[m]}
        </button>
      ))}
    </div>
  );
}

export function RecommendedPlanMigrations({
  policies,
  existingPlans,
  context,
  resolverMaps,
}: {
  policies: ConditionalAccessPolicy[];
  existingPlans: ConditionalAccessPolicyPlanWithRules[] | undefined;
  context: PlanVisualizerContext;
  resolverMaps?: GuidResolverMaps;
}) {
  const [expanded, setExpanded] = useState(true);
  const [mode, setMode] = useState<GroupingMode>("auto");
  const report = useMemo(
    () => recommendPolicyPlanMigrations(policies, mode, existingPlans, resolverMaps, context.namedLocations),
    [policies, mode, existingPlans, resolverMaps, context.namedLocations]
  );

  if (report.recommendations.length === 0 && report.ungrouped.length === 0 && report.microsoftManaged.length === 0)
    return null;

  const modeLabel =
    mode === "persona" ? "common persona" : mode === "auto" ? "any grouping strategy" : "common archetype";

  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <button onClick={() => setExpanded(!expanded)} className="flex items-center gap-2 text-left">
          {expanded ? (
            <ChevronDown className="h-4 w-4 shrink-0 text-gray-500" />
          ) : (
            <ChevronRight className="h-4 w-4 shrink-0 text-gray-500" />
          )}
          <Workflow className="h-4 w-4 shrink-0 text-indigo-400" />
          <h3 className="text-sm font-semibold text-white">Recommended plan migrations</h3>
          <span className="text-xs text-gray-500">
            {report.recommendations.length} draft plan{report.recommendations.length !== 1 ? "s" : ""}
          </span>
        </button>
        {expanded && <ModeToggle mode={mode} onChange={setMode} />}
      </div>

      {expanded && (
        <div className="space-y-4">
          <p className="text-xs text-gray-500">
            {mode === "auto" ? (
              <>
                Groups agent identities, workload identities and GSA scenarios separately
                before risk/P2 and explicitly named ZTCA policies, then admin-targeted MFA
                and authentication-strength policies in Admins, followed by core Foundation
                scenarios and exact-name matches in recognized existing plans. Then it considers
                Baseline naming, personas, structural signals, authentication strength and other
                fallbacks. A specialized authentication-strength or location scenario is not
                automatically treated as Foundation just because it targets all users and apps.
              </>
            ) : mode === "persona" ? (
              <>
                Groups agents, workloads, GSA, risk, ZTCA, admin MFA and core Foundation policies first, then uses the Zero Trust persona naming conventions
                used in the Personas tab (Joey Verlinden&apos;s and Kenneth van Surksum&apos;s
                baselines, among others) - falling back to targeting/role signals when a policy
                name doesn&apos;t say which persona it&apos;s for.
              </>
            ) : (
              <>
                Groups your standalone policies by shared characteristics (targeting, risk
                conditions, device/role scoping, grant controls).
              </>
            )}{" "}
            Policies that appear Microsoft-managed are identified heuristically and listed
            separately; verify their ownership and scope. Draft plan names
            follow <code className="text-gray-400">{report.tenantPrefix} - Plan - Entra - [Tier]</code>,
            using the prefix detected from your own policy names. This is advisory only - nothing
            is created in your tenant. All-users and All-resources assignments stay on rules;
            a resolved emergency-access group is shared only if every source excludes it.
            Copied Graph beta request bodies are unvalidated drafts; compare every condition and
            control against the original before use.
            {report.excludedDisabledCount > 0 && (
              <>
                {" "}
                {report.excludedDisabledCount} disabled polic
                {report.excludedDisabledCount === 1 ? "y was" : "ies were"} excluded.
              </>
            )}
          </p>
          {report.recommendations.map((recommendation) => (
            <RecommendationCard
              key={recommendation.archetype.id}
              recommendation={recommendation}
              context={context}
              resolverMaps={resolverMaps}
              showStrategyBadge={mode === "auto"}
            />
          ))}
          <UngroupedSection policies={report.ungrouped} modeLabel={modeLabel} />
          <MicrosoftManagedSection policies={report.microsoftManaged} />
        </div>
      )}
    </div>
  );
}
