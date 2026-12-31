"use client";

import { useMemo } from "react";
import {
  ConditionalAccessPolicy,
  ConditionalAccessPolicyPlanWithRules,
} from "@/lib/graph-client";
import { type PlanVisualizerContext } from "@/lib/policy-plan-visualizer";
import {
  detectPlanRulePolicyConflicts,
  DECOMMISSION_DOC_URL,
} from "@/lib/policy-plan-conflict-detector";
import { RecommendedPlanMigrations } from "@/components/recommended-plan-migrations";
import { PlanCard } from "@/components/plan-card";
import type { Finding } from "@/lib/analyzer";
import { type GuidResolverMaps } from "@/lib/role-names";
import { FlaskConical, AlertTriangle, ExternalLink } from "lucide-react";

export function PolicyPlansView({
  plans,
  policies,
  context,
  resolverMaps,
  findings,
  focusId,
}: {
  /** A plan ID or "planId/ruleId" to scroll to and open. */
  focusId?: string;
  /** Undefined when the scan was skipped or the tenant doesn't expose the preview endpoint. */
  plans: ConditionalAccessPolicyPlanWithRules[] | undefined;
  /** Standalone CA policies for this tenant - used to flag plan rules whose likely source policy is still active. */
  policies: ConditionalAccessPolicy[];
  context: PlanVisualizerContext;
  resolverMaps?: GuidResolverMaps;
  findings: Finding[];
}) {
  const conflicts = useMemo(
    () => (plans ? detectPlanRulePolicyConflicts(plans, policies) : []),
    [plans, policies]
  );
  const conflictsByRuleId = useMemo(
    () => new Map(conflicts.map((c) => [c.ruleId, c])),
    [conflicts]
  );

  return (
    <div className="space-y-4">
      <div className="flex items-start gap-3">
        <FlaskConical aria-hidden="true" className="mt-0.5 h-5 w-5 shrink-0 text-acc" />
        <div className="text-sm text-gray-300">
          <p className="font-medium text-white">Conditional Access policy plans (preview)</p>
          <p className="mt-1 max-w-[75ch] text-gray-400">
            Plans group shared targeting and exclusions across related rules. Plan rules get the same
            checks as policies, and count toward Findings and CIS.{" "}
            <a
              href="https://learn.microsoft.com/en-us/entra/identity/conditional-access/concept-conditional-access-policy-plans"
              target="_blank"
              rel="noreferrer"
              className="underline hover:text-white"
            >
              Learn more
            </a>
            .
          </p>
        </div>
      </div>

      {conflicts.length > 0 && (
        <div className="flex items-start gap-3 rounded-xl border border-orange-500/30 bg-orange-500/5 p-4">
          <AlertTriangle className="mt-0.5 h-5 w-5 shrink-0 text-orange-400" />
          <div className="text-sm text-gray-300">
            <p className="font-medium text-white">
              {conflicts.length} plan rule{conflicts.length !== 1 ? "s" : ""} may overlap with an active standalone policy
            </p>
            <p className="mt-1 text-gray-400">
              Standalone policies still evaluate alongside plan rules. Matches are advisory: compare
              conditions and controls before changing a policy.{" "}
              <a
                href={DECOMMISSION_DOC_URL}
                target="_blank"
                rel="noreferrer"
                className="inline-flex items-center gap-1 underline hover:text-white"
              >
                Learn more <ExternalLink className="h-3 w-3" />
              </a>
            </p>
          </div>
        </div>
      )}

      <RecommendedPlanMigrations
        policies={policies}
        existingPlans={plans}
        context={context}
        resolverMaps={resolverMaps}
      />

      <div>
        <h3 className="mb-3 text-sm font-semibold text-white">Plans in this tenant</h3>
        {plans === undefined ? (
          <div className="rounded-xl border border-gray-800 bg-gray-900 p-6 text-sm text-gray-400">
            No plan data was collected: the preview may be off, the account may lack{" "}
            <code className="font-mono text-gray-300">Policy.Read.ConditionalAccess</code>, or the
            endpoint was unreachable. Re-scan to try again.
          </div>
        ) : plans.length === 0 ? (
          <div className="rounded-xl border border-gray-800 bg-gray-900 p-6 text-sm text-gray-400">
            No Conditional Access policy plans found in this tenant yet.
          </div>
        ) : (
          <div className="space-y-3">
            {plans.map((plan) => (
              <PlanCard
                key={plan.id}
                plan={plan}
                context={context}
                resolverMaps={resolverMaps}
                conflictsByRuleId={conflictsByRuleId}
                findings={findings}
                focusId={focusId}
              />
            ))}
          </div>
        )}
      </div>
    </div>
  );
}
