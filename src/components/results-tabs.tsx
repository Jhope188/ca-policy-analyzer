"use client";

import { useMemo, useState, type ReactNode } from "react";
import type { TenantContext } from "@/lib/graph-client";
import { calculateCompositeScore, type AnalysisResult, type CompositeScoreResult } from "@/lib/analyzer";
import type { TemplateAnalysisResult } from "@/lib/template-matcher";
import type { CISAlignmentResult } from "@/data/cis-benchmarks";
import type { LocationAnalysisResult } from "@/lib/location-analyzer";
import type { PersonaCoverageResult } from "@/lib/persona-coverage";
import type { ZeroTrustScorecard } from "@/lib/zero-trust-scorecard";
import { analyzeBaselineGaps, type BaselineGapResult } from "@/lib/baseline-gap";
import type { TemplateCategory } from "@/data/policy-templates";
import { buildDashboard, type DashLink, type DashModel } from "./dashboard-model";
import { Dashboard } from "./dashboard";
import { PolicyList } from "./policy-list";
import { FindingsList } from "./findings-list";
import { TemplatesView } from "./templates-view";
import { CISView } from "./cis-view";
import { ExclusionsView } from "./exclusions-view";
import { LocationsView } from "./locations-view";
import { PersonaView } from "./persona-view";
import { BaselineGapView } from "./baseline-gap-view";
import { PolicyPlansView } from "./policy-plans-view";
import { cn } from "@/lib/utils";

export type ViewTab = "dashboard" | "policies" | "findings" | "templates" | "baseline" | "cis" | "locations" | "personas" | "ms-learn" | "policyPlans";

const TABS: { key: ViewTab; label: string }[] = [
  { key: "dashboard", label: "Dashboard" },
  { key: "policies", label: "Policies" },
  { key: "findings", label: "Findings" },
  { key: "templates", label: "Templates" },
  { key: "baseline", label: "Baseline gap" },
  { key: "cis", label: "CIS" },
  { key: "locations", label: "Locations" },
  { key: "personas", label: "Personas" },
  { key: "ms-learn", label: "Exclusions" },
  { key: "policyPlans", label: "Policy plans" },
];

export interface AnalysisState {
  context: TenantContext | null;
  result: AnalysisResult;
  templateResult: TemplateAnalysisResult | null;
  cisResult: CISAlignmentResult | null;
  locationResult: LocationAnalysisResult | null;
  personaResult: PersonaCoverageResult | null;
  scorecard: ZeroTrustScorecard | null;
}

export interface DerivedResults {
  compositeScore: CompositeScoreResult | null;
  baselineGapResult: BaselineGapResult | null;
  dashModel: DashModel | null;
}

/** Scores and models derived from the analysis. Derived, so loading or resetting
 * a custom template repo moves the score with it. */
export function useDerivedResults(
  analysis: Omit<AnalysisState, "result" | "locationResult"> & { result: AnalysisResult | null },
  baselineCategory: TemplateCategory | null
): DerivedResults {
  const { context, result, templateResult, cisResult, personaResult, scorecard } = analysis;
  const compositeScore = useMemo(
    () => (result && cisResult && templateResult ? calculateCompositeScore(result, cisResult, templateResult) : null),
    [result, cisResult, templateResult]
  );
  const baselineGapResult = useMemo(
    () => (context && templateResult ? analyzeBaselineGaps(context, templateResult, baselineCategory) : null),
    [context, templateResult, baselineCategory]
  );
  const dashModel = useMemo(
    () =>
      result
        ? buildDashboard({
            result,
            composite: compositeScore,
            cis: cisResult,
            templates: templateResult,
            personas: personaResult,
            scorecard,
            baseline: baselineGapResult,
            licenses: context?.licenses,
            licenseSource: context?.licenseSource,
            baselineCategory,
          })
        : null,
    [result, compositeScore, cisResult, templateResult, personaResult, scorecard, baselineGapResult, context, baselineCategory]
  );
  return { compositeScore, baselineGapResult, dashModel };
}

export interface ResultsTabsProps {
  analysis: AnalysisState;
  derived: DerivedResults;
  tenantName: string;
  tenantId: string;
  customRepoDisplay: string | null;
  baselineCategory: TemplateCategory | null;
  onBaselineCategoryChange: (v: TemplateCategory | null) => void;
  hideMicrosoft: boolean;
  onToggleHideMicrosoft: (v: boolean) => void;
  onLoadGitHub?: (url: string, fallbackUrl?: string) => Promise<string | null>;
  onResetTemplates?: () => void;
  /** Shown above the tab content, e.g. progress and errors. */
  children?: ReactNode;
}

/** Tab bar and tab content for a completed analysis. Remount (change `key`) to
 * return to the dashboard. */
export function ResultsTabs({
  analysis,
  derived,
  tenantName,
  tenantId,
  customRepoDisplay,
  baselineCategory,
  onBaselineCategoryChange,
  hideMicrosoft,
  onToggleHideMicrosoft,
  onLoadGitHub,
  onResetTemplates,
  children,
}: ResultsTabsProps) {
  const { context, result, templateResult, cisResult, locationResult, personaResult } = analysis;
  const { baselineGapResult, dashModel } = derived;
  const [activeTab, setActiveTab] = useState<ViewTab>("dashboard");
  // A dashboard link opens a tab with its filter preset; views read it as their
  // initial state, so bumping navKey remounts them with the new preset.
  // The dashboard link that opened the current tab, if any: it carries that tab's filter preset.
  const [deepLink, setDeepLink] = useState<DashLink | undefined>(undefined);
  const [navKey, setNavKey] = useState(0);
  const [selectedPolicyId, setSelectedPolicyId] = useState<string | undefined>();

  const templateLookups = useMemo(
    () =>
      context
        ? {
            context: { namedLocations: context.namedLocations, servicePrincipals: context.servicePrincipals },
            resolverMaps: { directoryObjects: context.directoryObjects, servicePrincipals: context.servicePrincipals },
          }
        : undefined,
    [context]
  );

  const openTab = (tab: ViewTab, link?: DashLink) => {
    setActiveTab(tab);
    setDeepLink(link);
    setSelectedPolicyId(undefined);
    setNavKey((k) => k + 1);
    window.scrollTo({ top: 0 });
  };
  const planIds = new Set(
    (context?.policyPlans ?? []).flatMap((plan) =>
      [plan.id, ...plan.rules.map((rule) => `${plan.id}/${rule.id}`)].map((id) => id.toLowerCase())
    )
  );
  // Plans and plan rules ("planId/ruleId") open in Policy plans; everything else in Policies.
  const openPolicy = (policyId: string) => {
    openTab(planIds.has(policyId.toLowerCase()) ? "policyPlans" : "policies");
    setSelectedPolicyId(policyId);
  };
  const policyIds = new Set([
    ...result.policyResults.map(({ policy }) => policy.id.toLowerCase()),
    ...planIds,
  ]);
  const onDashNavigate = (link: DashLink) => {
    // Dashboard template counts are for the scored built-in set, so open that set.
    if (link.tab === "templates") onBaselineCategoryChange(null);
    openTab(link.tab, link);
  };
  const activeLabel = TABS.find((t) => t.key === activeTab)?.label ?? "";

  return (
    <>
      <nav aria-label="Analysis sections" className="sticky top-0 z-40 border-b border-line bg-bg/95 backdrop-blur-md">
        <div className="scrollbar-hide mx-auto flex max-w-[1600px] gap-0.5 overflow-x-auto px-2 sm:px-[18px]">
          {TABS.map((tab) => (
            <button
              key={tab.key}
              type="button"
              onClick={() => openTab(tab.key)}
              aria-current={activeTab === tab.key ? "page" : undefined}
              className={cn(
                "relative min-h-[52px] shrink-0 whitespace-nowrap px-3.5 text-sm transition-colors",
                activeTab === tab.key ? "font-semibold text-ink" : "font-medium text-muted hover:text-ink"
              )}
            >
              {tab.label}
              {tab.key === "policyPlans" && (" ")}
              {tab.key === "policyPlans" && (
                <span className="ml-1.5 rounded-full bg-raised px-1.5 py-0.5 text-[11px] font-semibold text-muted">Preview</span>
              )}
              {activeTab === tab.key && (
                <span aria-hidden="true" className="absolute inset-x-3.5 -bottom-px h-[3px] rounded-t-[3px] bg-acc" />
              )}
            </button>
          ))}
        </div>
      </nav>

      <div className="mx-auto w-full min-w-0 max-w-[1600px] flex-1 space-y-6 px-4 pb-10 pt-6 sm:px-8">
        {activeTab !== "dashboard" && (
          <h1 className="sr-only">
            {tenantName}: {activeLabel}
          </h1>
        )}

        {children}

        {/* Tab Content */}
        {activeTab === "dashboard" && dashModel && (
          <Dashboard model={dashModel} tenantName={tenantName} onNavigate={onDashNavigate} />
        )}
        {activeTab === "policies" && (
          <PolicyList key={navKey} results={result.policyResults} hideMicrosoft={hideMicrosoft} onToggleHideMicrosoft={onToggleHideMicrosoft} resolverMaps={context ? { directoryObjects: context.directoryObjects, servicePrincipals: context.servicePrincipals } : undefined} policySignInMatches={context?.policySignInMatches} initialPolicyId={selectedPolicyId} />
        )}
        {activeTab === "findings" && (
          <FindingsList
            key={navKey}
            findings={result.findings}
            title="Findings"
            tenantDisplayName={tenantName}
            tenantId={tenantId}
            policyIds={policyIds}
            onOpenPolicy={openPolicy}
            initialSeverity={deepLink?.tab === "findings" ? deepLink.filter : undefined}
          />
        )}
        {activeTab === "templates" && templateResult && (
          <TemplatesView key={navKey} result={templateResult} customRepoDisplay={customRepoDisplay} onLoadGitHub={onLoadGitHub} onResetTemplates={onResetTemplates} categoryFilter={baselineCategory} onCategoryFilterChange={onBaselineCategoryChange} initialStatus={deepLink?.tab === "templates" ? deepLink.filter : undefined} lookups={templateLookups} />
        )}
        {activeTab === "baseline" && baselineGapResult && (
          <BaselineGapView result={baselineGapResult} baselineLabel={baselineCategory === "lewis-barry" ? "Lewis Barry - Baseline" : (customRepoDisplay ?? "built-in template set")} templateResult={templateResult} />
        )}
        {activeTab === "cis" && cisResult && (
          <CISView key={navKey} result={cisResult} initialStatus={deepLink?.tab === "cis" ? deepLink.filter : undefined} />
        )}
        {activeTab === "locations" && locationResult && (
          <LocationsView result={locationResult} />
        )}
        {activeTab === "personas" && personaResult && (
          <PersonaView result={personaResult} />
        )}
        {activeTab === "ms-learn" && (
          <ExclusionsView findings={result.exclusionFindings} policyIds={policyIds} onOpenPolicy={openPolicy} />
        )}
        {activeTab === "policyPlans" && context && (
          <PolicyPlansView
            key={navKey}
            focusId={selectedPolicyId}
            plans={context.policyPlans}
            policies={context.policies}
            findings={result.findings}
            context={{ namedLocations: context.namedLocations, servicePrincipals: context.servicePrincipals }}
            resolverMaps={{ directoryObjects: context.directoryObjects, servicePrincipals: context.servicePrincipals }}
          />
        )}
      </div>
    </>
  );
}
