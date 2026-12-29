/**
 * The complete analysis run on a loaded tenant context. Shared by the web app
 * and the offline HTML report script, so both produce the same results.
 */

import type { TenantContext } from "./graph-client";
import { analyzeAllPolicies, withExtraFindings, type AnalysisResult } from "./analyzer";
import { analyzeTemplates, type TemplateAnalysisResult } from "./template-matcher";
import { runCISAlignment, type CISAlignmentResult } from "@/data/cis-benchmarks";
import { analyzeNamedLocations, type LocationAnalysisResult } from "./location-analyzer";
import { analyzePersonaCoverage, type PersonaCoverageResult } from "./persona-coverage";
import { analyzeSignInAppGap } from "./signin-app-gap";
import { buildZeroTrustScorecard, type ZeroTrustScorecard } from "./zero-trust-scorecard";
import type { GitHubTemplateResult } from "./github-templates";
import { RUN_STEPS } from "./run-steps";

export interface FullAnalysis {
  context: TenantContext;
  result: AnalysisResult;
  templateResult: TemplateAnalysisResult;
  /** Display name of the custom template repo in use; null for the built-in set. */
  customRepoDisplay: string | null;
  cisResult: CISAlignmentResult;
  locationResult: LocationAnalysisResult;
  personaResult: PersonaCoverageResult;
  scorecard: ZeroTrustScorecard;
}

export interface FullAnalysisOptions {
  onStep?: (step: string) => void;
  /** Loads a custom template set. Return null to keep the built-in templates. */
  loadCustomTemplates?: () => Promise<GitHubTemplateResult | null>;
}

export async function runFullAnalysis(
  ctx: TenantContext,
  { onStep, loadCustomTemplates }: FullAnalysisOptions = {}
): Promise<FullAnalysis> {
  onStep?.(RUN_STEPS.analyzePolicies);
  const analysisResult = analyzeAllPolicies(ctx);

  onStep?.(RUN_STEPS.templates);
  let templateResult = analyzeTemplates(ctx);
  let customRepoDisplay: string | null = null;
  const custom = loadCustomTemplates ? await loadCustomTemplates() : null;
  if (custom && custom.templates.length > 0) {
    templateResult = analyzeTemplates(ctx, custom.templates);
    customRepoDisplay = custom.repoDisplay;
  }

  // One step from here on: local computation, so finer labels only flicker.
  onStep?.(RUN_STEPS.posture);
  const cisResult = runCISAlignment(ctx);
  const locationResult = analyzeNamedLocations(ctx);
  const personaResult = analyzePersonaCoverage(ctx);
  const signInGap = analyzeSignInAppGap(ctx, templateResult);

  // withExtraFindings re-derives summary and score, so the dashboard
  // and export can't disagree with the Findings tab.
  const result = withExtraFindings(ctx, analysisResult, [
    ...personaResult.findings,
    ...signInGap.findings,
  ]);
  const scorecard = buildZeroTrustScorecard(ctx, result, personaResult);

  return { context: ctx, result, templateResult, customRepoDisplay, cisResult, locationResult, personaResult, scorecard };
}
