import type { CISAlignmentResult } from "@/data/cis-benchmarks";
import type { AnalysisResult, CompositeScoreResult } from "@/lib/analyzer";
import type { BaselineGapResult } from "@/lib/baseline-gap";
import type { TenantContext } from "@/lib/graph-client";
import type { PersonaCoverageResult } from "@/lib/persona-coverage";
import { buildGuidNameMap } from "@/lib/role-names";
import type { ZeroTrustScorecard } from "@/lib/zero-trust-scorecard";

export function buildAnalysisExport(
  result: AnalysisResult,
  context: TenantContext | null,
  compositeScore: CompositeScoreResult | null,
  cisResult: CISAlignmentResult | null,
  scorecard: ZeroTrustScorecard | null,
  personaResult: PersonaCoverageResult | null,
  baselineGap: BaselineGapResult | null,
) {
  return {
    ...result,
    compositeScore: compositeScore ?? undefined,
    exportSchemaVersion: 2,
    exportedAt: new Date().toISOString(),
    tenant: {
      displayName: context?.tenantDisplayName || undefined,
      id: context?.tenantId || undefined,
    },
    cisResult: cisResult ?? undefined,
    scorecard: scorecard ?? undefined,
    personaResult: personaResult ?? undefined,
    baselineGap: baselineGap ?? undefined,
    guidNames: buildGuidNameMap(result.policyResults.map((pr) => pr.policy), context ?? undefined),
  };
}
