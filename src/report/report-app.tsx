"use client";

/**
 * Browser entry for the offline HTML report written by scripts/offline-report.tsx.
 * The script runs the analysis and embeds the results; this renders them with
 * the same views the web app uses. It makes no network requests.
 */

import { StrictMode, useState } from "react";
import { createRoot } from "react-dom/client";
import { Download, FileSpreadsheet, Presentation, ChevronDown } from "lucide-react";
import { ResultsTabs, useDerivedResults } from "@/components/results-tabs";
import { ThemeToggle } from "@/components/theme-toggle";
import { useConfirmedResult } from "@/components/use-confirmed-protections";
import { downloadText } from "@/components/ui-primitives";
import type { TemplateCategory } from "@/data/policy-templates";
import { buildAnalysisExport } from "@/lib/analysis-export";
import { exportToExcel, exportToPowerPoint } from "@/lib/export-utils";
import { deserializeReportData } from "@/lib/report-serialization";
import { cn } from "@/lib/utils";
import { REPORT_DATA_ELEMENT_ID, type OfflineReportData } from "./report-data";

const btn = "inline-flex min-h-11 items-center gap-2 rounded-full border border-line bg-panel px-4 text-[13px] font-semibold text-ink transition-colors hover:border-line2 disabled:opacity-60";
const menuItem = "flex min-h-10 items-center gap-2 rounded-lg px-3 text-left text-[13px] font-semibold text-ink hover:bg-raised";

function ReportApp({ data }: { data: OfflineReportData }) {
  const { analysis } = data;
  const { context, cisResult, personaResult, scorecard } = analysis;
  const result = useConfirmedResult(context, analysis.result)!;
  const shown = { ...analysis, result };
  const [baselineCategory, setBaselineCategory] = useState<TemplateCategory | null>(null);
  const [hideMicrosoft, setHideMicrosoft] = useState(false);
  const derived = useDerivedResults(shown, baselineCategory);
  const { compositeScore, baselineGapResult } = derived;

  const tenantName = context.tenantDisplayName ?? "Unknown";
  const tenantId = context.tenantId ?? "";
  const resolverMaps = { directoryObjects: context.directoryObjects, servicePrincipals: context.servicePrincipals };
  const generated = new Date(data.generatedAt).toLocaleString();

  const exportJson = () => {
    const exportData = buildAnalysisExport(
      result, context, compositeScore, cisResult, scorecard, personaResult, baselineGapResult,
    );
    downloadText(`ca-analysis-${data.generatedAt.slice(0, 10)}.json`, JSON.stringify(exportData, null, 2));
  };

  return (
    <>
      <header className="border-b border-line bg-bg">
        <div className="mx-auto flex max-w-[1600px] flex-wrap items-center gap-x-3 gap-y-2 px-4 py-3 sm:px-8">
          <div className="flex min-h-11 items-center gap-3">
            {/* eslint-disable-next-line @next/next/no-img-element -- standalone report, no Next.js runtime */}
            <img src={data.assets.logoLight} alt="" width={50} height={28} className="h-7 w-[50px] shrink-0 rounded-md dark:hidden" />
            {/* eslint-disable-next-line @next/next/no-img-element -- standalone report, no Next.js runtime */}
            <img src={data.assets.logoDark} alt="" width={50} height={28} className="hidden h-7 w-[50px] shrink-0 rounded-md dark:block" />
            <span className="text-[15px] font-semibold tracking-[-0.02em] text-ink">Policy Analyzer</span>
            <span className="hidden text-[13px] text-muted sm:inline">Offline report</span>
          </div>
          <div className="flex-1" />
          <span className="text-[13px] text-muted">
            Generated {generated} from <span className="font-mono text-xs">{data.sourceFile}</span> · v{data.engineVersion}
          </span>
          <ThemeToggle />
        </div>
      </header>

      <main className="flex flex-col">
        <ResultsTabs
          analysis={shown}
          derived={derived}
          tenantName={tenantName}
          tenantId={tenantId}
          customRepoDisplay={analysis.customRepoDisplay}
          baselineCategory={baselineCategory}
          onBaselineCategoryChange={setBaselineCategory}
          hideMicrosoft={hideMicrosoft}
          onToggleHideMicrosoft={setHideMicrosoft}
        />

        <div className="border-t border-line bg-bg/95 backdrop-blur-md sm:sticky sm:bottom-0 sm:z-30">
          <div className="mx-auto flex max-w-[1600px] flex-wrap items-center gap-2.5 px-[max(1rem,env(safe-area-inset-left))] pb-[calc(0.75rem+env(safe-area-inset-bottom))] pt-3 sm:px-8">
            <span className="min-w-0 flex-[1_1_240px] text-[13px] text-muted">
              {tenantName}
              {tenantId && <span className="font-mono text-xs"> · Tenant ID: {tenantId}</span>}
            </span>
            <details className="group relative">
              <summary className={cn(btn, "cursor-pointer list-none [&::-webkit-details-marker]:hidden")}>
                <Download className="h-4 w-4" aria-hidden="true" />
                Export
                <ChevronDown aria-hidden="true" className="h-3.5 w-3.5 transition-transform group-open:rotate-180" />
              </summary>
              <div className="absolute bottom-full right-0 z-50 mb-2 flex w-44 flex-col rounded-xl border border-line bg-panel p-1.5 shadow-[0_12px_32px_-12px_rgb(0_0_0/0.45)]">
                <button type="button" onClick={exportJson} className={menuItem}>
                  <Download className="h-4 w-4" aria-hidden="true" />
                  JSON data
                </button>
                <button
                  type="button"
                  onClick={() => exportToExcel(result, cisResult, compositeScore, { hideMicrosoftPolicies: hideMicrosoft, tenantDisplayName: tenantName, tenantId, resolverMaps })}
                  className={menuItem}
                >
                  <FileSpreadsheet className="h-4 w-4" aria-hidden="true" />
                  Excel workbook
                </button>
                <button
                  type="button"
                  onClick={() =>
                    // No cover artwork: the report is a single file and loads nothing.
                    exportToPowerPoint(result, cisResult, compositeScore, {
                      hideMicrosoftPolicies: hideMicrosoft,
                      logoBase64: null,
                      tenantDisplayName: tenantName,
                      tenantId,
                      resolverMaps,
                      personaResult,
                      scorecard,
                      baselineGap: baselineGapResult,
                    })
                  }
                  className={menuItem}
                >
                  <Presentation className="h-4 w-4" aria-hidden="true" />
                  PowerPoint deck
                </button>
              </div>
            </details>
          </div>
        </div>
      </main>
    </>
  );
}

const dataElement = document.getElementById(REPORT_DATA_ELEMENT_ID);
if (dataElement?.textContent) {
  const data = deserializeReportData<OfflineReportData>(dataElement.textContent);
  createRoot(document.getElementById("root")!).render(
    <StrictMode>
      <ReportApp data={data} />
    </StrictMode>
  );
}
