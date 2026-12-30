import type { FullAnalysis } from "@/lib/full-analysis";

/** Id of the inline JSON <script> holding the report data. */
export const REPORT_DATA_ELEMENT_ID = "ca-report-data";

export interface OfflineReportData {
  generatedAt: string;
  sourceFile: string;
  engineVersion: string;
  analysis: FullAnalysis;
  /** Header logos as data URIs, so the report loads nothing. */
  assets: { logoLight: string; logoDark: string };
}
