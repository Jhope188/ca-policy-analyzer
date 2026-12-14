"use client";

import { useState, useCallback, useMemo, useEffect } from "react";
import { useIsAuthenticated, useMsal } from "@azure/msal-react";
import { loadTenantContext, TenantContext, POLICY_SIGNIN_WINDOW_DAYS } from "@/lib/graph-client";
import { analyzeAllPolicies, AnalysisResult, calculateCompositeScore, CompositeScoreResult, withExtraFindings } from "@/lib/analyzer";
import { analyzeTemplates, TemplateAnalysisResult } from "@/lib/template-matcher";
import { fetchGitHubTemplates, fetchLayeredGitHubTemplates } from "@/lib/github-templates";
import { runCISAlignment, CISAlignmentResult } from "@/data/cis-benchmarks";
import { Dashboard } from "@/components/dashboard";
import { downloadText } from "@/components/ui-primitives";
import { buildDashboard, type DashLink } from "@/components/dashboard-model";
import { PolicyList } from "@/components/policy-list";
import { FindingsList } from "@/components/findings-list";
import { TemplatesView } from "@/components/templates-view";
import { CISView } from "@/components/cis-view";
import { ExclusionsView } from "@/components/exclusions-view";
import { LocationsView } from "@/components/locations-view";
import { PersonaView } from "@/components/persona-view";
import { analyzeNamedLocations, LocationAnalysisResult } from "@/lib/location-analyzer";
import { analyzePersonaCoverage, PersonaCoverageResult } from "@/lib/persona-coverage";
import { analyzeSignInAppGap } from "@/lib/signin-app-gap";
import { buildZeroTrustScorecard, ZeroTrustScorecard } from "@/lib/zero-trust-scorecard";
import { analyzeBaselineGaps, BaselineGapResult } from "@/lib/baseline-gap";
import { TemplateCategory } from "@/data/policy-templates";
import { BaselineGapView } from "@/components/baseline-gap-view";
import { PolicyPlansView } from "@/components/policy-plans-view";
import { exportToExcel, exportToPowerPoint, loadDefaultLogo } from "@/lib/export-utils";
import { buildTenantContextFromOfflineExport, isAnalysisResultsExport, OfflineExportPayload } from "@/lib/offline-import";
import { scopesFor } from "@/lib/msal-config";
import { buildAnalysisExport } from "@/lib/analysis-export";
import { RUN_STEPS, liveStepList, offlineStepList } from "@/lib/run-steps";
import { RunProgress } from "@/components/run-progress";
import { ScanComplete } from "@/components/scan-complete";
import { Play, Download, RefreshCw, FileSpreadsheet, Presentation, ScanSearch, Upload, LogIn, ChevronDown } from "lucide-react";
import Link from "next/link";
import Image from "next/image";
import brandLogo from "../../public/conditionalaccess-tech.png";
import { cn } from "@/lib/utils";

type ViewTab = "dashboard" | "policies" | "findings" | "templates" | "baseline" | "cis" | "locations" | "personas" | "ms-learn" | "policyPlans";
const MAX_OFFLINE_IMPORT_BYTES = 20 * 1024 * 1024; // 20MB

const SIGNIN_SCAN_KEY = "includeSignInLogs";

interface RunPlan {
  steps: string[];
  note?: string;
}

const COMPLETION_HOLD_MS = 3200;

/** Never 0s - a run that fast still took a moment worth naming. */
function elapsedSeconds(startedAt: number): number {
  return Math.max(1, Math.round((Date.now() - startedAt) / 1000));
}

interface Completion {
  steps: number;
  seconds: number;
  /** First run: panel takes over full-screen. Re-scan: renders as a card, so
   * the results view isn't yanked away for three seconds. */
  takeover: boolean;
  signInScanRequested?: boolean;
}

export default function Home() {
  const isAuthenticated = useIsAuthenticated();
  const { instance, accounts } = useMsal();

  const [loading, setLoading] = useState(false);
  const [progress, setProgress] = useState("");
  const [context, setContext] = useState<TenantContext | null>(null);
  const [result, setResult] = useState<AnalysisResult | null>(null);
  const [templateResult, setTemplateResult] = useState<TemplateAnalysisResult | null>(null);
  const [customRepoDisplay, setCustomRepoDisplay] = useState<string | null>(null);
  const [cisResult, setCisResult] = useState<CISAlignmentResult | null>(null);
  const [personaResult, setPersonaResult] = useState<PersonaCoverageResult | null>(null);
  const [scorecard, setScorecard] = useState<ZeroTrustScorecard | null>(null);
  const [compositeScore, setCompositeScore] = useState<CompositeScoreResult | null>(null);
  const [locationResult, setLocationResult] = useState<LocationAnalysisResult | null>(null);
  const [activeTab, setActiveTab] = useState<ViewTab>("dashboard");
  // A dashboard link opens a tab with its filter preset; views read it as their
  // initial state, so bumping navKey remounts them with the new preset.
  // The dashboard link that opened the current tab, if any: it carries that tab's filter preset.
  const [deepLink, setDeepLink] = useState<DashLink | undefined>(undefined);
  const [navKey, setNavKey] = useState(0);
  const [error, setError] = useState<string | null>(null);
  const [hideMicrosoft, setHideMicrosoft] = useState(false);
  const [baselineCategory, setBaselineCategory] = useState<TemplateCategory | null>(null);
  const [logoBase64, setLogoBase64] = useState<string | null>(null);
  const [includeSignInLogs, setIncludeSignInLogs] = useState(true);
  const [runPlan, setRunPlan] = useState<RunPlan | null>(null);
  const [completion, setCompletion] = useState<Completion | null>(null);
  const [signInScanRequested, setSignInScanRequested] = useState(false);

  useEffect(() => {
    if (!completion) return;
    const timer = setTimeout(() => setCompletion(null), COMPLETION_HOLD_MS);
    return () => clearTimeout(timer);
  }, [completion]);

  // Client only: this page is statically exported, so there is no localStorage
  // while it prerenders.
  useEffect(() => {
    setIncludeSignInLogs(localStorage.getItem(SIGNIN_SCAN_KEY) !== "false");
  }, []);

  const toggleSignInLogs = useCallback((next: boolean) => {
    setIncludeSignInLogs(next);
    localStorage.setItem(SIGNIN_SCAN_KEY, String(next));
  }, []);

  const setAppMode = useCallback((mode: "offline" | "live" | null) => {
    if (mode === null) {
      localStorage.removeItem("caAnalyzerMode");
    } else {
      localStorage.setItem("caAnalyzerMode", mode);
    }
    window.dispatchEvent(new CustomEvent("ca-analyzer-mode", { detail: mode }));
  }, []);

  useEffect(() => {
    if (!result) setAppMode(null);
  }, [result, setAppMode]);

  const executeAnalysis = useCallback(async (ctx: TenantContext) => {
    setContext(ctx);

    setProgress(RUN_STEPS.analyzePolicies);
    const analysisResult = analyzeAllPolicies(ctx);
    setResult(analysisResult);

    setProgress(RUN_STEPS.templates);
    let activeTemplates = analyzeTemplates(ctx);
    setTemplateResult(activeTemplates);

    // Stays inside the template step - it is template work.
    const savedRepoUrl = localStorage.getItem("customRepoUrl");
    if (savedRepoUrl) {
      // Saved value is either a plain URL string (legacy) or a JSON
      // `{ url, fallbackUrl }` payload for layered baselines.
      let parsedUrl = savedRepoUrl;
      let parsedFallback: string | undefined;
      if (savedRepoUrl.startsWith("{")) {
        try {
          const j = JSON.parse(savedRepoUrl) as { url?: string; fallbackUrl?: string };
          if (j.url) parsedUrl = j.url;
          parsedFallback = j.fallbackUrl;
        } catch {
          // Fall through and treat as a plain URL.
        }
      }
      const custom = parsedFallback
        ? await fetchLayeredGitHubTemplates(parsedUrl, parsedFallback)
        : await fetchGitHubTemplates(parsedUrl);
      if (custom.templates.length > 0) {
        activeTemplates = analyzeTemplates(ctx, custom.templates);
        setTemplateResult(activeTemplates);
        setCustomRepoDisplay(custom.repoDisplay);
      } else {
        localStorage.removeItem("customRepoUrl");
      }
    }

    // One step from here on: local computation, so finer labels only flicker.
    setProgress(RUN_STEPS.posture);
    const cis = runCISAlignment(ctx);
    setCisResult(cis);

    const locResult = analyzeNamedLocations(ctx);
    setLocationResult(locResult);

    const persona = analyzePersonaCoverage(ctx);
    setPersonaResult(persona);

    const signInGap = analyzeSignInAppGap(ctx, activeTemplates);

    // withExtraFindings re-derives summary and score, so the dashboard,
    // completion panel and export can't disagree with the Findings tab.
    const mergedResult = withExtraFindings(ctx, analysisResult, [
      ...persona.findings,
      ...signInGap.findings,
    ]);
    if (mergedResult !== analysisResult) setResult(mergedResult);

    const composite = calculateCompositeScore(mergedResult, cis, activeTemplates);
    setCompositeScore(composite);

    const zt = buildZeroTrustScorecard(ctx, mergedResult, persona);
    setScorecard(zt);

    setActiveTab("dashboard");
  }, []);

  /** Lazy-derived baseline gap report. Recomputes whenever templates or context change. */
  const baselineGapResult: BaselineGapResult | null = useMemo(() => {
    if (!context || !templateResult) return null;
    return analyzeBaselineGaps(context, templateResult, baselineCategory);
  }, [context, templateResult, baselineCategory]);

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

  /** Load templates from a custom GitHub repo and re-run template analysis */
  const handleLoadGitHub = useCallback(async (url: string, fallbackUrl?: string): Promise<string | null> => {
    if (!context) return "Run an analysis first before loading custom templates.";
    const result = fallbackUrl
      ? await fetchLayeredGitHubTemplates(url, fallbackUrl)
      : await fetchGitHubTemplates(url);
    if (result.error && result.templates.length === 0) return result.error;
    const templates = analyzeTemplates(context, result.templates);
    setTemplateResult(templates);
    setCustomRepoDisplay(result.repoDisplay);
    // Persist as JSON when a fallback is in play, otherwise keep the legacy
    // plain-string format so older saved values still work.
    if (fallbackUrl) {
      localStorage.setItem(
        "customRepoUrl",
        JSON.stringify({ url, fallbackUrl })
      );
    } else {
      localStorage.setItem("customRepoUrl", url);
    }
    return result.error ?? null; // partial error (some files skipped)
  }, [context]);

  /** Reset back to built-in templates */
  const handleResetTemplates = useCallback(() => {
    if (!context) return;
    const templates = analyzeTemplates(context);
    setTemplateResult(templates);
    setCustomRepoDisplay(null);
    localStorage.removeItem("customRepoUrl");
  }, [context]);

  /** Explicit, so "Re-scan with sign-in logs" can override the saved
   * preference for a single run. */
  const runAnalysis = useCallback(async (withSignInLogs: boolean) => {
    if (!accounts[0]) return;
    const steps = liveStepList(withSignInLogs);
    const startedAt = Date.now();
    setLoading(true);
    setError(null);
    setCompletion(null);
    setRunPlan({
      steps,
      note: withSignInLogs ? `scanning available sign-ins for the last ${POLICY_SIGNIN_WINDOW_DAYS} days` : "sign-in log scan skipped",
    });

    try {
      setAppMode("live");
      const ctx = await loadTenantContext(instance, accounts[0], (step) => {
        setProgress(step);
        if (step === RUN_STEPS.signInLogs) {
          setRunPlan((plan) => plan && { ...plan, note: "checking sign-in apps" });
        }
      }, {
        includeSignInLogs: withSignInLogs,
        onSignInProgress: (scan) => {
          setRunPlan((plan) => plan && {
            ...plan,
            note: `${scan.rowsScanned} sign-ins read · ${
              scan.recentWindowComplete ? `latest 7 days retrieved; continuing through ${POLICY_SIGNIN_WINDOW_DAYS} days` : "scanning the latest 7 days first"
            }`,
          });
        },
      });
      await executeAnalysis(ctx);
      setSignInScanRequested(withSignInLogs);
      setCompletion({
        steps: steps.length,
        seconds: elapsedSeconds(startedAt),
        takeover: result === null,
        signInScanRequested: withSignInLogs,
      });
    } catch (e: unknown) {
      const msg = e instanceof Error ? e.message : "Unknown error occurred";
      setError(msg);
      console.error("Analysis failed:", e);
    } finally {
      setLoading(false);
      setProgress("");
      setRunPlan(null);
    }
  }, [instance, accounts, executeAnalysis, setAppMode, result]);

  const handleLogin = useCallback(() => {
    setAppMode("live");
    // Turning the scan on later triggers incremental consent from the auth
    // provider.
    instance.loginRedirect({ scopes: scopesFor(includeSignInLogs) }).catch((e) => {
      setError(e instanceof Error ? e.message : "Sign-in failed.");
      console.error("Login failed:", e);
    });
  }, [instance, setAppMode, includeSignInLogs]);

  const handleOfflineImport = useCallback(async (file: File) => {
    const startedAt = Date.now();
    setLoading(true);
    setError(null);
    setCompletion(null);
    setRunPlan({ steps: offlineStepList });

    try {
      setProgress(RUN_STEPS.parseOffline);
      if (file.size > MAX_OFFLINE_IMPORT_BYTES) {
        throw new Error(
          `Offline export is too large (${Math.round(file.size / (1024 * 1024))}MB). Max supported size is 20MB.`
        );
      }
      const text = await file.text();
      const parsed = JSON.parse(text) as OfflineExportPayload;

      if (isAnalysisResultsExport(parsed)) {
        throw new Error(
          "This looks like an analysis results export, not a raw policy export. " +
          "To use offline mode, export your policies directly from PowerShell using " +
          "Get-MgIdentityConditionalAccessPolicy | ConvertTo-Json -Depth 10, then upload that file."
        );
      }

      const ctx = buildTenantContextFromOfflineExport(parsed);
      if (ctx.policies.length === 0) {
        throw new Error("No Conditional Access policies found. Make sure you're uploading a raw Graph PowerShell export (Get-MgIdentityConditionalAccessPolicy | ConvertTo-Json -Depth 10).");
      }
      setAppMode("offline");
      setHideMicrosoft(false); // a view filter, not a setting: a new tenant starts unfiltered
      await executeAnalysis(ctx);
      setSignInScanRequested(false);
      setCompletion({
        steps: offlineStepList.length,
        seconds: elapsedSeconds(startedAt),
        takeover: result === null,
      });
    } catch (e: unknown) {
      const msg = e instanceof Error ? e.message : "Failed to import offline export";
      setError(msg);
      console.error("Offline import failed:", e);
    } finally {
      setLoading(false);
      setProgress("");
      setRunPlan(null);
    }
  }, [executeAnalysis, setAppMode, result]);

  const exportResults = useCallback(() => {
    if (!result) return;
    const exportData = buildAnalysisExport(
      result, context, compositeScore, cisResult, scorecard, personaResult, baselineGapResult,
    );
    downloadText(`ca-analysis-${new Date().toISOString().slice(0, 10)}.json`, JSON.stringify(exportData, null, 2));
  }, [result, compositeScore, context, cisResult, scorecard, personaResult, baselineGapResult]);

  const completionPanel =
    completion && result ? (
      <ScanComplete
        summary={result.tenantSummary}
        score={compositeScore?.overall ?? result.overallScore}
        grade={compositeScore?.grade}
        steps={completion.steps}
        seconds={completion.seconds}
        signInScanRan={!!completion.signInScanRequested || !!context?.unregisteredSignInApps}
        signInScanIncomplete={!!completion.signInScanRequested && (
          !context?.unregisteredSignInApps ||
          !context?.policySignInMatches ||
          context.policySignInMatches.scanTruncated ||
          context.policySignInMatches.rowsMissingCaData > 0
        )}
        onRescanWithSignInLogs={
          isAuthenticated ? () => void runAnalysis(true) : null
        }
        onDismiss={() => setCompletion(null)}
      />
    ) : null;

  const importInput = (id: string) => (
    <input
      id={id}
      type="file"
      accept=".json,application/json"
      // peer: the visible <label> after it shows the focus ring for this hidden input.
      className="peer sr-only"
      disabled={loading}
      onChange={(e) => {
        const file = e.target.files?.[0];
        if (file) {
          void handleOfflineImport(file);
          e.target.value = "";
        }
      }}
    />
  );

  const btn = "inline-flex min-h-11 items-center gap-2 rounded-full border border-line bg-panel px-4 text-[13px] font-semibold text-ink transition-colors hover:border-line2 disabled:opacity-60";
  const fileFocus = "peer-focus-visible:outline peer-focus-visible:outline-[3px] peer-focus-visible:outline-offset-2 peer-focus-visible:outline-acc";
  const btnPrimary = "inline-flex min-h-11 cursor-pointer items-center gap-2 rounded-full bg-acc px-5 text-[13px] font-semibold text-onacc transition-colors hover:bg-acc2 disabled:opacity-60";
  const errorBox = error && (
    <div role="alert" className="rounded-xl border border-red-500/30 bg-red-500/10 p-4 text-left text-sm text-red-400">
      {error}
    </div>
  );

  // Shared by the sign-in and the connected screens: one centered column, the live
  // action first, offline import under a divider.
  const offlineBlock = (inputId: string, label: string) => (
    <>
      <div className="my-6 flex items-center gap-3 text-xs font-medium uppercase tracking-[0.12em] text-muted">
        <span aria-hidden="true" className="h-px flex-1 bg-line" />
        or work offline
        <span aria-hidden="true" className="h-px flex-1 bg-line" />
      </div>
      {importInput(inputId)}
      <label htmlFor={inputId} className={cn(btn, fileFocus, "w-full cursor-pointer justify-center")}>
        <Download className="h-4 w-4" aria-hidden="true" />
        {label}
      </label>
      <p className="mt-3 text-center text-[13px] leading-relaxed text-muted">
        Default mode for least privilege and fully offline analysis. Export once, then upload JSON (up to 20MB).
      </p>
      <Link href="/offline-export" className="mx-auto inline-flex min-h-11 items-center text-[13px] font-semibold text-acc underline underline-offset-2 hover:text-acc2">
        Offline Export Instructions
      </Link>
    </>
  );

  const column = (children: React.ReactNode) => (
    <div className="mx-auto flex min-h-[calc(100dvh-4.5rem)] w-full max-w-[28rem] flex-col justify-center px-4 py-10">
      {children}
    </div>
  );

  // ── Not Authenticated and no offline result yet ──────────────────────
  if (!isAuthenticated && !result) {
    if (loading && runPlan) return column(<RunProgress steps={runPlan.steps} current={progress} note={runPlan.note} />);
    return column(
      <>
        <Image src={brandLogo} alt="conditionalaccess.tech" width={96} height={96} priority className="mx-auto -mb-2" />
        <h1 className="text-center text-[34px] font-semibold leading-tight tracking-[-0.045em]">Policy Analyzer</h1>
        <p className="mx-auto mt-2 max-w-[34ch] text-center text-[15px] leading-relaxed text-muted">
          Analyze Conditional Access policies for best practices, FOCI token-sharing risks, and known bypasses.
        </p>

        <div className="mt-8">
          <SignInScanToggle checked={includeSignInLogs} onChange={toggleSignInLogs} />
          <button type="button" onClick={handleLogin} className={cn(btnPrimary, "mt-3 w-full justify-center")}>
            <LogIn className="h-4 w-4" aria-hidden="true" />
            Connect Tenant
          </button>
          <details className="group mt-2 text-[13px] text-muted">
            <summary className="flex min-h-11 cursor-pointer list-none items-center justify-center gap-1.5 font-medium hover:text-ink [&::-webkit-details-marker]:hidden">
              Read-only, {scopesFor(includeSignInLogs).length} permissions
              <ChevronDown aria-hidden="true" className="h-3.5 w-3.5 transition-transform group-open:rotate-180" />
            </summary>
            <p className="leading-relaxed">
              Connect live to Microsoft Graph for real-time reads using delegated permissions. Requires{" "}
              <code className="font-mono text-ink2">Policy.Read.All</code>, <code className="font-mono text-ink2">Policy.Read.ConditionalAccess</code>,{" "}
              <code className="font-mono text-ink2">Application.Read.All</code> and <code className="font-mono text-ink2">Directory.Read.All</code>
              {includeSignInLogs && (
                <>
                  , plus <code className="font-mono text-ink2">AuditLog.Read.All</code> for the sign-in log scan
                </>
              )}
              . All read-only; administrator consent may be required.
            </p>
          </details>
        </div>

        {offlineBlock("offline-import", "Import Offline Export")}
        {error && <div className="mt-6">{errorBox}</div>}

        <p className="mt-10 text-center text-xs text-muted">
          Built on research by{" "}
          <a href="https://www.entrascopes.com" target="_blank" rel="noopener noreferrer" className="inline-flex min-h-11 items-center font-semibold text-acc underline underline-offset-2 hover:text-acc2">
            Fabian Bader / EntraScopes
          </a>
        </p>
      </>
    );
  }

  // ── Authenticated but not yet analyzed ────────────────────────────────
  if (isAuthenticated && !result) {
    if (loading && runPlan) return column(<RunProgress steps={runPlan.steps} current={progress} note={runPlan.note} />);
    return column(
      <>
        <p className="text-center text-sm font-semibold text-acc">Connected as {accounts[0]?.name ?? accounts[0]?.username}</p>
        <h1 className="mt-1 text-center text-[34px] font-semibold leading-tight tracking-[-0.045em]">Ready to Analyze</h1>
        <p className="mx-auto mt-2 max-w-[36ch] text-center text-[15px] leading-relaxed text-muted">
          Read your CA policies via Microsoft Graph and run the best-practice analysis.
        </p>
        {error && <div className="mt-6">{errorBox}</div>}
        <div className="mt-8">
          <SignInScanToggle checked={includeSignInLogs} onChange={toggleSignInLogs} />
          <button type="button" onClick={() => runAnalysis(includeSignInLogs)} className={cn(btnPrimary, "mt-3 w-full justify-center")}>
            <Play className="h-4 w-4" aria-hidden="true" />
            {includeSignInLogs ? "Run Analysis with sign-in logs" : "Run Analysis"}
          </button>
          <p className="mt-3 text-center text-[13px] text-muted">
            {includeSignInLogs ? "Results appear after the sign-in log scan finishes" : "Run time: fastest - no audit log queries"}
          </p>
          {includeSignInLogs && (
            <p className="mt-1 text-center text-[13px] text-muted">
              If this session has not granted <code className="font-mono text-ink2">AuditLog.Read.All</code> yet, Microsoft asks for consent
              once before the scan starts.
            </p>
          )}
        </div>
        {/* A cached MSAL session (e.g. reused browser tab) lands a user
            here even when they intend to use offline import instead - the
            import control must stay reachable, not just on the signed-out
            landing screen. */}
        {offlineBlock("offline-import-authed", "Import Offline Export Instead")}
      </>
    );
  }

  // ── Run just finished, first result ──────────────────────────────────
  if (completionPanel && completion?.takeover) {
    return (
      <div className="mx-auto flex w-full max-w-[1600px] flex-col items-center justify-center px-4 py-16 sm:px-8">
        {completionPanel}
      </div>
    );
  }

  // ── Tab definitions ──────────────────────────────────────────────────
  const tabs: { key: ViewTab; label: string }[] = [
    { key: "dashboard", label: "Dashboard" },
    { key: "policies", label: "Policies" },
    { key: "findings", label: "Findings" },
    { key: "templates", label: "Templates" },
    { key: "baseline", label: "Baseline gap" },
    { key: "cis", label: "CIS" },
    { key: "locations", label: "Locations" },
    { key: "personas", label: "Personas" },
    { key: "ms-learn", label: "MS Learn" },
    { key: "policyPlans", label: "Policy plans (preview)" },
  ];

  // ── Results View ──────────────────────────────────────────────────────
  const tenantName =
    context?.tenantDisplayName ??
    accounts[0]?.username?.split("@")[1] ??
    "Unknown";
  const tenantId = context?.tenantId ?? accounts[0]?.tenantId ?? "";
  if (!result) return null;

  const openTab = (tab: ViewTab, link?: DashLink) => {
    setActiveTab(tab);
    setDeepLink(link);
    setNavKey((k) => k + 1);
    window.scrollTo({ top: 0 });
  };
  const onDashNavigate = (link: DashLink) => {
    // Dashboard template counts are for the scored built-in set, so open that set.
    if (link.tab === "templates") setBaselineCategory(null);
    openTab(link.tab, link);
  };
  const activeLabel = tabs.find((t) => t.key === activeTab)?.label ?? "";

  return (
    <>
      <nav aria-label="Analysis sections" className="sticky top-0 z-40 border-b border-line bg-bg/95 backdrop-blur-md">
        <div className="scrollbar-hide mx-auto flex max-w-[1600px] gap-0.5 overflow-x-auto px-2 sm:px-[18px]">
          {tabs.map((tab) => (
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
              {activeTab === tab.key && (
                <span aria-hidden="true" className="absolute inset-x-3.5 -bottom-px h-[3px] rounded-t-[3px] bg-acc" />
              )}
            </button>
          ))}
        </div>
      </nav>

      <div className="mx-auto w-full min-w-0 max-w-[1600px] flex-1 space-y-6 px-4 pb-10 pt-6 sm:px-8">
        {activeTab !== "dashboard" && (
          <h1 className="text-sm font-semibold text-acc">
            {tenantName} · {activeLabel}
          </h1>
        )}

        {loading && runPlan && (
          <div className="rounded-2xl border border-line bg-panel px-5 py-5">
            <RunProgress steps={runPlan.steps} current={progress} note={runPlan.note} />
          </div>
        )}

        {!loading && completionPanel && (
          <div className="rounded-2xl border border-line bg-panel px-5 py-8">{completionPanel}</div>
        )}

        {errorBox}

        {!loading && signInScanRequested && context && (
          !context.policySignInMatches ||
          context.policySignInMatches.scanTruncated ||
          context.policySignInMatches.rowsMissingCaData > 0 ||
          !context.unregisteredSignInApps
        ) && (
          <div role="status" className="rounded-xl border border-amber-500/30 bg-amber-500/10 p-4 text-sm text-amber-400">
            The sign-in scan is incomplete. Check the policy and findings details before relying on its results.
            {context.policySignInMatches?.scanError && ` ${context.policySignInMatches.scanError}`}
          </div>
        )}

        {/* Tab Content */}
        {activeTab === "dashboard" && dashModel && (
          <Dashboard model={dashModel} tenantName={tenantName} onNavigate={onDashNavigate} />
        )}
        {activeTab === "policies" && (
          <PolicyList results={result.policyResults} hideMicrosoft={hideMicrosoft} onToggleHideMicrosoft={setHideMicrosoft} resolverMaps={context ? { directoryObjects: context.directoryObjects, servicePrincipals: context.servicePrincipals } : undefined} policySignInMatches={context?.policySignInMatches} />
        )}
        {activeTab === "findings" && (
          <FindingsList
            key={navKey}
            findings={result.findings}
            title="All Findings"
            tenantDisplayName={tenantName}
            tenantId={tenantId}
            initialSeverity={deepLink?.tab === "findings" ? deepLink.filter : undefined}
          />
        )}
        {activeTab === "templates" && templateResult && (
          <TemplatesView key={navKey} result={templateResult} customRepoDisplay={customRepoDisplay} onLoadGitHub={handleLoadGitHub} onResetTemplates={handleResetTemplates} categoryFilter={baselineCategory} onCategoryFilterChange={setBaselineCategory} initialStatus={deepLink?.tab === "templates" ? deepLink.filter : undefined} lookups={templateLookups} />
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
        {activeTab === "ms-learn" && result && (
          <ExclusionsView findings={result.exclusionFindings} />
        )}
        {activeTab === "policyPlans" && context && (
          <PolicyPlansView
            plans={context.policyPlans}
            policies={context.policies}
            context={{ namedLocations: context.namedLocations, servicePrincipals: context.servicePrincipals }}
            resolverMaps={{ directoryObjects: context.directoryObjects, servicePrincipals: context.servicePrincipals }}
          />
        )}
      </div>

      {/* Export bar: sticky from tablet width up, clear of the iPhone home
          indicator. On phones its wrapped rows would cover a quarter of the
          screen, so there it sits at the end of the page instead. */}
      <div className="border-t border-line bg-bg/95 backdrop-blur-md sm:sticky sm:bottom-0 sm:z-30">
        <div className="mx-auto flex max-w-[1600px] flex-wrap items-center gap-2.5 px-[max(1rem,env(safe-area-inset-left))] pb-[calc(0.75rem+env(safe-area-inset-bottom))] pt-3 sm:px-8">
          <span className="min-w-0 flex-[1_1_240px] text-[13px] text-muted">
            {tenantName}
            {tenantId && <span className="font-mono text-xs"> · Tenant ID: {tenantId}</span>}
          </span>
          <button type="button" onClick={exportResults} className={btn}>
            <Download className="h-4 w-4" aria-hidden="true" />
            JSON
          </button>
          <button
            type="button"
            onClick={() => result && exportToExcel(result, cisResult, compositeScore, { hideMicrosoftPolicies: hideMicrosoft, tenantDisplayName: tenantName, tenantId, resolverMaps: context ? { directoryObjects: context.directoryObjects, servicePrincipals: context.servicePrincipals } : undefined })}
            className={btn}
          >
            <FileSpreadsheet className="h-4 w-4" aria-hidden="true" />
            Excel
          </button>
          <button
            type="button"
            onClick={async () => {
              if (!result) return;
              // Load default logo on first export (retry if previous attempt failed)
              let logo = logoBase64;
              if (!logo) {
                logo = await loadDefaultLogo();
                if (logo) setLogoBase64(logo);
              }
              await exportToPowerPoint(result, cisResult, compositeScore, {
                hideMicrosoftPolicies: hideMicrosoft,
                logoBase64: logo,
                tenantDisplayName: tenantName,
                tenantId,
                resolverMaps: context ? { directoryObjects: context.directoryObjects, servicePrincipals: context.servicePrincipals } : undefined,
                personaResult,
                scorecard,
                baselineGap: baselineGapResult,
              });
            }}
            className={btn}
          >
            <Presentation className="h-4 w-4" aria-hidden="true" />
            PPTX
          </button>
          {/* Only when the scan didn't run - otherwise plain Re-scan already is
              the full run and this would be a second button doing the same. */}
          {isAuthenticated && !context?.unregisteredSignInApps && (
            <button type="button" onClick={() => runAnalysis(true)} disabled={loading} className={btn}>
              <ScanSearch className="h-4 w-4" aria-hidden="true" />
              Re-scan with sign-in logs
            </button>
          )}
          {isAuthenticated ? (
            <button type="button" onClick={() => runAnalysis(includeSignInLogs)} disabled={loading} className={btnPrimary}>
              <RefreshCw className={cn("h-4 w-4", loading && "animate-spin")} aria-hidden="true" />
              Re-scan
            </button>
          ) : (
            // Offline results have no tenant to re-read: import another export instead.
            <>
              {importInput("offline-import-results")}
              <label htmlFor="offline-import-results" className={cn(btnPrimary, fileFocus)}>
                <Upload className="h-4 w-4" aria-hidden="true" />
                Import another export
              </label>
            </>
          )}
        </div>
      </div>
    </>
  );
}

// Shown before connecting (decides which scopes consent covers) and before
// running (decides whether the scan happens).
function SignInScanToggle({ checked, onChange }: { checked: boolean; onChange: (next: boolean) => void }) {
  return (
    <button
      type="button"
      role="switch"
      aria-checked={checked}
      onClick={() => onChange(!checked)}
      className={cn(
        "flex min-h-11 w-full items-start gap-3 rounded-xl border px-3.5 py-3 text-left transition-colors",
        checked ? "border-acc/40 bg-soft" : "border-line bg-panel hover:border-line2"
      )}
    >
      <span
        className={cn(
          "relative mt-0.5 h-5 w-9 shrink-0 rounded-full transition-colors",
          checked ? "bg-acc" : "bg-line2"
        )}
      >
        <span
          className={cn(
            "absolute left-0.5 top-0.5 h-4 w-4 rounded-full bg-panel transition-transform",
            checked && "translate-x-4"
          )}
        />
      </span>
      <span>
        <span className="flex flex-wrap items-center gap-2 text-sm font-medium text-ink">
          Scan sign-in logs
          <span className="rounded-full bg-amber-500/12 px-2 py-0.5 text-[11px] font-semibold text-amber-400">
            slower
          </span>
        </span>
        <span className="mt-1 block text-xs leading-relaxed text-muted">
          Samples policy matches and finds apps without a service principal. The
          analysis waits while available sign-ins from the last {POLICY_SIGNIN_WINDOW_DAYS} days are scanned.
          Needs <code className="font-mono text-ink2">AuditLog.Read.All</code> (admin
          consent) and Entra ID P1.
        </span>
      </span>
    </button>
  );
}
