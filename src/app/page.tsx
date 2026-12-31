"use client";

import { useState, useCallback, useEffect, useRef } from "react";
import { useIsAuthenticated, useMsal } from "@azure/msal-react";
import { loadTenantContext, TenantContext, POLICY_SIGNIN_WINDOW_DAYS } from "@/lib/graph-client";
import { AnalysisResult } from "@/lib/analyzer";
import { analyzeTemplates, TemplateAnalysisResult } from "@/lib/template-matcher";
import { fetchGitHubTemplates, fetchLayeredGitHubTemplates } from "@/lib/github-templates";
import { CISAlignmentResult } from "@/data/cis-benchmarks";
import { downloadText } from "@/components/ui-primitives";
import { ScriptDialog } from "@/components/script-dialog";
import { MODE_EVENT, MODE_KEY } from "@/components/storage-keys";
import { ResultsTabs, useDerivedResults } from "@/components/results-tabs";
import { LocationAnalysisResult } from "@/lib/location-analyzer";
import { PersonaCoverageResult } from "@/lib/persona-coverage";
import { ZeroTrustScorecard } from "@/lib/zero-trust-scorecard";
import { TemplateCategory } from "@/data/policy-templates";
import { runFullAnalysis } from "@/lib/full-analysis";
import { useConfirmedResult } from "@/components/use-confirmed-protections";
import { exportToExcel, exportToPowerPoint, loadDefaultLogo } from "@/lib/export-utils";
import { buildTenantContextFromOfflineExport, isAnalysisResultsExport, OfflineExportPayload } from "@/lib/offline-import";
import { scopesFor } from "@/lib/msal-config";
import { buildAnalysisExport } from "@/lib/analysis-export";
import { RUN_STEPS, liveStepList, offlineStepList } from "@/lib/run-steps";
import { RunProgress } from "@/components/run-progress";
import { Play, Download, RefreshCw, FileSpreadsheet, Presentation, ScanSearch, Upload, LogIn, ChevronDown } from "lucide-react";
import Image from "next/image";
import brandLogo from "../../public/conditionalaccess-tech.png";
import { cn } from "@/lib/utils";

const MAX_OFFLINE_IMPORT_BYTES = 20 * 1024 * 1024; // 20MB

const SIGNIN_SCAN_KEY = "includeSignInLogs";

interface RunPlan {
  steps: string[];
  note?: string;
}


/** Never 0s - a run that fast still took a moment worth naming. */


export default function Home() {
  const isAuthenticated = useIsAuthenticated();
  const { instance, accounts } = useMsal();

  const [loading, setLoading] = useState(false);
  const [progress, setProgress] = useState("");
  const [context, setContext] = useState<TenantContext | null>(null);
  const [analyzed, setResult] = useState<AnalysisResult | null>(null);
  const result = useConfirmedResult(context, analyzed);
  const [templateResult, setTemplateResult] = useState<TemplateAnalysisResult | null>(null);
  const [customRepoDisplay, setCustomRepoDisplay] = useState<string | null>(null);
  const [cisResult, setCisResult] = useState<CISAlignmentResult | null>(null);
  const [personaResult, setPersonaResult] = useState<PersonaCoverageResult | null>(null);
  const [scorecard, setScorecard] = useState<ZeroTrustScorecard | null>(null);
  const [locationResult, setLocationResult] = useState<LocationAnalysisResult | null>(null);
  // Bumped per analysis run: remounts the results view, which opens the dashboard.
  const [runId, setRunId] = useState(0);
  const [error, setError] = useState<string | null>(null);
  const [hideMicrosoft, setHideMicrosoft] = useState(false);
  const [baselineCategory, setBaselineCategory] = useState<TemplateCategory | null>(null);
  const [logoBase64, setLogoBase64] = useState<string | null>(null);
  const [includeSignInLogs, setIncludeSignInLogs] = useState(true);
  const [runPlan, setRunPlan] = useState<RunPlan | null>(null);
  const [signInScanRequested, setSignInScanRequested] = useState(false);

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
      localStorage.removeItem(MODE_KEY);
    } else {
      localStorage.setItem(MODE_KEY, mode);
    }
    window.dispatchEvent(new CustomEvent(MODE_EVENT, { detail: mode }));
  }, []);

  useEffect(() => {
    if (!result) setAppMode(null);
  }, [result, setAppMode]);

  const executeAnalysis = useCallback(async (ctx: TenantContext) => {
    const analysis = await runFullAnalysis(ctx, {
      onStep: setProgress,
      loadCustomTemplates: async () => {
        const savedRepoUrl = localStorage.getItem("customRepoUrl");
        if (!savedRepoUrl) return null;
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
        if (custom.templates.length === 0) localStorage.removeItem("customRepoUrl");
        return custom;
      },
    });
    setContext(analysis.context);
    setResult(analysis.result);
    setTemplateResult(analysis.templateResult);
    setCustomRepoDisplay(analysis.customRepoDisplay);
    if (analysis.customRepoDisplay) setBaselineCategory(null);
    setCisResult(analysis.cisResult);
    setLocationResult(analysis.locationResult);
    setPersonaResult(analysis.personaResult);
    setScorecard(analysis.scorecard);
    setRunId((n) => n + 1);
  }, []);

  const { compositeScore, baselineGapResult, dashModel } = useDerivedResults(
    { context, result, templateResult, cisResult, personaResult, scorecard },
    baselineCategory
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
    setBaselineCategory(null);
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
    setLoading(true);
    setError(null);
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
    } catch (e: unknown) {
      const msg = e instanceof Error ? e.message : "Unknown error occurred";
      setError(msg);
      console.error("Analysis failed:", e);
    } finally {
      setLoading(false);
      setProgress("");
      setRunPlan(null);
    }
  }, [instance, accounts, executeAnalysis, setAppMode]);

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
    setLoading(true);
    setError(null);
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
    } catch (e: unknown) {
      const msg = e instanceof Error ? e.message : "Failed to import offline export";
      setError(msg);
      console.error("Offline import failed:", e);
    } finally {
      setLoading(false);
      setProgress("");
      setRunPlan(null);
    }
  }, [executeAnalysis, setAppMode]);

  // Dev-only bypass: /?mock runs a mock tenant through the offline import, so the UI
  // can be worked on without signing in. NODE_ENV is inlined, so prod builds drop this.
  const mockLoaded = useRef(false);
  useEffect(() => {
    if (process.env.NODE_ENV !== "development" || mockLoaded.current) return;
    if (!new URLSearchParams(window.location.search).has("mock")) return;
    mockLoaded.current = true;
    void import("@/dev/mock-tenant.json").then((m) =>
      handleOfflineImport(new File([JSON.stringify(m.default)], "mock-tenant.json"))
    );
  }, [handleOfflineImport]);

  const exportResults = useCallback(() => {
    if (!result) return;
    const exportData = buildAnalysisExport(
      result, context, compositeScore, cisResult, scorecard, personaResult, baselineGapResult,
    );
    downloadText(`ca-analysis-${new Date().toISOString().slice(0, 10)}.json`, JSON.stringify(exportData, null, 2));
  }, [result, compositeScore, context, cisResult, scorecard, personaResult, baselineGapResult]);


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
  const menuItem = "flex min-h-10 items-center gap-2 rounded-lg px-3 text-left text-[13px] font-semibold text-ink hover:bg-raised";
  const fileFocus = "peer-focus-visible:outline peer-focus-visible:outline-[3px] peer-focus-visible:outline-offset-2 peer-focus-visible:outline-acc";
  const btnPrimary = "inline-flex min-h-11 cursor-pointer items-center gap-2 rounded-full bg-acc px-5 text-[13px] font-semibold text-onacc transition-colors hover:bg-acc2 disabled:opacity-60";
  const errorBox = error && (
    <div role="alert" className="rounded-xl border border-red-500/30 bg-red-500/10 p-4 text-left text-sm text-red-400">
      {error}
    </div>
  );

  // Shared by the sign-in and the connected screens: one centered column, the live
  // action first, offline import under a divider.
  // Offline: the export comes first (people need the script before they have a file),
  // so the two steps sit side by side in reading order.
  const offlineBlock = (inputId: string) => (
    <>
      <div className="my-6 flex items-center gap-3 text-xs font-medium text-muted">
        <span aria-hidden="true" className="h-px flex-1 bg-line" />
        Or work offline
        <span aria-hidden="true" className="h-px flex-1 bg-line" />
      </div>
      <div className="rounded-xl border border-line bg-panel p-4 text-left">
        <ol className="space-y-1 text-[13px] leading-relaxed text-ink2">
          <li>1. Run the read-only PowerShell script against your tenant.</li>
          <li>2. Upload the JSON file it creates, up to 20 MB.</li>
        </ol>
        <div className="mt-3 grid gap-2 sm:grid-cols-2">
          <ScriptDialog className={cn(btn, "justify-center")} />
          <span>
            {importInput(inputId)}
            <label htmlFor={inputId} className={cn(btn, fileFocus, "w-full cursor-pointer justify-center")}>
              <Upload className="h-4 w-4" aria-hidden="true" />
              Upload export
            </label>
          </span>
        </div>
      </div>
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
          Checks Conditional Access policies against best practice, FOCI token-sharing risks and known bypasses.
        </p>

        <div className="mt-8">
          <button type="button" onClick={handleLogin} className={cn(btnPrimary, "w-full justify-center")}>
            <LogIn className="h-4 w-4" aria-hidden="true" />
            Connect tenant
          </button>
          <SignInScanToggle checked={includeSignInLogs} onChange={toggleSignInLogs} />
          <details className="group mt-2 text-[13px] text-muted">
            <summary className="flex min-h-11 cursor-pointer list-none items-center justify-center gap-1.5 font-medium hover:text-ink [&::-webkit-details-marker]:hidden">
              Read-only, {scopesFor(includeSignInLogs).length} permissions
              <ChevronDown aria-hidden="true" className="h-3.5 w-3.5 transition-transform group-open:rotate-180" />
            </summary>
            <p className="leading-relaxed">
              Reads live from Microsoft Graph with delegated permissions:{" "}
              <code className="font-mono text-ink2">Policy.Read.All</code>, <code className="font-mono text-ink2">Policy.Read.ConditionalAccess</code>,{" "}
              <code className="font-mono text-ink2">Application.Read.All</code>, <code className="font-mono text-ink2">Directory.Read.All</code> and{" "}
              <code className="font-mono text-ink2">RoleEligibilitySchedule.Read.Directory</code>
              {includeSignInLogs && (
                <>
                  , plus <code className="font-mono text-ink2">AuditLog.Read.All</code> for the sign-in log scan
                </>
              )}
              . An administrator may need to consent.
            </p>
          </details>
        </div>

        {offlineBlock("offline-import")}
        {error && <div className="mt-6">{errorBox}</div>}

        <p className="mt-10 text-center text-xs text-muted">
          Research by{" "}
          <a href="https://www.entrascopes.com" target="_blank" rel="noopener noreferrer" className="inline-flex min-h-11 items-center font-semibold text-acc underline underline-offset-2 hover:text-acc2">
            Fabian Bader, EntraScopes
          </a>
          . Interface by{" "}
          <a href="https://rksolutions.nl" target="_blank" rel="noopener noreferrer" className="inline-flex min-h-11 items-center font-semibold text-acc underline underline-offset-2 hover:text-acc2">
            Roy Klooster
          </a>
          {" "}and{" "}
          <a href="https://github.com/Lewis-Barry" target="_blank" rel="noopener noreferrer" className="inline-flex min-h-11 items-center font-semibold text-acc underline underline-offset-2 hover:text-acc2">
            Lewis Barry
          </a>
          .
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
        <h1 className="mt-1 text-center text-[34px] font-semibold leading-tight tracking-[-0.045em]">Ready to analyze</h1>
        <p className="mx-auto mt-2 max-w-[36ch] text-center text-[15px] leading-relaxed text-muted">
          Reads your Conditional Access policies through Microsoft Graph and checks them against best practice.
        </p>
        {error && <div className="mt-6">{errorBox}</div>}
        <div className="mt-8">
          <button type="button" onClick={() => runAnalysis(includeSignInLogs)} className={cn(btnPrimary, "w-full justify-center")}>
            <Play className="h-4 w-4" aria-hidden="true" />
            {includeSignInLogs ? "Run analysis with sign-in logs" : "Run analysis"}
          </button>
          <SignInScanToggle checked={includeSignInLogs} onChange={toggleSignInLogs} />
          {includeSignInLogs && (
            <p className="mt-1 text-[13px] text-muted">
              Results appear after the scan finishes. Microsoft asks for <code className="font-mono text-ink2">AuditLog.Read.All</code> consent
              once if this session has not granted it.
            </p>
          )}
        </div>
        {/* A cached MSAL session (e.g. reused browser tab) lands a user
            here even when they intend to use offline import instead - the
            import control must stay reachable, not just on the signed-out
            landing screen. */}
        {offlineBlock("offline-import-authed")}
      </>
    );
  }

  // ── Results View ──────────────────────────────────────────────────────
  const tenantName =
    context?.tenantDisplayName ??
    accounts[0]?.username?.split("@")[1] ??
    "Unknown";
  const tenantId = context?.tenantId ?? accounts[0]?.tenantId ?? "";
  if (!result) return null;

  return (
    <>
      <ResultsTabs
        key={runId}
        analysis={{ context, result, templateResult, cisResult, locationResult, personaResult, scorecard }}
        derived={{ compositeScore, baselineGapResult, dashModel }}
        tenantName={tenantName}
        tenantId={tenantId}
        customRepoDisplay={customRepoDisplay}
        baselineCategory={baselineCategory}
        onBaselineCategoryChange={setBaselineCategory}
        hideMicrosoft={hideMicrosoft}
        onToggleHideMicrosoft={setHideMicrosoft}
        onLoadGitHub={handleLoadGitHub}
        onResetTemplates={handleResetTemplates}
      >
        {loading && runPlan && (
          <div className="rounded-2xl border border-line bg-panel px-5 py-5">
            <RunProgress steps={runPlan.steps} current={progress} note={runPlan.note} />
          </div>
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
      </ResultsTabs>

      {/* Export bar: sticky from tablet width up, clear of the iPhone home
          indicator. On phones its wrapped rows would cover a quarter of the
          screen, so there it sits at the end of the page instead. */}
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
          <button type="button" onClick={exportResults} className={menuItem}>
            <Download className="h-4 w-4" aria-hidden="true" />
            JSON data
          </button>
          <button
            type="button"
            onClick={() => result && exportToExcel(result, cisResult, compositeScore, { hideMicrosoftPolicies: hideMicrosoft, tenantDisplayName: tenantName, tenantId, resolverMaps: context ? { directoryObjects: context.directoryObjects, servicePrincipals: context.servicePrincipals } : undefined })}
            className={menuItem}
          >
            <FileSpreadsheet className="h-4 w-4" aria-hidden="true" />
            Excel workbook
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
            className={menuItem}
          >
            <Presentation className="h-4 w-4" aria-hidden="true" />
            PowerPoint deck
          </button>
            </div>
          </details>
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
      className="mt-3 flex min-h-11 w-full items-start gap-3 rounded-xl px-1 py-2 text-left"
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
        <span className="block text-sm font-medium text-ink">Scan sign-in logs</span>
        <span className="mt-0.5 block text-xs leading-relaxed text-muted">
          Finds apps without a service principal in the last {POLICY_SIGNIN_WINDOW_DAYS} days of sign-ins. Takes
          longer and needs <code className="font-mono text-ink2">AuditLog.Read.All</code> and Entra ID P1.
        </span>
      </span>
    </button>
  );
}
