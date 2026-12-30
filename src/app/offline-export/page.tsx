import Link from "next/link";
import { Download } from "lucide-react";

// Read-only Graph permissions the script asks for. Keep in sync with Connect-MgGraph in
// public/ca-offline-export.ps1.
const SCOPES = [
  "Policy.Read.All",
  "Policy.Read.ConditionalAccess",
  "Application.Read.All",
  "Directory.Read.All",
  "RoleEligibilitySchedule.Read.Directory",
  "Organization.Read.All",
  "AuditLog.Read.All",
];

const code = "block overflow-x-auto rounded-lg border border-line bg-bg px-4 py-3 font-mono text-[13px] text-ink2";

function Step({ n, title, children }: { n: number; title: string; children: React.ReactNode }) {
  return (
    <li className="rounded-2xl border border-line bg-panel p-5 sm:p-6">
      <h2 className="flex items-center gap-3 text-lg font-semibold">
        <span aria-hidden="true" className="flex h-7 w-7 items-center justify-center rounded-full bg-raised text-sm tabular-nums text-muted">
          {n}
        </span>
        {title}
      </h2>
      <div className="mt-3 space-y-3 text-sm leading-relaxed text-ink2">{children}</div>
    </li>
  );
}

export default function OfflineExportGuidePage() {
  return (
    <div className="mx-auto w-full max-w-3xl space-y-6 px-4 py-8 sm:px-6">
      <Link href="/" className="inline-flex min-h-11 items-center text-sm font-semibold text-acc hover:text-acc2">
        ← Back to analyzer
      </Link>

      <div>
        <h1 className="text-2xl font-bold">Offline export</h1>
        <p className="mt-2 text-sm text-muted">
          Use this when CA Policy Analyzer cannot access Microsoft Graph directly. One script exports your Conditional
          Access data to a JSON file, which you then import here. The script only reads.
        </p>
      </div>

      <ol className="space-y-4">
        <Step n={1} title="Download the script">
          <p>Needs PowerShell 7 or later (Windows, macOS or Linux), and one module:</p>
          <code className={code}>Install-Module Microsoft.Graph.Authentication -Scope CurrentUser</code>
          <a
            href={`${process.env.NEXT_PUBLIC_BASE_PATH ?? ""}/ca-offline-export.ps1`}
            download
            className="inline-flex min-h-11 items-center gap-2 rounded-full bg-acc px-5 text-[13px] font-semibold text-onacc hover:bg-acc2"
          >
            <Download aria-hidden="true" className="h-4 w-4" />
            Download ca-offline-export.ps1
          </a>
        </Step>

        <Step n={2} title="Run it">
          <p>On Windows, PowerShell blocks downloaded scripts. Read the script, then unblock it:</p>
          <code className={code}>Unblock-File .\ca-offline-export.ps1</code>
          <p>Then run it:</p>
          <code className={code}>.\ca-offline-export.ps1</code>
          <p>
            Sign in with an account that can read Conditional Access, such as Global Reader or Security Reader. The
            script writes <code className="font-mono text-ink">ca-offline-export.json</code> to the current folder.
          </p>
          <ul className="list-disc space-y-1 pl-5">
            <li>
              <code className="font-mono text-ink">-SkipSignInLogs</code>: skip the sign-in log scans, for tenants without
              Entra ID P1 or without <code className="font-mono text-ink">AuditLog.Read.All</code>. On large tenants these
              scans are the slowest part.
            </li>
            <li>
              <code className="font-mono text-ink">-SignInScanMinutes</code>: time limit for per-policy sign-in matches
              (default 15). A scan that reaches it is reported as incomplete.
            </li>
            <li>
              <code className="font-mono text-ink">-OutputPath</code>: write the file somewhere else.
            </li>
            <li>
              <code className="font-mono text-ink">-PerformanceReport</code>: also write phase and Graph request
              timings to <code className="font-mono text-ink">ca-offline-export.performance.json</code>. Off by default.
            </li>
          </ul>
          <p>
            The script looks up principals referenced by policies and sign-ins rather than downloading the full
            inventory. If unregistered apps are found, it also reads tenant-owned principals for same-name comparisons;
            Graph&apos;s index may lag recent changes. Sign-in evidence is collected in bounded batches.
          </p>
          <details className="rounded-lg border border-line px-4 py-2">
            <summary className="cursor-pointer text-sm font-medium">Permissions it asks for (read-only)</summary>
            <ul className="mt-2 grid gap-1 pb-2 font-mono text-[13px] text-ink2 sm:grid-cols-2">
              {SCOPES.map((s) => (
                <li key={s}>{s}</li>
              ))}
            </ul>
          </details>
        </Step>

        <Step n={3} title="Import the file">
          <p>
            Back on the start screen, under <strong>Or work offline</strong>, choose <strong>Upload export</strong> and
            select <code className="font-mono text-ink">ca-offline-export.json</code>. The analysis runs in your browser.
          </p>
          <p className="text-muted">
            Exports made with the previous script still import. If an optional dataset could not be read, the views that
            need it say so.
          </p>
        </Step>
      </ol>
    </div>
  );
}
