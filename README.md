# Policy Analyzer

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/policy-analyzer-dark-mode.png">
  <source media="(prefers-color-scheme: light)" srcset="docs/screenshots/policy-analyzer-light-mode.png">
  <img alt="Policy Analyzer" src="docs/screenshots/policy-analyzer-light-mode.png">
</picture>

Analyze Microsoft Entra Conditional Access policies for configuration risks, FOCI token sharing, known bypasses, CIS v8.0 alignment, and Microsoft Learn exclusion guidance. The app runs in your browser without an installation.

[![Live App](https://img.shields.io/badge/Launch%20App-Policy%20Analyzer-teal)](https://policyanalyzer.conditionalaccess.tech/)
![Next.js](https://img.shields.io/badge/Next.js-16-black?logo=next.js) ![TypeScript](https://img.shields.io/badge/TypeScript-5-blue?logo=typescript) ![Tailwind CSS](https://img.shields.io/badge/Tailwind-4-38bdf8?logo=tailwindcss)

## Try It Now

For engine reuse, see the [five-year guidance audit](docs/conditional-access-five-year-audit.md),
[Learn coverage inventory](docs/conditional-access-learn-coverage.md), and
[self-contained Markdown engine export](docs/analyzer-engine-export.md).
Regenerate with `npm run export:engine` and validate freshness with
`npm run check:engine-export`. This is reference material for future MCP/skill
work, not an executable server.

The [MCP setup page](https://policyanalyzer.conditionalaccess.tech/mcp/) and
[maintainer guide](docs/capolicyanalyzer-mcp.md) provide config-only npm setup.
Choose Claude Desktop, VS Code/Copilot, Claude Code or DeepSeek through Cline,
then select macOS or Windows. No manual package download or global installation:

```json
{
  "mcpServers": {
    "capolicyanalyzer": {
      "command": "npx",
      "args": ["-y", "capolicyanalyzer-mcp"]
    }
  }
}
```

This repository uses analyzer engine **2.5.0**. Published MCP **1.4.2** bundles
engine 2.4.2. MCP releases are published separately.
The MCP bundles its engine; it does not fetch the website's latest logic at
runtime. Restart your MCP client after updating and verify `get_engine_status`.
Node.js 22+ with npm/npx is required. The MCP runs locally; npm obtains the
reviewed engine and knowledge package automatically. It does not send tenant
exports to this website, sign into Graph or change policies. Your AI client's
data-handling rules apply to supplied exports and returned findings. Local MCP
execution does not make the AI conversation offline or private. Never share
credentials/secrets. ChatGPT instructions explain its requirement
for a hosted HTTPS MCP endpoint; this local release is **not** directly
compatible with ChatGPT. See the [package guide](packages/mcp/README.md).

Open **[Policy Analyzer](https://policyanalyzer.conditionalaccess.tech/)**.

1. Click **Connect tenant**
2. Sign in with your Entra ID credentials
3. Click **Run analysis** (or **Run analysis with sign-in logs**)
4. Explore the analysis tabs: Dashboard, Policies, Findings, Templates, Baseline gap, CIS, Locations, Personas, Exclusions, and the experimental Policy plans (Preview) tab
5. Open **Export** and choose JSON, Excel, or PowerPoint

In Findings or Exclusions, select an affected policy to open its expanded card in
Policies. Select **Show all policies** to return to the complete list.

The app runs in your browser and connects directly to Microsoft Graph using delegated permissions. It has no application backend.

![Start screen with offline import and direct tenant connection](docs/screenshots/guide/getting-started.png)


### Offline Mode (No Direct Tenant Access)

Export your Entra data once with the read-only PowerShell script in step 1. Then choose **one** way to analyze the JSON file: import it into Policy Analyzer or generate a standalone HTML report offline.

#### 1) Export (PowerShell 7 or later)

```powershell
Install-Module Microsoft.Graph.Authentication -Scope CurrentUser
Unblock-File .\ca-offline-export.ps1    # Windows only: downloaded scripts are blocked; read it first

.\ca-offline-export.ps1                 # writes .\ca-offline-export.json
.\ca-offline-export.ps1 -SkipSignInLogs # tenants without Entra ID P1 or AuditLog.Read.All
.\ca-offline-export.ps1 -SignInScanMinutes 45 # allow longer for per-policy sign-in matches (default 15)
.\ca-offline-export.ps1 -PerformanceReport # also writes .\ca-offline-export.performance.json (timings)
```

Download the script from the app (**Or work offline → Show the script**) or use [`public/ca-offline-export.ps1`](public/ca-offline-export.ps1). It needs only `Microsoft.Graph.Authentication` and asks for read-only permissions: `Policy.Read.All`, `Policy.Read.ConditionalAccess`, `Application.Read.All`, `Directory.Read.All`, `RoleEligibilitySchedule.Read.Directory`, `Organization.Read.All` and, unless `-SkipSignInLogs` is used, `AuditLog.Read.All`.

The export looks up principals referenced by policies and sign-ins instead of downloading the entire inventory. When unregistered apps are found, it also collects tenant-owned principals for same-name comparisons; very large tenant-owned inventories can still take time, and Graph's eventual-consistency index may lag recent changes. Sign-in evidence is collected in bounded batches, one sign-in event type at a time, and stops for each app at the first event type with a sign-in. A failed required principal lookup stops the export rather than reporting an unverified absence.

The export also includes policy plans, external authentication methods and the sign-in rows needed for per-policy blocked/would-block matches. External authentication methods need a role such as Global Reader or Authentication Policy Administrator. Anything that cannot be read is left out, and the analyzer treats it as not collected. The file contains tenant data, including user names and IP addresses from sign-ins; store and share it accordingly.

For certificate (app-only) sign-in, set `$TenantId`, `$ClientId` and `$Thumbprint`; the app registration needs the equivalent application permissions, including `RoleEligibilitySchedule.Read.Directory`.

#### 2) Import into Policy Analyzer

1. Open Policy Analyzer.
2. On the start screen, under **Or work offline**, choose **Upload export**.
3. Select `ca-offline-export.json`. The analysis runs in your browser.

#### Offline alternative to step 2: Generate a standalone HTML report

Use the JSON file from step 1 directly. You do not need to open the hosted app or upload the export.

From a clone of this repository, use Node.js 20.9 or later and run `npm ci` with development dependencies once while connected. You can then generate reports with built-in templates offline.

```powershell
npm run report:offline -- C:\temp\secure-output\ca-offline-export.json
# or choose the output path and an optional custom template repository
npm run report:offline -- C:\temp\secure-output\ca-offline-export.json --out C:\temp\secure-output\custom.report.html --templates https://github.com/org/repo
```

The script writes one self-contained HTML file. It contains the same tabs, policy details, and JSON, Excel, and PowerPoint exports as the browser. Open it in any modern browser. The file makes no network requests; a strict Content Security Policy blocks them.

- The report contains tenant data. Keep both the export and report outside Git working trees. The default is `<export-name>.report.html` in `C:\temp\secure-output` (Windows) or `<tmp>/secure-output` (other platforms).
- Use `--out` for a different path outside Git working trees. Use `--force` to replace an existing report. It cannot replace the input export or write through a file link.
- The terminal shows the dashboard posture score and grade. In the Templates tab, switch between the Jon Hope and Lewis Barry baselines to change the comparison and baseline gaps without changing that score.
- Results are computed when the report is generated. Time-based checks reflect that moment.
- Custom templates come only from `--templates` (with optional `--templates-fallback <url>`). They require GitHub access during generation. Custom reports stay on that baseline and cannot load a repository later.
- If the browser blocks storage, theme changes last only until the report closes or reloads.
- The PowerPoint export from the report has no cover logo.

#### Regression fixture (PowerShell export shape)

For parser regression checks, a canonical fixture using the PowerShell v2/Beta export structure is included at:

- `docs/fixtures/offline-export-powershell-v2-shape.json`

This fixture intentionally includes edge cases that previously caused offline/live mismatches:

- `conditionalAccessPolicies` as a single object (not array)
- `PascalCase` keys
- `AdditionalProperties` wrappers
- null-valued `IncludeLocations` / `ExcludeLocations`
- null placeholder guest/auth-strength objects

Run `pwsh -NoProfile -File scripts/check-offline-export.ps1` to exercise the exporter with mocked Graph responses. The test requires the same Graph authentication module as the exporter.

---

## Recent Changes

The latest updates are summarized below. See [CHANGELOG.md](CHANGELOG.md) for the full history.

### Dashboard and interface refresh

- [Lewis Barry's redesign](https://github.com/Jhope188/ca-policy-analyzer/pull/65) brings clearer, compact lists and sentence-case labels across analysis views. Findings opens on **Needs action**; informational findings remain available through **Info** or **All**.
- The dashboard combines the familiar four-column overview with a prominent posture score, visible score breakdown, and a prioritized next step with projected score impact. Policy, finding, persona and baseline details can be expanded as needed.
- The start screen puts **Connect tenant** first, exports share one menu, and the former MS Learn tab is now **Exclusions**. These interface changes do not alter scoring.
- Offline exports use targeted, batched service-principal lookups rather than downloading the full inventory, while keeping sign-in evidence and tenant-owned same-name comparisons.

### Engine 2.4.0 / MCP 1.4.0 - CIS v8.0.0

- CIS checks now follow CIS Microsoft 365 Foundations Benchmark 8.0.0. Scores can drop because only enabled policies pass.
- Admin role controls check active and PIM-eligible assignments, using the new `RoleEligibilitySchedule.Read.Directory` permission. Re-run offline exports with the current script.

### Engine 2.3.2 / MCP 1.3.6 - Custom control inventory

- Flag every collected standalone policy that references a legacy custom
  authentication factor, including disabled, report-only and non-human-scoped
  policies. Findings list the referenced IDs without assuming enforcement.
- Review human-user migrations to External MFA; verify supported alternatives
  for non-human or uncertain scope. Unreferenced custom
  control definitions are not inventoried.

### Engine 2.3.1 / MCP 1.3.5 - Agent identity scope

- Require explicit agent-identity selectors instead of inferring the policy
  subject from agent risk or policy names. Keep agent risk separate from user
  sign-in risk and report ambiguous scope without asserting missing coverage.
- Correct the high-risk and approved-agent drafts; add an approved-attribute
  filter and surface user-assignment fields that need review.
- Include agent selector, risk, agent context, and target-resource differences
  in policy-plan overlap checks.

### Engine 2.3.0 / MCP 1.3.4 - Outcome-based reviews

- Grade missing service principals using observed sign-in evidence and export
  their impact to Excel. Recognize guest app allow-lists and review their MFA
  companions and Authenticator registration exclusions.
- Evaluate phishing-resistant authentication strengths by their allowed methods,
  permitting Temporary Access Pass for recovery.

### Engine 2.2.3 / MCP 1.3.3 - Risk policy templates

- Correct high- and medium-risk remediation templates, add a separate high-risk
  guest block, and ignore empty PowerShell SDK export shells. Medium-risk guest
  coverage remains a separate policy decision.

### Engine 2.2.2 / MCP 1.3.2 - Teams device-code review

- The platform exception finding now remains open only for missing possible
  Teams groups, not unrelated account exclusions. Validate dynamic-group service
  plans against the tenant's resource accounts rather than assuming a fixed rule.

### Findings readability update (December 16, 2026)

- Finding dropdowns in the Policies and Findings views now separate the summary,
  evidence and recommendations into scannable sections. This is a website-only
  UI update; the analyzer engine and MCP package are unchanged.

### v2.2.1 / MCP 1.3.1 - FOCI and BroCI review

- Targeted resource exclusions that match FOCI client IDs receive a Medium
  review rather than a Critical claim that the entire family bypasses the policy.
  The FOCI scorecard signal is unscored because policy data cannot verify token
  use. Four catalog IDs were added and one conflicting classification removed.
- A non-scoring BroCI note covers three historically researched clients only
  when found in the unregistered sign-in-app scan. Microsoft fixed the specific
  research bypass; a match does not prove nested authentication or exploitation.
  Registered apps and other BroCI clients are outside this check's coverage.
- **CIS 5.2.2.14:** trusted IP named locations now count as location evidence,
  not report-only policy names. CIS remains at 7.0.0.
- Disabled policies no longer produce app-exclusion findings. User-risk policies
  with Require risk remediation review possible guest scope; guest exclusions
  for that control do not independently imply a protection gap.

### v2.2.0 - Assistive Agents and Teams Device Code (December 16, 2026)

- **Teams device code:** reviews excluded dynamic user groups, resolves group
  names when available, and suggests validating tenant-specific service plans
  for a Teams Rooms dynamic user group when none is excluded. An
  enabled block policy with a confirmed missing dynamic group is High; missing
  group metadata remains unverified. Static groups can also be valid exceptions,
  and a group name or rule alone does not establish Teams membership.
- **Platform overlap:** compares device-code exceptions with enabled or
  report-only platform block policies and identifies Android, Linux
  and unknown-platform scope.
  Review actual membership, sign-ins and complete policy scope before changing
  exclusions; an account exclusion from a platform policy applies beyond
  device-code flow.
- **Assistive agents:** preserves beta agent-context selectors and adds
  informational review based on [Microsoft's guidance](https://learn.microsoft.com/en-us/entra/identity/conditional-access/policy-assistive-agents).
  An undocumented selector does not prove targeting or coverage; delegated
  assistive agents are distinct from autonomous agent identities.
- **CA History:** adds a sourced assistive-agent entry. The December 15, 2026
  documentation commit is evidence of documentation, not a verified preview
  launch or GA date.
- **MCP 1.3.0:** bundles these engine improvements and updated history-tool
  wording. Use `get_engine_status` to verify the version running in your client.

### v2.1.1 - App Exclusion Accuracy (December 15, 2026)

- Evaluates app exclusions against targeted resources. Redundant exclusions
  are non-scoring Info; unresolved group or filter membership requires review.
  MCP 1.2.0 does not include this fix; MCP 1.3.0 does.

### v2.1.0 - Engine, MCP and Terms of Use (December 14, 2026)

- **Engine accuracy:** agent/workload scopes do not receive unsupported human
  break-glass recommendations or deductions. Missing-principal Critical findings
  require recorded CA denials; potential/report-only impact and unknown evidence
  are distinct. Enabled backup platform protection is positive coverage, not a
  user-agent bypass issue.
- **Microsoft guidance:** 33 dashboard records and five-year CA history are
  documented with current-source corrections and manual boundaries. Approved
  client retirement is read-only guidance with continued existing enforcement;
  new CIS recipes use app protection. Unknown registrations and prerequisites
  are never treated as proved failures.
- **Terms of Use:** seven new compatibility/review checks distinguish agents,
  legacy-only clients, explicit direct-connect scope, verified per-device
  enrollment/B2B incompatibility, OR alternatives and interactive acceptance.
  Optional agreement metadata adds no live Graph permissions. Report-only does
  not prove acceptance; Info reviews do not deduct configuration-quality points.
  See the [ToU guide](docs/conditional-access-terms-of-use.md).
- **MCP:** seven read-only tools run the shared engine, look up sourced checks and
  draft report-only policies. Config-only `npx` setup includes client/OS selectors,
  DeepSeek/Cline and honest ChatGPT compatibility guidance. The package is MIT
  licensed and versions remain available for rollback.
- **CA History:** the shared engine includes 27 recollected
  CA milestones from 2016-2026. MCP queries that engine catalogue through
  `search_history`; there is no separate MCP history implementation. Full source
  reference and copyable question buttons retain the distinction between
  recollected years and official preview/GA dates.
- **Reusable export:** a self-contained Markdown reference includes 34 source
  modules, 47 documented rules, CIS/templates, full research and exact source
  hashes. Validate with `npm run check:mcp` and `npm run check:engine-export`.

### v2.0.0 - Experience Revamp (December 14, 2026)

This is the planned final major release of 2026; refinements can follow.

Thanks to [Roy Klooster](https://rksolutions.nl) for the enhanced UI experience and these contributions:

- **[UI/UX facelift (#62)](https://github.com/Jhope188/ca-policy-analyzer/pull/62):** light, dark and system themes; a guided four-part dashboard; streamlined filters and navigation; and clearer findings, policy details and template configuration.
- **[CIS count fix (#63)](https://github.com/Jhope188/ca-policy-analyzer/pull/63):** filters distinguish scored CIS controls from supplementary checks, so counts match the alignment score.
- **[Offline export (#64)](https://github.com/Jhope188/ca-policy-analyzer/pull/64):** a downloadable PowerShell 7 script, with an in-app preview and a simpler export/import workflow.

Other changes included in v2.0:

- **[Expanded JSON analysis export (#56)](https://github.com/Jhope188/ca-policy-analyzer/pull/56)** by [James-tech92](https://github.com/James-tech92): includes CIS results, Zero Trust, persona and baseline data, tenant metadata, and resolved names when available. Exported tenant data is sensitive.
- **[Agent policy break-glass fix (#61)](https://github.com/Jhope188/ca-policy-analyzer/pull/61):** excludes agent-targeted policies from human break-glass findings and coverage counts while retaining checks for human-user policies.
- **Policy plan migration recommender:** groups standalone policies into reviewable draft plans; see [Policy Plans - Preview](#policy-plans---preview).

### Account Onboarding and Recovery

- **Engine:** Microsoft Learn checks review account onboarding and recovery targeting, identity verification grants, supported clients and controls, GPS locations, and emergency access exclusions. The global All resources recovery exclusion is read from Microsoft Graph beta when available; the result is unverified if it cannot be read. Profile eligibility, journey setup, and effective coverage still need manual review.
- **Interface:** Live and offline scans show progress and open the dashboard when complete. The Exclusions tab shows the recovery review and its documentation.
- **Permissions:** Live sign-in requests the read-only `Policy.Read.ConditionalAccess` scope for tenant settings. Existing tenants may need additional consent, depending on their consent policies. No tenant settings are changed.
- **GSA:** Enabled Global Secure Access filtering-profile session controls are displayed and considered for policy-plan grouping. Compliant-network named locations are read through Microsoft Graph beta.
- **Credential assurance:** Microsoft describes high, medium, and low credential assurance as passkey provenance reporting in preview, separate from Conditional Access enforcement. Policy Analyzer cannot determine a passkey's assurance from a CA policy. See [Microsoft's passkey guidance](https://learn.microsoft.com/en-us/entra/identity/authentication/concept-authentication-passkeys-fido2#credential-provenance-preview).

---

## MCP Walkthrough

Use Policy Analyzer's engine from a compatible AI client without exporting or
maintaining a local copy of the repository.

The **MCP** button in the header, immediately after the compact theme controls,
opens the setup page shown below. The shield means **Auto** (follow device theme),
the moon means **Dark**, and the sun means **Light**. The badge
distinguishes the MCP package version from its bundled engine version. Client selection,
the tenant-data notice and the copyable npm launch configuration are on this page.
You can also open the [MCP setup page directly](https://policyanalyzer.conditionalaccess.tech/mcp/).

<p align="center">
  <img src="docs/screenshots/guide/mcp-setup.png" width="760" alt="MCP button and setup page showing MCP 1.2.0 and engine 2.1.0">
</p>

The screenshot shows the previous MCP 1.2.0 and engine 2.1.0 versions.

1. Open the site's **MCP** page using the header button. Choose your client and operating system.
2. Confirm Node.js 22+ and npm/npx are available. Copy the generated configuration;
   merge it with your existing MCP servers rather than replacing the whole file.
   There is no separate `npm install` or package-download step.
3. Restart Claude Desktop, start the server through **MCP: List Servers** in
   VS Code, or follow the displayed Claude Code/Cline steps. Approve tool trust
   and calls. npm downloads the package automatically on first launch.
4. Ask: **"Call get_engine_status and report the package version, engine version,
   knowledge version, source hashes and limitations."** Expect MCP **1.4.2**,
   engine **2.4.2** and knowledge **1.4.2**. The unpinned npm configuration
   can launch a cached version; restart the client and verify its response.
5. Ask: **"Explain agent-policy emergency-access rules and cite Microsoft Learn."**
6. To troubleshoot, explicitly provide a **raw CA/offline export**, then ask:
   **"Analyze this export. Separate recorded denials, potential/report-only
   impact, unknown evidence and confirmed coverage."** Review tenant-sensitive
   information before sharing it with your AI provider.
7. To build, ask: **"Find a phishing-resistant administrator template and draft
   a report-only policy. List prerequisites and unresolved tenant IDs."**
   Review the draft and test with a pilot; the MCP never deploys it.
8. To explore history, copy a question from the timeline buttons or ask:
   **"When was report-only introduced?"** or **"What appeared in 2023?"**
   Require the assistant to distinguish recollection from official release
   milestones. See the [CA History guide](docs/conditional-access-timeline.md).

DeepSeek uses Cline's MCP support: select DeepSeek in Cline's provider settings,
keep the API key there (not in the MCP JSON), and configure the server from
Cline's MCP panel. ChatGPT requires a hosted HTTPS endpoint and is not directly
supported by this local release; its selector explains the limitation.

For troubleshooting and complete client examples, see the
[package guide](packages/mcp/README.md). Missing sign-in logs, agreement settings
and registrations remain explicitly unknown rather than confirmed failures.

### Verify on another device

Use Node.js 22+ and the client/OS configuration from the
[live MCP setup page](https://policyanalyzer.conditionalaccess.tech/mcp/).
For a repeatable test, replace the package argument with
`capolicyanalyzer-mcp@1.4.2` on both devices, restart each server and approve trust.
No repository clone or manual package installation is required.

Ask the assistant to **call the tools**, not answer from general model knowledge:

| Check | Expected result |
| --- | --- |
| `get_engine_status` | MCP/knowledge 1.4.2, engine 2.4.2; identical `sourceHashes` on both devices |
| `search_history`, query `Report Only`, year `2019` | Report-only mode, with a speaker-recollection caveat |
| `search_history`, empty query, year `2023` | Four engine-catalogue entries |
| `search_rules`, query `terms-of-use`, limit `50` | The implemented ToU checks with Microsoft Learn sources |
| `analyze_export` with a supported agent-only raw export | No unsupported human break-glass recommendation or related scoring deduction |

The MCP queries bundled shared-engine code and reviewed reference data.
It does not train the AI model, fetch replacement engine code from the website
or infer missing tenant evidence. Historical years do not affect grading.
Review the tenant-data notice before sharing an export with your AI provider.

## Analysis Sections

Most screenshots use a fictitious tenant and policies. The overview example has its tenant ID redacted, and the policy troubleshooting example has its sign-in user redacted. The troubleshooting and policy-plans examples show an earlier interface. Your results depend on the data available in your tenant or offline export.

### Dashboard - Security Posture at a Glance

The dashboard presents the posture score and its components, what holds up, where the risk is, and a prioritized next step with projected score impact. Expand tenant, persona and baseline summaries for more detail.

![Dashboard overview with scores, policy counts, suggested fixes, and a redacted tenant ID](docs/screenshots/guide/dashboard.png)

### Policies - Expandable Policy Rows

Policies appear as compact rows with state, targeting, controls and finding counts. Expand a row to inspect Users → Conditions → Apps → Grant/Session Controls and its findings.
Authentication flows, guest targeting, and terms-of-use grants are shown when configured. Expanded policy and plan cards also show the users, groups, roles, and guest types they include or exclude.

![Policies list with sample policy flows](docs/screenshots/guide/policies.png)

With **Scan sign-in logs** enabled, expand a policy to see sign-ins it blocked or, in report-only mode, would have blocked. Use these examples to identify affected users and investigate the reasons before enabling a policy. The scan covers up to 14 days of available logs and retains up to 25 matches per policy; incomplete scans are flagged, so an absence of matches is not a guarantee of no impact.

#### Troubleshooting a policy with sign-in logs

1. Enable **Scan sign-in logs** before running the analysis. It requires `AuditLog.Read.All` consent and Entra ID P1 or higher.
2. Open **Policies**, find and expand the policy, then open **Sign-in log matches**. Check the user, time, location, client app, status, and failure reason.
3. Use a row's link to investigate the sign-in in Microsoft Graph Explorer. The card shows the first 10 matches; use the additional link when available to inspect more.

![Report-only policy with sign-in log matches and redacted user details](docs/screenshots/guide/policy-sign-in-troubleshooting.png)

### Findings - Severity-Ranked Issues

Findings open on **Needs action**, grouping Critical through Low issues by category. Select **Info** or **All** to include informational findings; expand a finding for its description, affected policies and recommendations.

![Findings grouped by severity](docs/screenshots/guide/findings.png)

### Templates - Gap Analysis & Persona Baselines

Compare built-in policy templates, including workload identity and P2 risk scenarios, against your policies. Each template shows whether a match is present, partial, missing, or not applicable. Risk templates include separate high-risk remediation and guest-block policies because Require risk remediation is unsupported for guests and external users; the high-risk guest block does not cover medium-risk guests. Verify the EAM group contains no guests before using its remediation template.

**Two built-in Zero Trust persona baselines** load with one click - each follows [Claus Jespersen's persona framework](https://github.com/microsoft/ConditionalAccessforZeroTrustResources):

- **Kenneth van Surksum - Baseline 2025.10** - community-maintained Zero Trust persona baseline. ([github.com/kennethvs/cabaseline202510](https://github.com/kennethvs/cabaseline202510))
- **Joey Verlinden - Conditional Access Baseline 2026.6.1** - persona-based baseline aligned with Microsoft's Zero Trust guidance. The loader pulls the full DCToolbox-style restore bundle from the repo's `Config/` root: 38 ConditionalAccess policies + 36 exclusion groups + named-locations allow-lists + migration table. ([github.com/j0eyv/ConditionalAccessBaseline](https://github.com/j0eyv/ConditionalAccessBaseline/tree/2026.6.1/Config))

**Compare against any public GitHub repo** - the **Compare Custom Repo** button accepts:

- a full GitHub URL (e.g. `https://github.com/owner/repo`)
- a branch/path deep link (e.g. `https://github.com/owner/repo/tree/main/policies`)
- `owner/repo` shorthand

The loader auto-detects JSON files, converts Graph-format CA policy exports into templates with auto-generated fingerprints, and matches them against your tenant. Results group by detected Zero Trust persona (Global / Admins / Internals / Externals / GuestAdmins / Developers / CorpServiceAccounts / WorkloadIdentities / M365ServiceAccounts) when persona naming is detected, falling back to CAD/CAL/CAP prefix grouping otherwise.

Claus Jespersen's [original Microsoft persona framework repo](https://github.com/microsoft/ConditionalAccessforZeroTrustResources) is credited as the canonical reference but is no longer wired as a one-click baseline - it is no longer actively maintained as a deployable bundle.

![Template comparison](docs/screenshots/guide/templates.png)

### Personas - Zero Trust Persona × Control Coverage

The Personas tab checks the controls expected for each Zero Trust persona. Controls vary by persona and can include MFA, device compliance, risk, session, and location controls. Each is marked **Present**, **Report-only**, or **Missing**; expand a matched control to see its policies. Critical gaps also appear in Findings and exports.

![Persona coverage](docs/screenshots/guide/personas.png)

### Baseline Gap - Diff Against a Zero Trust Baseline

Baseline Gap compares analyzed policies with the built-in templates or a loaded baseline. Results are grouped as **Missing**, **Drift**, or **Tenant-only**. Expand an entry to review its closest match and configuration differences. **Download deployment bundle** creates a ZIP of suggested policies and instructions; review the contents before deploying them.

![Baseline gap analysis](docs/screenshots/guide/baseline-gap.png)

### CIS v8.0 - Benchmark Alignment

19 Conditional Access controls from the CIS Microsoft 365 Foundations Benchmark v8.0.0 (§5.2.2 plus the §1.3.2 idle-session control) with an alignment score ring. Each control shows pass/fail/manual status, matching policies, and remediation guidance. Only policies that are **On** can pass; report-only and disabled policies appear as near misses. Phishing-resistant strengths that also allow Temporary Access Pass pass with a warning, and risk remediation accepts a custom MFA strength; both are more lenient than the benchmark. Five additional hardening checks are shown as supplementary (not scored). Filter counts show scored controls first and supplementary checks separately as `+N`.

![CIS benchmark alignment](docs/screenshots/guide/cis.png)

### Exclusions - Documented Microsoft Learn Checks

Checks based on Microsoft Learn flag policies with potentially missing exclusions or deprecated controls. Findings are grouped by check type; expand a card to review the affected policies and guidance.

Device-code block reviews inspect included and excluded user groups and flag when no excluded dynamic user group is found. If group metadata is missing, the result is unverified instead. The analyzer compares possible Teams group exclusions with platform-block policies and reports whether Android, Linux and unknown platforms are in scope when a Teams group is missing. Other account exclusions are not assessed by this comparison; review sign-in logs for their potential platform impact. Group names suggest possible Teams groups but do not prove membership; neither platform overlap nor an exclusion mismatch proves a blocked sign-in. Account exceptions must be justified and monitored; an approved static group can also be valid. For dynamic group rules, validate the resource accounts' enabled plans against [Microsoft's service plan reference](https://learn.microsoft.com/en-us/entra/identity/users/licensing-service-plan-reference); available plans vary by license and tenant. Older exports may lack group metadata; new live and offline scans collect it using the existing `Directory.Read.All` permission.

For Teams shared-device passwordless migration and device-code policy considerations,
see the [saved Microsoft guidance and engine review notes](docs/conditional-access-learn-coverage.md#teams-device-code-and-passwordless-resource-accounts).

Assistive-agent reviews preserve beta agent-context selectors and report their values for user-scoped policies. Agent-risk conditions alone do not establish agent-identity targeting; recognized identity selectors are required for agent-identity checks, while missing or ambiguous scope produces an informational review. Agent-context policies do not count as general-user template, CIS, or persona coverage until their scope is understood. Confirm the setting in Entra and test supported sign-ins in report-only. Policy Plans, agent registration, local process association, authentication path, per-user licensing, and actual enforcement are not verified by this check.

Identity verification checks cover unsupported client-app selections. Policies targeting `urn:user:accountrecovery` receive an onboarding and recovery review, including grant controls, GPS locations, and emergency-access exclusions. The review reports the global All resources recovery exclusion as enabled, disabled, report-only, or unverified when available from Microsoft Graph beta. This exclusion does not exempt policies targeting the user action itself. Review its tenant-wide impact before enabling it.

The action identifier comes from a supplied Microsoft Graph beta template example; the Graph reference does not yet list it. The analyzer cannot verify profile eligibility, journey configuration or emergency-account membership, or prove effective coverage. Confirm these manually using [Microsoft's identity verification guidance](https://learn.microsoft.com/en-us/entra/identity/conditional-access/policy-require-identity-verification). Live settings collection requires the documented `Policy.Read.ConditionalAccess` permission; if unavailable, or if an older offline export omits the settings, the state is unverified. Beta APIs can change.

![Microsoft Learn exclusion checks](docs/screenshots/guide/ms-learn.png)

### Locations - Named Location Cross-Reference

The Locations tab maps every named location (IP ranges, countries, compliant networks) to the Conditional Access policies that reference it - showing whether each location is used as an include or exclude condition. It flags orphaned references, untrusted locations used with "All Trusted Locations", empty country lists, and overly broad IP ranges.

![Named location analysis](docs/screenshots/guide/locations.png)

### Policy Plans - Preview

The deployed Policy Plans tab provides early, read-only support for [Microsoft Entra Conditional Access policy plans](https://learn.microsoft.com/en-us/entra/identity/conditional-access/concept-conditional-access-policy-plans) (preview) - a Microsoft Graph beta resource that lets admins group shared targeting/exclusions and per-scenario rules under one plan. The tab lists plans in the tenant with their shared conditions, tags, owners, and rules (each rule's own conditions and grant/session controls), using the same `Policy.Read.All` permission already requested for standalone policies - no extra consent needed.

Target summaries distinguish All resources from All internet resources with Global Secure Access and show supported user actions, including Account onboarding and recovery. Owners and tags are plan metadata; they do not grant permissions.

Target summaries distinguish All resources from All internet resources with Global Secure Access and show supported user actions, including Account onboarding and recovery. Owners and tags are plan metadata; they do not grant permissions.

![Policy Plans preview with a fictitious tenant](docs/screenshots/guide/policy-plans.png)

Plan rules get the same checks as standalone policies: they appear in Findings, affect the posture score, are listed on their plan and can satisfy CIS controls (an enforced rule passes; a report-only rule that meets every requirement is marked as a 100% match). Because Entra applies every matching policy, some controls can also be met by two together, such as separate High and Medium sign-in risk policies. Findings on Microsoft-managed plan rules are reported but not scored, except a missing break-glass exclusion on a rule that is On. A break-glass group included in a plan's shared conditions or rules is a critical finding, or high when every affected rule also excludes it and nobody is exposed yet. A policy or rule built to protect break-glass or Global Admin accounts can be confirmed as intentional, after which its findings no longer affect the score. CIS v8 allows no resource exclusions; a control still passes, with a warning, when every excluded resource is a recognized low or medium risk one, and is marked Manual for review otherwise. Policy counts and the Policies tab still list standalone policies only, and Templates matching doesn't use plan rules yet. Offline exports from the current script include plan data. If plan data can't be collected, or the export predates it, the tab shows "not scanned"; an empty tenant shows that no plans were found. Recommendations from standalone policies are also available after offline import.

**Naming.** Recommended plans are named `[Prefix] - Plan - [Technology] - [Theme]`, for example `Contoso - Plan - Intune - DeviceCompliance`, and draft rules `[Technology] - [ACTION] - [Control] - [Scope]`. The prefix is optional and entered by you; technology is Entra, Intune, Purview or GSA. CIS recommended policies can also be shown as steps for adding a rule to a plan.

**Policy overlap detection.** Migrating a policy into a plan does not change the original standalone policy. The tab flags possible overlaps by name or configuration, including client app types, authentication flows, platforms, and risk conditions. Ambiguous structural matches are not attributed. These are advisory matches, not proof of equivalent coverage: review the complete configurations and validate changes before turning off any policy. See [Microsoft's migration guide](https://learn.microsoft.com/entra/identity/conditional-access/how-to-migrate-conditional-access-policy-plan#decommission-the-original-policies).

**Recommended plan migrations.** Graph has no "recommend a plan" endpoint, so the tab triages *standalone* policies into advisory drafts:

Select **Auto**, **By Tier**, or **By Persona** to change the grouping. Expand a draft to inspect its rules and suggested rollout. For a new-plan candidate, **Copy Graph API JSON** copies draft request bodies for review; it does not create a plan.

1. Group policies with explicit agent-identity selectors, workload-identity policies (including service-principal risk), and GSA policies in separate plans. An agent-risk condition or policy name alone does not prove agent-identity targeting. Identity signals take precedence when a policy also has GSA signals. GSA candidates require an explicit GSA or compliant-network policy name, a recognized GSA resource target, or a reference to a compliant-network named location. A country or ordinary trusted/IP location, including AllTrusted, does not by itself indicate GSA. Recognizing resource targets depends on their names being available, and name-based matches require review; missing metadata may prevent detection.
2. Group remaining policies with insider risk conditions into a Purview plan, user/sign-in risk conditions or an explicit P2 category into a risk plan, and policies that require a managed device or protected app into an Intune plan (not when it is only an alternative to MFA). Then keep explicitly named ZTCA policies together.
3. Group admin-targeted MFA and authentication-strength policies in Admins. Group core all-resource Foundation scenarios separately: general MFA for all users, legacy authentication, authentication-flow blocks and country-named location blocks. Specialized authentication-strength and location scenarios do not become Foundation solely because they target all users and apps. A Foundation name only qualifies when the policy targets all users and all cloud apps.
4. Use unambiguous exact-name matches in recognized existing plans, then explicit Baseline names, persona naming and structural fallbacks. An existing GSA rule match alone does not classify a policy as GSA. The **By Tier** and **By Persona** modes also keep the identity, GSA, risk, ZTCA and Foundation groups separate from their remaining groups.

An unambiguous existing plan with a matching objective is shown for review. Existing-rule matches may be structural guesses; they are not proof of equivalence. Candidates without a detected match are possible additions, not automatically safe to add. Compare the existing plan's shared conditions and exclusions against every candidate. A create-plan JSON payload is not offered for existing-plan candidates.

Per Microsoft's [plan behavior](https://learn.microsoft.com/en-us/entra/identity/conditional-access/concept-conditional-access-policy-plans#how-shared-conditions-affect-rules), All users and All resources belong on rules, not shared conditions, and shared conditions cannot mix identity types. The recommender keeps user, agent, workload and resource targeting on each rule and moves an emergency-access group to the plan only if its resolved name indicates break-glass/emergency access and every source policy already excludes it. Other exclusions stay on their rules; no new exclusions are invented. Rules retain their grant and session controls. Potentially Microsoft-managed policies are identified heuristically and listed separately. All copied Graph beta request bodies remain unvalidated drafts: compare them with the originals and validate in report-only before enforcement. Nothing is created automatically.

---

## What It Does

Policy Analyzer connects to your Entra ID tenant via Microsoft Graph and:

1. **Reads all Conditional Access policies** including users, apps, conditions, and grant/session controls
2. **Checks for best-practice violations** using research from [Fabian Bader](https://cloudbrothers.info/en/conditional-access-bypasses/) and [EntraScopes.com](https://entrascopes.com)
3. **Reviews FOCI catalog matches** - distinguishes an excluded resource from client token sharing; does not infer a family-wide bypass
4. **Flags known CA bypasses** including CA-immune resources, Device Registration Service bypass, resource exclusion scope leaks, and more
5. **Generates a Security Posture Score** (0-100) with severity-ranked findings and actionable recommendations
6. **Visualizes each policy** showing the flow: Users → Conditions → Apps → Grant Controls
7. **Detects Microsoft-managed CA policies** - identifies Microsoft-managed policies in your tenant (legacy auth block, device code flow block, admin MFA, etc.) and flags potential overlap with custom policies
8. **Surfaces active advisories** - CIS controls display relevant M365 Message Center and MS Learn advisories including the approved client app retirement (March 2026), legacy ID Protection risk policy retirement (October 2026), SPO OTP → Entra B2B migration, and Baseline Security Mode policy drafts
9. **Finds enterprise apps outside every policy** - diffs your sign-in logs against your service principals. An app with no service principal isn't in the CA app picker, so it can be neither included nor excluded ([Microsoft docs](https://learn.microsoft.com/entra/identity/conditional-access/concept-conditional-access-cloud-apps#microsoft-admin-portals)). Shows the impact of registering it and generates the PowerShell to do so

## Security Posture Scoring

The Security Posture Score is a **composite 0–100 score** built from three weighted pillars. This ensures the score reflects CIS compliance, best-practice coverage, and real configuration quality - not just one dimension.

### Three-Pillar Model

| Pillar | Max Points | What It Measures |
|---|---|---|
| **CIS Alignment** | 50 | Weighted pass rate of CIS L1/L2 benchmark controls |
| **Template Coverage** | 25 | How well your policies match the applicable templates |
| **Configuration Quality** | 25 | Deductions based on severity of detected findings |

### Pillar 1: CIS Alignment (50 points)

The CIS component is the dominant factor. Each of the scored CIS v8.0.0 controls is weighted by level:

- **L1 (Essential) controls** carry **3× weight** - these are baseline controls every tenant must have
- **L2 (Defense-in-depth) controls** carry **1× weight** - hardening measures for advanced security
- Controls marked **N/A** (missing license) are excluded from the calculation

| CIS Result | Points Earned |
|---|---|
| Pass | Full weight (3× for L1, 1× for L2) |
| Manual | 50% of weight |
| Fail | 0 |

The formula: `cisScore = (weightEarned / weightTotal) × 50`

### Pillar 2: Template Coverage (25 points)

Uses a priority-weighted coverage score across the policy templates. High-priority templates (MFA, legacy auth block, device compliance) contribute more to this score than optional hardening templates.

The formula: `templateScore = (coverageScore / 100) × 25`

### Pillar 3: Configuration Quality (25 points)

Starts at 25 and deducts points for each security finding. Per-severity caps prevent a single category from consuming the entire budget:

| Severity | Deduction per Finding | Cap |
|---|---|---|
| Critical | 5 pts | 15 pts max |
| High | 1.5 pts | 10 pts max |
| Medium | 0.5 pts | 8 pts max |
| Low | 0.25 pts | 3 pts max |

Total deductions are also capped at 25 (the full budget).

### Letter Grades

| Grade | Score Range |
|---|---|
| **A** | 90 – 100 |
| **B** | 80 – 89 |
| **C** | 65 – 79 |
| **D** | 50 – 64 |
| **F** | 0 – 49 |

### Example Score Breakdown

```
CIS Alignment:        42 / 50  (all L1 passing, 2 L2 failing)
Template Coverage:    19 / 25  (76% weighted coverage)
Configuration Quality: 18 / 25  (2 critical, 1 high finding)
───────────────────────────────
Overall Score:         79 / 100  → Grade: C
```

## Interface

The app has ten sections accessible after an analysis:

| Tab | What It Shows |
|---|---|
| **Dashboard** | Posture score and breakdown, Zero Trust pillars, tenant coverage and prioritized actions with projected score impact |
| **Policies** | Compact rows for every CA policy. Search, sort by **Most findings / Name / State**, and expand a row to see targeting, controls, findings and available sign-in log matches |
| **Findings** | Issues grouped by category and severity with affected policies and remediation guidance. **Needs action** is the default; **Info** and **All** include informational findings |
| **Templates** | Compare policies against built-in templates, Kenneth van Surksum's or Joey Verlinden's baseline, or a public GitHub repository |
| **Baseline Gap** | Diff the live tenant against the loaded baseline grouped by Zero Trust persona - **Missing** / **Drift** / **Tenant-only** buckets, coverage score, and a **Download deployment bundle** button that ships a ZIP of criticality-ordered README + per-policy Graph-ready JSONs for direct import |
| **CIS** | CIS Microsoft 365 Foundations Benchmark v8.0.0 alignment - 19 Conditional Access controls (§5.2.2 plus §1.3.2 idle session) with M365 Message Center advisories surfaced inline |
| **Locations** | Cross-references every named location (IP ranges, countries, compliant networks) with the CA policies that include or exclude it; flags orphaned references, untrusted locations used with "All Trusted Locations", empty country lists, and overly broad IP ranges |
| **Personas** | Coverage of the controls applicable to each Zero Trust persona, marked **Present**, **Report-only**, or **Missing** |
| **Exclusions** | Documented exclusion checks sourced from Microsoft Learn - flags policies missing required exclusions for token protection, Surface Hub, Teams Rooms, break-glass, CAE, External Authentication Methods, and more |
| **Policy Plans (Preview)** | Inspect collected plans and possible original-policy overlaps, and review advisory migration recommendations for standalone policies |

### Export / Download

Open **Export** to download:

- **JSON data** - policy results, findings, exclusion findings, tenant summary, and scores
- **Excel workbook** - analysis results, including observed missing service principals and their evidence when available
- **PowerPoint deck** - executive deck with Policy Analyzer cover artwork, Zero Trust Scorecard, Persona × Control Coverage, per-persona detail slides, baseline gap summary, top findings, and CIS summary

CIS tables automatically continue onto numbered slides when needed, keeping all
controls inside the slide margins without changing the results or score.
Re-export the presentation to apply this fix to an older deck.
- **Download deployment bundle** (Baseline Gap tab) - ZIP with criticality-ordered README + one Graph-ready JSON per missing/drift policy under `policies/<persona>/<template>.json` and four auto-import recipes (Microsoft Graph PowerShell SDK, DCToolbox, `Invoke-MgGraphRequest`, Bash + curl + jq)

## Key Checks

| Category | What It Detects |
|---|---|
| **MFA Coverage** | No enabled MFA-for-all-users policy. **Report-only aware** - if a report-only policy already covers MFA for All Users, the finding is downgraded from *critical* to *medium* and rewritten as "MFA for All Users exists but is Report-only" with guidance to promote after 7–14 days of telemetry |
| **FOCI Token Sharing** | Reviews targeted resource exclusions whose IDs also match FOCI clients; no family-wide bypass is inferred |
| **Nested App Authentication** | Informational historical-research match for three clients in the unregistered sign-in-app scan; not a comprehensive BroCI detector |
| **Resource Exclusion Bypass** | Excluding ANY app from "All cloud apps" leaks Azure AD Graph & MS Graph basic scopes |
| **CA-Immune Resources** | 6 Microsoft resources completely excluded from CA enforcement (always notApplied) |
| **Device Registration Bypass** | Device Registration Service (`01cb2876-7ebd-4aa4-9cc9-d28bd4d359a9`) ignores location and device compliance - only MFA is actually enforced (Bader/Mollema, TROOPERS25 VULN-153600) |
| **Swiss Cheese Model** | Grant controls using OR instead of AND, missing MFA baseline layer |
| **Legacy Authentication** | Legacy auth clients targeted but not blocked |
| **Known CA Bypass Apps** | Apps with documented CA bypass capabilities (Azure CLI, PowerShell, AAD Connect, etc.) |
| **Phishing-Resistant MFA Detection** | Inspects authentication-strength allowed combinations: every allowed method must be phishing-resistant, with one-time or multi-use Temporary Access Pass permitted for recovery. Uses the strength name only when methods are unavailable. |
| **Guest Authentication Strength** | Detects policies requiring auth strength for guests/externals; flags High when phishing-resistant, Medium when standard MFA |
| **Break-Glass Coverage** | Locates break-glass accounts/groups and checks human-user-targeting policies. Agent/workload-only policies are excluded; the Zero Trust break-glass signal is N/A when no human-user-targeting policies exist |
| **Persona × Control Matrix** | Per-persona coverage of applicable MFA, device, risk, session, and location controls |
| **Zero Trust Scorecard** | 15 weighted signals across Verify Explicitly / Use Least Privilege / Assume Breach - rolled up from existing analyzer + persona-coverage evidence (no extra Graph calls) |
| **Baseline Drift** | Diff against a loaded Zero Trust baseline (Kenneth / Joey / custom GitHub) - categorizes every difference into Missing / Drift / Tenant-only with concrete configuration deltas |
| **Tenant-Wide Gaps** | Missing MFA-for-all (report-only aware), no legacy auth block, no break-glass accounts |
| **Missing Service Principals** | Apps in your sign-in logs with no service principal. A recorded CA denial is High when a failed policy's application exclusions suggest registration might help, otherwise Low. Report-only failures and scope previews are Info. These are evidence-based judgments, not proof of cause; CA targets requested resources, so a missing client principal does not prove bypass. Includes a scope preview and optional registration script. |
| **Phantom Exclusions** | Policies excluding an app by ID that has no service principal. The exclusion protects nothing today and silently becomes live if the app is ever created |

## CIS Benchmark Controls (v8.0.0)

The 19 Conditional Access controls from **CIS Microsoft 365 Foundations Benchmark v8.0.0** (§5.2.2 plus §1.3.2). Titles are abbreviated:

| Control | Title | Level |
|---|---|---|
| 5.2.2.1 | MFA authentication strength for all users | L1 |
| 5.2.2.2 | Phishing-resistant MFA strength for all users | L2 |
| 5.2.2.3 | Block legacy authentication | L1 |
| 5.2.2.4 | Sign-in frequency + non-persistent browser for admins | L1 |
| 5.2.2.5 | Phishing-resistant MFA strength for Administrators | L1 |
| 5.2.2.6 | Risk remediation for high-risk users (P2) | L1 |
| 5.2.2.7 | Identity Protection sign-in risk policies (P2) | L1 |
| 5.2.2.8 | Sign-in risk blocked for medium and high (P2) | L2 |
| 5.2.2.9 | Managed device required for authentication | L1 |
| 5.2.2.10 | Managed device required to register security information | L1 |
| 5.2.2.11 | Sign-in frequency for Intune Enrollment = 'Every time' | L1 |
| 5.2.2.12 | Device code sign-in flow blocked | L1 |
| 5.2.2.13 | Periodic reauthentication required for all users | L1 |
| 5.2.2.14 | Trusted 'named locations' defined | L2 |
| 5.2.2.15 | Exclusionary geographic access controls utilized | L2 |
| 5.2.2.16 | Token Protection enforced for session tokens | L2 |
| 5.2.2.17 | Authentication transfer blocked | L1 |
| 5.2.2.18 | Periodic reauthentication required for guest users | L1 |
| 1.3.2 | Idle session timeout 3h (or less) for unmanaged devices | L2 |

The admin role controls (5.2.2.4, 5.2.2.5) check every role with an active or PIM-eligible assignment. If assignments or eligibility cannot be read, a policy that otherwise qualifies is reported as **Manual**.

### Supplementary CA hardening (not scored)

These are not Conditional Access recommendations in v8. They are still evaluated and displayed (under a separate "Supplementary" section) but are **excluded from the official alignment score**:

| Control | Title | Level |
|---|---|---|
| SUP-1 | MFA required for guest and external users | L1 |
| SUP-2 | Continuous access evaluation not disabled | L1 |
| SUP-3 | Unknown/unsupported device platforms blocked | L1 |
| SUP-4 | High-risk users blocked | L1 |
| SUP-5 | App protection policy for mobile devices | L2 |

## MS Learn Documented Exclusion Checks

December 2026 guidance alignment adds checks and review notices for passkeys,
identity-verified onboarding/recovery, GSA and authentication strengths. See the
[official-source catalog, coverage and evidence limitations](docs/conditional-access-learn-coverage.md).
Unavailable profile, device or traffic configuration is a manual-review
requirement, not a confirmed failure or scoring penalty.

Examples of checks sourced from Microsoft Learn documentation:

| Check | Severity | What It Flags |
|---|---|---|
| Token Protection - Apps | High | Unsupported native resources or non-ARM browser-preview resources |
| Token Protection - Platform | High | Unsupported native Windows/Apple or ARM browser-preview platform/client combinations |
| Token Protection - Devices | Info | Windows registration types and device inventory requiring review |
| Break-glass accounts | Critical | All Users enforcement policies with no user exclusions |
| Identity verification - Client apps | High | Unconfigured, all-client, or unsupported client types in identity verification policies |
| Account onboarding and recovery | Info/High | Recovery grant and location checks, plus a review of the global exclusion state when available |
| Authentication strength + MFA | High | Unsupported combination of both grant controls in one policy |
| Legacy custom controls | Info | Custom-control IDs in standalone policies, regardless of state or identity scope; migration requires review |
| Passkeys and identity verification | Info | Profiles, attestation, client support, eligibility, recovery enablement and Android work-profile prerequisites |
| GSA deployment | Info | Traffic/security profiles, tunnel-compliance recovery, Explicit Forward Proxy and conditional Intune enrollment exclusions |
| User Actions - Report-only | Info | Report-only does not evaluate User Actions or validate their journeys |
| Agent 365 licensing | Info/High | Unknown agent licensing remains informational; available inventory flags missing Agent 365 or its Entra P1/P2 prerequisite |
| Agent risk subject scope | Info | Agent risk without a recognized agent-identity selector is not treated as proof of agent targeting |
| Agent identity user-assignment fields | Info | Review non-empty user assignment/exclusion fields alongside an explicit agent-identity selector |
| Surface Hub - MFA | Medium | MFA/compliance policies without Surface Hub exclusion |
| Teams Rooms - MFA | Medium | MFA/auth strength policies without Teams Rooms exclusion |
| Teams Rooms - Sign-in frequency | Medium | Sign-in frequency causing periodic sign-outs |
| Device code flow - Teams Android | Medium | Review potential remote sign-in impact and approved account exclusions |
| Defender Mobile | Medium | Restrictive policies without Defender ATP exclusion |
| Azure VM Sign-In - MFA | Medium | MFA/compliance policies without Azure VM Sign-In app exclusion |
| CAE disabled | High | Policies explicitly disabling continuous access evaluation |
| Sign-in frequency - Individual services | Medium | Targeting individual M365 services breaks Teams |
| Resilience disabled | Medium | Policies disabling resilience defaults |
| All Resources baseline scopes | Info | Impact of improved enforcement through existing policies; missing settings/log evidence do not prove a coverage gap |
| Directory Sync Account | Medium | MFA policy excluding DirSync role - Entra Connect v2.5.76.0+ supports app-based auth ([version history](https://learn.microsoft.com/entra/identity/hybrid/connect/reference-connect-version-history)) |
| External Auth Method (EAM) | High | EAM (DUO, RSA) on All Users policy blocks guests and external vendors who can't enroll |

The overview shows **Agent 365** as the license type. **Microsoft 365 E7**
automatically satisfies it; standalone Agent 365 must be paired with Entra ID P1
or higher (included in Microsoft 365 E3). Live and offline subscribed-SKU checks
use Microsoft's published product/service-plan identifiers and ignore inactive
subscriptions. Older exports and inferred license data remain **Unverified**,
not a scored missing-license failure. Subscription presence does not establish
per-agent assignment or effective enforcement. See
[Microsoft's agent Conditional Access licensing requirements](https://learn.microsoft.com/en-us/entra/identity/conditional-access/agent-id#requirements-and-licensing).

## Examples

### Example: Finding - FOCI Token Sharing Risk

When a policy targets and excludes a resource whose ID matches a FOCI client,
the analyzer reports a Medium review. It does not claim that every family
resource is excluded or that a bypass occurred. Review the exclusion's purpose,
other applicable policies and recorded sign-in evidence before changing it.

### Example: CIS Control - Pass vs Fail

The CIS tab shows each of the v8.0 controls with a pass/fail/manual badge, matched policies, and remediation if failing:

```
✅ 5.2.2.1 - Ensure 'MFA Strength' is required for all users    [L1]
   Found 1 enabled policy requiring an MFA strength: "CA001 - Require MFA for all users".

❌ 5.2.2.5 - Ensure 'Phishing-resistant MFA strength' is required for Administrators [L1]
   No enabled policy requires a phishing-resistant strength for administrators.
   Remediation: Create a CA policy targeting admin roles with a phishing-resistant
   authentication strength (FIDO2, CBA, Windows Hello).

✅ SUP-2 - Ensure continuous access evaluation is not disabled  [Supplementary]
   No policy disables continuous access evaluation. CAE is active.
```

### Example: MS Learn Exclusion - Token Protection Misconfiguration

If a token protection policy targets "All cloud apps" instead of only the supported services, the Exclusions tab flags it:

```
┌──────────────────────────────────────────────────────────────┐
│ 🔴 Critical - Token Protection: Unsupported App Scope        │
│                                                              │
│ Policy: "Require token protection"                           │
│                                                              │
│ Assessment: Token protection only works with Exchange         │
│ Online, SharePoint Online, and Teams. This policy targets    │
│ "All cloud apps" which will cause sign-in failures for       │
│ unsupported applications.                                    │
│                                                              │
│ 📖 MS Learn Requirement: Target only Exchange Online         │
│    (00000002-0000-0ff1-ce00-000000000000), SharePoint        │
│    Online (00000003-0000-0ff1-ce00-000000000000), and        │
│    Microsoft Teams Services.                                 │
│                                                              │
│ Remediation: Change the policy to target only Exchange       │
│ Online, SharePoint Online, Teams, Azure Virtual Desktop,     │
│ and Windows 365.                                             │
│                                                              │
│ 🔗 https://learn.microsoft.com/en-us/entra/identity/...     │
└──────────────────────────────────────────────────────────────┘
```

### Example: Template Gap - Missing Policy

The Templates tab highlights best-practice policies you haven't implemented yet:

```
❌ Missing - Block legacy authentication
   Template: CA006-Global-BlockLegacyAuthentication
   No matching policy found in your tenant.
   Description: Block Exchange ActiveSync and other legacy
   auth clients for all users.

🟡 Partial match - Require compliant device for mobile
   Template: CA012-Global-RequireCompliantDevice-Mobile
   Your policy "Device compliance - iOS" covers iOS but
   does not include Android. Match score: 62%
```

### Example: Exported JSON Structure

The **JSON** button downloads policy results, findings, the tenant summary, and scores. The following excerpt shows the structure:

```jsonc
{
  "tenantSummary": {
    "totalPolicies": 24,
    "enabledPolicies": 18,
    "reportOnlyPolicies": 4,
    "disabledPolicies": 2,
    "totalFindings": 13,
    "criticalFindings": 2,
    "highFindings": 4,
    "mediumFindings": 5,
    "lowFindings": 1,
    "infoFindings": 1
  },
  "overallScore": 72,
  "findings": [
    {
      "id": "F-0001",
      "policyId": "aaaa-bbbb-...",
      "policyName": "Block all except core apps",
      "severity": "medium",
      "category": "FOCI Token Sharing",
      "title": "Excluded resource matches a FOCI client",
      "description": "...",
      "recommendation": "..."
    }
    // ... additional findings
  ],
  "exclusionFindings": [
    {
      "checkId": "token-prot-apps",
      "severity": "critical",
      "title": "Token Protection: Unsupported App Scope",
      "policyName": "Require token protection",
      "assessment": "...",
      "requirement": "...",
      "remediation": "...",
      "docUrl": "https://learn.microsoft.com/..."
    }
    // ... additional exclusion findings
  ],
  "policyResults": [
    // Full policy data + per-policy findings + flow visualization
  ]
}
```

Export schema version 2 adds the report data below. Existing keys are unchanged; unavailable analysis results are omitted.

| Key | Content |
|---|---|
| `exportSchemaVersion` | `2` |
| `exportedAt` | ISO 8601 timestamp of the export |
| `tenant` | `{ displayName, id }` from the analyzed tenant context, when available |
| `cisResult` | CIS alignment results and control details (executable check functions are not serialized) |
| `scorecard` | Zero Trust scorecard |
| `personaResult` | Persona x control coverage |
| `baselineGap` | Baseline gap analysis (when a baseline is loaded) |
| `guidNames` | Flat lowercase `guid -> displayName` map for resolved users, groups, roles and apps referenced by the policies; unresolved IDs are omitted |

> `guidNames` contains display names of users and groups (including exclusion groups). Treat the export as sensitive tenant data.
> This is an analysis report, not a raw policy export; it cannot be uploaded to offline mode.

---

## Privacy & Security

- **No application backend** - the static app runs in the browser, Graph requests go directly to Microsoft, and exports are saved locally
- **Delegated auth only** - the app can only do what your signed-in user can do
- **Settings are read-only** - the analyzer reads Conditional Access settings through Microsoft Graph beta; it does not enable or change the recovery exclusion. Microsoft notes that beta APIs can change and are not supported for production applications
- **Offline exports contain tenant data** - protect exported JSON and share it only with authorized people
- **Open source** - review every line of code in this repo

### Required Permissions

The app requests these Microsoft Graph **delegated** permissions when you sign in:

| Permission | Required? | Why |
|---|---|---|
| `Policy.Read.All` | Always | Read Conditional Access policies |
| `Policy.Read.ConditionalAccess` | Always | Read tenant-wide Conditional Access settings, including the recovery exclusion |
| `Application.Read.All` | Always | Resolve service principal names referenced in policies |
| `Directory.Read.All` | Always | Resolve groups, roles, and users referenced in policies |
| `RoleEligibilitySchedule.Read.Directory` | Always | Read PIM-eligible admin role assignments for the CIS admin role controls |
| `AuditLog.Read.All` | Only with the sign-in log scan | Read sign-in logs to find enterprise apps that have no service principal |

The [offline export script](public/ca-offline-export.ps1) requests the same permissions through Microsoft Graph PowerShell, plus `Organization.Read.All` to read tenant details and licenses.

All are read-only. Microsoft lists `Policy.Read.ConditionalAccess` as not inherently requiring admin consent for delegated access; tenant consent policies may still require it. The other listed permissions require admin consent. See the [Microsoft Graph permissions reference](https://learn.microsoft.com/en-us/graph/permissions-reference).

The app requests `Policy.Read.ConditionalAccess` automatically on sign-in or when an existing session requests a new token. If consent is required but unavailable, live sign-in or scanning may be blocked until it is granted. After successful authentication, an unavailable beta settings endpoint is reported as an unverified recovery exclusion state. Offline exports without settings also report it as unverified.

> **The sign-in log scan is optional.** It is on by default, and the *Scan sign-in logs*
> switch on the connect and Run Analysis screens turns it off. With it off, the app only
> ever asks for the five base scopes and skips the heaviest step of the run; the
> *Missing Service Principals* category then reports itself as not scanned. The preference
> is remembered per browser.
>
> `AuditLog.Read.All` also requires **Entra ID P1 or higher** (sign-in logs are a P1
> feature), so in tenants without P1 there is nothing to gain by leaving the scan on.
>
> Per-policy matches scan available interactive sign-ins from the last 14 days,
> starting with the latest seven days. The analysis waits for this scan and the app
> discovery check; each policy retains up to 25 matching events for display. The app
> discovery summary separately covers a fixed 30-day window. Large tenants may take
> longer to scan. App evidence can be unavailable because of lookup caps or timeouts;
> affected apps remain listed without those details. Microsoft Entra's retention limits determine which sign-ins are
> available. A request failure or missing Conditional Access data
> marks the scan incomplete; zero matches in that case does not mean no sign-ins were
> blocked. Use the sign-in logs for a full investigation.

#### Admin Consent

Before non-admin users can sign in, an admin must grant tenant-wide consent to the app. All permissions here are delegated:

| Role | Can Consent? | Notes |
|---|---|---|
| **Cloud Application Administrator** | ✅ Yes | **Recommended.** Can consent to any permission except Microsoft Graph application permissions, which this app does not use |
| **Application Administrator** | ✅ Yes | Same consent ability; slightly broader role |
| **Privileged Role Administrator** | ✅ Yes | Can consent to any permission; more privileged than needed |
| **Global Administrator** | ✅ Yes | Overprivileged for this task |
| **Security Administrator** | ❌ No | Cannot grant tenant-wide consent |

A custom role with permission to grant these consents also works. See [Microsoft's admin consent prerequisites](https://learn.microsoft.com/en-us/entra/identity/enterprise-apps/grant-admin-consent#prerequisites).

> **How to consent:** A Cloud Application Administrator (or above) should navigate to the app URL, sign in, and approve the permissions on behalf of the organization on the consent screen.
>
> The Enterprise Applications consent page grants permissions configured in the app registration; dynamically requested permissions may not be listed there. If the new settings permission is missing, use the app sign-in consent prompt or have the app owner add it to the registration before using the portal. See [Microsoft's consent guidance](https://learn.microsoft.com/en-us/entra/identity-platform/consent-types-developer#incremental-and-dynamic-user-consent).

#### Minimum Role to Run the Tool

Consent alone is not enough: the signed-in user also needs an Entra role that can read the data.

| Role | CA policies | PIM-eligible roles | Sign-in logs | Notes |
|---|---|---|---|---|
| **Security Reader** | ✅ | ✅ | ✅ | **Recommended.** Read-only and covers the whole analysis |
| **Global Reader** | ✅ | ✅ | ✅ | Broader than necessary |
| **Security Administrator** | ✅ | ✅ | ✅ | Has write access the tool does not need |
| **Conditional Access Administrator** | ✅ | ❌ | ❌ | Admin role controls (5.2.2.4, 5.2.2.5) may show **Manual**; the sign-in scan is incomplete without another role |
| **Regular user (no role)** | ❌ | ❌ | ❌ | Cannot run the analysis |

Activate PIM-eligible roles before signing in.

The app uses a multi-tenant app registration. Each tenant must grant the required admin consent.

## For Developers

If you want to run locally, fork, or contribute:

### Prerequisites

- Node.js 20.9 or later
- npm

### Local Development

```bash
git clone https://github.com/Jhope188/ca-policy-analyzer.git
cd ca-policy-analyzer
npm install
npm run dev
```

Open http://localhost:3000 and click **Connect tenant**.

> **Note:** The app comes with a built-in Client ID for the hosted app registration. If you fork this project and want to use your own, set `NEXT_PUBLIC_MSAL_CLIENT_ID` in a `.env.local` file.

### Building for Production

```bash
npm run build    # Outputs static site to ./out
```

The GitHub Actions workflow in `.github/workflows/deploy-pages.yml` automatically builds and deploys to GitHub Pages on every push to `main`.

### Preparing an MCP release

When shared engine behavior, MCP code, templates, or bundled guidance changes,
prepare and validate a local package from the repository root:

```bash
npm run export:engine
npm run check:mcp
npx tsc --noEmit
version=$(node -p "require('./packages/mcp/package.json').version")
tarball="public/mcp/capolicyanalyzer-mcp-$version.tgz"
tar -tzf "$tarball"
printf 'npm login\nnpm publish %s --access public\nnpx tsx scripts/check-mcp.ts --published\n' "$tarball"
```

The tarball is a local candidate, not an uploaded or pending npm release.
After reviewing it and authorizing publication, run the printed commands to
publish that exact tarball and validate the registry package. Do not rebuild it
between review and publication. The website continues advertising the previous
published MCP until post-publication validation passes and its release metadata
is updated. See the [MCP release procedure](docs/capolicyanalyzer-mcp.md).

### Architecture

```
src/
├── app/            # Next.js App Router and analysis sections
├── components/     # Auth provider, header, dashboard, policy list, findings,
│                   #   templates view, CIS view, exclusions view, UI primitives
├── data/           # FOCI research catalog, CA bypass database (13 apps),
│                   #   Entra sync attack vectors (8), CIS v8.0 benchmarks (19 controls),
│                   #   policy templates and MS Learn exclusion checks
└── lib/            # MSAL config, Graph client, analyzer engine (13 checks),
                    #   template matcher
```

### Tech Stack

- **Next.js 16** - Static export with App Router
- **MSAL.js** - Entra ID authentication (redirect flow)
- **Microsoft Graph** - Reads CA policies, service principals, named locations
- **Tailwind CSS 4** - Dark theme UI
- **TypeScript** - Full type safety across Graph responses and analysis results

## Contributors

Thanks to everyone who has submitted a pull request.

- **[Jon Hope](https://github.com/Jhope188)** - creator and maintainer.
- **[Roy Klooster](https://github.com/royklo)** - UI/UX refresh, missing service principal detection, offline export script and CIS filter counts ([#31](https://github.com/Jhope188/ca-policy-analyzer/pull/31), [#62](https://github.com/Jhope188/ca-policy-analyzer/pull/62), [#63](https://github.com/Jhope188/ca-policy-analyzer/pull/63), [#64](https://github.com/Jhope188/ca-policy-analyzer/pull/64)).
- **[Lewis Barry](https://github.com/Lewis-Barry)** - redesigned the dashboard and interface ([#65](https://github.com/Jhope188/ca-policy-analyzer/pull/65)).
- **[Derek M.](https://github.com/dermo-blast)** - context-aware findings with fewer false positives, and Windows support for the build scripts ([#18](https://github.com/Jhope188/ca-policy-analyzer/pull/18), [#34](https://github.com/Jhope188/ca-policy-analyzer/pull/34), [#42](https://github.com/Jhope188/ca-policy-analyzer/pull/42), [#72](https://github.com/Jhope188/ca-policy-analyzer/pull/72)).
- **[Jeremy Finney](https://github.com/JeremyFinney-lgtm)** - standalone offline HTML reports and faster offline export ([#67](https://github.com/Jhope188/ca-policy-analyzer/pull/67), [#70](https://github.com/Jhope188/ca-policy-analyzer/pull/70)).
- **[Chris Friday](https://github.com/chris-friday)** - offline mode ([#12](https://github.com/Jhope188/ca-policy-analyzer/pull/12)).
- **[James-tech92](https://github.com/James-tech92)** and **[jsanglier](https://github.com/jsanglier)** - richer JSON export ([#56](https://github.com/Jhope188/ca-policy-analyzer/pull/56)).
- **[Flo](https://github.com/Flo-at-Skaylink)** - Docker and nginx deployment proposal ([#7](https://github.com/Jhope188/ca-policy-analyzer/pull/7), not merged).

## Research Credits

- **Fabian Bader** - Conditional Access bypasses (TROOPERS25)
- **Dirk-jan Mollema & Fabian Bader** - EntraScopes.com
- **Secureworks** - Family of Client IDs Research
- **Cloud-Architekt (Thomas Naunheim)** - [AzureAD-Attack-Defense](https://github.com/Cloud-Architekt/AzureAD-Attack-Defense) playbook - Entra Connect sync attack vectors and mitigations
- Microsoft 365 Foundations Benchmark v8.0.0
- **Microsoft Learn** - Conditional Access documented exclusions, token protection, Teams Rooms & Surface Hub compatibility

---

## Contributing

### Reporting an incorrect check result

If a template match or finding is reporting **Present**, **Missing**, or **Partial** incorrectly,
please [open an issue](https://github.com/Jhope188/ca-policy-analyzer/issues/new?template=incorrect-check-report.md)
using the **Incorrect Check / Template Match Report** template.

**Required information - PRs and issues will not be reviewed without these:**

| # | What to provide | How to get it |
| --- | --- | --- |
| 1 | **Exact template / check name** as shown in the UI | Copy from Templates or Findings tab |
| 2 | **Expected status** and why | e.g. "should be Missing - my policy has no app-enforced restrictions" |
| 3 | **Policy JSON** for the affected policy | `Get-MgBetaIdentityConditionalAccessPolicy -Filter "displayName eq 'NAME'" \| ConvertTo-Json -Depth 10` |
| 4 | **Screenshot** showing the wrong result | From Templates or Findings tab |
| 5 | **App version / date** | Visible in the app header |

Issues filed without the policy JSON and a screenshot will be closed pending more information.

### Submitting a fix

1. Read **[docs/FIXING-CHECKS.md](docs/FIXING-CHECKS.md)** - covers fingerprint fields, scorer weights, and the regression fixture workflow.
2. Create a minimal JSON fixture in `docs/fixtures/` to prevent regressions.
3. Run `npx tsc --noEmit` and `npm run build` - both must be clean.
4. Open a PR using the **PR template** (`.github/PULL_REQUEST_TEMPLATE.md`) and fill in every section, including before/after screenshots.
5. Link the PR to the issue it resolves.

---

## License

MIT
