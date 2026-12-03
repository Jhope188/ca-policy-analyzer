# CA Policy Analyzer

![CA Policy Analyzer](docs/screenshots/CA%20Policy%20Anaylzer.png)

> Analyze your Entra ID Conditional Access policies for best practices, FOCI token-sharing risks, known CA bypasses, CIS v7.0 benchmark alignment, and MS Learn documented exclusions — **directly in your browser, no install required.**

[![Live App](https://img.shields.io/badge/Launch%20App-GitHub%20Pages-blue?logo=github)](https://jhope188.github.io/ca-policy-analyzer)
![Next.js](https://img.shields.io/badge/Next.js-16-black?logo=next.js) ![TypeScript](https://img.shields.io/badge/TypeScript-5-blue?logo=typescript) ![Tailwind CSS](https://img.shields.io/badge/Tailwind-4-38bdf8?logo=tailwindcss)

## 🚀 Try It Now

**No download. No install. No server.**

👉 **[https://jhope188.github.io/ca-policy-analyzer](https://jhope188.github.io/ca-policy-analyzer)**

1. Click **Connect Tenant**
2. Sign in with your Entra ID credentials
3. Click **Run Analysis**
4. Explore the analysis tabs: Dashboard, Policies, Findings, Templates, Baseline Gap, CIS, Locations, Personas, MS Learn, and the experimental Policy Plans (Preview) tab
5. Click **Export JSON** to download the full analysis results

The app runs **100% in your browser** — your data never leaves your machine. It connects directly to Microsoft Graph using your own credentials (delegated permissions).


### Offline Mode (No Direct Tenant Access)

You can run analysis fully offline by exporting Entra data once, moving the JSON file to an offline machine, and using **Import Offline Export** on the sign-in screen.

#### 1) Export from an online/admin workstation (PowerShell)

```powershell
# Install only required Microsoft Graph submodules
Install-Module Microsoft.Graph.Authentication -Scope CurrentUser
Install-Module Microsoft.Graph.Beta.Identity.SignIns -Scope CurrentUser
Install-Module Microsoft.Graph.Applications -Scope CurrentUser
Install-Module Microsoft.Graph.Identity.DirectoryManagement -Scope CurrentUser

Import-Module Microsoft.Graph.Authentication
Import-Module Microsoft.Graph.Beta.Identity.SignIns
Import-Module Microsoft.Graph.Applications
Import-Module Microsoft.Graph.Identity.DirectoryManagement

Connect-MgGraph -Scopes `
  "Policy.Read.All", `
  "Application.Read.All", `
  "Directory.Read.All", `
  "Policy.Read.ConditionalAccess", `
  "Organization.Read.All"

$tenant = Get-MgOrganization -Top 1
$policies = Get-MgBetaIdentityConditionalAccessPolicy -All
$namedLocations = Get-MgBetaIdentityConditionalAccessNamedLocation -All
$servicePrincipals = Get-MgServicePrincipal -All -Property "id,appId,displayName,servicePrincipalType,appOwnerOrganizationId,tags"
$authStrengthPolicies = Get-MgBetaPolicyAuthenticationStrengthPolicy -All
$subscribedSkus = Get-MgSubscribedSku -All

# Resolve policy-referenced directory objects (users/groups/roles) for friendly names
$objectIds = [System.Collections.Generic.HashSet[string]]::new()
foreach ($p in $policies) {
  $u = $p.Conditions.Users
  foreach ($id in @($u.IncludeUsers + $u.ExcludeUsers + $u.IncludeGroups + $u.ExcludeGroups + $u.IncludeRoles + $u.ExcludeRoles)) {
    if ($id -match '^[0-9a-fA-F-]{36}$') { [void]$objectIds.Add($id) }
  }
}

$directoryObjects = foreach ($id in $objectIds) {
  try { Get-MgDirectoryObject -DirectoryObjectId $id -ErrorAction Stop } catch { $null }
}

$export = [ordered]@{
  tenantId                      = $tenant.Id
  tenantDisplayName             = $tenant.DisplayName
  conditionalAccessPolicies     = $policies
  namedLocations                = $namedLocations
  servicePrincipals             = $servicePrincipals
  directoryObjects              = $directoryObjects
  authenticationStrengthPolicies= $authStrengthPolicies
  subscribedSkus                = $subscribedSkus
}

$export | ConvertTo-Json -Depth 25 | Out-File ".\ca-offline-export.json" -Encoding utf8
```

#### 2) Import offline

1. Open CA Policy Analyzer.
2. On the sign-in screen, click **Import Offline Export**.
3. Select `ca-offline-export.json`.
4. Run analysis normally (Dashboard, Findings, Templates, CIS, Personas, Baseline Gap, exports all work).

#### Regression fixture (PowerShell export shape)

For parser regression checks, a canonical fixture using the PowerShell v2/Beta export structure is included at:

- `docs/fixtures/offline-export-powershell-v2-shape.json`

This fixture intentionally includes edge cases that previously caused offline/live mismatches:

- `conditionalAccessPolicies` as a single object (not array)
- `PascalCase` keys
- `AdditionalProperties` wrappers
- null-valued `IncludeLocations` / `ExcludeLocations`
- null placeholder guest/auth-strength objects

---

## Recent Changes

> Showing the last 5 major updates. Full version history lives in [CHANGELOG.md](CHANGELOG.md).

### Unreleased - Policy Plan Migration Recommender (Auto / Tier / Persona)

- **Recommends draft policy plans from your standalone policies.** Auto separates agent identities, workload identities and GSA scenarios before P2/risk, named ZTCA and core Foundation, then considers existing plans, naming, persona and structural fallbacks. Candidates for an existing plan require manual scope review and do not produce a create-plan payload. Drafts retain each rule's targeting and controls; nothing is created automatically.

### v1.19.5 - Policy Plan Rule / Original Policy Conflict Detection (November 10, 2026)

- **Flags plan rules whose migrated-from standalone policy is still active.** The biggest real-world hurdle teams hit migrating to policy plans: migration doesn't touch the original standalone policy, so it keeps evaluating independently alongside its new plan rule until someone turns it off (per [Microsoft's migration guide](https://learn.microsoft.com/entra/identity/conditional-access/how-to-migrate-conditional-access-policy-plan#decommission-the-original-policies)). The Policy Plans tab now matches each rule back to its likely source policy (exact name, or a structural match on users/apps/grant controls) and reports it - with a severity that scales by how "live" the overlap is - whenever that original policy is still On or Report-only instead of Off, along with a recommendation to decommission it. New `src/lib/policy-plan-conflict-detector.ts`.

### v1.19.4 - Sign-In Scan Skip Token Fix (November 5, 2026)

- **Per-policy "Sign-in log matches" scan could fail with "Invalid Skip Token, query context has changed"** - the v1.18.1 retry-on-timeout fallback rewrote `$top` on Graph's own `@odata.nextLink` to shrink the page size, but a nextLink carries an opaque `$skiptoken` that encodes the entire original query - changing `$top` on it breaks Graph's pagination contract. The page-halving retry now only runs on the first page (the one URL this scan builds itself, before any skiptoken exists); every later page that times out ends the scan cleanly with whatever matches were already collected, instead of a doomed retry that always failed with this error.

### v1.19.3 - Break-Glass Name Detection Fix (November 4, 2026)

- **Break-glass detection now recognizes a named group, not just the most-frequently-excluded one** (issue #44) - previously picked whichever user/group was excluded from the most "All users" policies, with no regard for naming. A tenant whose actual break-glass group was excluded from fewer policies than some other, unrelated group (e.g. a broad "GlobalExclusions" group) would have that other group incorrectly reported as break-glass. Now prefers any excluded candidate whose directory display name matches "Breakglass" / "Break-glass" / "Break glass" over pure exclusion frequency.

### v1.19.2 - Sign-In Scan Hang Fix + Info Tier Label Fix (November 4, 2026)

- **"Scanning sign-in logs for unregistered apps" could hang indefinitely on large tenants** - the summary fetch and each per-app evidence lookup had no timeout at all, so a slow Graph response on a heavy tenant just never settled instead of degrading to "not scanned." Added a 30s timeout on the summary fetch, a 15s timeout per evidence probe, and a 60s wall-clock budget across the whole evidence-enrichment phase.
- **Discovered-apps "Info" tier label contradicted its own evidence grading** ([@dermo-blast](https://github.com/dermo-blast), [PR #42](https://github.com/Jhope188/ca-policy-analyzer/pull/42)) - an app graded info because Conditional Access *already* evaluated it was filed under a heading claiming "No policy would reach them," the exact inverse. Relabeled to the neutral "No action needed."


See [CHANGELOG.md](CHANGELOG.md) for the full version history including v1.19.0 (Conditional Access Policy Plans Preview), v1.18.0 (Per-Policy Sign-In Log Matches), v1.17.1 (False Positive & Offline Bug Fixes), v1.17.0 (Missing Service Principals), v1.16.x (Baseline Enforcement, Template Fixes, Offline Mode), v1.15.21 (Joey Verlinden 2026.6.1), v1.15 (Lewis Barry baseline), v1.14.7 (layered GitHub baselines), v1.14.0 (Deployment Plans), v1.13.0 (Baseline Gap Analysis), v1.12.0 (Zero Trust Scorecard) and earlier.




---

## Screenshots

### Dashboard — Security Posture at a Glance

The dashboard shows your overall security score (0–100), policy counts by state, and a severity breakdown of all findings.

<!-- Replace with actual screenshot: open the app → run analysis → Dashboard tab -->
![Dashboard](docs/screenshots/dashboard.png)

### Policies — Visual Flow Cards

Every CA policy is rendered as an expandable flow card showing Users → Conditions → Apps → Grant/Session Controls. Critical and high-severity policies are highlighted with coloured borders.

<!-- Replace with actual screenshot: open the app → Policies tab → expand a policy -->
![Policies](docs/screenshots/policies.png)
![Policies](docs/screenshots/policies2.png)

### Findings — Severity-Ranked Issues

All detected issues ranked Critical → Info. Expand any finding to see the full description, affected policy, and a remediation recommendation.

<!-- Replace with actual screenshot: open the app → Findings tab → expand a finding -->
![Findings](docs/screenshots/findings.png)

### Templates — Gap Analysis & Persona Baselines

42 best-practice templates (including Workload Identity and P2 Risk Remediation) compared against your tenant. Each template shows whether you have a matching policy, a partial match, or a gap.

**Two built-in Zero Trust persona baselines** load with one click — each follows [Claus Jespersen's persona framework](https://github.com/microsoft/ConditionalAccessforZeroTrustResources):

- **Kenneth van Surksum — Baseline 2025.10** — community-maintained Zero Trust persona baseline, refreshed quarterly. Strong reference for production-grade tenants. ([github.com/kennethvs/cabaseline202510](https://github.com/kennethvs/cabaseline202510))
- **Joey Verlinden — Conditional Access Baseline 2026.6.1** — persona-based baseline aligned with Microsoft's Zero Trust guidance. The loader pulls the full DCToolbox-style restore bundle from the repo's `Config/` root: 38 ConditionalAccess policies + 36 exclusion groups + named-locations allow-lists + migration table. ([github.com/j0eyv/ConditionalAccessBaseline](https://github.com/j0eyv/ConditionalAccessBaseline/tree/2026.6.1/Config))

**Compare against any public GitHub repo** — the **Compare Custom Repo** button accepts:

- a full GitHub URL (e.g. `https://github.com/owner/repo`)
- a branch/path deep link (e.g. `https://github.com/owner/repo/tree/main/policies`)
- `owner/repo` shorthand

The loader auto-detects JSON files, converts Graph-format CA policy exports into templates with auto-generated fingerprints, and matches them against your tenant. Results group by detected Zero Trust persona (Global / Admins / Internals / Externals / GuestAdmins / Developers / CorpServiceAccounts / WorkloadIdentities / M365ServiceAccounts) when persona naming is detected, falling back to CAD/CAL/CAP prefix grouping otherwise.

Claus Jespersen's [original Microsoft persona framework repo](https://github.com/microsoft/ConditionalAccessforZeroTrustResources) is credited as the canonical reference but is no longer wired as a one-click baseline — it is no longer actively maintained as a deployable bundle.

<!-- Open the app → Templates tab -->
![Templates](docs/screenshots/templates.png)
![Templates](docs/screenshots/templates2.png)

### Personas — Zero Trust Persona × Control Coverage

The Personas tab scores your tenant against the required-control matrix for each Zero Trust persona (Global, Admins, Internals, Externals, GuestAdmins, Developers, CorpServiceAccounts, WorkloadIdentities, M365ServiceAccounts). Each persona card lists the 10 expected controls — MFA, phishing-resistant MFA, compliant device, sign-in/user risk, sign-in frequency, legacy auth block, country block, non-corp network block, high-risk app block — and resolves each one to **Present** / **Report-only** / **Missing** with the actual policies that satisfy it. Critical gaps (e.g. Admins missing MFA, Internals missing user-risk) also feed into the Findings tab and exports.

<!-- Open the app → run analysis → Personas tab -->
![Personas](docs/screenshots/Personas.png)

### Baseline Gap — Diff Against a Zero Trust Baseline

The Baseline Gap tab diffs your live tenant against a loaded Zero Trust baseline (Kenneth van Surksum, Joey Verlinden, Claus Jespersen, or any custom GitHub repo) and groups every difference by persona. Three buckets: **Missing** (baseline has it, tenant doesn't), **Drift** (both sides have it but the configuration differs), **Tenant-only** (enabled tenant policies with no baseline equivalent). Coverage score is `(present + 0.5 × partial) / applicable_templates`. Each entry expands to show the closest tenant policy name and the concrete configuration differences, and the **Download deployment bundle** button packages every missing/drift policy as a ZIP with a criticality-ordered README plus one Graph-ready JSON per policy under `policies/<persona>/<template>.json` for direct import via Graph PowerShell, DCToolbox, `Invoke-MgGraphRequest`, or curl.

<!-- Open the app → load a baseline → Baseline Gap tab -->
![Baseline Gap Analysis](docs/screenshots/BaselineGapAnalysis.png)

### CIS v7.0 — Benchmark Alignment

17 Conditional Access controls from the CIS Microsoft 365 Foundations Benchmark v7.0.0 §5.2.2 (plus the §1.3.2 idle-session control) with an alignment score ring. Each control shows pass/fail status, matching policies, and remediation guidance. Five v6 controls with no v7 equivalent are retained as supplementary hardening (shown but not scored).

<!-- Replace with actual screenshot: open the app → CIS tab -->
![CIS Benchmark](docs/screenshots/cis.png)

### MS Learn — Documented Exclusion Checks

17 checks sourced from Microsoft Learn flag policies that are missing required exclusions or using deprecated grant controls. Findings are grouped by check type — similar policies are consolidated under a single card showing all affected policies.

<!-- Replace with actual screenshot: open the app → MS Learn tab -->
![MS Learn Exclusions](docs/screenshots/mslearn.png)

### Locations — Named Location Cross-Reference

The Locations tab maps every named location (IP ranges, countries, compliant networks) to the Conditional Access policies that reference it — showing whether each location is used as an include or exclude condition. It flags orphaned references, untrusted locations used with "All Trusted Locations", empty country lists, and overly broad IP ranges.

<!-- Replace with actual screenshot: open the app → Locations tab -->
![Locations](docs/screenshots/Locations.png)

### Policy Plans — Preview

Early, read-only support for [Microsoft Entra Conditional Access policy plans](https://learn.microsoft.com/en-us/entra/identity/conditional-access/concept-conditional-access-policy-plans) (preview) — the new Microsoft Graph beta resource that lets admins group shared targeting/exclusions and per-scenario rules under one plan. The tab lists every plan in the tenant with its shared conditions, tags, owners, and rules (each rule's own conditions and grant/session controls), using the same `Policy.Read.All` permission already requested for standalone policies — no extra consent needed.

This is intentionally isolated in its own tab for now: plan rules don't yet feed the Findings, Templates, CIS, or scoring logic, and offline export/import doesn't carry plan data yet. The tenant must have the preview enabled and at least one plan configured; otherwise the tab shows a "not scanned" message rather than an error. Expect this to evolve once we decide how plans should fold into the rest of the analysis.

**Original-policy conflict detection.** The single biggest migration hurdle per [Microsoft's own migration guide](https://learn.microsoft.com/entra/identity/conditional-access/how-to-migrate-conditional-access-policy-plan#decommission-the-original-policies): migrating a policy into a plan doesn't touch the original standalone policy — it keeps evaluating independently unless and until someone turns it off. The tab now matches each plan rule back to the standalone policy it was most likely migrated from (by exact display name, falling back to a structural match on targeted users/apps/grant controls) and flags it when that original policy is still **On** or **Report-only** instead of **Off**. Each flagged rule shows which policy it matches, their states, and a recommendation to decommission the original policy — the severity scales with how "live" the overlap is (both enforcing = high, one report-only = medium, both report-only = low). Policies already turned off are treated as decommissioned and aren't flagged.

**Recommended plan migrations.** Graph has no "recommend a plan" endpoint, so the tab triages *standalone* policies into advisory drafts:

1. Group agent-identity policies (including agent risk), workload-identity policies (including service-principal risk), and GSA policies in separate plans. Identity signals take precedence when a policy also has GSA signals. GSA candidates require an explicit GSA or compliant-network policy name, a recognized GSA resource target, or a reference to a compliant-network named location. A country or ordinary trusted/IP location, including AllTrusted, does not by itself indicate GSA. Recognizing resource targets depends on their names being available, and name-based matches require review; missing metadata may prevent detection.
2. Group remaining policies carrying user/sign-in risk conditions or an explicit P2 category together, then keep explicitly named ZTCA policies together.
3. Group admin-targeted MFA and authentication-strength policies in Admins. Group core all-resource Foundation scenarios separately: general MFA for all users, legacy authentication, authentication-flow blocks and country-named location blocks. Specialized authentication-strength and location scenarios do not become Foundation solely because they target all users and apps. A Foundation name only qualifies when the policy targets all users and all cloud apps.
4. Use unambiguous exact-name matches in recognized existing plans, then explicit Baseline names, persona naming and structural fallbacks. An existing GSA rule match alone does not classify a policy as GSA. The **By Tier** and **By Persona** modes also keep the identity, GSA, risk, ZTCA and Foundation groups separate from their remaining groups.

An unambiguous existing plan with a matching objective is shown for review. Existing-rule matches may be structural guesses; they are not proof of equivalence. Candidates without a detected match are possible additions, not automatically safe to add. Compare the existing plan's shared conditions and exclusions against every candidate. A create-plan JSON payload is not offered for existing-plan candidates.

Per Microsoft's [plan behavior](https://learn.microsoft.com/en-us/entra/identity/conditional-access/concept-conditional-access-policy-plans#how-shared-conditions-affect-rules), All users and All resources belong on rules, not shared conditions, and shared conditions cannot mix identity types. The recommender keeps user, agent, workload and resource targeting on each rule and moves an emergency-access group to the plan only if its resolved name indicates break-glass/emergency access and every source policy already excludes it. Other exclusions stay on their rules; no new exclusions are invented. Rules retain their grant and session controls. Potentially Microsoft-managed policies are identified heuristically and listed separately. All copied Graph beta request bodies remain unvalidated drafts: compare them with the originals and validate in report-only before enforcement. Nothing is created automatically.

---

## What It Does

CA Policy Analyzer connects to your Entra ID tenant via Microsoft Graph and:

1. **Reads all Conditional Access policies** including users, apps, conditions, and grant/session controls
2. **Checks for best-practice violations** using research from [Fabian Bader](https://cloudbrothers.info/en/conditional-access-bypasses/) and [EntraScopes.com](https://entrascopes.com)
3. **Detects FOCI risks** — if a policy excludes one FOCI app, ALL 45+ family members can share tokens
4. **Flags known CA bypasses** including CA-immune resources, Device Registration Service bypass, resource exclusion scope leaks, and more
5. **Generates a Security Posture Score** (0-100) with severity-ranked findings and actionable recommendations
6. **Visualizes each policy** showing the flow: Users → Conditions → Apps → Grant Controls
7. **Detects Microsoft-managed CA policies** — identifies Microsoft-managed policies in your tenant (legacy auth block, device code flow block, admin MFA, etc.) and flags potential overlap with custom policies
8. **Surfaces active advisories** — CIS controls display relevant M365 Message Center and MS Learn advisories including the approved client app retirement (March 2026), legacy ID Protection risk policy retirement (October 2026), SPO OTP → Entra B2B migration, and Baseline Security Mode policy drafts
9. **Finds enterprise apps outside every policy** - diffs your sign-in logs against your service principals. An app with no service principal isn't in the CA app picker, so it can be neither included nor excluded ([Microsoft docs](https://learn.microsoft.com/entra/identity/conditional-access/concept-conditional-access-cloud-apps#microsoft-admin-portals)). Shows the impact of registering it and generates the PowerShell to do so

## Security Posture Scoring

The Security Posture Score is a **composite 0–100 score** built from three weighted pillars. This ensures the score reflects CIS compliance, best-practice coverage, and real configuration quality — not just one dimension.

### Three-Pillar Model

| Pillar | Max Points | What It Measures |
|---|---|---|
| **CIS Alignment** | 50 | Weighted pass rate of CIS L1/L2 benchmark controls |
| **Template Coverage** | 25 | How well your policies match the 42 best-practice templates |
| **Configuration Quality** | 25 | Deductions based on severity of detected findings |

### Pillar 1: CIS Alignment (50 points)

The CIS component is the dominant factor. Each of the scored CIS v7.0.0 §5.2.2 controls is weighted by level:

- **L1 (Essential) controls** carry **3× weight** — these are baseline controls every tenant must have
- **L2 (Defense-in-depth) controls** carry **1× weight** — hardening measures for advanced security
- Controls marked **N/A** (missing license) are excluded from the calculation

| CIS Result | Points Earned |
|---|---|
| Pass | Full weight (3× for L1, 1× for L2) |
| Manual | 50% of weight |
| Fail | 0 |

The formula: `cisScore = (weightEarned / weightTotal) × 50`

### Pillar 2: Template Coverage (25 points)

Uses a priority-weighted coverage score across the 42 best-practice policy templates. High-priority templates (MFA, legacy auth block, device compliance) contribute more to this score than optional hardening templates.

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

---
7. **Suggests missing policy templates** from [Jhope188/ConditionalAccessPolicies](https://github.com/Jhope188/ConditionalAccessPolicies) — 42 best-practice templates matched against your existing policies
8. **Measures CIS v7.0 alignment** — 17 §5.2.2 Conditional Access controls from CIS Microsoft 365 Foundations Benchmark v7.0.0 with pass/fail scoring and active advisories from M365 Message Center
9. **Flags MS Learn documented exclusions** — 17 checks for missing exclusions that Microsoft documents as required (Surface Hub, Teams Rooms, break-glass accounts, token protection prerequisites, Azure VM sign-in, Directory Sync accounts, External Authentication Methods, approved client app retirement, etc.)
10. **Exports full analysis as JSON** — download your results for offline review or integration with other tools
11. **License-aware scoring** — detects your tenant's Entra ID P1, P2, Intune Plan 1, and Workload Identities Premium licenses via the `/subscribedSkus` endpoint and adjusts scoring accordingly. Templates and CIS controls that require licenses you don't have are marked N/A and excluded from gap/pass-fail calculations, so your score reflects only what is achievable with your current licensing.
12. **Workload Identity policy templates** — recommends CA policies for service principals (Entra Connect sync, risky workload identities) that require Workload Identities Premium
13. **Entra ID sync attack database** — 8 attack vectors sourced from [Cloud-Architekt/AzureAD-Attack-Defense](https://github.com/Cloud-Architekt/AzureAD-Attack-Defense) covering credential extraction, certificate backdoors, token replay, and soft/hard match takeover with MITRE ATT&CK TTP mappings

## Interface

The app has nine tabs accessible after running an analysis:

| Tab | What It Shows |
|---|---|
| **Dashboard** | **Zero Trust Scorecard** (Verify Explicitly / Use Least Privilege / Assume Breach — 15 weighted signals across 3 pillars), composite security posture score (0–100), severity breakdown, risk category distribution, and at-a-glance stats |
| **Policies** | Every CA policy visualized as a flow card: Users → Conditions → Apps → Grant/Session Controls. Search, sort by **Most Findings / Name / State**, and expand any policy to see its findings inline, plus a collapsible **Sign-in log matches** section showing real sign-ins the policy blocked or would have blocked in the last 30 days (when the sign-in log scan is on) |
| **Findings** | All detected issues grouped by category and ranked by severity (Critical → Info) with affected policies and remediation guidance. Filter chips for All / Critical / High / Medium / Low / Info |
| **Templates** | 42 best-practice policy templates compared against your tenant. **One-click load** of two persona-aligned Zero Trust baselines (Kenneth van Surksum 2025.10, Joey Verlinden Conditional Access Baseline 2026.6.1 including the full DCToolbox Config/ restore bundle) or compare against any public GitHub repo via URL / `owner/repo` shorthand |
| **Baseline Gap** | Diff the live tenant against the loaded baseline grouped by Zero Trust persona — **Missing** / **Drift** / **Tenant-only** buckets, coverage score, and a **Download deployment bundle** button that ships a ZIP of criticality-ordered README + per-policy Graph-ready JSONs for direct import |
| **CIS** | CIS Microsoft 365 Foundations Benchmark v7.0.0 alignment — 17 Conditional Access controls in §5.2.2 (plus §1.3.2 idle session) with M365 Message Center advisories surfaced inline |
| **Locations** | Cross-references every named location (IP ranges, countries, compliant networks) with the CA policies that include or exclude it; flags orphaned references, untrusted locations used with "All Trusted Locations", empty country lists, and overly broad IP ranges |
| **Personas** | Tenant scored against the required-control matrix per Zero Trust persona (Global, Admins, Internals, Externals, GuestAdmins, Developers, CorpServiceAccounts, WorkloadIdentities, M365ServiceAccounts) with 10 controls each resolving to **Present** / **Report-only** / **Missing** |
| **MS Learn** | Documented exclusion checks sourced from Microsoft Learn — flags policies missing required exclusions for token protection, Surface Hub, Teams Rooms, break-glass, CAE, External Authentication Methods, and more |

### Export / Download

- **Export JSON** — complete analysis as a JSON file (findings, CIS results, exclusion checks, persona coverage, scorecard, baseline gaps, raw policies)
- **Export PowerPoint** — executive deck including Zero Trust Scorecard, Persona × Control Coverage, per-persona detail slides, baseline gap summary, top findings, and CIS summary
- **Download deployment bundle** (Baseline Gap tab) — ZIP with criticality-ordered README + one Graph-ready JSON per missing/drift policy under `policies/<persona>/<template>.json` and four auto-import recipes (Microsoft Graph PowerShell SDK, DCToolbox, `Invoke-MgGraphRequest`, Bash + curl + jq)

## Key Checks

| Category | What It Detects |
|---|---|
| **MFA Coverage** | No enabled MFA-for-all-users policy. **Report-only aware** — if a report-only policy already covers MFA for All Users, the finding is downgraded from *critical* to *medium* and rewritten as "MFA for All Users exists but is Report-only" with guidance to promote after 7–14 days of telemetry |
| **FOCI Token Sharing** | Excluded apps that belong to the Family of Client IDs — tokens interchangeable across 45+ Microsoft apps |
| **Resource Exclusion Bypass** | Excluding ANY app from "All cloud apps" leaks Azure AD Graph & MS Graph basic scopes |
| **CA-Immune Resources** | 6 Microsoft resources completely excluded from CA enforcement (always notApplied) |
| **Device Registration Bypass** | Device Registration Service (`01cb2876-7ebd-4aa4-9cc9-d28bd4d359a9`) ignores location and device compliance — only MFA is actually enforced (Bader/Mollema, TROOPERS25 VULN-153600) |
| **Swiss Cheese Model** | Grant controls using OR instead of AND, missing MFA baseline layer |
| **Legacy Authentication** | Legacy auth clients targeted but not blocked |
| **Known CA Bypass Apps** | Apps with documented CA bypass capabilities (Azure CLI, PowerShell, AAD Connect, etc.) |
| **Phishing-Resistant MFA Detection** | Resolves the policy's `authenticationStrength.id` against the tenant's auth-strength catalog and inspects `allowedCombinations` (FIDO2, Windows Hello for Business, x509 cert MFA, device-bound passkey, hardware OATH) — catches custom strengths whose displayName doesn't include "phishing-resistant" |
| **Guest Authentication Strength** | Detects policies requiring auth strength for guests/externals; flags High when phishing-resistant, Medium when standard MFA |
| **Break-Glass Coverage** | Locates break-glass accounts/groups and flags any enabled policy that does NOT exclude them |
| **Persona × Control Matrix** | Per-persona presence of MFA, phishing-resistant MFA, compliant device, sign-in/user risk, sign-in frequency, legacy auth block, country block, non-corp network block, high-risk app block (10 controls × 9 personas) |
| **Zero Trust Scorecard** | 15 weighted signals across Verify Explicitly / Use Least Privilege / Assume Breach — rolled up from existing analyzer + persona-coverage evidence (no extra Graph calls) |
| **Baseline Drift** | Diff against a loaded Zero Trust baseline (Kenneth / Joey / custom GitHub) — categorizes every difference into Missing / Drift / Tenant-only with concrete configuration deltas |
| **Tenant-Wide Gaps** | Missing MFA-for-all (report-only aware), no legacy auth block, no break-glass accounts |
| **Missing Service Principals** | Apps in your sign-in logs with no service principal. Without one they aren't in the CA app picker, so they can be neither included nor excluded - only *All resources* reaches them. Shows the evidence from your own logs, which policies would apply once registered, and a PowerShell script to register them |
| **Phantom Exclusions** | Policies excluding an app by ID that has no service principal. The exclusion protects nothing today and silently becomes live if the app is ever created |

## CIS Benchmark Controls (v7.0.0)

The 17 Conditional Access controls from **CIS Microsoft 365 Foundations Benchmark v7.0.0 §5.2.2** (plus the §1.3.2 idle-session control). In v7 all CA controls were consolidated into the new **§5.2.2 Conditional Access** section and renumbered:

| Control | Title | Level |
|---|---|---|
| 5.2.2.1 | MFA enabled for all users in administrative roles | L1 |
| 5.2.2.2 | MFA enabled for all users | L1 |
| 5.2.2.3 | Block legacy authentication | L1 |
| 5.2.2.4 | Sign-in frequency + non-persistent browser for admins | L1 |
| 5.2.2.5 | Phishing-resistant MFA strength for Administrators | L2 |
| 5.2.2.6 | Identity Protection user risk policies (P2) | L1 |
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
| 1.3.2 | Idle session timeout 3h (or less) for unmanaged devices | L2 |

### Supplementary CA hardening (not scored)

These controls existed in CIS v6 but have no direct v7 §5.2.2 equivalent. They are still evaluated and displayed (under a separate "Supplementary" section) but are **excluded from the official v7 alignment score**:

| Control | Title | Level |
|---|---|---|
| 5.3.3 | MFA required for guest and external users | L1 |
| 5.3.10 | Continuous access evaluation not disabled | L1 |
| 5.3.11 | Unknown/unsupported device platforms blocked | L1 |
| 5.4.1 | High-risk users blocked | L1 |
| 5.4.5 | App protection policy for mobile devices | L2 |

## MS Learn Documented Exclusion Checks

16 checks sourced from Microsoft Learn documentation:

| Check | Severity | What It Flags |
|---|---|---|
| Token Protection — Apps | High | Targeting "All apps" instead of only Exchange/SPO/Teams/AVD/W365 |
| Token Protection — Platform | High | Not restricting to Windows-only + desktop clients |
| Token Protection — Devices | High | Missing Surface Hub, Teams Rooms, Cloud PC device exclusions |
| Break-glass accounts | Critical | All Users enforcement policies with no user exclusions |
| Surface Hub — MFA | Medium | MFA/compliance policies without Surface Hub exclusion |
| Teams Rooms — MFA | Medium | MFA/auth strength policies without Teams Rooms exclusion |
| Teams Rooms — Sign-in frequency | Medium | Sign-in frequency causing periodic sign-outs |
| Device code flow — Teams Android | Medium | Blocking device code breaks Teams Android remote sign-in |
| Defender Mobile | Medium | Restrictive policies without Defender ATP exclusion |
| Azure VM Sign-In — MFA | Medium | MFA/compliance policies without Azure VM Sign-In app exclusion |
| CAE disabled | High | Policies explicitly disabling continuous access evaluation |
| Sign-in frequency — Individual services | Medium | Targeting individual M365 services breaks Teams |
| Resilience disabled | Medium | Policies disabling resilience defaults |
| All Resources scope change | High | Low-privilege scope exemption ending March 2026 |
| Directory Sync Account | Medium | MFA policy excluding DirSync role — Entra Connect v2.5.76.0+ supports app-based auth ([version history](https://learn.microsoft.com/entra/identity/hybrid/connect/reference-connect-version-history)) |
| External Auth Method (EAM) | High | EAM (DUO, RSA) on All Users policy blocks guests and external vendors who can't enroll |

## Examples

### Example: Finding — FOCI Token Sharing Risk

When the analyzer detects a policy that excludes a FOCI app, it produces a finding like this:

```
┌──────────────────────────────────────────────────────────────┐
│ 🔴 Critical  F-0003  FOCI Token Sharing                     │
│                                                              │
│ FOCI app excluded: Microsoft Teams (1fec8e78-bce4-...)       │
│                                                              │
│ Policy: "Block all except core apps"                         │
│                                                              │
│ This policy excludes Microsoft Teams, which belongs to FOCI  │
│ family "Microsoft Office". Excluding one FOCI member means   │
│ all 45+ apps in the family can share refresh tokens to       │
│ bypass this policy entirely.                                 │
│                                                              │
│ 💡 Recommendation: Instead of excluding FOCI apps from a     │
│    block/MFA policy, create a dedicated allow policy for     │
│    the specific app.                                         │
└──────────────────────────────────────────────────────────────┘
```

### Example: CIS Control — Pass vs Fail

The CIS tab shows each of the v7.0 §5.2.2 controls with a pass/fail badge, matched policies, and remediation if failing:

```
✅ 5.2.2.2 — Ensure multifactor authentication is enabled for all users    [L1]
   Found 2 policy(ies) requiring MFA for all users and all apps.
   Policies: "CA001 — Require MFA for all users", "Baseline — MFA"

❌ 5.2.2.5 — Ensure 'Phishing-resistant MFA strength' is required for Administrators [L2]
   No policy enforces phishing-resistant authentication strength for admin roles.
   Remediation: Create a CA policy targeting admin roles with authentication
   strength set to "Phishing-resistant MFA" (FIDO2, CBA, Windows Hello).

✅ 5.3.10 — Ensure continuous access evaluation is not disabled  [Supplementary]
   No policy disables continuous access evaluation. CAE is active.
```

### Example: MS Learn Exclusion — Token Protection Misconfiguration

If a token protection policy targets "All cloud apps" instead of only the supported services, the MS Learn tab flags it:

```
┌──────────────────────────────────────────────────────────────┐
│ 🔴 Critical — Token Protection: Unsupported App Scope        │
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

### Example: Template Gap — Missing Policy

The Templates tab highlights best-practice policies you haven't implemented yet:

```
❌ Missing — Block legacy authentication
   Template: CA006-Global-BlockLegacyAuthentication
   No matching policy found in your tenant.
   Description: Block Exchange ActiveSync and other legacy
   auth clients for all users.

🟡 Partial match — Require compliant device for mobile
   Template: CA012-Global-RequireCompliantDevice-Mobile
   Your policy "Device compliance — iOS" covers iOS but
   does not include Android. Match score: 62%
```

### Example: Exported JSON Structure

The **Export JSON** button downloads the full analysis. The JSON follows this structure:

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
      "severity": "critical",
      "category": "FOCI Token Sharing",
      "title": "FOCI app excluded — entire family can bypass this policy",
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

---

## Privacy & Security

- **No backend server** — the app is static HTML/JS/CSS hosted on GitHub Pages
- **No data collection** — your policies, tokens, and tenant data stay in your browser session
- **Delegated auth only** — the app can only do what your signed-in user can do
- **Open source** — review every line of code in this repo

### Required Permissions

The app requests these Microsoft Graph **delegated** permissions when you sign in:

| Permission | Required? | Why |
|---|---|---|
| `Policy.Read.All` | Always | Read Conditional Access policies |
| `Application.Read.All` | Always | Resolve service principal names referenced in policies |
| `Directory.Read.All` | Always | Resolve groups, roles, and users referenced in policies |
| `AuditLog.Read.All` | Only with the sign-in log scan | Read sign-in logs to find enterprise apps that have no service principal |

All are read-only, and all require **admin consent** — regular users cannot self-consent.

> **The sign-in log scan is optional.** It is on by default, and the *Scan sign-in logs*
> switch on the connect and Run Analysis screens turns it off. With it off, the app only
> ever asks for the three base scopes and skips the heaviest step of the run; the
> *Missing Service Principals* category then reports itself as not scanned. The preference
> is remembered per browser.
>
> `AuditLog.Read.All` also requires **Entra ID P1 or higher** (sign-in logs are a P1
> feature), so in tenants without P1 there is nothing to gain by leaving the scan on.

#### Admin Consent

Before non-admin users can sign in, an admin must grant tenant-wide consent to the app. The minimum Entra ID role required to consent depends on the permission type:

| Role | Can Consent? | Notes |
|---|---|---|
| **Cloud Application Administrator** | ✅ Yes | Least-privileged role that can consent to delegated permissions for any app. **Recommended.** |
| **Application Administrator** | ✅ Yes | Can also consent to delegated permissions; slightly broader than Cloud App Admin |
| **Global Administrator** | ✅ Yes | Can always consent, but overprivileged for this task |
| **Privileged Role Administrator** | ❌ No | Cannot consent to app permissions |
| **Security Administrator** | ❌ No | Cannot consent to app permissions |

> **How to consent:** A Cloud Application Administrator (or above) should navigate to the app URL, sign in, and approve the permissions on the consent screen. This grants tenant-wide consent so all other users can use the app without seeing the "Need admin approval" prompt.
>
> Alternatively, an admin can pre-consent via **Entra Admin Center → Enterprise Applications → ca-policy-analyzer → Permissions → Grant admin consent**.

#### Minimum Role to Run the Tool

Once admin consent has been granted, the minimum Entra ID role a user needs to sign in and run the analysis is:

| Role | Works? | Notes |
|---|---|---|
| **Security Reader** | ✅ Yes | **Least-privileged.** Read-only access to CA policies, directory objects, and apps. **Recommended.** |
| **Global Reader** | ✅ Yes | Works but broader than necessary |
| **Conditional Access Administrator** | ✅ Yes | Overprivileged — has write access the tool doesn't need |
| **Regular user (no role)** | ⚠️ Partial | Can read basic directory objects but may not read all CA policy details |

The app uses a multi-tenant app registration — no per-tenant setup needed.

## For Developers

If you want to run locally, fork, or contribute:

### Prerequisites

- Node.js 18+
- npm

### Local Development

```bash
git clone https://github.com/Jhope188/ca-policy-analyzer.git
cd ca-policy-analyzer
npm install
npm run dev
```

Open http://localhost:3000 and click **Connect Tenant**.

> **Note:** The app comes with a built-in Client ID for the hosted app registration. If you fork this project and want to use your own, set `NEXT_PUBLIC_MSAL_CLIENT_ID` in a `.env.local` file.

### Building for Production

```bash
npm run build    # Outputs static site to ./out
```

The GitHub Actions workflow in `.github/workflows/deploy-pages.yml` automatically builds and deploys to GitHub Pages on every push to `main`.

### Architecture

```
src/
├── app/            # Next.js App Router — main page with 6 tab views
├── components/     # Auth provider, header, dashboard, policy list, findings,
│                   #   templates view, CIS view, exclusions view, UI primitives
├── data/           # FOCI database (45 apps), CA bypass database (13 apps),
│                   #   Entra sync attack vectors (8), CIS v7.0 benchmarks (17 controls),
│                   #   policy templates (39), MS Learn documented exclusions (16 checks)
└── lib/            # MSAL config, Graph client, analyzer engine (13 checks),
                    #   template matcher
```

### Tech Stack

- **Next.js 16** — Static export with App Router
- **MSAL.js** — Entra ID authentication (redirect flow)
- **Microsoft Graph** — Reads CA policies, service principals, named locations
- **Tailwind CSS 4** — Dark theme UI
- **TypeScript** — Full type safety across Graph responses and analysis results

## Research Credits

- **Fabian Bader** — Conditional Access bypasses (TROOPERS25)
- **Dirk-jan Mollema & Fabian Bader** — EntraScopes.com
- **Secureworks** — Family of Client IDs Research
- **Cloud-Architekt (Thomas Naunheim)** — [AzureAD-Attack-Defense](https://github.com/Cloud-Architekt/AzureAD-Attack-Defense) playbook — Entra Connect sync attack vectors and mitigations
- **Center for Internet Security (CIS)** — Microsoft 365 Foundations Benchmark v7.0.0
- **Microsoft Learn** — Conditional Access documented exclusions, token protection, Teams Rooms & Surface Hub compatibility

---

## Contributing

### Reporting an incorrect check result

If a template match or finding is reporting **Present**, **Missing**, or **Partial** incorrectly,
please [open an issue](https://github.com/Jhope188/ca-policy-analyzer/issues/new?template=incorrect-check-report.md)
using the **Incorrect Check / Template Match Report** template.

**Required information — PRs and issues will not be reviewed without these:**

| # | What to provide | How to get it |
| --- | --- | --- |
| 1 | **Exact template / check name** as shown in the UI | Copy from Templates or Findings tab |
| 2 | **Expected status** and why | e.g. "should be Missing — my policy has no app-enforced restrictions" |
| 3 | **Policy JSON** for the affected policy | `Get-MgBetaIdentityConditionalAccessPolicy -Filter "displayName eq 'NAME'" \| ConvertTo-Json -Depth 10` |
| 4 | **Screenshot** showing the wrong result | From Templates or Findings tab |
| 5 | **App version / date** | Visible in the app header |

Issues filed without the policy JSON and a screenshot will be closed pending more information.

### Submitting a fix

1. Read **[docs/FIXING-CHECKS.md](docs/FIXING-CHECKS.md)** — covers fingerprint fields, scorer weights, and the regression fixture workflow.
2. Create a minimal JSON fixture in `docs/fixtures/` to prevent regressions.
3. Run `npx tsc --noEmit` and `npm run build` — both must be clean.
4. Open a PR using the **PR template** (`.github/PULL_REQUEST_TEMPLATE.md`) and fill in every section, including before/after screenshots.
5. Link the PR to the issue it resolves.

---

## License

MIT
