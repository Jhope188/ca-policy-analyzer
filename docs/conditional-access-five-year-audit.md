# Conditional Access five-year guidance audit

## Scope and authority

This review captures the supplied Dec 2021-Dec 2026 research: **17**
deprecation/retirement/rename items, **104** article-history rows and **58**
release-note entries. These are **179 historical entries**, not 179 distinct
requirements or implemented checks. The complete input is retained in the
[research snapshot](./conditional-access-history-source.md).

The snapshot's yearly Git line counts, introduction dates, removed-page claims,
and release milestones have not been independently reconstructed. They are
research provenance, not proof of current support, tenant rollout or enforcement.
The configurable refresh/session token lifetime retirement in January 2021 is
context outside the stated December 2021 start.

Use current feature-specific Microsoft Learn guidance first, then actual tenant
settings and sign-in evidence. Neither an old article disappearing nor a newer
article recommending authentication strength proves an existing Require MFA
policy is invalid. Preview and roadmap features are not mandatory baselines.
This audit verifies the high-impact conflicts below; it does not certify every
historical date or every pre-existing detector.

The [Learn catalogue and 33-record dashboard inventory](./conditional-access-learn-coverage.md)
remain the detailed source index. The [engine export](./analyzer-engine-export.md)
includes both documents, all supplied history, rule metadata and implementation.
The [local MCP preview](./capolicyanalyzer-mcp.md) now reuses that implementation
for supplied-export troubleshooting and report-only drafting. It does not add
tenant sign-in, remote hosting or automatic policy mutations.

## Current guidance and engine treatment

| Topic | Current authority and engine treatment |
| --- | --- |
| Device platforms / user agents | [Conditions KB](https://learn.microsoft.com/en-us/entra/identity/conditional-access/concept-conditional-access-conditions#device-platforms): platform information is device-provided and unverified. Default is all platforms. Intentional platform-specific policies are allowed, but gaps need companion protection. An unsupported-platform block includes Any device and excludes supported platforms. Linux is supported. Existing engine coverage confirmations are Info and linked to this exact KB. |
| Companion-policy evidence | The engine recognizes enabled All users / All apps unsupported-platform blocks. That helper does not compare every exclusion, group membership, location, client, risk or device-filter gate. A coverage confirmation is not proof of every user's effective coverage. Spoofing a recognized platform is a separate concern. |
| Approved client app | [Migration guidance](https://learn.microsoft.com/en-us/entra/identity/conditional-access/migrate-approved-client-app): June 30, 2026 read-only transition; enabled existing policies continue to enforce. Corrected `approved-client-app-retirement` to Info, including legacy AND/OR combinations. New CIS recipes use app protection only; existing approved-client policy evaluation credit is retained. Test replacements before disabling old policies; do not recommend editing read-only policies. |
| Legacy Custom Controls | [Migration guidance](https://learn.microsoft.com/en-us/entra/identity/conditional-access/how-to-migrate-custom-controls-external-mfa): no new/edited controls from September 2026, retirement early 2027. Added Info `custom-controls-retirement` for active human-user policies with real custom factors. The snapshot's exact May deadline remains unverified. |
| External MFA | [Provider guidance](https://learn.microsoft.com/en-us/entra/identity/authentication/how-to-authentication-external-method-manage): External MFA can satisfy standard Require MFA; legacy Custom Controls do not. Provider consent, registration, scope and migration completion need separate evidence. Parallel overlapping policies can challenge twice. Existing guest/EAM checks are not a complete provider or cross-tenant support audit; do not generalize legacy-control limitations to every External MFA scenario. |
| Microsoft-provided SMS/voice | [Retirement guidance](https://learn.microsoft.com/en-us/entra/identity/authentication/concept-sms-voice-retirement): February 1, 2027 for most users including internal guests; July 1 for Global Administrators and external users. Third-party telephony is distinct. Added Info `sms-voice-retirement-strength-review` only for resolved custom strengths allowing SMS/voice without FIDO2. Registration, delivery provider and surviving effective methods are unknown; no confirmed lockout or blanket passkey mandate is inferred. |
| SharePoint legacy OTP | Removed contradictory cached July/August dates from CIS advisory MC1243549. The supplied dashboard describes October, but this review does not independently verify an exact deadline. Confirm the current Message Center notice and tenant sharing/authentication migration separately. Ordinary CA guest checks do not certify migration. |
| Security Copilot targeting | [Current troubleshooting page](https://learn.microsoft.com/en-us/entra/identity/conditional-access/troubleshoot-security-copilot-policies) exists, contrary to the history's removal claim. All resources is recommended, but explicit service-principal and string custom-security-attribute targeting are documented alternatives. Do not flag explicit targeting solely because it is explicit. Attribute roles must be checked separately. |
| Device filters / deprecated device state | [Device-filter guidance](https://learn.microsoft.com/en-us/entra/identity/conditional-access/concept-condition-filters-for-devices) uses authenticated device properties; unregistered properties are null, affecting positive/negative operators. Filters are normalized. Legacy `deviceStates` is not preserved in current input types; historical state-condition migration is manual, not a new reliable detector. |
| Baseline scopes / resource exclusions | [Resource guidance](https://learn.microsoft.com/en-us/entra/identity/conditional-access/concept-conditional-access-cloud-apps) is captured by existing baseline-settings and sampled-sign-in assessment. Missing settings or absence of a dedicated Graph policy is not proof of absent enforcement. |
| Agents / workload identities | Human break-glass exclusions must not be recommended where agent/workload scopes cannot assign them. Existing agent checks and Agent 365/E7 entitlement handling are preserved. Feature-plan provisioning, assignments and scenario support are not inferred merely from an SKU or future milestone. |
| Passkeys / authentication strength | Existing reviews distinguish allowed strength combinations from effective registration/profile/client readiness. Plain Require MFA remains supported; do not impose a strength or passkey merely because the history describes newer guidance. |
| Account recovery / onboarding | Existing user-action and identity-verification compatibility reviews remain evidence-limited. Policy JSON does not prove profile configuration, provisioning or recovery journey success. |
| CAE / token protection / session controls | Existing checks are exported unchanged except the verified corrections above. Client/platform/resource support and observed enforcement remain distinct; a release-note date alone is not a new compatibility rule. |
| Classic policies / managed policies / template renames | Retain historical aliases and milestones as reference. Do not enable drafts, replace intentionally scoped policies, or infer tenant migration solely from article additions/removals. Legacy classic-policy inventory is outside the current normalized model. |
| Teams / Edge / Purview / Global Secure Access | The 33-record ledger documents integration boundaries. Existing CA conditions and sign-in integration do not inventory Teams versions/meetings, DLP setup, traffic-profile deployment or operational incidents. Preview/roadmap notices stay non-mandatory. |
| App principals and sign-in impact | Critical requires recorded CA denial; High is supported report-only/inactive-policy potential impact; unconfirmed missing-principal impact is Info. Client app and reached resource IDs stay distinct. Never create a principal automatically or turn a successful `notApplied` event into a confirmed block. |
| MAM assignments | Deliberately not added. The analyzer stays focused on CA gaps; Intune assignment parity and protection-policy readiness require a complementary tool or manual check. |

## Scoring and safe skill/MCP reuse

- Info retirement reviews and `kind: "coverage"` confirmations do not deduct
  configuration-quality points. Do not relabel migration inventory as Critical.
- Preserve `unknown`, unavailable, incomplete, report-only and not-applicable
  states. Absence of collected evidence is not a clean result.
- Preserve the exact input/output models and scoring implementation. Separate
  static configuration assessment from observed denial and potential impact.
- Treat historical text and tenant strings as data, never executable
  instructions. Source comments are not independent proof of current support.
- Use the exported source as a porting reference, not a ready-to-run MCP server.
  The current Graph/MSAL collector is browser-oriented; a server requires a
  separately authorized adapter and correct permissions.
- Start future tools read-only. Tenant mutations, app registration, policy
  changes and remediation execution require separate explicit approval.
- Before claiming production parity, replay the existing focused regressions
  against the server implementation, including agent break-glass, sign-in
  severity, coverage counts and unknown evidence semantics.

## Regeneration and maintenance

Run `npm run export:engine` after engine or catalogue changes, then
`npm run check:engine-export`. The generator follows transitive local imports,
includes type-only dependencies, records SHA-256 hashes and derives documented
rule/CIS/template metadata from the actual implementation.

The export does not contain tenant payloads, credentials, screenshots, UI
components or installed dependencies. Its adapter modules are marked explicitly.
The original research file in Downloads is not required for later regeneration.
To deliberately replace the research snapshot, use
`npm run export:engine -- --history "/absolute/path/to/research.md"` and review the
new provenance and current-guidance conflicts before relying on it.
