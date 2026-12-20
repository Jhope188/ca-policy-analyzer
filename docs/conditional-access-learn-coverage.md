# Conditional Access: Microsoft Learn coverage review

Reviewed against current official guidance in December 2026. This is a curated
documentation-to-check map, not an exhaustive mirror of Microsoft Learn or proof
of effective tenant enforcement. Preview support and client matrices can change.

## Teams device-code and passwordless resource accounts

Source saved for review: [Transition to passwordless Teams shared-device resource
accounts](https://learn.microsoft.com/en-us/microsoftteams/rooms/passwordlessentraresourceaccounts).
Microsoft describes an administrator-initiated migration to a device-bound
credential after initial deployment. The password remains on the account and
should be reset or scrambled through the appropriate authority. Device
eligibility, licensing, software versions, migration status and actual
sign-in behavior are not established by a Conditional Access policy export.

The separate [Teams device-code policy guidance](https://learn.microsoft.com/en-us/entra/identity/conditional-access/policy-teams-devices-device-code-flow)
recommends persistent, narrowly scoped resource-account exceptions for devices
that need them, including passwordless accounts for reprovisioning and recovery.
It also recommends excluding Device Registration Service from the blocking
policy. Microsoft's [authentication-flows guidance](https://learn.microsoft.com/en-us/entra/identity/conditional-access/concept-authentication-flows#enforcement-of-authentication-flows-policies-on-device-registration-service-resource)
limits that enforcement to policies targeting all resources. Review sign-in
evidence, policy scope and the security impact before changing exclusions;
neither passwordless status nor an actual blocked sign-in can be inferred from
the current policy data alone.

**Engine review candidates, not implemented changes:** assess whether an
all-resources device-code block should flag a missing Device Registration
Service exclusion for manual review; revisit the existing device-registration
finding's statement that the service only honors MFA controls in light of
authentication-flow enforcement; and consider protocol-tracking guidance for
subsequent sign-ins. Actual device-code usage, account membership and effective
sign-in impact still need evidence.

## EntraScopes targeted comparison

On December 16, 2026, a targeted comparison against the public
[EntraScopes first-party dataset](https://entrascopes.com/firstpartyscopes.json)
and [bypass research](https://entrascopes.com/bypasses.json) identified review
candidates; it was not a comprehensive audit of every resource or bypass:

- The source lists 48 FOCI applications; the local catalog lists 45. Four source
  IDs are absent locally (Microsoft Whiteboard Client, Designer App, Microsoft
  Edge MSAv2 and Microsoft Edge); the local Visual Studio - Legacy entry is
  marked FOCI while the source marks it non-FOCI.
- The source's Teams and Office scope-entry counts differ from the hard-coded
  descriptions in the local catalog. These counts are research snapshots, not
  proof of permissions or effective access in a tenant.
- The bypass dataset includes both app-specific and wildcard resource/scope
  records, with active and mitigated states. A missing app-specific entry is
  not proof that no wildcard record applies. Review the engine's static bypass
  labels and FOCI assumptions against current sources before changing findings
  or severity; a catalog match alone does not establish a successful bypass.

The prepared engine reconciles those FOCI IDs, treats an actual resource
exclusion as a Medium review rather than asserting a family-wide bypass, and
does not score FOCI token-sharing as verified from policy configuration. Other
static bypass labels and counts remain historical research requiring review.

## Nested app authentication / BroCI

[Microsoft's nested-app authentication guidance](https://learn.microsoft.com/en-us/microsoftteams/platform/concepts/authentication/nested-authentication)
describes supported brokered sign-in. [NetSPI's 2026 research](https://www.netspi.com/blog/technical-blog/cloud-pentesting/bypassing-microsoft-entra-conditional-access-policies-via-nested-app-authentication/)
identified a Microsoft Graph bypass involving three nested clients, and reports
that Microsoft fixed it and subsequent retests were blocked. The prepared engine
provides a non-scoring Info finding if one of those client IDs appears in the
unregistered sign-in-app scan. This is a historical research cross-reference,
not evidence of nested authentication, a current bypass or an affected tenant.
The scan does not cover registered clients or all nested-app activity; a missing
match is not proof of absence. Review the actual sign-in and policy outcomes.

## User-risk remediation and guests

Microsoft states that [Require risk remediation is not supported for external
and guest users](https://learn.microsoft.com/en-us/entra/id-protection/concept-identity-protection-policies#require-risk-remediation-control).
The engine reviews explicitly included guest types and All users, accounting
for guest exclusions that cover the included types across all external tenants.
Group membership and actual affected sign-ins are not inferred. A partial or
tenant-specific exclusion may leave other guests in scope. Guest exclusions from
these particular user-risk remediation policies are not treated as ordinary
guest-exclusion gaps, but other guest protections still need separate review.
This limitation is specific to the control, not a claim that all risk policies
are unsupported for guests.

## Analyzer changes from this review

| Area | Implemented assessment | Confidence and scoring |
| --- | --- | --- |
| Authentication strength | Reject Require MFA plus authentication strength in the same active policy | Documented incompatibility; high severity |
| Authentication strength and sign-in frequency | Explain that sign-in freshness does not prove the required method was used again | Informational review |
| Passkeys | Review effective profiles, registration attestation, synced/device-bound credentials, AAGUID restrictions and client support when a resolved strength permits FIDO2 | Informational; profiles and provenance are not collected |
| User actions | Explain that report-only does not evaluate the action | Informational; absence of matches is not validation |
| Identity verification | Review eligible users, profile purpose and separate recovery-policy enablement | Informational; federation, profiles and journeys are not collected |
| Android onboarding/recovery | Review AM API versus EMM API, work-profile registration and TAP paths | Informational; device enrollment and broker readiness are not collected |
| GSA security profiles | Review actual traffic acquisition, profile assignment, remote-network baseline behavior, Explicit Forward Proxy and TLS inspection | Informational; a saved CA policy cannot establish traffic enforcement |
| GSA tunnel compliance | Review whether a compliance-gated Internet tunnel prevents remediation | Informational; forwarding bypasses and device state are not collected |
| Compliant network | Identify missing Intune/Enrollment resource exclusions in All resources block policies that explicitly exclude a typed compliant-network location | Conditional review; Intune enrollment usage is unknown, so no scoring penalty |
| Token protection | Accept Windows/macOS/iOS native scenarios and the separate Windows/macOS ARM Browser preview; detect unsupported resource/client/platform combinations | High only for configured incompatible scope; client versions still require review |
| Windows token-protection devices | Review registration types without asserting that unsupported devices exist or requiring a universal filter | Informational; device inventory is not collected |
| Baseline scopes | Correct the claim that All resources policies lose baseline coverage after rollout; remove mandatory dedicated-policy advice | Unknown settings or missing sampled matches are informational, not a coverage failure |
| MS Learn results | Replace the blanket "all policies pass" message with a statement limited to implemented checks and available data | No complete-compatibility or clean-tenant claim |
| Agent licensing | Detect Agent 365, including its Microsoft 365 E7 bundle, and check the standalone Entra P1/P2 prerequisite for active agent-identity policies | High for missing entitlement in available inventory; unavailable, inferred or incomplete license data stays informational |
| Device platforms | Recognize the enabled All users / All resources block-unsupported-platforms companion pattern; retain covered cases as Platform Coverage, not issues | Static scope assessment, not proof of every sign-in path; platform findings link to the official conditions KB |

Existing recovery checks also cover missing verification controls, unsupported
authentication strength/terms of use, explicit supported client types, legacy
clients, OR alternatives, intentional block policies, unknown grants, GPS named
locations and the tenant-wide recovery exclusion. The global exclusion applies
to All resources policies, not directly targeted onboarding/recovery action
policies or ordinary resource access.

Agent identities retain their existing human break-glass exemption. These review
notices do not introduce a human break-glass requirement for agent policies.

The overview exposes only **Agent 365**, not a separate E7 license type. The
shared live/offline SKU detector recognizes `AGENT_365`, `MICROSOFT_365_E7`,
their published SKU GUIDs and the Agent 365 service-plan GUID. E7 includes the
Entra prerequisite. Standalone Agent 365 needs Entra P1 or higher; Microsoft 365
E3 normally supplies that service plan. Inactive subscriptions do not count.
This is a tenant-inventory check, not verification of individual assignments,
seat availability or deployment readiness. Older license flags without Agent
365 data and policy-based inference cannot establish agent entitlement.
An empty offline SKU list is also unverified because the optional export
collection can fail; a successful live read returning no SKUs is distinct.

## Source catalog and deployment boundaries

### Device platforms and user-agent trust

- [Device platforms in Conditional Access conditions](https://learn.microsoft.com/en-us/entra/identity/conditional-access/concept-conditional-access-conditions#device-platforms):
  platform information comes from the device, including user-agent strings, and
  is **not verified**. The default is all device platforms. Use platform
  conditions with device compliance or a block statement, and companion
  compliance/app-protection policies to mitigate spoofing.
- Microsoft's recommended unsupported-platform block pattern includes **Any
  device**, excludes the supported platforms, and grants **Block access**.
  Windows, Android, iOS, macOS and **Linux are supported platforms**; ChromeOS
  and other unsupported clients need the unsupported-platform protection.
- This is **not** a requirement to change every platform-specific MAM policy to
  All platforms. Platform-specific Windows/iOS/Android policies can remain
  intentional, provided their relevant access paths have compensating coverage.
  An unsupported-platform block does not establish protection for a spoofed
  *recognized* platform that is excluded from that block.
- The analyzer recognizes the enabled broad block-unknown-platforms pattern,
  shows the companion as **Platform Coverage**, and links that confirmation and
  uncovered platform warnings to this KB. All-platform or unconfigured platform
  conditions do not generate this platform-specific bypass warning. Separate
  modern client-app coverage warnings remain separate.
- Recognition of the companion's broad include pattern is not a full comparison
  of user/resource exclusions, location/risk/client conditions, device filters,
  or effective group membership. Review those gates and recorded sign-ins
  before treating the confirmation as proof of effective tenant-wide protection.
  Agent-user endpoint versus cloud execution restrictions remain a separate
  compatibility question; no new agent requirement is introduced here.

### Passkeys and authentication

- [Configure passkeys (FIDO2)](https://learn.microsoft.com/en-us/entra/identity/authentication/how-to-authentication-passkeys-fido2):
  synced and device-bound types, group profiles, attestation and AAGUIDs.
  Applicable profiles combine with OR; excluded groups take precedence.
  Attestation is a registration-time check and enabling it later does not
  invalidate existing unattested credentials. Synced passkeys do not support
  attestation. Registration requires recent MFA. Guest registration restrictions
  are separate from cross-tenant authentication support.
- [Passkey concepts](https://learn.microsoft.com/en-us/entra/identity/authentication/concept-authentication-passkeys-fido2):
  credential provenance/assurance is distinct from attestation, account
  verification and CA usability. Preview reporting is not a CA provenance gate.
- [FIDO2 compatibility](https://learn.microsoft.com/en-us/entra/identity/authentication/concept-fido2-compatibility):
  OS, browser, broker and third-party identity-provider boundaries. A policy
  targeting an app cannot establish that every client supports its passkeys.
- [Authenticator passkeys](https://learn.microsoft.com/en-us/entra/identity/authentication/how-to-enable-authenticator-passkey):
  supported versions, direct attested registration, cross-device prerequisites
  and separation of Android personal/work-profile credentials.
- [Authentication strengths](https://learn.microsoft.com/en-us/entra/identity/authentication/concept-authentication-strengths):
  incompatible MFA grant combination, post-initial-authentication enforcement,
  sign-in-frequency interaction and guest email OTP limitations.
- [Advanced strength options](https://learn.microsoft.com/en-us/entra/identity/authentication/concept-authentication-strength-advanced-options):
  AAGUID restrictions and external-user limitations. Advanced combination
  configurations and cross-tenant trust are not currently collected.
- [External authentication methods](https://learn.microsoft.com/en-us/entra/identity/authentication/how-to-authentication-external-method-manage):
  external MFA is distinct from legacy custom controls. Do not assume support
  inside an authentication strength from support as an MFA method.
- [Microsoft Entra passkeys on Windows](https://learn.microsoft.com/en-us/entra/identity/authentication/how-to-authentication-entra-passkeys-on-windows):
  FIDO2 credentials in the local Windows Hello container do not require device
  join/registration and are distinct from Windows Hello for Business device
  sign-in. Review effective passkey profiles and credential registration; a CA
  authentication-strength configuration alone cannot establish readiness.
- [Migrate custom controls to external MFA](https://learn.microsoft.com/en-us/entra/identity/conditional-access/how-to-migrate-custom-controls-external-mfa):
  creation/editing restrictions start September 2026; current Learn guidance
  describes full retirement as early 2027. A tenant portal banner observed in
  December 2026 stated end of November for creation/editing restrictions;
  [MC1422061](https://deltapulse.app/item/MC1422061) instead names September
  2026 and May 2027 retirement. Verify current notices; the dates differ.
  Inventory custom-control policies, configure the external MFA method for
  supported user scenarios, test users, and migrate deliberately.
- [Migrate approved client app to app protection](https://learn.microsoft.com/en-us/entra/identity/conditional-access/migrate-approved-client-app):
  the date was extended from March to **June 30, 2026**. Current Learn guidance
  says existing enabled policies continue to enforce after moving to read-only;
  admins can disable/delete them but cannot create/edit them. Do not infer that
  an enabled policy became non-enforcing from its retirement date alone.

### Identity verification, onboarding and recovery

- [Require identity verification with Conditional Access](https://learn.microsoft.com/en-us/entra/identity/conditional-access/policy-require-identity-verification):
  supported user actions, grants, client types, profile purposes, GPS restriction,
  global exclusion and Android enrollment constraints.
- [Enable account recovery](https://learn.microsoft.com/en-us/entra/identity/authentication/how-to-account-recovery-enable):
  the new tenant recovery policy is disabled by default, separately from profile
  creation and TAP issuance. Test replacement-method registration, not just
  verification. With attestation required, the TAP-free recovery path supports
  Android; iOS still receives TAP. Stale-credential cleanup is separate and
  optional; a cleanup failure does not necessarily make recovery fail.
- [Identity-verified onboarding](https://learn.microsoft.com/en-us/entra/id-governance/how-to-onboard-users-with-identity-verification):
  Lifecycle Workflow prerequisites, inline versus TAP registration, iOS
  attestation and Android work-profile boundaries. Existing strong credentials
  can redirect the journey; do not delete them to force inline registration.
- [Risk-based user policy](https://learn.microsoft.com/en-us/entra/identity/conditional-access/policy-risk-based-user):
  risk remediation's authentication-strength and every-time sign-in-frequency
  requirements. Resource risk remediation and onboarding are different journeys.
- [Report-only](https://learn.microsoft.com/en-us/entra/identity/conditional-access/concept-conditional-access-report-only):
  User Actions are not evaluated. Compliance conditions can still produce
  certificate-selection prompts on some platforms.

### Global Secure Access

- [Compliant network](https://learn.microsoft.com/en-us/entra/global-secure-access/how-to-compliant-network):
  tenant-specific signal, enrollment circular dependency, automatic GSA service
  exclusions and the effect of disabling signaling.
- [Universal Conditional Access](https://learn.microsoft.com/en-us/entra/global-secure-access/concept-universal-conditional-access):
  Microsoft/Internet traffic profiles, Private Access enterprise-app targeting,
  and compliance remediation forwarding bypasses.
- [Current known limitations](https://learn.microsoft.com/en-us/entra/global-secure-access/reference-current-known-limitations):
  remote networks without client/user signals, Private Access compliant-network
  limitations and current client/protocol support. Validate current
  limitation-specific guidance rather than assuming older QUIC guidance applies.
- [Web content filtering](https://learn.microsoft.com/en-us/entra/global-secure-access/how-to-configure-web-content-filtering):
  security-profile linking, baseline profile for remote networks, HTTPS TLS
  inspection requirements and source-type metadata boundaries.
- [Target Microsoft traffic resources](https://learn.microsoft.com/en-us/entra/global-secure-access/how-to-target-resource-microsoft-profile):
  resource-group versus individual traffic-profile targeting.
- [Explicit Forward Proxy Conditional Access](https://learn.microsoft.com/en-us/entra/global-secure-access/how-to-configure-conditional-access-policy-for-explicit-forward-proxy):
  explicitly target its workload identity. It is not included in All internet
  resources with Global Secure Access. Known-network restrictions are recommended,
  not a universal requirement inferred from every GSA policy.

### Token protection

- [Token protection concepts](https://learn.microsoft.com/en-us/entra/identity/conditional-access/concept-token-protection):
  native Windows/Apple and separate ARM browser-preview scenarios.
- [Windows deployment](https://learn.microsoft.com/en-us/entra/identity/conditional-access/deployment-guide-token-protection-windows):
  supported apps, current client changes and device-registration exclusions.
  Windows-specific guidance must not be applied as a blanket Apple restriction.
- [Apple deployment](https://learn.microsoft.com/en-us/entra/identity/conditional-access/deployment-guide-token-protection-apple):
  managed hardware-backed devices and broker prerequisites; native Apple
  Mail/Calendar are unsupported. Some binding errors are self-remediable.
- [Browser deployment](https://learn.microsoft.com/en-us/entra/identity/conditional-access/deployment-guide-token-protection-web-apps):
  ARM only, Browser only, Windows/macOS and selected supported portals/extensions.
  Not every browser, device or ARM caller is supported.

### Baseline scopes, agents and policy plans

- [Agent Conditional Access licensing](https://learn.microsoft.com/en-us/entra/identity/conditional-access/agent-id#requirements-and-licensing)
  and [published SKU/service-plan identifiers](https://learn.microsoft.com/en-us/entra/identity/users/licensing-service-plan-reference):
  Microsoft 365 E7 or Agent 365 plus Entra P1/Microsoft 365 E3.
- [Enforcement with resource exclusions](https://learn.microsoft.com/en-us/entra/identity/conditional-access/concept-enforcement-resource-exclusions):
  improved rollout began June 15, 2026. All resources policies with exclusions
  can enforce baseline scopes through Windows Azure AD. Public clients requesting
  only baseline scopes and excluded confidential clients requesting baseline
  directory scopes are affected; excluded confidential clients requesting only
  OIDC scopes are unchanged. Custom audience exclusions can intentionally retain
  legacy behavior for selected policies.
- [Target resources](https://learn.microsoft.com/en-us/entra/identity/conditional-access/concept-conditional-access-cloud-apps):
  resource and baseline-audience semantics; missing explicit Graph targeting is
  not evidence of missing enforcement.
- [Target agent identities](https://learn.microsoft.com/en-us/entra/identity/conditional-access/howto-target-agent-identities):
  agent identities support Agent Risk and Block. Agent-user accounts are a
  distinct scope with different supported controls and execution-environment
  signals; All users does not include them. Do not generalize identity-only
  restrictions to agent-user accounts. Agent risk is a condition, not an
  assignment: agent-identity analysis requires a recognized selector from
  `clientApplications.includeAgentIdServicePrincipals` or
  `agentIdServicePrincipalFilter`. If the selector is absent, subject scope is
  informational/unknown rather than inferred from `agentIdRiskLevels`.
- [Grant controls](https://learn.microsoft.com/en-us/entra/identity/conditional-access/concept-conditional-access-grant):
  supported grant combinations and identity-verification boundaries.
- [Policy plans](https://learn.microsoft.com/en-us/entra/identity/conditional-access/concept-conditional-access-policy-plans):
  shared/rule inclusions accumulate, rules do not narrow shared inclusions,
  All users/All resources stay at rule level, and preview location rules have
  token-lifetime limitations. Plans are displayed/recommended separately; normal
  analyzer scores are not an evaluation of plan enforcement.
- [Entra release notes](https://learn.microsoft.com/en-us/entra/fundamentals/whats-new):
  discovery index for recent changes, not a substitute for feature-specific
  support and limitation pages.

## Microsoft 365 dashboard CSV: complete record inventory

Source snapshot: `microsoft-365-dashboard-2026-12-15.csv`, supplied for this
review. All **33 records** are documented below, including historical messages
and repeated roadmap/Message Center notices. This is documentation coverage of
that snapshot, **not** a claim that all 33 updates have dedicated analyzer rules.
No tenant deployment status is inferred from the export.

The CSV contains shortened message bodies and some incomplete URLs. Its summaries,
roadmap dates and `Is Current Source` values are discovery evidence, not the final
authority on supported behavior. A historical message marked `No` is retained for
traceability; a blank roadmap current-source value does not mean obsolete.
Feature-specific current Learn guidance takes precedence when the sources differ.

### Coverage classifications

- **Existing (5 records):** relevant policy assessment already exists; operational
  prerequisites and tenant enforcement can still require manual verification.
- **Partial (18 records):** related policy/log checks or data collection exist,
  but the specific product workflow, rollout, or complete compatibility is not
  evaluated.
- **Manual (8 records):** documented operational/integration review, not a new
  static CA gap finding or scoring requirement.
- **Roadmap (2 records):** future/rolling feature information that is not treated
  as confirmed deployment or a mandatory tenant control.

Implementation references: [core analyzer](../src/lib/analyzer.ts),
[documented exclusion rules](../src/data/known-exclusions.ts),
[resource scope preview](../src/lib/policy-app-impact.ts),
[live collection](../src/lib/graph-client.ts),
[offline normalization](../src/lib/offline-import.ts),
[CIS advisories](../src/data/cis-benchmarks.ts), and
[policy-plan recommendations](../src/lib/policy-plan-migration-recommender.ts).

| Source ID | Update and CA relevance | Coverage and remaining review |
| --- | --- | --- |
| MC1574657 | Seamless SSO Kerberos channel binding: review TLS inspection, CBT-capable clients and fallback authentication. | **Manual.** [Channel-binding guidance][channel-binding] is documented; the authentication feature-toggle policy and Kerberos authentication steps are not collected. General CA MFA coverage is not proof that channel binding is enforced. |
| MC1532256 | Granular CA for Teams meetings: configure authentication contexts, publish them in Teams, and select a requirement for the meeting. | **Partial.** Authentication-context policy scope is understood, but Teams publication, meeting policy assignments and meeting selection are not collected. [Current guidance][teams-meetings] calls this public preview; do not infer GA from the CSV's future date. |
| 569432 | Passkeys for B2B users in the resource tenant: review methods-policy scope, registration campaigns and guest authentication-strength behavior. | **Roadmap.** Existing passkey/guest reviews do not prove resource-tenant guest registration eligibility or rollout. Retain the roadmap claim separately from [current passkey support][passkeys]. |
| MC1478962 | Teams Android resource-specific CA evaluation can disrupt device sign-in. | **Partial.** Existing shared-device MFA/auth-strength, device-code and session warnings help, and recorded sign-in evidence can identify a denial. The specific Teams app version, resource dependencies and rollout are manual checks against [Android guidance][teams-android]. |
| 571879 | Roadmap entry for granular CA on individual Teams meetings. | **Partial.** Same feature as MC1532256; [meeting authentication-context setup][teams-meetings] is documented, but meeting-level enforcement is not evaluated. The roadmap's release phase does not override the article's preview designation. |
| 571397 | Purview inline DLP for Entra-managed apps in Edge for Business: changing CA integration and protection capabilities. | **Roadmap.** [Current Edge/Purview prerequisites][edge-dlp] are documented, but no March 2027 grant-control behavior is inferred or scored. Browser/DLP configuration, overlapping policies and future feature support require separate review. |
| MC1472591 | Outlook attachment operations use a separate application configuration and can inherit Exchange/Office policy requirements. | **Partial.** Missing-principal discovery and resource-aware sign-in evidence can assist. No dedicated attachment-inheritance check exists. Retain `OwaDownloadAttachments` from the supplied message without inventing an app ID or automatically creating/excluding a principal; confirm actual resources and failures using [resource guidance][resource-targeting]. |
| 568784 | Defender unified identity timeline adds correlated activity and CA context. | **Manual.** [Identity inventory integration][identity-inventory] is a complementary investigation source. Analyzer log integration is not a Defender timeline collector, and absence of this feature is not a CA policy gap. |
| MC1434269 | Completion notice for improved enforcement of All resources policies with resource exclusions. | **Existing.** Baseline-scope assessment uses settings and sampled policy evidence. [Enforcement semantics][resource-exclusions] are documented; a completion notice in this snapshot is not proof of current enforcement in another tenant. |
| MC1422061 | Custom Controls retirement and migration to External MFA. | **Partial.** A non-scoring review identifies custom-factor IDs in collected standalone policies regardless of state or identity scope. Unreferenced definitions and plan rules are not inventoried; provider setup, consent, registration and migration completion are not collected. [Current migration guidance][custom-controls] is documented; the notice's precise May 2027 date is not independently confirmed by the article. |
| MC1417884 | Upcoming resource-exclusion enforcement notice. | **Existing.** Same baseline-scope behavior as MC1434269; use [current enforcement guidance][resource-exclusions], tenant settings and sign-in evidence rather than inferring rollout from a historical upcoming notice. |
| MC1395007 | New Conditional Access for Agents and ID Protection for Agents service plans in Agent 365 / Microsoft 365 E7. | **Partial.** Existing Agent 365/E7 entitlement checks apply. The supplied plan names `ENTRA_CONDITIONAL_ACCESS_FOR_AGENTS` and `ENTRA_ID_PROTECTION_FOR_AGENTS` are documented, but separate feature-plan provisioning and individual assignments are not verified. Consult [agent licensing][agent-licensing] and [published plan identifiers][license-plans]. |
| MC1326253 | Register security information policies now affect Windows Hello for Business and macOS Platform SSO setup. | **Existing.** Credential-registration checks review grants, locations, device requirements and provisioning constraints. [User-action targeting][resource-targeting] and [grant support][grant-controls] remain the reference; device enrollment state and actual registration success still require testing. |
| MC1289718 | Yealink MP5X E2 Android 15 enrollment-certificate problem may cause Intune noncompliance and sign-out. | **Manual.** Retain the device-specific advisory from the supplied message. Device model/firmware, enrollment certificates and compliance grace periods are not collected; [Teams Android compliance guidance][teams-android] is background, not independent confirmation that this incident is resolved. |
| MC1282568 | Microsoft Entra passkeys on Windows availability and policy control. | **Partial.** Existing passkey/authentication-strength reviews apply, but local Windows credentials, profiles, AAGUID eligibility and client readiness are not inventoried. [Windows passkey guidance][windows-passkeys] distinguishes this feature from WHfB/device sign-in. |
| MC1246002 | Baseline Security Mode unintentionally created disabled draft CA policies. | **Manual.** The export describes an operational incident, not a reason to enable every draft or score an absent baseline as a gap. General disabled-policy presentation is not a detector for this incident. Confirm origin/current remediation in Message Center; [managed-policy guidance][managed-policies] is background only. |
| MC1243549 | SharePoint OTP retirement transitions external sharing/authentication to Entra B2B. | **Partial.** CIS guest-MFA advisory and guest-policy checks apply, but SharePoint sharing/authentication configuration and migration completion are not collected. Conflicting cached July/August dates were removed; review the current message before asserting a deadline. |
| MC1223829 | Earlier announcement of resource-exclusion baseline-scope enforcement changes. | **Existing.** Same behavior as MC1417884/MC1434269; documented [resource-exclusion rules][resource-exclusions] replace the assumption that every tenant needs a separate Graph-targeting policy. |
| MC1220751 | Later approved-client-app retirement notice with a June 2026 date. | **Partial.** Corrected grant detection now gives non-scoring read-only migration guidance, and new CIS recipes use app protection only. [Current migration guidance][approved-client] says June 30 read-only transition with continued enforcement for enabled policies. Actual client readiness and migration completion remain manual. |
| 529855 | CA protection for Entra account recovery. | **Existing.** Recovery/identity-verification policy compatibility is checked. [Recovery enablement][account-recovery] and [verification requirements][identity-verification] are documented; actual recovery enablement, profiles and journeys are not collected. |
| MC1184650 | Teams SIP Gateway requires additional service-location exclusions. | **Manual.** [SIP Gateway CA configuration][sip-gateway] is documented. Use its current regional IP list and inspect non-interactive sign-ins; deployment, SIP account use and required IP coverage are not automatically validated. Do not apply broad network exclusions merely because this notice exists. |
| MC1181768 | Purview eDiscovery administrators can lose content access when Entra policy requirements are not met; new preview audit activity. | **Partial.** Resource scope and recorded CA failures can assist, but eDiscovery role/licensing, content operations and `FilePreviewed` audit events are not collected. [eDiscovery prerequisites][ediscovery] corroborate CA restrictions, not the exact rollout/audit details in the supplied message. |
| MC1162280 | Teams Android calling/pairing incident attributed to CAE/token behavior. | **Partial.** CAE/session configuration and sign-in evidence are available, but no dedicated incident/device diagnosis exists. Review [CAE behavior][cae] and [shared-device guidance][teams-android]; do not turn the historical message into a recommendation to disable CAE tenant-wide or assume security is unaffected. |
| MC1123830 | Azure DevOps no longer relies on ARM CA coverage for ordinary sign-in/token refresh. | **Partial.** Generic resource-scope checks can inspect the actual DevOps resource, but no dedicated ARM-to-DevOps migration detector exists. [Current guidance][azure-devops] identifies `499b84ac-1321-427f-aa17-267ca6975798`; ARM can still be needed for billing/service connections. |
| MC1098169 | Retirement of the CA Overview Monitoring experience. | **Manual.** Document [per-policy/report-only results][report-only] and [Insights and reporting][insights] as alternatives. This is a reporting UI change, not a new policy enforcement gap or scoring requirement. |
| MC1093233 | Token protection may affect Power Query in Excel imports using Entra authentication. | **Partial.** Token-protection scope/client/platform checks and resource-aware sign-in evidence apply. Power Query source/authentication modes, Excel versions and actual token-binding support are not collected; use [current token-protection deployment guidance][token-windows] instead of treating a catalog match as proof of impact. |
| MC1062453 | Microsoft 365 apps self-installation moves to the Copilot app; CA is not the stated self-install control. | **Manual.** Installation entitlement, admin-center settings and client deployment are outside static CA gap detection. [Microsoft 365 Apps deployment planning][apps-deployment] is background; a CA policy does not establish self-install permission or prevention. |
| MC1029989 | Older March 2026 approved-client-app retirement notice. | **Partial.** Same grant check and correction boundary as MC1220751. Preserve this historical source but use [the current June 30 read-only/continued-enforcement guidance][approved-client]. |
| MC922623 | Keep new Outlook for Windows available while blocking Outlook web. | **Partial.** Browser/platform/resource scope is analyzable; Exchange mailbox settings and end-to-end client behavior are not validated. [Current Outlook guidance][outlook-web] warns that the sample browser block also affects Teams web, and that `OWAEnabled` affects both Outlook experiences. |
| 406760 | Conditional Access What If API. | **Manual.** [What If guidance][what-if] is documented; the analyzer does not currently call that API. The local resource-scope preview and generated PowerShell `-WhatIf` are not equivalent to a complete Microsoft Graph CA simulation. Missing sign-in parameters can prevent evaluation. |
| 400444 | Purview Adaptive Protection uses insider-risk levels in CA policies. | **Partial.** Insider-risk conditions are collected, shown in policy plans and included as scope gates. [Adaptive Protection][adaptive-protection] enablement, risk assignment and Purview policy integration are not assessed. Do not equate insider risk with Entra user/sign-in risk. |
| 388737 | Earlier roadmap entry for Adaptive Protection and CA. | **Partial.** Same integration boundary as 400444; [current Adaptive Protection guidance][adaptive-protection] is documented without asserting that a tenant has enabled risk-sharing merely from a saved CA condition. |
| MC540749 | Original approved-client-app retirement announcement. | **Partial.** Same grant-detection boundary as the later notices. The original March date and claim of lost enforcement must not override [current read-only/continued-enforcement guidance][approved-client]. |

### Source conflicts and follow-up boundaries

1. **Approved client app:** corrected the exclusion/CIS advice to June 30
   read-only behavior with continued enforcement. Migration review is Info,
   including legacy AND/OR combinations; replacement recipes use app protection
   only. No confirmed access gap is inferred from retirement.
2. **SharePoint OTP:** removed conflicting July/August dates from the CIS
   advisory. The CSV describes October, but that is not independently verified
   here. Do not claim a verified deadline or completed tenant migration.
3. **Custom Controls:** the supplied message names May 2027; current Learn says
   early 2027. Treat the exact deadline as a Message Center confirmation item.
   The new retirement inventory is informational, not proof of provider
   migration or sign-in failure. External MFA support must not be generalized
   from legacy Custom Controls or vice versa.
4. **B2B passkeys and Teams meetings:** roadmap phase/date fields are not proof
   of tenant rollout. Current Teams Learn guidance explicitly says public
   preview. Review resource-tenant guest eligibility and authentication contexts
   separately from ordinary member passkeys or All resources targeting.
5. **Device/operational notices:** historical Teams, Yealink, SIP, baseline-draft
   and reporting messages are not universal CA misconfigurations. Collect
   scenario-specific evidence before recommending exclusions, disabling
   security controls or scoring a tenant.

None of this inventory adds MAM assignment auditing, changes tenant policies,
automatically registers applications, or asserts that a roadmap feature is a
required baseline control.

The [five-year audit](./conditional-access-five-year-audit.md) captures the wider
history, current-source corrections and manual boundaries. The reproducible
[engine export](./analyzer-engine-export.md) packages the implementation and this
source catalogue for future MCP/skill work; it does not build a server.

The [Terms of Use guide](./conditional-access-terms-of-use.md) preserves the
supplied 23-article reference, adds seven evidence-bounded compatibility/review
checks and documents optional per-device agreement input. Missing agreement
settings do not justify an Intune Enrollment exclusion or prove user acceptance.

[channel-binding]: https://learn.microsoft.com/en-us/entra/identity/authentication/kerberos-channel-binding
[teams-meetings]: https://learn.microsoft.com/en-us/microsoftteams/granular-conditional-access-meetings
[teams-android]: https://learn.microsoft.com/en-us/microsoftteams/devices/authentication-best-practices-for-android-devices
[passkeys]: https://learn.microsoft.com/en-us/entra/identity/authentication/how-to-authentication-passkeys-fido2
[edge-dlp]: https://learn.microsoft.com/en-us/purview/dlp-browser-dlp-learn
[resource-targeting]: https://learn.microsoft.com/en-us/entra/identity/conditional-access/concept-conditional-access-cloud-apps
[identity-inventory]: https://learn.microsoft.com/en-us/defender-for-identity/identity-inventory
[resource-exclusions]: https://learn.microsoft.com/en-us/entra/identity/conditional-access/concept-enforcement-resource-exclusions
[custom-controls]: https://learn.microsoft.com/en-us/entra/identity/conditional-access/how-to-migrate-custom-controls-external-mfa
[agent-licensing]: https://learn.microsoft.com/en-us/entra/identity/conditional-access/agent-id#requirements-and-licensing
[license-plans]: https://learn.microsoft.com/en-us/entra/identity/users/licensing-service-plan-reference
[conditions]: https://learn.microsoft.com/en-us/entra/identity/conditional-access/concept-conditional-access-conditions
[grant-controls]: https://learn.microsoft.com/en-us/entra/identity/conditional-access/concept-conditional-access-grant
[windows-passkeys]: https://learn.microsoft.com/en-us/entra/identity/authentication/how-to-authentication-entra-passkeys-on-windows
[managed-policies]: https://learn.microsoft.com/en-us/entra/identity/conditional-access/managed-policies
[approved-client]: https://learn.microsoft.com/en-us/entra/identity/conditional-access/migrate-approved-client-app
[account-recovery]: https://learn.microsoft.com/en-us/entra/identity/authentication/how-to-account-recovery-enable
[identity-verification]: https://learn.microsoft.com/en-us/entra/identity/conditional-access/policy-require-identity-verification
[sip-gateway]: https://learn.microsoft.com/en-us/microsoftteams/devices/sip-gateway-configure#configure-conditional-access
[ediscovery]: https://learn.microsoft.com/en-us/purview/edisc-get-started
[cae]: https://learn.microsoft.com/en-us/entra/identity/conditional-access/concept-continuous-access-evaluation
[azure-devops]: https://learn.microsoft.com/en-us/azure/devops/organizations/accounts/conditional-access-policies?view=azure-devops
[report-only]: https://learn.microsoft.com/en-us/entra/identity/conditional-access/concept-conditional-access-report-only#policy-impact
[insights]: https://learn.microsoft.com/en-us/entra/identity/conditional-access/howto-conditional-access-insights-reporting
[token-windows]: https://learn.microsoft.com/en-us/entra/identity/conditional-access/deployment-guide-token-protection-windows
[apps-deployment]: https://learn.microsoft.com/en-us/microsoft-365-apps/deploy/plan-microsoft-365-apps
[outlook-web]: https://learn.microsoft.com/en-us/microsoft-365-apps/outlook/manage/enable-new-outlook-if-outlook-web-is-blocked
[what-if]: https://learn.microsoft.com/en-us/entra/identity/conditional-access/what-if-tool
[adaptive-protection]: https://learn.microsoft.com/en-us/purview/insider-risk-management-adaptive-protection

## Remaining evidence gaps and safe interpretation

The analyzer does not currently collect passkey profiles, credential attestation
or provenance, authentication-strength advanced combination configurations,
verification profiles, lifecycle/recovery enablement and actions, GSA forwarding
and security-profile contents, remote topology, device enrollment types or
client/broker versions. Exported policy data alone cannot establish those facts.
Informational notices request review; they do not assert a tenant is broken or
deduct score for an unavailable prerequisite.

No blanket Authenticator registration-scope compliance exemption was added:
registration paths and exemptions must be reconciled against the current
scenario-specific guidance. Existing external-MFA versus authentication-strength
remediation wording also needs a separately verified support update before
changing that behavior. Agent-user account compatibility and policy-plan effective
enforcement are not newly evaluated by this change.

The existing weekly release-note monitor is discovery-only and narrower than this
catalog; it does not guarantee that every edited feature article is detected or
that an analyzer rule stays current automatically. On each documentation refresh,
check the feature and limitation pages, classify what policy data can prove, add
focused regressions, and retain unknown prerequisites as explicit review notices.
