# Conditional Access: Microsoft Learn coverage review

Reviewed against current official guidance in December 2026. This is a curated
documentation-to-check map, not an exhaustive mirror of Microsoft Learn or proof
of effective tenant enforcement. Preview support and client matrices can change.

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
  restrictions to agent-user accounts.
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
