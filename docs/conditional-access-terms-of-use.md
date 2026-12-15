# Conditional Access Terms of Use: engine guidance

The supplied [research snapshot](./conditional-access-terms-of-use-source.md)
is preserved in full, including all **23 linked Learn articles**. Current
feature-specific Learn guidance takes precedence. This is documentation and
static configuration assessment, not proof of tenant-tested acceptance.

## Implemented checks

| Rule | Treatment |
| --- | --- |
| `terms-of-use-unsupported-identities` | High for active agent/workload ToU configurations. No human break-glass recommendation and no claim of recorded denial. |
| `terms-of-use-legacy-only-clients` | High only when required ToU explicitly targets legacy-only clients. All-client policies are not automatically misconfigurations merely because legacy clients cannot accept terms. |
| `terms-of-use-direct-connect` | High for explicitly included B2B direct-connect scope requiring ToU; honors all-direct-connect guest exclusions. All users alone does not prove direct-connect usage. |
| `terms-of-use-per-device-b2b` | High only with resolved required per-device acceptance and explicit B2B collaboration scope; ordinary ToU remains supported. |
| `terms-of-use-per-device-enrollment` | High only with resolved required per-device acceptance and All resources/Intune Enrollment scope without its exclusion. OR with a non-per-device agreement does not force per-device acceptance. Ordinary ToU and unknown settings do not trigger it. Attribute filters/user actions/authentication contexts require manual scope review. |
| `terms-of-use-or-grant-review` | Non-scoring Info: ToU OR MFA/device/other grants does not guarantee both. An intentional alternative or companion policy is not silently changed. |
| `terms-of-use-acceptance-review` | Non-scoring Info: interactive acceptance, report-only limitations, consent/session timing and uncollected operational settings. |
| Existing `identity-verification-user-action-controls` | Retained High for unsupported ToU/authentication-strength grants on Account onboarding and recovery. No duplicate new recovery detector. |

Disabled policies do not generate these new findings. High means a supported
configuration conflict or potential incompatibility, not a confirmed blocked
sign-in. Critical missing-principal grading remains tied to recorded CA denials.
Info reviews do not deduct configuration-quality points.

## Optional agreement data

Live collection is unchanged; the analyzer does **not** add a new consent request
or silently assume agreement inventory exists. A raw/offline export, including
input supplied to the MCP engine, can include:

```json
{
  "termsOfUseAgreements": [
    {
      "id": "AGREEMENT-ID",
      "displayName": "Employee terms",
      "isPerDeviceAcceptanceRequired": true
    }
  ]
}
```

IDs are matched case-insensitively to `grantControls.termsOfUse`. Missing/null
per-device values remain unknown; false stays false. Invalid flags, missing IDs
or duplicate IDs are explicit input errors. Empty/unresolved collections do not
prove missing agreements. No PDF, individual acceptance record or personal
consent history is collected. See the
[Graph agreement model](https://learn.microsoft.com/en-us/graph/api/resources/agreement?view=graph-rest-1.0).

## Guidance and boundaries captured from the research

| Scenario | Current interpretation / remaining review |
| --- | --- |
| Prerequisites | Entra ID P1, PDF and appropriate administrator role; maximum 40 terms per tenant. Tenant-wide licensing is not proof of individual assignment. |
| User/resource scope | Users, groups, roles, guest types, All resources/specific apps and authentication contexts are supported. Review effective exclusions and companion policies. |
| MFA/device combination | AND requires all; OR permits alternatives. MFA is evaluated before ToU when both apply. Multiple applicable policies can require multiple acceptances. |
| Per-device acceptance | Requires Entra device registration. Intune Enrollment (`d4ebce55-015a-49b5-a083-c84d1797ae8c`) and B2B users are unsupported for per-device terms. Ordinary ToU may protect enrollment and B2B collaboration. |
| Non-interactive/scripts | Outstanding acceptance requires an interactive flow. Do not turn every non-interactive event into a confirmed failure just because a ToU policy exists. Review actual token/session and sign-in evidence. |
| Legacy/basic authentication | Cannot complete acceptance. Deliberate legacy blocking remains valid; do not broadly exclude users or weaken authentication to make legacy sign-ins work. |
| Service accounts | Review inventory and non-interactive workflows manually; do not infer service-account identity from names or automate broad exclusions. Agent/workload policies need supported non-human controls. |
| Onboarding/recovery | ToU and authentication strength are unsupported for this action; retain the existing compatibility rule and test the supported journey. |
| External ID customer tenants | The supplied supported-feature reference identifies ToU through CA as unsupported. Tenant type is not collected; ordinary workforce B2B support is not generalized to customer tenants. |
| B2B direct connect | Unsupported, distinct from supported B2B collaboration. Shared-channel/direct-connect scope and tenant exclusions need explicit review. |
| Restricted cross-tenant apps | Review Terms of Use application `d52792f4-ba38-424d-8140-ada5b883f293` in home outbound/resource inbound settings. Inbound configuration can require Graph. Settings are not collected or automatically changed. |
| Global Secure Access | An outstanding interactive MFA/ToU requirement can leave the client disabled until completed. A CA policy alone is not proof of profile download success. |
| Registration campaign | A ToU screen can suppress passkey/Authenticator nudges for that sign-in; this is not proof registrations are disabled. |
| Network allow lists | Review `tokenprovider.termsofuse.identitygovernance.azure.com`, `myaccount.microsoft.com`, `account.activedirectory.windowsazure.com` and Entra sign-in endpoints. No network configuration is collected. |
| iOS/iPadOS Automated Device Enrollment | A custom ToU URL cannot be opened in Setup Assistant; review later Company Portal acceptance. Device journey testing is manual. |
| SharePoint recipient without a guest account | ToU is not displayed for the guestless sharing experience; no acceptance is inferred from sharing success. |
| Expiry/version changes | Scheduled expiry and reacceptance wait for session expiry. Preserve the distinction between PDF updates, existing acceptance and a genuinely fresh prompt. |
| Policy changes / decline | Fresh sign-in may be required after new enforcement. Decline blocks access until a later sign-in/acceptance; acceptance cannot simply be withdrawn. |
| Edge / WAM / languages | Work-profile/PRT context affects repeated Edge prompts; WAM uses OS language. Browser language chooses the PDF, defaulting to the first uploaded language. Client state is not inventoried. |
| Two sign-in rows | An interruption then success with one correlation ID is expected. Pending MFA can appear as a ToU failure; correlate events before claiming access was blocked. |
| Report-only | Does not show an acceptance challenge. `User action required` is not an enforced denial or proof the user can complete acceptance. User-action report-only evaluation has additional limits. |
| Retention/deletion | Deleting terms deletes acceptance records; licensing loss can also remove records. Audit retention depends on licensing/configuration, not a universal cached duration. Never auto-delete/recreate to force reacceptance. |
| Intune terms / PDF links | Intune terms and conditions are separate. PDF external hyperlinks and section links have different support; My Apps/My Account hyperlinks have limitations. Not a static CA gap. |
| Editing / PIM / insider risk / AIP | Supported use cases and document/version editing remain reference guidance. PIM contexts, insider-risk integrations, AIP access and acceptance success require separate scenario evidence. |

## Current sources checked for rule changes

- [Main ToU guidance](https://learn.microsoft.com/en-us/entra/identity/conditional-access/terms-of-use)
- [Grant controls](https://learn.microsoft.com/en-us/entra/identity/conditional-access/concept-conditional-access-grant)
- [Conditions](https://learn.microsoft.com/en-us/entra/identity/conditional-access/concept-conditional-access-conditions)
- [Report-only](https://learn.microsoft.com/en-us/entra/identity/conditional-access/concept-conditional-access-report-only)
- [B2B authentication and CA](https://learn.microsoft.com/en-us/entra/external-id/authentication-conditional-access)
- [Agent architecture](https://learn.microsoft.com/en-us/entra/agent-id/how-to-plan-agent-identity-architecture)
- [Account recovery control limits](https://learn.microsoft.com/en-us/entra/identity/conditional-access/policy-require-identity-verification#review-control-limitations)

The full source ledger is in the preserved snapshot. Operational cases are
documented but do not acquire invented tenant inventories or automatic fixes.
The [engine Markdown export](./analyzer-engine-export.md) embeds this guide, the
snapshot and the implemented rules for MCP reuse. App/engine 2.1.0 includes ToU
changes; MCP 1.0.0 packages that engine. Hosted Cloudflare/Azure transport remains deferred; the
current MCP is local stdio launched automatically through npm.
