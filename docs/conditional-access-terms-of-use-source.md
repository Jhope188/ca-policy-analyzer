# Supplied Terms of Use research snapshot

User-supplied provenance, not independently verified current requirements.
Policy configuration alone cannot prove user acceptance or tenant compatibility.
Use the [audited ToU guide](./conditional-access-terms-of-use.md) first.

Original content SHA-256: `3a423cbcb6914c3828db46b9896d026283de1bc4973e3d19178ae1ee2aa9c6c7`

---

---
title: "Terms of use with Conditional Access: uses, interactions and breakage"
description: "How the terms of use grant control can be scoped and combined in Conditional Access, and every documented scenario where it blocks, fails or is unsupported."
as_of: 2026-12-14
scope: "Microsoft Learn documentation only; not tenant-tested"
source: "Microsoft Learn (learn.microsoft.com/entra)"
product: "Microsoft Entra Conditional Access"
---

# Terms of use with Conditional Access

Terms of use (ToU) is a Conditional Access grant control. Each ToU created under Entra ID > Conditional Access > Terms of use appears as its own checkbox under Grant. The user must accept it interactively before a token is issued. Requires Microsoft Entra ID P1. Limit: 40 terms per tenant.

## Ways to use it

### Scope it like any other grant control

- Users: all users, groups, roles, or guest and external user types. B2B collaboration guests see it during invitation redemption.
- Resources: all resources, specific apps, or app groups such as Microsoft Admin Portals.
- Authentication context: require a ToU only for a sensitive SharePoint site or a PIM role activation.
- Conditions: for example a ToU at a lower insider risk level with block at the higher level.
- Azure Information Protection app: ToU before a user first opens a protected document.
- Microsoft Intune Enrollment app: ToU before a device is enrolled in Intune.

### Combine it with other controls

- "Require all the selected controls" stacks ToU with MFA or compliant device. "Require one of the selected controls" makes it an alternative.
- When MFA and ToU both apply, Conditional Access validates MFA first, then ToU.
- A user in scope of several ToU policies must accept each one, one at a time.

### Settings on the ToU that change enforcement

- Require users to expand the terms of use before accepting.
- Require users to consent on every device (per-device ToU). The device must be registered in Microsoft Entra ID.
- Expire consents on a fixed schedule (a start date plus a frequency, such as monthly).
- Duration before re-acceptance required (days), which runs per user.
- Require reaccept when a new PDF version is uploaded.
- Multiple languages per ToU; the browser language decides which document is shown, and the first uploaded document is the default.
- Only the name, display name, expand setting, document version and languages can be edited. Any other change needs a new ToU.

## What terms of use can break

### Non-interactive sign-ins

- Status: FAILS
- Detail: ToU can only be accepted when authenticating interactively. PowerShell and script sign-ins in scope fail.

### Service accounts

- Status: NOT SUPPORTED
- Detail: Conditional Access controls including ToU cannot be enforced on service accounts. Exclude them from the policy.

### Legacy or basic authentication clients

- Status: BLOCKED
- Detail: Basic authentication cannot satisfy ToU, so affected users are blocked.

### Workload identities

- Status: NOT AVAILABLE
- Detail: Block access is the only grant control for workload identity policies.

### Agent identities

- Status: FAILS
- Detail: Microsoft states ToU, MFA and compliant device controls fail for agents because they are designed for human interaction.

### Account onboarding and recovery user action

- Status: NOT SUPPORTED
- Detail: ToU and Require authentication strength are not supported for this user action. They can block recovery or leave the requirement unenforced. Microsoft states there is no plan or timeline to add support.

### External ID external tenants

- Status: NOT SUPPORTED
- Detail: The supported-features comparison lists terms of use through Conditional Access as not supported in external (customer) tenants.

### B2B direct connect users

- Status: NOT SUPPORTED
- Detail: ToU is supported for B2B collaboration users but not for B2B direct connect users (for example Teams shared channels).

### Cross-tenant access with restricted applications

- Status: BLOCKS CONSENT
- Detail: Users cannot complete ToU consent unless app ID d52792f4-ba38-424d-8140-ada5b883f293 (Microsoft Entra Terms of Use) is allowed in the home tenant outbound settings and the resource tenant inbound settings. Inbound must be set through Microsoft Graph.

### Per-device terms of use with Microsoft Intune Enrollment

- Status: NOT SUPPORTED
- Detail: The Intune Enrollment app (d4ebce55-015a-49b5-a083-c84d1797ae8c) is not supported with per-device ToU and must be excluded from any policy requiring it.

### Per-device terms of use with B2B users

- Status: NOT SUPPORTED

### Global Secure Access client

- Status: CLIENT SHOWS DISABLED
- Detail: The client needs an interactive sign-in to fetch its forwarding profile when MFA or ToU applies. It appears disabled until the user completes it.

### Registration campaign nudges

- Status: SUPPRESSED
- Detail: The passkey or Authenticator registration nudge does not appear on a sign-in that shows a ToU screen.

### Networks with URL allow lists

- Status: FAILS UNTIL ALLOWED
- Detail: Allow https://tokenprovider.termsofuse.identitygovernance.azure.com, https://myaccount.microsoft.com and https://account.activedirectory.windowsazure.com plus the Entra sign-in endpoints.

### iOS and iPadOS Automated Device Enrollment

- Status: LIMITED
- Detail: A ToU custom URL cannot be opened in Setup Assistant. Users can read the policy afterwards in Company Portal.

### SharePoint sharing without a guest account

- Status: NOT SHOWN
- Detail: ToU only displays when the user has a guest account, so the external sharing recipient experience records no acceptance.

## Behaviours that look like breakage

- Expiry and reaccept wait for the session: users are only re-prompted after their session expires. To force reacceptance immediately, delete and recreate the ToU or create a new one.
- New policies need a fresh sign-in: after a ToU policy is enabled or a second ToU is created, users in scope must sign out and back in. Admins may see portal errors until they do.
- Decline means blocked: the user must sign in again and accept. Acceptance cannot be withdrawn.
- Edge prompts at every sign-in when the user is not signed in to their Edge work profile, because no Primary Refresh Token carries the earlier acceptance.
- Two sign-in log entries (interrupt, then success) with one correlation ID are by design. If MFA is pending, the log shows a ToU failure even when the user accepted earlier.
- Report-only mode does not prompt. Results show "Report-only: User action required", so it cannot prove users can complete acceptance.
- Deleting a ToU deletes every acceptance record. Records are also lost if the tenant loses P1 or P2 licensing.
- Intune terms and conditions are separate. If both are configured, users must accept both.
- Hyperlinks to other pages work in the PDF; links to sections inside the document do not, and no links work from My Apps or My Account.
- Windows apps using Web Account Manager (such as Teams) show the ToU in the operating system language.

## Related Microsoft Learn articles

| Article | What it says about terms of use |
|---|---|
| [Set up Microsoft Entra terms of use with Conditional Access](https://learn.microsoft.com/en-us/entra/identity/conditional-access/terms-of-use) | Main article: creating terms, per-device terms, expiry, versions, reports, B2B guests, Intune Enrollment, FAQ. |
| [Require terms of use to be accepted before accessing Microsoft Admin Portals](https://learn.microsoft.com/en-us/entra/identity/conditional-access/policy-all-users-require-terms-of-use) | Example policy. |
| [Conditional Access: Grant](https://learn.microsoft.com/en-us/entra/identity/conditional-access/concept-conditional-access-grant) | Terms of use as a grant control; MFA-then-ToU validation order; not supported for onboarding and recovery. |
| [Conditional Access: Conditions](https://learn.microsoft.com/en-us/entra/identity/conditional-access/concept-conditional-access-conditions) | Legacy authentication clients are blocked when ToU is required; ToU as an action on risk conditions. |
| [Conditional Access: Target resources](https://learn.microsoft.com/en-us/entra/identity/conditional-access/concept-conditional-access-cloud-apps) | Authentication context example with ToU; onboarding and recovery user action limits. |
| [Report-only mode](https://learn.microsoft.com/en-us/entra/identity/conditional-access/concept-conditional-access-report-only) | Users are not prompted for ToU in report-only; result is "User action required". |
| [Require identity verification with Conditional Access](https://learn.microsoft.com/en-us/entra/identity/conditional-access/policy-require-identity-verification) | Control limitations: ToU not supported for the onboarding and recovery user action. |
| [Block access for users with insider risk](https://learn.microsoft.com/en-us/entra/identity/conditional-access/policy-risk-based-insider-block) | ToU suggested for lower insider risk levels. |
| [Conditional Access for workload identities](https://learn.microsoft.com/en-us/entra/identity/conditional-access/workload-identity) | Block is the only grant control. |
| [Troubleshoot policy changes with audit logs](https://learn.microsoft.com/en-us/entra/identity/conditional-access/troubleshoot-policy-changes-audit-log) | Example of a policy change that drops ToU from grant controls. |
| [Enable account recovery](https://learn.microsoft.com/en-us/entra/identity/authentication/how-to-account-recovery-enable) | ToU not supported for recovery; can block the journey. |
| [Account recovery overview](https://learn.microsoft.com/en-us/entra/identity/authentication/concept-account-recovery-overview) | Same limitation, overview level. |
| [Registration campaign](https://learn.microsoft.com/en-us/entra/identity/authentication/how-to-mfa-registration-campaign) | Nudge does not appear when a ToU screen is shown. |
| [Authentication and Conditional Access for B2B users](https://learn.microsoft.com/en-us/entra/external-id/authentication-conditional-access) | ToU supported for B2B collaboration, not for B2B direct connect. |
| [Cross-tenant access overview](https://learn.microsoft.com/en-us/entra/external-id/cross-tenant-access-overview) | Allow the Microsoft Entra Terms of Use app in outbound and inbound settings. |
| [B2B invitation redemption](https://learn.microsoft.com/en-us/entra/external-id/redemption-experience) | Guests review and accept ToU during redemption. |
| [Supported features in external tenants](https://learn.microsoft.com/en-us/entra/external-id/customers/concept-supported-features-customers) | ToU through Conditional Access is not supported in External ID external tenants. |
| [Plan your agent identity architecture](https://learn.microsoft.com/en-us/entra/agent-id/how-to-plan-agent-identity-architecture) | ToU fails for agents. |
| [Global Secure Access client disabled](https://learn.microsoft.com/en-us/entra/global-secure-access/troubleshoot-global-secure-access-client-disabled) | Client disabled until interactive sign-in satisfies MFA or ToU. |
| [PIM role settings (Entra roles)](https://learn.microsoft.com/en-us/entra/id-governance/privileged-identity-management/pim-how-to-change-default-settings) | Authentication context on activation can require ToU. |
| [PIM for Groups role settings](https://learn.microsoft.com/en-us/entra/id-governance/privileged-identity-management/groups-role-settings) | Same, for groups. |
| [PIM Azure resource role settings](https://learn.microsoft.com/en-us/entra/id-governance/privileged-identity-management/pim-resource-roles-configure-role-settings) | Same, for Azure resource roles. |
| [Audit log activities reference](https://learn.microsoft.com/en-us/entra/identity/monitoring-health/reference-audit-activities) | Terms of use audit events such as Accept Terms Of Use. |
