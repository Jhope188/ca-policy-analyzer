# CA History: supplied research

User-supplied provenance, not independently verified current requirements.
Speaker recollection is not an official release date. Status additions are supplied research, not verified tenant outcomes.
Read the [timeline guide](./conditional-access-timeline.md) and current Microsoft sources first.

Original content SHA-256: `aebf1468755cb53e99b619595d73ee377dd959d319cd7a210125c87335fb0b7d`

---

---
title: "Conditional Access history, 2016 to 2026"
description: "Year-by-year timeline of Conditional Access features from Ru Campbell's talk, with the status of each feature today, plus his notes on what Conditional Access actually protects."
source: "Ru Campbell (MVP), 'Conditional Access Unscripted: 10 Years of Lessons Learned', Microsoft 365 Security & Compliance User Group, slides dated 2026-07-29"
status_checked_against: "Microsoft Learn as of 2026-12-14"
product: "Microsoft Entra Conditional Access"
---

# Conditional Access history, 2016 to 2026

Source: Ru Campbell, "Conditional Access Unscripted: 10 Years of Lessons Learned" (slides dated 29 Jul 2026, 19 slides).

The years, feature names and descriptions are the speaker's. The "Status today" lines are additions, checked against Microsoft Learn on 14 Dec 2026; they are not from the deck. The speaker describes the session as a last-minute stand-in, so treat the years as his recollection, not as release dates.

## Timeline at a glance

| Year | Feature | Status today |
|---|---|---|
| 2016 | Per-app MFA and network locations | Current (locations are now the Network assignment) |
| 2016 | Device-based Conditional Access (device state condition) | **DEPRECATED** condition; use Filter for devices |
| 2017 | SPO and EXO restrictions for unmanaged devices | Current (app enforced restrictions) |
| 2017 | Unified Conditional Access experience | Current |
| 2017 | Approved client apps | **DEPRECATED**; read-only since 30 Jun 2026 |
| 2018 | Conditional Access App Control | Current |
| 2018 | What If tool | Current; now on the What If evaluation API |
| 2019 | Report-only mode | Current |
| 2019 | Insights and reporting workbook | Current |
| 2019 | Session options (sign-in frequency, persistent browser) | Current |
| 2020 | Continuous access evaluation | Current |
| 2021 | Authentication contexts | Current |
| 2021 | Workload identities | Current; needs Workload Identities Premium |
| 2021 | Policy templates | Current; GA Jul 2023 |
| 2022 | Authentication strengths | Current; GA May 2023 |
| 2022 | Filters for applications | Current; GA Jan 2024 |
| 2023 | Token protection | Current; GA on Windows, macOS, iOS/iPadOS |
| 2023 | Protected actions | Current; GA Jul 2023 |
| 2023 | Strict location enforcement with CAE | Current, still labelled preview |
| 2023 | Global Secure Access | Current |
| 2024 | Insider risk condition | Current; GA Jul 2024 |
| 2024 | Authentication flows condition | Current, still labelled preview |
| 2025 | Optimization Agent | Current; GA Jul 2025 |
| 2025 | What If API | Current; GA Jul 2025 |
| 2026 | Phased rollout expands | Current (preview) |
| 2026 | Conditional Access for agent user accounts | Current (preview) |
| 2026 | External MFA | Current; GA Feb 2026 |

## 2016

### Per-app MFA and network locations

- From the deck: admins could require MFA for selected apps and include trusted network locations in the policy.
- Status today: Current. The Locations condition was renamed the Network assignment in 2024.

### Device-based Conditional Access

- From the deck: device state available as a condition.
- Status today: **DEPRECATED** as a condition. Microsoft Learn marks "Device state (deprecated)" and directs you to Filter for devices. The two cannot be used in the same policy. Requiring a compliant or hybrid joined device as a grant control is still current.

## 2017

### SPO and EXO restrictions for unmanaged devices

- From the deck: first glimpse at session policies.
- Status today: Current, as the "Use app enforced restrictions" session control.

### Unified Conditional Access experience

- From the deck: one combined experience, which also brought in Azure AD Identity Protection.
- Status today: Current. Risk conditions from ID Protection are still evaluated in Conditional Access.

### Approved client apps

- From the deck: listed as a 2017 feature. The description on the slide ("Separate MFA and device policy experiences combined into one interface") reads like it belongs to the unified experience item above, so it is not repeated here as a description of this control.
- Status today: **DEPRECATED**. Since 30 Jun 2026, policies using Require approved client app are read-only (they can be disabled or deleted, not created or edited) and still enforce. Use Require app protection policy.

## 2018

### Conditional Access App Control

- From the deck: integration with Microsoft Cloud App Security (now Microsoft Defender for Cloud Apps).
- Status today: Current session control.

### What If tool

- From the deck: simulate policy results.
- Status today: Current. It now runs on the What If evaluation API; the older experience is legacy.

## 2019

### Report-only mode

- From the deck: see the policy result without enforcement.
- Status today: Current. Users are not prompted in report-only, so it cannot prove they can complete interactive controls.

### Insights and reporting workbook

- From the deck: out-of-the-box admin summaries of Conditional Access.
- Status today: Current. It and per-policy reporting replaced the Overview Monitoring tab, which was **RETIRED** by 1 Aug 2025.

### Session options

- From the deck: sign-in frequency and persistent browser session controls.
- Status today: Current. "Every time" was added in 2022 and "Every time strict" (preview) in 2026.

## 2020

### Continuous access evaluation

- From the deck: react quickly to events such as account disablement or a location change.
- Status today: Current. The tenant-level CAE setting was **RETIRED** in 2022 and moved into Conditional Access session controls.

## 2021

### Authentication contexts

- From the deck: invoke Conditional Access during an in-app experience.
- Status today: Current. Used by SharePoint sites, PIM activation and protected actions.

### Workload identities

- From the deck: location-based block policies for owned service principals.
- Status today: Current. Block is the only grant control; service principal risk is also available as a condition. Requires Workload Identities Premium.

### Policy templates

- From the deck: "They're ok."
- Status today: Current. Generally available since Jul 2023; agent and policy plan templates were added in 2025 and 2026.

## 2022

### Authentication strengths

- From the deck: require specific types of MFA instead of any method that satisfies MFA.
- Status today: Current. Preview Oct 2022, GA May 2023. Now Microsoft's recommended way to require MFA. Not supported with external MFA or for the Account onboarding and recovery user action.

### Filters for applications

- From the deck: target applications dynamically using custom security attributes.
- Status today: Current. GA Jan 2024.

## 2023

### Token protection

- From the deck: binding refresh tokens to the device.
- Status today: Current. GA on Windows, macOS and iOS/iPadOS; web apps that access Azure Resource Manager are in preview.

### Protected actions

- From the deck: Conditional Access when sensitive operations happen.
- Status today: Current. GA Jul 2023.

### Strict location enforcement with CAE

- From the deck: rapidly invalidate supported sessions when the network location changes.
- Status today: Current, still labelled preview on Microsoft Learn.

### Global Secure Access

- From the deck: Entra becomes more than an identity brand.
- Status today: Current. Compliant network checks, security profiles, and (2026 previews) sign-in every time for Private Access all run through Conditional Access.

## 2024

### Insider risk

- From the deck: Purview adaptive protection.
- Status today: Current condition. GA Jul 2024.

### Authentication flows conditions

- From the deck: control device code flow and authentication transfer.
- Status today: Current, with the condition still labelled preview on Microsoft Learn. Microsoft-managed policies now block device code flow by default.

## 2025

### Optimization Agent

- From the deck: first Microsoft agent for Conditional Access.
- Status today: Current. GA Jul 2025.

### What If API

- From the deck: Microsoft Graph query capability.
- Status today: Current. GA Jul 2025.

## 2026

### Phased rollout expands

- From the deck: support for any eligible report-only policy.
- Status today: Current (preview).

### Conditional Access for agent user accounts

- From the deck: needs an additional license.
- Status today: Current (preview). Microsoft Learn lists Microsoft 365 E7 or Microsoft Agent 365 for agent targeting.

### External MFA

- From the deck: supersedes custom controls.
- Status today: Current. GA Feb 2026. Custom controls are **DEPRECATED**: no new or edited custom controls from Sep 2026, full retirement early 2027.

## What does Conditional Access really protect?

From the closing slides of the deck.

### Cloud app, also called target resource

The tenant-local service principal that represents the OAuth resource server which is the intended audience of the access token.

### The three tokens

| Token | Where it goes | What it is for |
|---|---|---|
| Access token | Sent to the resource | Its audience and claims describe the access that was granted |
| ID token | Sent to the client | Describes the signed-in user; not used to call an API |
| Refresh token / PRT | Used with Microsoft Entra ID | Requests new tokens; not presented to the resource |

## Notes on this conversion

- Slides 1 to 4 and 19 are title, speaker and divider slides and carry no history content. Slide 4 ("World history" beside "Entra history") is a visual with no further text.
- Screenshots on the slides are not reproduced.
- Deprecated and retired items are marked in bold capitals so they are not mistaken for current guidance.
