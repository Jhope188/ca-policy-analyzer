/**
 * Family of Client IDs (FOCI) Database
 * Source: Secureworks research (https://github.com/secureworks/family-of-client-ids-research)
 *         EntraScopes.com (Fabian Bader & Dirk-jan Mollema)
 *
 * FOCI is a client token-sharing mechanism. Catalog membership does not prove
 * token redemption, effective policy scope, or a Conditional Access bypass.
 */

export interface FociApp {
  appId: string;
  displayName: string;
  isFoci: boolean;
  isPublicClient: boolean;
  caBypassCount?: number; // Historical research count; absent means not assessed.
  description: string;
}

/**
 * Known FOCI family members, reconciled with EntraScopes on December 16, 2026.
 * Client and resource IDs may overlap, but policy resource exclusions do not
 * establish that every family client or resource is excluded.
 */
export const FOCI_APPS: FociApp[] = [
  {
    appId: "1fec8e78-bce4-4aaf-ab1b-5451cc387264",
    displayName: "Microsoft Teams",
    isFoci: true,
    isPublicClient: true,
    caBypassCount: 1,
    description: "Teams client. Historical research includes a Device Management Service finding; verify current applicability.",
  },
  {
    appId: "d3590ed6-52b3-4102-aeff-aad2292ab01c",
    displayName: "Microsoft Office",
    isFoci: true,
    isPublicClient: true,
    caBypassCount: 1,
    description: "Office hub app with a broad published resource footprint.",
  },
  {
    appId: "27922004-5251-4030-b22d-91ecd9a37ea4",
    displayName: "Outlook Mobile",
    isFoci: true,
    isPublicClient: true,
    caBypassCount: 1,
    description: "Outlook mobile client - 126 resources, 245 scopes. Broad email and calendar access.",
  },
  {
    appId: "4e291c71-d680-4d0e-9640-0a3358e31177",
    displayName: "PowerApps",
    isFoci: true,
    isPublicClient: true,
    caBypassCount: 1,
    description: "Power Apps mobile - 104 resources, 133 scopes. Access to Dataverse and Power Platform.",
  },
  {
    appId: "d326c1ce-6cc6-4de2-bebc-4591e5e13ef0",
    displayName: "SharePoint",
    isFoci: true,
    isPublicClient: true,
    caBypassCount: 1,
    description: "SharePoint client - 59 resources, 79 scopes. Full SharePoint and OneDrive access.",
  },
  {
    appId: "ab9b8c07-8f02-4f72-87fa-80105867a763",
    displayName: "OneDrive SyncEngine",
    isFoci: true,
    isPublicClient: true,
    caBypassCount: 1,
    description: "OneDrive sync client - 86 resources, 95 scopes. File sync and storage access.",
  },
  {
    appId: "af124e86-4e96-495a-b70a-90f90ab96707",
    displayName: "OneDrive iOS App",
    isFoci: true,
    isPublicClient: true,
    caBypassCount: 1,
    description: "OneDrive iOS - 47 resources, 69 scopes.",
  },
  {
    appId: "b26aadf8-566f-4478-926f-589f601d9c74",
    displayName: "OneDrive",
    isFoci: true,
    isPublicClient: true,
    caBypassCount: 1,
    description: "OneDrive client - 105 resources, 121 scopes.",
  },
  {
    appId: "c0d2a505-13b8-4ae0-aa9e-cddd5eab0b12",
    displayName: "Microsoft Power BI",
    isFoci: true,
    isPublicClient: true,
    caBypassCount: 1,
    description: "Power BI client - 96 resources, 104 scopes. Data analytics and dashboard access.",
  },
  {
    appId: "4813382a-8fa7-425e-ab75-3b753aab3abb",
    displayName: "Microsoft Authenticator App",
    isFoci: true,
    isPublicClient: true,
    caBypassCount: 3,
    description: "Authenticator - 144 resources, 166 scopes. Known scope-based bypass for UserAuthenticationMethod.Read.",
  },
  {
    appId: "0ec893e0-5785-4de6-99da-4ed124e5296c",
    displayName: "Microsoft 365 Copilot",
    isFoci: true,
    isPublicClient: true,
    caBypassCount: 0,
    description: "M365 Copilot - 50 resources, 132 scopes. AI assistant with broad access.",
  },
  {
    appId: "57fcbcfa-7cee-4eb1-8b25-12d2030b4ee0",
    displayName: "Microsoft Flow Mobile",
    isFoci: true,
    isPublicClient: true,
    caBypassCount: 1,
    description: "Power Automate mobile - 60 resources, 65 scopes. Workflow automation access.",
  },
  {
    appId: "66375f6b-983f-4c2c-9701-d680650f588f",
    displayName: "Microsoft Planner",
    isFoci: true,
    isPublicClient: true,
    caBypassCount: 1,
    description: "Planner client - 63 resources, 73 scopes. Task and project management.",
  },
  {
    appId: "9ba1a5c7-f17a-4de9-a1f1-6178c8d51223",
    displayName: "Microsoft Intune Company Portal",
    isFoci: true,
    isPublicClient: true,
    caBypassCount: 3,
    description: "Intune Portal - 127 resources, 133 scopes. Device enrollment bypasses compliant device requirement.",
  },
  {
    appId: "22098786-6e16-43cc-a27d-191a01a1e3b5",
    displayName: "Microsoft To-Do client",
    isFoci: true,
    isPublicClient: true,
    caBypassCount: 1,
    description: "To-Do client - 67 resources, 75 scopes.",
  },
  {
    appId: "0922ef46-e1b9-4f7e-9134-9ad00547eb41",
    displayName: "Loop",
    isFoci: true,
    isPublicClient: true,
    caBypassCount: 0,
    description: "Microsoft Loop - 16 resources, 57 scopes. Collaborative workspace.",
  },
  {
    appId: "26a7ee05-5602-4d76-a7ba-eae8b7b67941",
    displayName: "Windows Search",
    isFoci: true,
    isPublicClient: true,
    caBypassCount: 1,
    description: "Windows Search - 294 resources, 310 scopes. Very broad resource access for indexing.",
  },
  {
    appId: "f44b1140-bc5e-48c6-8dc0-5cf5a53c0e34",
    displayName: "Microsoft Edge",
    isFoci: true,
    isPublicClient: true,
    caBypassCount: 1,
    description: "Edge browser - 65 resources, 85 scopes.",
  },
  {
    appId: "e9c51622-460d-4d3d-952d-966a5b1da34c",
    displayName: "Microsoft Edge",
    isFoci: true,
    isPublicClient: true,
    caBypassCount: 0,
    description: "Edge browser (alternate ID) - 20 resources, 30 scopes.",
  },
  {
    appId: "57336123-6e14-4acc-8dcf-287b6088aa28",
    displayName: "Microsoft Whiteboard Client",
    isFoci: true,
    isPublicClient: true,
    description: "Whiteboard client; bypass applicability has not been assessed.",
  },
  {
    appId: "598ab7bb-a59c-4d31-ba84-ded22c220dbd",
    displayName: "Designer App",
    isFoci: true,
    isPublicClient: false,
    description: "Designer confidential client; bypass applicability has not been assessed.",
  },
  {
    appId: "82864fa0-ed49-4711-8395-a0e6003dca1f",
    displayName: "Microsoft Edge MSAv2",
    isFoci: true,
    isPublicClient: true,
    description: "Edge MSAv2 client; bypass applicability has not been assessed.",
  },
  {
    appId: "ecd6b820-32c2-49b6-98a6-444530e5a77a",
    displayName: "Microsoft Edge",
    isFoci: true,
    isPublicClient: true,
    description: "Edge client; bypass applicability has not been assessed.",
  },
  {
    appId: "cf36b471-5b44-428c-9ce7-313bf84528de",
    displayName: "Microsoft Bing Search",
    isFoci: true,
    isPublicClient: true,
    caBypassCount: 0,
    description: "Bing Search - 8 resources, 17 scopes.",
  },
  {
    appId: "844cca35-0656-46ce-b636-13f48b0eecbd",
    displayName: "Microsoft Stream Mobile Native",
    isFoci: true,
    isPublicClient: true,
    caBypassCount: 0,
    description: "Stream mobile - 7 resources, 9 scopes. Video streaming access.",
  },
  {
    appId: "87749df4-7ccf-48f8-aa87-704bad0e0e16",
    displayName: "Microsoft Teams - Device Admin Agent",
    isFoci: true,
    isPublicClient: true,
    caBypassCount: 0,
    description: "Teams device agent - 4 resources. Used for Teams Room devices.",
  },
  {
    appId: "a569458c-7f2b-45cb-bab9-b7dee514d112",
    displayName: "Yammer iPhone",
    isFoci: true,
    isPublicClient: true,
    caBypassCount: 0,
    description: "Yammer/Viva Engage iOS - 14 resources, 22 scopes.",
  },
  {
    appId: "e9cee14e-f26a-4349-886f-10048e3ef4b8",
    displayName: "Yammer Android",
    isFoci: true,
    isPublicClient: true,
    caBypassCount: 0,
    description: "Yammer/Viva Engage Android - 13 resources, 18 scopes.",
  },
  {
    appId: "b87b6fc6-536c-411d-9005-110ee6db77dc",
    displayName: "Yammer iPad",
    isFoci: true,
    isPublicClient: true,
    caBypassCount: 0,
    description: "Yammer/Viva Engage iPad - 12 resources, 17 scopes.",
  },
  {
    appId: "c1c74fed-04c9-4704-80dc-9f79a2e515cb",
    displayName: "Yammer Web",
    isFoci: true,
    isPublicClient: false,
    caBypassCount: 0,
    description: "Yammer/Viva Engage web - 18 resources, 28 scopes.",
  },
  {
    appId: "a40d7d7d-59aa-447e-a655-679a4107e548",
    displayName: "Accounts Control UI",
    isFoci: true,
    isPublicClient: true,
    caBypassCount: 0,
    description: "Accounts Control - 15 resources, 19 scopes. Account management UI.",
  },
  {
    appId: "a670efe7-64b6-454f-9ae9-4f1cf27aba58",
    displayName: "Microsoft Lists App on Android",
    isFoci: true,
    isPublicClient: true,
    caBypassCount: 0,
    description: "Lists Android - 11 resources, 23 scopes.",
  },
  {
    appId: "540d4ff4-b4c0-44c1-bd06-cab1782d582a",
    displayName: "ODSP Mobile Lists App",
    isFoci: true,
    isPublicClient: true,
    caBypassCount: 0,
    description: "SharePoint Lists mobile - 9 resources, 27 scopes.",
  },
  {
    appId: "dd47d17a-3194-4d86-bfd5-c6ae6f5651e3",
    displayName: "Microsoft Defender for Mobile",
    isFoci: true,
    isPublicClient: true,
    caBypassCount: 0,
    description: "Defender mobile - 6 resources, 11 scopes.",
  },
  {
    appId: "f05ff7c9-f75a-4acd-a3b5-f4b6a870245d",
    displayName: "SharePoint Android",
    isFoci: true,
    isPublicClient: true,
    caBypassCount: 1,
    description: "SharePoint Android - 79 resources, 98 scopes.",
  },
  {
    appId: "d7b530a4-7680-4c23-a8bf-c52c121d2e87",
    displayName: "Microsoft Edge Enterprise New Tab Page",
    isFoci: true,
    isPublicClient: true,
    caBypassCount: 0,
    description: "Edge NTP - 13 resources, 44 scopes.",
  },
  {
    appId: "e9b154d0-7658-433b-bb25-6b8e0a8a7c59",
    displayName: "Outlook Lite",
    isFoci: true,
    isPublicClient: true,
    caBypassCount: 0,
    description: "Outlook Lite - 7 resources, 24 scopes. Lightweight email client.",
  },
  {
    appId: "cab96880-db5b-4e15-90a7-f3f1d62ffe39",
    displayName: "Microsoft Defender Platform",
    isFoci: true,
    isPublicClient: true,
    caBypassCount: 0,
    description: "Defender Platform - 5 resources, 9 scopes.",
  },
  {
    appId: "be1918be-3fe3-4be9-b32b-b542fc27f02e",
    displayName: "M365 Compliance Drive Client",
    isFoci: true,
    isPublicClient: true,
    caBypassCount: 0,
    description: "Compliance Drive - 3 resources. DLP and compliance access.",
  },
  {
    appId: "8ec6bc83-69c8-4392-8f08-b3c986009232",
    displayName: "Microsoft Teams-T4L",
    isFoci: true,
    isPublicClient: true,
    caBypassCount: 0,
    description: "Teams for Education - 14 resources, 23 scopes.",
  },
  {
    appId: "eb20f3e3-3dce-4d2c-b721-ebb8d4414067",
    displayName: "Managed Meeting Rooms",
    isFoci: true,
    isPublicClient: false,
    caBypassCount: 0,
    description: "Meeting Rooms - 10 resources, 22 scopes. Teams Room management.",
  },
  {
    appId: "14638111-3389-403d-b206-a6a71d9f8f16",
    displayName: "Copilot App",
    isFoci: true,
    isPublicClient: true,
    caBypassCount: 0,
    description: "Copilot App - 5 resources, 21 scopes.",
  },
  {
    appId: "038ddad9-5bbe-4f64-b0cd-12434d1e633b",
    displayName: "ZTNA Network Access Client",
    isFoci: true,
    isPublicClient: true,
    caBypassCount: 1,
    description: "Global Secure Access client - 2 resources, 5 scopes.",
  },
  {
    appId: "760282b4-0cfc-4952-b467-c8e0298fee16",
    displayName: "ZTNA Network Access Client -- Private",
    isFoci: true,
    isPublicClient: true,
    caBypassCount: 1,
    description: "GSA Private Access - 2 resources, 5 scopes.",
  },
  {
    appId: "d5e23a82-d7e1-4886-af25-27037a0fdc2a",
    displayName: "ZTNA Network Access Client -- M365",
    isFoci: true,
    isPublicClient: true,
    caBypassCount: 1,
    description: "GSA M365 Access - 3 resources, 6 scopes.",
  },
  {
    appId: "ca01d00c-bfd6-46d6-ae7d-be5b5267d037",
    displayName: "ZTNA Policy Service Client",
    isFoci: true,
    isPublicClient: false,
    caBypassCount: 0,
    description: "GSA Policy Service - 4 resources, 7 scopes.",
  },
  {
    appId: "cde6adac-58fd-4b78-8d6d-9beaf1b0d668",
    displayName: "Global Secure Access Client",
    isFoci: true,
    isPublicClient: false,
    caBypassCount: 0,
    description: "GSA Client - 5 resources, 8 scopes.",
  },
  {
    appId: "00b41c95-dab0-4487-9791-b9d2c32c80f2",
    displayName: "Office 365 Management",
    isFoci: true,
    isPublicClient: true,
    caBypassCount: 1,
    description: "O365 Management - 91 resources, 113 scopes.",
  },
];

/**
 * FOCI App ID lookup map for O(1) access
 */
export const FOCI_APP_MAP = new Map<string, FociApp>(
  FOCI_APPS.map((app) => [app.appId.toLowerCase(), app])
);

/**
 * Check if an app ID belongs to the FOCI family
 */
export function isFociApp(appId: string): boolean {
  return FOCI_APP_MAP.get(appId.toLowerCase())?.isFoci === true;
}

/**
 * Get FOCI app details
 */
export function getFociApp(appId: string): FociApp | undefined {
  return FOCI_APP_MAP.get(appId.toLowerCase());
}

/**
 * Get other catalogued family members, not a guarantee of token redemption.
 */
export function getFociFamily(appId: string): FociApp[] {
  if (!isFociApp(appId)) return [];
  return FOCI_APPS.filter((a) => a.isFoci && a.appId.toLowerCase() !== appId.toLowerCase());
}
