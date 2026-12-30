/**
 * MSAL Authentication Configuration
 *
 * Configures Microsoft Authentication Library for reading
 * Conditional Access policies from any Entra ID tenant.
 */

import { Configuration, LogLevel, RedirectRequest } from "@azure/msal-browser";

// The client ID for a multi-tenant SPA (register in Entra ID → App registrations)
// Override via NEXT_PUBLIC_MSAL_CLIENT_ID env var if you fork this project
const CLIENT_ID =
  process.env.NEXT_PUBLIC_MSAL_CLIENT_ID || "65b4183c-d528-495f-bec8-341a5f434701";

// Auto-detect redirect URI at runtime so it works on both localhost and GitHub Pages
const REDIRECT_URI =
  typeof window !== "undefined"
    ? window.location.origin + (window.location.pathname.replace(/\/+$/, "") || "")
    : process.env.NEXT_PUBLIC_MSAL_REDIRECT_URI ?? "http://localhost:3000";

export const msalConfig: Configuration = {
  auth: {
    clientId: CLIENT_ID,
    authority: "https://login.microsoftonline.com/common",
    redirectUri: REDIRECT_URI,
  },
  cache: {
    cacheLocation: "sessionStorage",
  },
  system: {
    loggerOptions: {
      loggerCallback: (level, message, containsPii) => {
        if (containsPii) return;
        switch (level) {
          case LogLevel.Error:
            console.error(message);
            break;
          case LogLevel.Warning:
            console.warn(message);
            break;
          case LogLevel.Info:
            // console.info(message);
            break;
          case LogLevel.Verbose:
            // console.debug(message);
            break;
        }
      },
      logLevel: LogLevel.Warning,
    },
  },
};

// ─── Graph Permission Scopes ─────────────────────────────────────────────────
// These are the delegated permissions needed to read CA policies and resolve
// the service principals / named locations they reference.

export const graphScopes = {
  /** Read Conditional Access policies */
  policyRead: "Policy.Read.All",
  /** Read tenant-wide Conditional Access settings */
  policySettingsRead: "Policy.Read.ConditionalAccess",
  /** Read service principal metadata (to describe excluded apps) */
  applicationRead: "Application.Read.All",
  /** Read directory objects (groups, roles, users referenced in policies) */
  directoryRead: "Directory.Read.All",
  /** Read PIM-eligible role assignments for the CIS admin role controls */
  roleEligibilityRead: "RoleEligibilitySchedule.Read.Directory",
  /** Read sign-in logs, to find apps with no service principal */
  auditLogRead: "AuditLog.Read.All",
};

/**
 * AuditLog.Read.All is deliberately absent: it needs admin consent and Entra ID
 * P1, so asking up front blocks the whole analysis in tenants that can't grant
 * it. Requested incrementally when the scan is switched on.
 */
const baseScopes = [
  graphScopes.policyRead,
  graphScopes.policySettingsRead,
  graphScopes.applicationRead,
  graphScopes.directoryRead,
  graphScopes.roleEligibilityRead,
];

export function scopesFor(includeSignInLogs: boolean): string[] {
  return includeSignInLogs ? [...baseScopes, graphScopes.auditLogRead] : [...baseScopes];
}

export const loginRequest: RedirectRequest = { scopes: [...baseScopes] };

export const graphTokenRequest = {
  scopes: ["https://graph.microsoft.com/.default"],
};

/**
 * A response MSAL didn't consume makes its `isInPopup()` preflight true, after
 * which every `acquireTokenSilent` fails with `block_nested_popups` for the
 * session. Both hash and query - MSAL supports a hybrid response format.
 */
export function hasAuthResponseInUrl(hash: string, search: string): boolean {
  const hashParams = new URLSearchParams(hash.replace(/^#/, ""));
  if (hashParams.has("state")) return true;
  const queryParams = new URLSearchParams(search.replace(/^\?/, ""));
  return queryParams.has("state");
}
