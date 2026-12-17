import assert from "node:assert/strict";
import { fetchGitHubTemplates } from "../src/lib/github-templates";

const file = {
  name: "session-only.json",
  path: "Policies/session-only.json",
  download_url: "https://raw.githubusercontent.com/example/policies/main/session-only.json",
  type: "file" as const,
};
const powershellPolicy = {
  DisplayName: "Session-only policy",
  State: "enabledForReportingButNotEnforced",
  Conditions: {
    Users: {
      IncludeUsers: ["All"],
      ExcludeUsers: [],
      IncludeGroups: [],
      ExcludeGroups: [],
      IncludeRoles: [],
      ExcludeRoles: [],
      IncludeGuestsOrExternalUsers: {},
      ExcludeGuestsOrExternalUsers: {},
    },
    Applications: {
      IncludeApplications: ["All"],
      ExcludeApplications: [],
      IncludeUserActions: [],
    },
    ClientAppTypes: ["all"],
  },
  GrantControls: {
    Operator: "OR",
    BuiltInControls: [],
    CustomAuthenticationFactors: [],
    TermsOfUse: [],
    AuthenticationStrength: {},
  },
  SessionControls: {
    SignInFrequency: {
      IsEnabled: true,
      Value: 1,
      Type: "days",
      FrequencyInterval: "timeBased",
      AuthenticationType: "primaryAndSecondaryAuthentication",
    },
    PersistentBrowser: {},
    CloudAppSecurity: {},
  },
};

const originalFetch = globalThis.fetch;

async function main() {
  try {
    globalThis.fetch = async (input) => {
      const url = String(input);
      if (url.startsWith("https://api.github.com/")) {
        return new Response(JSON.stringify([file]), { status: 200 });
      }
      if (url === file.download_url) {
        return new Response(JSON.stringify(powershellPolicy), { status: 200 });
      }
      throw new Error(`Unexpected fetch URL: ${url}`);
    };

    const result = await fetchGitHubTemplates("example/policies");
    assert.equal(result.error, undefined);
    assert.equal(result.templates.length, 1);
    const template = result.templates[0];
    assert.equal(template.controlType, "SESSION");
    assert.equal(template.fingerprint.targetsGuests, undefined);
    assert.equal(template.fingerprint.sessionSignInFrequency, true);
    assert.equal(template.fingerprint.sessionPersistentBrowser, undefined);
    assert.equal(template.fingerprint.sessionCloudAppSecurity, undefined);
    assert.equal(template.deploymentJson.grantControls, undefined);
  } finally {
    globalThis.fetch = originalFetch;
  }
}

main().catch((error: unknown) => {
  console.error(error);
  process.exitCode = 1;
});
