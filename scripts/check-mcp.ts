import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { createHash } from "node:crypto";
import { execFileSync } from "node:child_process";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport, getDefaultEnvironment } from "@modelcontextprotocol/sdk/client/stdio.js";
import { z } from "zod";
import mcpPackage from "../packages/mcp/package.json";
import { getMcpInstructions, MCP_CLIENTS, MCP_PACKAGE_SPEC } from "../src/data/mcp-installation";
import { POLICY_TEMPLATES } from "../src/data/policy-templates";
import { analyzeExport, draftPolicy } from "../packages/mcp/src/server";
import { searchConditionalAccessHistory as searchHistory } from "../src/data/conditional-access-history";
import { runNpm } from "./run-npm.mjs";

const record = z.record(z.string(), z.unknown());
function readJson(result: Awaited<ReturnType<Client["callTool"]>>): unknown {
  assert.ok(Array.isArray(result.content));
  const text = z.object({ type: z.literal("text"), text: z.string() }).parse(result.content[0]);
  return JSON.parse(text.text);
}
for (const client of MCP_CLIENTS) {
  for (const platform of ["macos", "windows"] as const) {
    const setup = getMcpInstructions(client.value, platform);
    if (client.value === "chatgpt") {
      assert.equal(setup.configuration, null);
      assert.match(setup.next, /HTTPS MCP endpoint/);
      continue;
    }
    assert.notEqual(setup.configuration, null);
    assert.ok(setup.configuration);
    if (client.value === "claude-code") {
      assert.match(setup.configuration, /claude mcp add --scope user/);
      assert.match(setup.configuration, platform === "windows"
        ? /-- cmd \/c npx -y capolicyanalyzer-mcp$/ : /-- npx -y capolicyanalyzer-mcp$/);
    } else {
      const config = record.parse(JSON.parse(setup.configuration));
      const servers = record.parse(config[client.value === "vscode" ? "servers" : "mcpServers"]);
      const entry = z.object({ command: z.string(), args: z.array(z.string()), type: z.string().optional() }).parse(servers.capolicyanalyzer);
      assert.equal(entry.command, platform === "windows" ? "cmd" : "npx");
      assert.deepEqual(entry.args, platform === "windows" ? ["/c", "npx", "-y", MCP_PACKAGE_SPEC] : ["-y", MCP_PACKAGE_SPEC]);
      assert.equal(entry.type, client.value === "vscode" ? "stdio" : undefined);
      if (client.value === "deepseek-cline") {
        assert.equal(record.parse(servers.capolicyanalyzer).disabled, false);
        assert.deepEqual(record.parse(servers.capolicyanalyzer).autoApprove, []);
      }
    }
  }
}
for (const template of POLICY_TEMPLATES) {
  const draft = draftPolicy(template.id);
  assert.equal(draft.policy.state, "enabledForReportingButNotEnforced");
  assert.equal(template.deploymentJson.state, "disabled");
  assert.ok(draft.policy.conditions);
  if (JSON.stringify(draft.policy).includes("PLACEHOLDER_")) assert.ok(draft.unresolvedPlaceholders.length > 0);
}
assert.throws(() => draftPolicy("not-a-template"), /Unknown template/);
const reportHistory = searchHistory("Report Only", 2019);
assert.equal(reportHistory.total, 1);
assert.equal(reportHistory.entries[0].feature, "Report-only mode");
assert.match(reportHistory.evidenceBoundary, /speaker recollection, not official release dates/);
assert.equal(searchHistory("", 2023).total, 4);
assert.equal(searchHistory("report-only", 2022).total, 0);
assert.equal(searchHistory("nonexistent feature").total, 0);
assert.equal(searchHistory("", 2023, 1).entries.length, 1);
assert.throws(() => searchHistory("", 2015), /History year/);
assert.throws(() => searchHistory("", undefined, 0), /History result limit/);
const assistiveHistory = searchHistory("assistive agent");
assert.equal(assistiveHistory.entries[0].evidenceDate, "2026-12-15");
assert.match(assistiveHistory.entries[0].dateMeaning ?? "", /not a verified feature release date/);
assert.throws(() => analyzeExport({ policies: [] }));
assert.throws(() => analyzeExport({ policyResults: [] }), /raw CA/);
assert.throws(() => analyzeExport({ policies: [{ id: "bad", displayName: "Invalid", state: "unknown" }] }), /valid state/);
const agent = {
  id: "agent-policy", displayName: "Agent-only policy", state: "enabled",
  conditions: {
    users: { includeUsers: ["None"], excludeUsers: [], includeGroups: [], excludeGroups: [], includeRoles: [], excludeRoles: [] },
    applications: { includeApplications: ["All"], excludeApplications: [], includeUserActions: [] },
    clientApplications: {
      includeServicePrincipals: [], excludeServicePrincipals: [],
      includeAgentIdServicePrincipals: ["All"], excludeAgentIdServicePrincipals: [],
    },
    clientAppTypes: ["all"], agentIdRiskLevels: "high",
  },
  grantControls: { operator: "OR", builtInControls: ["block"] },
};
const payload = {
  policies: [agent],
  licenses: { hasEntraIdP1: true, hasEntraIdP2: true, hasIntunePlan1: true, hasWorkloadIdPremium: true, hasAgent365: true },
};
const analysis = (() => {
  const originalFetch = globalThis.fetch;
  try {
    globalThis.fetch = () => { throw new Error("Export analysis must not make network requests."); };
    return analyzeExport(payload);
  } finally {
    globalThis.fetch = originalFetch;
  }
})();
assert.throws(() => analyzeExport({ ...payload, licenses: { hasAgent365: true } }), /hasEntraIdP1/);
assert.equal(analyzeExport({
  ConditionalAccessPolicies: { Value: [agent] },
  Licenses: {
    HasEntraIdP1: true, HasEntraIdP2: true, HasIntunePlan1: true,
    HasWorkloadIdPremium: true, HasAgent365: true,
  },
}).analysis.policyResults.length, 1);
assert.equal(analysis.analysis.policyResults.length, 1);
assert.equal(analysis.analysis.findings.some((finding) => /break.?glass/i.test(finding.title)), false);
assert.equal(analysis.analysis.exclusionFindings.some((finding) => /break.?glass/i.test(finding.exclusion.title)), false);
assert.equal(analysis.analysis.policyResults[0].findings.some((finding) => /Agent 365/.test(finding.title)), false);
const customControlAnalysis = analyzeExport({
  ...payload,
  policies: [{
    ...agent,
    state: "disabled",
    grantControls: { ...agent.grantControls, customAuthenticationFactors: ["legacy-control-id"] },
  }],
});
assert.ok(customControlAnalysis.analysis.findings.some((finding) =>
  finding.severity === "info" && finding.title === "Legacy custom controls - review External MFA migration" &&
  /disabled.*legacy-control-id/.test(finding.description)));
const assistiveAnalysis = analyzeExport({
  ...payload,
  policies: [{
    ...agent,
    id: "assistive-policy",
    conditions: {
      ...agent.conditions,
      users: { ...agent.conditions.users, includeUsers: ["All"] },
      clientApplications: undefined,
      agentContext: { includeAgentContexts: ["allAgentAssistedFlows"], excludeAgentContexts: [] },
    },
  }],
});
assert.ok(assistiveAnalysis.analysis.findings.some((finding) =>
  finding.title === "Assistive agents: Review agent-context policy" && finding.severity === "info"));

const deviceCodePolicy = {
  ...agent,
  id: "device-code",
  conditions: {
    ...agent.conditions,
    agentIdRiskLevels: undefined,
    users: { ...agent.conditions.users, includeUsers: ["All"], excludeGroups: ["teams-group"] },
    clientApplications: undefined,
    authenticationFlows: { transferMethods: "deviceCodeFlow" },
  },
};
const platformBlockPolicy = {
  ...deviceCodePolicy,
  id: "unknown-platforms",
  conditions: {
    ...deviceCodePolicy.conditions,
    users: { ...deviceCodePolicy.conditions.users, includeUsers: ["All"], excludeGroups: [] },
    authenticationFlows: undefined,
    platforms: { includePlatforms: ["all"], excludePlatforms: ["android", "linux"] },
  },
};
const teamsDirectoryObjects = [
  { id: "teams-group", displayName: "Teams Rooms Accounts", groupTypes: ["DynamicMembership"], membershipRule: '(user.department -eq "Rooms")' },
];
const deviceCodeAnalysis = analyzeExport({
  ...payload,
  policies: [deviceCodePolicy, platformBlockPolicy],
  directoryObjects: teamsDirectoryObjects,
});
const deviceFindings = deviceCodeAnalysis.analysis.findings.filter((finding) => finding.category === "Device Code and Teams");
assert.equal(deviceFindings.length, 2);
assert.match(deviceFindings[0].description, /dynamic user rule/);
assert.match(deviceFindings[1].description, /unknown platform/i);
assert.equal(deviceFindings[1].severity, "medium");
assert.match(deviceFindings[1].description, /Agent-only policy/);
const reportOnlyPlatformAnalysis = analyzeExport({
  ...payload,
  policies: [
    deviceCodePolicy,
    { ...platformBlockPolicy, state: "enabledForReportingButNotEnforced" },
  ],
  directoryObjects: teamsDirectoryObjects,
});
const reportOnlyPlatformFinding = reportOnlyPlatformAnalysis.analysis.findings.find((finding) =>
  finding.category === "Device Code and Teams" && /unknown-platform policy/i.test(finding.title));
assert.equal(reportOnlyPlatformFinding?.severity, "info");
const matchedPlatformAnalysis = analyzeExport({
  ...payload,
  policies: [
    { ...deviceCodePolicy, conditions: { ...deviceCodePolicy.conditions,
      users: { ...deviceCodePolicy.conditions.users, excludeGroups: ["teams-group", "other-group"] } } },
    { ...platformBlockPolicy, conditions: { ...platformBlockPolicy.conditions,
      users: { ...platformBlockPolicy.conditions.users, excludeGroups: ["TEAMS-GROUP"] } } },
  ],
  directoryObjects: [...teamsDirectoryObjects, { id: "other-group", displayName: "Other group", groupTypes: [] }],
});
assert.equal(matchedPlatformAnalysis.analysis.findings.filter((finding) =>
  finding.category === "Device Code and Teams" && /unknown-platform policy/i.test(finding.title)).length, 0);

const adminPortalPolicy = {
  ...agent,
  id: "admin-portals",
  conditions: {
    ...agent.conditions,
    agentIdRiskLevels: undefined,
    users: { ...agent.conditions.users, includeUsers: ["All"] },
    clientApplications: undefined,
    applications: {
      includeApplications: ["MicrosoftAdminPortals"],
      excludeApplications: ["00000002-0000-0000-c000-000000000000"],
      includeUserActions: [],
    },
  },
};
const adminPortalResult = analyzeExport({ ...payload, policies: [adminPortalPolicy] });
const appExclusion = adminPortalResult.analysis.findings.find((finding) =>
  finding.policyId === adminPortalPolicy.id && finding.category === "App Exclusion");
assert.equal(appExclusion?.severity, "info");
assert.match(appExclusion.title, /outside.*target scope/);

const fociId = "57336123-6e14-4acc-8dcf-287b6088aa28";
const fociPolicy = {
  ...adminPortalPolicy,
  conditions: {
    ...adminPortalPolicy.conditions,
    applications: { ...adminPortalPolicy.conditions.applications, includeApplications: ["All"], excludeApplications: [fociId] },
  },
};
const fociResult = analyzeExport({ ...payload, policies: [fociPolicy] }).analysis.findings
  .find((finding) => finding.category === "FOCI Token Sharing");
assert.equal(fociResult?.severity, "medium");
assert.match(fociResult.description, /does not establish that other family resources are excluded/);
const brociResult = analyzeExport({
  ...payload,
  signInApps: [{ appId: "74658136-14ec-4630-ad9b-26e160ff0fc6", signInCount: 1 }],
}).analysis.findings.find((finding) => finding.category === "Nested App Authentication");
assert.equal(brociResult?.severity, "info");
assert.match(brociResult.description, /fixed the specific Microsoft Graph bypass/);

const trustedLocations = [{
  id: "trusted-ip", displayName: "Corporate IPs", "@odata.type": "#microsoft.graph.ipNamedLocation",
  isTrusted: true, ipRanges: [{ cidrAddress: "192.0.2.0/24" }],
}];
const cisLocation = (locations: typeof trustedLocations) => analyzeExport({
  ...payload, namedLocations: locations,
}).analysis.cisResult?.controls.find((entry) => entry.control.id === "5.2.2.14")?.result;
assert.equal(cisLocation(trustedLocations)?.status, "pass");
assert.equal(cisLocation([])?.status, "fail");
assert.doesNotMatch(cisLocation(trustedLocations)?.detail ?? "", /report.only/i);

const guestRiskPolicy = {
  ...agent,
  id: "guest-risk-remediation",
  conditions: {
    ...agent.conditions,
    users: { ...agent.conditions.users, includeUsers: ["All"] },
    clientApplications: undefined,
    agentIdRiskLevels: undefined,
    userRiskLevels: ["high"],
  },
  grantControls: { operator: "AND", builtInControls: ["riskRemediation"] },
};
assert.equal(analyzeExport({ ...payload, policies: [guestRiskPolicy] }).analysis.findings
  .some((finding) => finding.category === "Risk Remediation"), true);

const termsPayload = {
  ...payload,
  policies: [{ ...agent, conditions: {
    ...agent.conditions,
    users: { ...agent.conditions.users, includeUsers: ["All"] },
    clientApplications: undefined,
    agentIdRiskLevels: undefined,
  },
    grantControls: { operator: "AND", builtInControls: [], termsOfUse: ["TERMS-ID"] } }],
  termsOfUseAgreements: [{ id: "terms-id", isPerDeviceAcceptanceRequired: true }],
};
assert.equal(analyzeExport(termsPayload).analysis.exclusionFindings.some((finding) =>
  finding.exclusion.id === "terms-of-use-per-device-enrollment"), true);
for (const agreements of [undefined, [{ id: "terms-id", isPerDeviceAcceptanceRequired: false }]]) {
  assert.equal(analyzeExport({ ...termsPayload, termsOfUseAgreements: agreements }).analysis.exclusionFindings.some((finding) =>
    finding.exclusion.id === "terms-of-use-per-device-enrollment"), false);
}
assert.throws(() => analyzeExport({ ...termsPayload, termsOfUseAgreements: {} }), /must be a collection/);
assert.throws(() => analyzeExport({ ...termsPayload,
  termsOfUseAgreements: [{ id: "terms-id", isPerDeviceAcceptanceRequired: "true" }],
}), /must be a boolean/);

async function main() {
  const root = process.cwd();
  const manifest = z.object({
    version: z.string(), artifact: z.string(), integrity: z.string(), sourceHashes: z.record(z.string(), z.string()),
  }).parse(JSON.parse(fs.readFileSync("public/mcp/manifest.json", "utf8")));
  assert.equal(manifest.version, mcpPackage.version);
  const tarball = path.join(root, "public/mcp", manifest.artifact);
  const digest = createHash("sha512").update(fs.readFileSync(tarball)).digest("base64");
  assert.equal(manifest.integrity, `sha512-${digest}`);
  const published = process.argv.includes("--published");
  if (published) {
    const registryIntegrity = runNpm([
      "view", `${mcpPackage.name}@${mcpPackage.version}`, "dist.integrity",
    ], { encoding: "utf8" }).trim();
    assert.equal(registryIntegrity, manifest.integrity, "Published package must match the validated tarball.");
  }
  const entries = execFileSync("tar", ["-tzf", tarball], { encoding: "utf8" }).trim().split(/\r?\n/);
  assert.ok(entries.includes("package/dist/index.js"));
  assert.ok(entries.includes("package/data/manifest.json"));
  assert.ok(entries.includes("package/data/THIRD_PARTY_NOTICES.txt"));
  assert.ok(entries.includes("package/LICENSE"));
  assert.equal(entries.some((entry) => /node_modules|\.env|src\/|fixtures|screenshots/.test(entry)), false);

  const temp = fs.mkdtempSync(path.join(os.tmpdir(), "capolicyanalyzer-mcp-test-"));
  const transport = new StdioClientTransport({
    command: process.execPath,
    args: [path.join(temp, "node_modules/capolicyanalyzer-mcp/dist/index.js")],
    stderr: "pipe",
  });
  const client = new Client({ name: "capolicyanalyzer-mcp-test", version: "1.0.0" });
  transport.stderr?.on("data", (data: Buffer) => process.stderr.write(data));
  try {
    runNpm(["install", "--prefix", temp, tarball, "--ignore-scripts", "--no-audit", "--no-fund"], {
      stdio: "pipe", timeout: 120_000,
    });
    await client.connect(transport);
    const instructions = client.getInstructions();
    assert.ok(instructions, "Installed MCP must advertise assistant routing instructions.");
    assert.match(instructions, /call search_history first/);
    assert.match(instructions, /call analyze_export .*before presenting findings/);
    assert.match(instructions, /use list_templates .*use draft_policy/);
    assert.match(instructions, /separate supplemental best-practice advice from engine-returned findings/);
    assert.match(instructions, /recollections, not verified official release dates/);
    const listed = await client.listTools();
    assert.deepEqual(listed.tools.map((tool) => tool.name).sort(), [
      "analyze_export", "draft_policy", "get_engine_status", "get_rule", "list_templates", "search_rules",
      "search_history",
    ].sort());
    assert.ok(listed.tools.every((tool) => tool.annotations?.readOnlyHint && tool.annotations?.destructiveHint === false));
    const status = record.parse(readJson(await client.callTool({ name: "get_engine_status" })));
    assert.equal(status.version, mcpPackage.version);
    assert.equal(status.tenantAccess, "none");
    const historicalResult = readJson(await client.callTool({
      name: "search_history", arguments: { query: "report only", year: 2019 },
    }));
    assert.deepEqual(historicalResult, {
      ...searchHistory("report only", 2019),
      sourceResource: "capolicyanalyzer://history",
    });
    const historical = z.object({ total: z.number(), entries: z.array(z.object({
      year: z.number(), feature: z.string(),
    })), evidenceBoundary: z.string() }).parse(historicalResult);
    assert.equal(historical.total, 1);
    assert.equal(historical.entries[0].year, 2019);
    assert.match(historical.evidenceBoundary, /not official release dates/);
    assert.deepEqual(status.sourceHashes, manifest.sourceHashes);
    const found = z.object({ total: z.number() }).parse(readJson(await client.callTool({
      name: "search_rules", arguments: { query: "approved", limit: 5 },
    })));
    assert.ok(found.total > 0);
    const rule = z.object({ severity: z.string(), docUrl: z.string() }).parse(readJson(await client.callTool({
      name: "get_rule", arguments: { id: "approved-client-app-retirement" },
    })));
    assert.equal(rule.severity, "info");
    assert.match(rule.docUrl, /migrate-approved-client-app/);
    assert.equal((await client.callTool({ name: "get_rule", arguments: { id: "invalid" } })).isError, true);
    assert.equal((await client.callTool({ name: "draft_policy", arguments: { templateId: "invalid" } })).isError, true);
    const templates = z.object({ total: z.number() }).parse(readJson(await client.callTool({
      name: "list_templates", arguments: { query: "", limit: 1 },
    })));
    assert.equal(templates.total, POLICY_TEMPLATES.length);
    const draft = z.object({ policy: z.object({ state: z.string() }) }).parse(readJson(await client.callTool({
      name: "draft_policy", arguments: { templateId: POLICY_TEMPLATES[0].id },
    })));
    assert.equal(draft.policy.state, "enabledForReportingButNotEnforced");
    const result = z.object({ analysis: z.object({ findings: z.array(z.object({ title: z.string() })) }) }).parse(readJson(await client.callTool({
      name: "analyze_export", arguments: { exportData: payload },
    })));
    assert.equal(result.analysis.findings.some((finding) => /break.?glass/i.test(finding.title)), false);
    const installedFociBroci = z.object({ analysis: z.object({ findings: z.array(z.object({
      category: z.string(), severity: z.string(), description: z.string(),
    })) }) }).parse(readJson(await client.callTool({
      name: "analyze_export", arguments: { exportData: {
        ...payload, policies: [fociPolicy],
        signInApps: [{ appId: "74658136-14ec-4630-ad9b-26e160ff0fc6", signInCount: 1 }],
      } },
    })));
    assert.equal(installedFociBroci.analysis.findings.find((finding) =>
      finding.category === "FOCI Token Sharing")?.severity, "medium");
    const installedBroci = installedFociBroci.analysis.findings.find((finding) =>
      finding.category === "Nested App Authentication");
    assert.equal(installedBroci?.severity, "info");
    assert.match(installedBroci.description, /does not establish that nested authentication was used/);
    const installedCisRisk = z.object({ analysis: z.object({
      findings: z.array(z.object({ category: z.string() })),
      cisResult: z.object({ controls: z.array(z.object({
        control: z.object({ id: z.string() }), result: z.object({ status: z.string(), detail: z.string() }),
      })) }),
    }) }).parse(readJson(await client.callTool({
      name: "analyze_export", arguments: { exportData: {
        ...payload, policies: [guestRiskPolicy], namedLocations: trustedLocations,
      } },
    })));
    const installedLocation = installedCisRisk.analysis.cisResult.controls
      .find((entry) => entry.control.id === "5.2.2.14")?.result;
    assert.equal(installedLocation?.status, "pass");
    assert.doesNotMatch(installedLocation.detail, /report.only/i);
    assert.equal(installedCisRisk.analysis.findings.some((f) => f.category === "Risk Remediation"), true);
    const termsResult = z.object({ analysis: z.object({ exclusionFindings: z.array(z.object({
      exclusion: z.object({ id: z.string(), severity: z.string() }),
    })) }) }).parse(readJson(await client.callTool({
      name: "analyze_export", arguments: { exportData: termsPayload },
    })));
    assert.equal(termsResult.analysis.exclusionFindings.find((finding) =>
      finding.exclusion.id === "terms-of-use-per-device-enrollment")?.exclusion.severity, "high");
    assert.equal((await client.callTool({ name: "analyze_export", arguments: {
      exportData: { ...termsPayload, termsOfUseAgreements: {} },
    } })).isError, true);
    assert.equal((await client.callTool({ name: "analyze_export", arguments: { exportData: { policies: [] } } })).isError, true);
    const resources = await client.listResources();
    assert.equal(resources.resources.length, 4);
    await assert.rejects(client.readResource({ uri: "file:///unregistered-resource" }));
    for (const [id, file] of [["guidance", "guidance.md"], ["learn-coverage", "learn-coverage.md"], ["engine", "engine.md"], ["history", "history.md"]]) {
      const resource = await client.readResource({ uri: `capolicyanalyzer://${id}` });
      const content = z.object({ text: z.string() }).parse(resource.contents[0]).text;
      const actual = fs.readFileSync(path.join(temp, "node_modules/capolicyanalyzer-mcp/data", file), "utf8");
      assert.equal(content, actual);
      if (id === "engine") {
        assert.match(content, /# Conditional Access Terms of Use: engine guidance/);
        assert.match(content, /# Supplied Terms of Use research snapshot/);
      }
      if (id === "history") assert.match(content, /The years, feature names and descriptions are the speaker's/);
    }
    const npxDirectory = path.join(temp, "npx-launch");
    fs.mkdirSync(npxDirectory);
    const npxClient = new Client({ name: "capolicyanalyzer-npx-test", version: "1.0.0" });
    try {
      const npxArgs = published ? ["-y", `${MCP_PACKAGE_SPEC}@${mcpPackage.version}`] : ["-y", "--package", tarball, MCP_PACKAGE_SPEC];
      const windows = process.platform === "win32";
      const npxTransport = new StdioClientTransport({
        // Same launch as the documented Windows client setup; starting npx.cmd directly breaks its path lookup.
        command: windows ? "cmd" : "npx",
        args: windows ? ["/c", "npx", ...npxArgs] : npxArgs,
        cwd: npxDirectory,
        env: { ...getDefaultEnvironment(), npm_config_cache: path.join(temp, "npm-cache"), npm_config_ignore_scripts: "true", npm_config_prefer_online: "true" },
        stderr: "pipe",
      });
      npxTransport.stderr?.on("data", (data: Buffer) => process.stderr.write(data));
      await npxClient.connect(npxTransport);
      const npxStatus = record.parse(readJson(await npxClient.callTool({ name: "get_engine_status" })));
      assert.equal(npxStatus.version, mcpPackage.version);
      assert.deepEqual(npxStatus.sourceHashes, manifest.sourceHashes);
    } finally {
      await npxClient.close();
    }
    console.log(`MCP checks passed: installed tarball and automatic npx ${published ? "npm-registry" : "package"} launch, real tools/resources, eight client/OS configs, ChatGPT limitation, ${POLICY_TEMPLATES.length} report-only templates, ToU/input errors and hashes.`);
  } finally {
    try {
      await client.close();
    } finally {
      fs.rmSync(temp, { recursive: true, force: true });
    }
  }
}

main().catch((error) => {
  console.error(error);
  process.exitCode = 1;
});
