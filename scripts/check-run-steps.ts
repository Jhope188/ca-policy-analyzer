/**
 * The scope set and the step list must agree, or the UI shows a step that never
 * completes - or asks for AuditLog.Read.All on a run that never uses it.
 * Run: npx tsx scripts/check-run-steps.ts
 */

import assert from "node:assert/strict";
import { mock } from "node:test";
import { Client } from "@microsoft/microsoft-graph-client";
import { graphScopes, loginRequest, scopesFor } from "../src/lib/msal-config";
import { fetchPolicySignInMatches, fetchUnregisteredSignInApps, type ConditionalAccessPolicy } from "../src/lib/graph-client";
import { RUN_STEPS, liveStepList, offlineStepList } from "../src/lib/run-steps";

const checks: Array<[string, () => void]> = [
  [
    "both sign-in paths request settings access without requiring AuditLog",
    () => {
      const scopes = scopesFor(false);
      assert.equal(scopes.length, 5);
      assert.ok(!scopes.includes(graphScopes.auditLogRead));
      assert.ok(scopes.includes(graphScopes.roleEligibilityRead));
      assert.ok(scopes.includes(graphScopes.policyRead));
      assert.ok(scopes.includes(graphScopes.policySettingsRead));
      assert.deepEqual(loginRequest.scopes, scopes);
    },
  ],
  [
    "scan on adds AuditLog.Read.All and nothing else",
    () => {
      const scopes = scopesFor(true);
      assert.equal(scopes.length, 6);
      assert.ok(scopes.includes(graphScopes.auditLogRead));
      assert.deepEqual(scopes.slice(0, -1), scopesFor(false));
    },
  ],
  [
    "scan off drops both sign-in steps from the list, keeps every other one",
    () => {
      const on = liveStepList(true);
      const off = liveStepList(false);
      assert.ok(on.includes(RUN_STEPS.signInLogs));
      assert.ok(on.includes(RUN_STEPS.signInPolicyMatches));
      assert.ok(on.indexOf(RUN_STEPS.signInPolicyMatches) < on.indexOf(RUN_STEPS.signInLogs));
      assert.ok(!off.includes(RUN_STEPS.signInLogs));
      assert.ok(!off.includes(RUN_STEPS.signInPolicyMatches));
      assert.equal(off.length, on.length - 2);
      assert.deepEqual(
        off,
        on.filter(
          (s) => s !== RUN_STEPS.signInLogs && s !== RUN_STEPS.signInPolicyMatches
        )
      );
    },
  ],
  [
    "every label is unique - indexOf locates the current step",
    () => {
      for (const list of [liveStepList(true), liveStepList(false), offlineStepList]) {
        assert.equal(new Set(list).size, list.length);
      }
    },
  ],
  [
    "the offline list has no Graph steps and does not promise a sign-in scan",
    () => {
      assert.equal(offlineStepList[0], RUN_STEPS.parseOffline);
      assert.ok(!offlineStepList.includes(RUN_STEPS.signInLogs));
      assert.ok(!offlineStepList.includes(RUN_STEPS.signInPolicyMatches));
      assert.ok(!offlineStepList.includes(RUN_STEPS.policies));
    },
  ],
  [
    "the analysis tail is identical live and offline - same emitters run it",
    () => {
      const tail = [RUN_STEPS.analyzePolicies, RUN_STEPS.templates, RUN_STEPS.posture];
      assert.deepEqual(offlineStepList.slice(-3), tail);
      assert.deepEqual(liveStepList(true).slice(-3), tail);
    },
  ],
];

let failed = 0;
for (const [name, fn] of checks) {
  try {
    fn();
    console.log(`  ok   ${name}`);
  } catch (e) {
    failed += 1;
    console.error(`  FAIL ${name}`);
    console.error(`       ${e instanceof Error ? e.message : String(e)}`);
  }
}

console.log(`\n${checks.length - failed}/${checks.length} checks passed`);
if (failed > 0) process.exit(1);

async function checkSignInPagination() {
  const originalFetch = globalThis.fetch;
  const calls: Array<{ url: URL; signal?: AbortSignal | null }> = [];
  const nextLink = "https://graph.microsoft.com/beta/auditLogs/signIns?$top=5&$skiptoken=opaque-token";
  mock.timers.enable({ apis: ["setTimeout", "Date"] });
  globalThis.fetch = async (input, init) => {
    const url = new URL(input instanceof Request ? input.url : input.toString());
    const signal = init?.signal;
    calls.push({ url, signal });
    if (calls.length === 1 || calls.length === 3) {
      return new Promise<Response>((_resolve, reject) => {
        signal?.addEventListener("abort", () => reject(new DOMException("Aborted", "AbortError")), { once: true });
      });
    }
    return new Response(JSON.stringify(
      calls.length === 2 ? { value: [], "@odata.nextLink": nextLink } : { value: [] }
    ), { headers: { "content-type": "application/json" } });
  };
  try {
    const client = Client.init({ authProvider: (done) => done(null, "test-token") });
    const pending = fetchPolicySignInMatches(client, []);
    const waitForCall = async (count: number) => {
      for (let i = 0; i < 50 && calls.length < count; i++) {
        await new Promise<void>((resolve) => setImmediate(resolve));
      }
      assert.ok(calls.length >= count, `expected request ${count}`);
    };
    await waitForCall(1);
    mock.timers.tick(25_000);
    await waitForCall(3);
    assert.equal(calls[0].signal?.aborted, true);
    assert.equal(calls[0].url.searchParams.get("$top"), "50");
    assert.equal(calls[1].url.searchParams.get("$top"), "25");
    assert.match(calls[0].url.searchParams.get("$filter") ?? "", /createdDateTime ge .* and createdDateTime le /);
    assert.equal(calls[2].url.searchParams.get("$top"), "5");
    mock.timers.tick(40_000);
    await waitForCall(4);
    assert.equal(calls[2].signal?.aborted, true);
    assert.equal(calls[3].url.search, calls[2].url.search);
    const result = await pending;
    assert.equal(calls.length, 5);
    assert.equal(result.recentWindowComplete, true);
    assert.equal(result.scanTruncated, false);
    assert.equal(result.scanError, undefined);
    console.log("  ok   timed-out requests are aborted and Graph continuation parameters remain unchanged");
  } finally {
    globalThis.fetch = originalFetch;
    mock.timers.reset();
  }
}

async function checkSevenDayPriorityAndBoundary() {
  const originalFetch = globalThis.fetch;
  const filters: string[] = [];
  const updates: Array<{ rows: number; recent: boolean | undefined }> = [];
  const row = {
    id: "shared-boundary-id",
    createdDateTime: "",
    appliedConditionalAccessPolicies: [{ id: "policy-1", result: "failure", conditionsNotSatisfied: "none" }],
  };
  const policy: ConditionalAccessPolicy = {
    id: "policy-1",
    displayName: "Test policy",
    state: "enabled",
    createdDateTime: "",
    modifiedDateTime: "",
    conditions: {
      users: { includeUsers: [], excludeUsers: [], includeGroups: [], excludeGroups: [], includeRoles: [], excludeRoles: [] },
      applications: { includeApplications: [], excludeApplications: [], includeUserActions: [], includeAuthenticationContextClassReferences: [] },
      clientAppTypes: [],
      userRiskLevels: [],
      signInRiskLevels: [],
    },
  };
  globalThis.fetch = async (input) => {
    const url = new URL(input instanceof Request ? input.url : input.toString());
    filters.push(url.searchParams.get("$filter") ?? "");
    if (filters.length === 1) row.createdDateTime = filters[0].match(/createdDateTime ge (.*?) and /)?.[1] ?? "";
    return new Response(JSON.stringify({ value: [row] }), { headers: { "content-type": "application/json" } });
  };
  try {
    const client = Client.init({ authProvider: (done) => done(null, "test-token") });
    const result = await fetchPolicySignInMatches(client, [policy], {
      onProgress: (partial) => updates.push({
        rows: partial.rowsScanned,
        recent: partial.recentWindowComplete,
      }),
    });
    assert.equal(filters.length, 2);
    const parseRange = (filter: string) => {
      const match = filter.match(/createdDateTime ge (.*?) and createdDateTime le (.*)/);
      assert.ok(match);
      return [Date.parse(match[1]), Date.parse(match[2])];
    };
    const recent = parseRange(filters[0]);
    const older = parseRange(filters[1]);
    assert.ok(recent[1] - recent[0] >= 7 * 86_400_000);
    assert.ok(recent[1] - recent[0] < 7 * 86_400_000 + 1_000);
    assert.equal(older[1], recent[0]);
    assert.equal(recent[0] - older[0], 7 * 86_400_000);
    assert.deepEqual(updates.map((u) => [u.rows, u.recent]), [
      [0, false], [1, true], [1, true],
    ]);
    assert.equal(result.rowsScanned, 1);
    assert.equal(result.byPolicy.get("policy-1")?.matches.length, 1);
    assert.equal(result.byPolicy.get("policy-1")?.matches[0].failureReason, undefined);
    assert.equal(result.scanTruncated, false);
    console.log("  ok   14 days are retrieved in two windows; shared boundary events are counted once");
  } finally {
    globalThis.fetch = originalFetch;
  }
}

async function checkIncompleteWindows() {
  const originalFetch = globalThis.fetch;
  let calls = 0;
  globalThis.fetch = async () => {
    calls++;
    return new Response(JSON.stringify(calls === 1 ? {
      value: [
        { id: "empty", appliedConditionalAccessPolicies: [] },
        { id: "omitted" },
      ],
    } : { unexpected: true }), {
      headers: { "content-type": "application/json" },
    });
  };
  try {
    const client = Client.init({ authProvider: (done) => done(null, "test-token") });
    const result = await fetchPolicySignInMatches(client, []);
    assert.equal(result.recentWindowComplete, true);
    assert.equal(result.scanTruncated, true);
    assert.equal(result.rowsScanned, 2);
    assert.equal(result.rowsMissingCaData, 1);
    assert.match(result.scanError ?? "", /without a value array/);
    console.log("  ok   an invalid older page leaves the seven-day result intact but the full scan incomplete");
  } finally {
    globalThis.fetch = originalFetch;
  }
}

async function checkBeyondFiveHundredRows() {
  const originalFetch = globalThis.fetch;
  let page = 0;
  globalThis.fetch = async () => {
    page++;
    const rows = page <= 51
      ? Array.from({ length: 10 }, (_, index) => ({
          id: `${page}-${index}`,
          createdDateTime: "2026-01-01T00:00:00Z",
          appliedConditionalAccessPolicies: [{ id: "policy-1", result: "success" }],
        }))
      : [];
    return new Response(JSON.stringify({
      value: rows,
      ...(page < 51 ? { "@odata.nextLink": `https://graph.microsoft.com/beta/auditLogs/signIns?$skiptoken=${page}` } : {}),
    }), { headers: { "content-type": "application/json" } });
  };
  try {
    const client = Client.init({ authProvider: (done) => done(null, "test-token") });
    const result = await fetchPolicySignInMatches(client, []);
    assert.equal(page, 52);
    assert.equal(result.rowsScanned, 510);
    assert.equal(result.recentWindowComplete, true);
    assert.equal(result.scanTruncated, false);
    console.log("  ok   full 14-day scan continues beyond 500 sign-ins");
  } finally {
    globalThis.fetch = originalFetch;
  }
}

async function checkEvidenceTimeout() {
  const originalFetch = globalThis.fetch;
  const signals: Array<AbortSignal | null | undefined> = [];
  mock.timers.enable({ apis: ["setTimeout", "Date"] });
  globalThis.fetch = async (input, init) => {
    const url = new URL(input instanceof Request ? input.url : input.toString());
    if (url.pathname.endsWith("/signInEventsAppSummary")) {
      return new Response(JSON.stringify({
        value: [{ appId: "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa", signInCount: 2 }],
      }), { headers: { "content-type": "application/json" } });
    }
    const signal = init?.signal;
    signals.push(signal);
    return new Promise<Response>((_resolve, reject) => {
      signal?.addEventListener("abort", () => reject(new DOMException("Aborted", "AbortError")), { once: true });
    });
  };
  try {
    const client = Client.init({ authProvider: (done) => done(null, "test-token") });
    const pending = fetchUnregisteredSignInApps(client, new Map());
    for (let i = 0; i < 50 && signals.length === 0; i++) {
      await new Promise<void>((resolve) => setImmediate(resolve));
    }
    assert.equal(signals.length, 1);
    mock.timers.tick(15_000);
    const result = await pending;
    assert.equal(signals[0]?.aborted, true);
    assert.equal(signals.length, 1);
    assert.equal(result.apps.length, 1);
    assert.equal(result.apps[0].requestId, undefined);
    assert.equal(result.evidenceCapped, 1);
    console.log("  ok   timed-out app evidence is aborted without starting more probes");
  } finally {
    globalThis.fetch = originalFetch;
    mock.timers.reset();
  }
}

async function checkSharedAppEvidence() {
  const originalFetch = globalThis.fetch;
  const appIds = Array.from({ length: 61 }, (_, i) =>
    `aaaaaaaa-aaaa-aaaa-aaaa-${String(i).padStart(12, "0")}`
  );
  const calls: string[] = [];
  let signInPages = 0;
  globalThis.fetch = async (input) => {
    const url = new URL(input instanceof Request ? input.url : input.toString());
    calls.push(url.pathname);
    if (url.pathname.endsWith("/signInEventsAppSummary")) {
      return new Response(JSON.stringify({
        value: appIds.map((appId) => ({ appId, signInCount: 3 })),
      }), { headers: { "content-type": "application/json" } });
    }
    assert.ok(url.pathname.endsWith("/signIns"), "shared names must not need extra directory calls");
    const select = url.searchParams.get("$select") ?? "";
    for (const field of ["appId", "appDisplayName", "resourceId", "status"]) assert.ok(select.includes(field));
    signInPages++;
    assert.ok(signInPages <= 2, "shared evidence must avoid per-app probes beyond the lookup cap");
    const rows = appIds.map((appId, i) => ({
      appId,
      appDisplayName: `Tenant log app ${i}`,
      id: `recent-${i}`,
      createdDateTime: "2026-12-12T12:00:00Z",
      signInEventTypes: ["interactiveUser"],
      conditionalAccessStatus: "notApplied",
      status: { errorCode: 0 },
      appliedConditionalAccessPolicies: [],
    }));
    return new Response(JSON.stringify({
      value: signInPages === 1 ? [
        ...rows,
        {
          ...rows[0],
          id: "older-block",
          createdDateTime: "2026-12-11T12:00:00Z",
          conditionalAccessStatus: "failure",
          resourceId: "00000003-0000-0000-c000-000000000000",
          status: { errorCode: 53003 },
          appliedConditionalAccessPolicies: [{ id: "historical-policy", result: "failure" }],
        },
        ...[0, 1].map((i) => ({
          ...rows[i],
          id: `older-report-only-${i}`,
          createdDateTime: "2026-12-11T13:00:00Z",
          appliedConditionalAccessPolicies: [{ id: "report-only-policy", result: "reportOnlyFailure" }],
        })),
      ] : [],
    }), { headers: { "content-type": "application/json" } });
  };
  try {
    const client = Client.init({ authProvider: (done) => done(null, "test-token") });
    const scan = await fetchPolicySignInMatches(client, []);
    const result = await fetchUnregisteredSignInApps(client, new Map(), scan.appEvidence);
    assert.equal(result.apps.length, 61);
    assert.equal(result.evidenceCapped, 0);
    assert.equal(result.apps[60].displayName, "Tenant log app 60");
    assert.equal(result.apps[0].requestId, "older-block");
    assert.equal(result.apps[0].errorCode, 53003);
    assert.equal(result.apps[0].signInCount, 3);
    assert.equal(result.apps[0].resourceId, "00000003-0000-0000-c000-000000000000");
    assert.equal(result.apps[1].requestId, "older-report-only-1");
    assert.equal(result.apps[1].appliedPolicies?.[0].result, "reportOnlyFailure");
    assert.equal(calls.length, 3);
    console.log("  ok   shared evidence resolves 61 app names and preserves CA blocks before report-only failures before successes");
  } finally {
    globalThis.fetch = originalFetch;
  }
}

async function checkTenantAppNameFallback() {
  const originalFetch = globalThis.fetch;
  const appId = "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb";
  let lookups = 0;
  globalThis.fetch = async (input) => {
    const url = new URL(input instanceof Request ? input.url : input.toString());
    let value: unknown[] = [];
    if (url.pathname.endsWith("/signInEventsAppSummary")) {
      value = [{ appId, signInCount: 2 }];
    } else if (url.pathname.endsWith("/applications")) {
      lookups++;
      assert.equal(url.searchParams.get("$filter"), `appId eq '${appId}'`);
      value = [{ appId, displayName: "Tenant registration name" }];
    } else {
      assert.ok(url.pathname.endsWith("/signIns"));
      assert.ok(url.searchParams.get("$select")?.includes("status"));
    }
    return new Response(JSON.stringify({ value }), { headers: { "content-type": "application/json" } });
  };
  try {
    const client = Client.init({ authProvider: (done) => done(null, "test-token") });
    const result = await fetchUnregisteredSignInApps(client, new Map());
    assert.equal(lookups, 1);
    assert.equal(result.apps[0].displayName, "Tenant registration name");
    assert.equal(result.apps[0].appId, appId);
    assert.equal(result.apps[0].lastSeen, undefined);
    assert.equal(result.evidenceCapped, 1);
    console.log("  ok   tenant app IDs resolve names without manufacturing sign-in evidence");
  } finally {
    globalThis.fetch = originalFetch;
  }
}

checkSignInPagination()
  .then(checkSevenDayPriorityAndBoundary)
  .then(checkIncompleteWindows)
  .then(checkBeyondFiveHundredRows)
  .then(checkEvidenceTimeout)
  .then(checkSharedAppEvidence)
  .then(checkTenantAppNameFallback).catch((error) => {
  console.error("  FAIL sign-in scan retry", error);
  process.exitCode = 1;
});
