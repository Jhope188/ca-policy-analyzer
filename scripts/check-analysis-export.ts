import assert from "node:assert/strict";
import fs from "node:fs";
import JSZip from "jszip";
import PptxGenJS from "pptxgenjs";
import * as XLSX from "xlsx";
import { runCISAlignment } from "../src/data/cis-benchmarks";
import { ADMIN_ROLE_IDS } from "../src/data/policy-templates";
import { buildAnalysisExport } from "../src/lib/analysis-export";
import { analyzeAllPolicies, calculateCompositeScore, withExtraFindings } from "../src/lib/analyzer";
import { analyzeSignInAppGap } from "../src/lib/signin-app-gap";
import { analyzeBaselineGaps } from "../src/lib/baseline-gap";
import { buildTenantContextFromOfflineExport, isAnalysisResultsExport } from "../src/lib/offline-import";
import { analyzePersonaCoverage } from "../src/lib/persona-coverage";
import { analyzeTemplates } from "../src/lib/template-matcher";
import { buildZeroTrustScorecard } from "../src/lib/zero-trust-scorecard";
import { exportToExcel, exportToPowerPoint, loadDefaultLogo } from "../src/lib/export-utils";

const group = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa";
const app = "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb";
const unresolved = "cccccccc-cccc-cccc-cccc-cccccccccccc";
const user = "ffffffff-ffff-ffff-ffff-ffffffffffff";
const context = buildTenantContextFromOfflineExport({
  tenantId: "offline-tenant",
  tenantDisplayName: "Offline fixture",
  policies: [{
    id: "dddddddd-dddd-dddd-dddd-dddddddddddd",
    displayName: "Fixture policy",
    state: "enabled",
    conditions: {
      users: {
        includeUsers: ["All", user],
        includeGroups: [group, unresolved],
        includeRoles: [ADMIN_ROLE_IDS.globalAdmin],
      },
      applications: { includeApplications: [app.toUpperCase()] },
    },
    grantControls: { operator: "OR", builtInControls: ["mfa"] },
  }],
  directoryObjects: [
    { id: group.toUpperCase(), displayName: "Fixture group", "@odata.type": "#microsoft.graph.group" },
    { id: user, displayName: "Fixture user", "@odata.type": "#microsoft.graph.user" },
  ],
  servicePrincipals: [{
    id: "eeeeeeee-eeee-eeee-eeee-eeeeeeeeeeee",
    appId: app, displayName: "Fixture app", servicePrincipalType: "Application",
  }],
});

const result = analyzeAllPolicies(context);
const cis = runCISAlignment(context);
const templates = analyzeTemplates(context);
const persona = analyzePersonaCoverage(context);
const scorecard = buildZeroTrustScorecard(context, result, persona);
const composite = calculateCompositeScore(result, cis, templates);
const baseline = analyzeBaselineGaps(context, templates);
const exported = JSON.parse(JSON.stringify(buildAnalysisExport(
  result, context, composite, cis, scorecard, persona, baseline,
)));

for (const [key, value] of Object.entries(JSON.parse(JSON.stringify(result)))) {
  assert.deepEqual(exported[key], value, `preserve original ${key}`);
}
assert.equal(exported.exportSchemaVersion, 2);
assert.ok(Number.isFinite(Date.parse(exported.exportedAt)));
assert.deepEqual(exported.tenant, { displayName: "Offline fixture", id: "offline-tenant" });
assert.deepEqual(exported.compositeScore, composite);
assert.equal(exported.cisResult.controls[0].control.id, cis.controls[0].control.id);
assert.deepEqual(exported.cisResult.controls[0].result, cis.controls[0].result);
assert.equal(exported.cisResult.controls[0].control.check, undefined);
assert.deepEqual(exported.scorecard, scorecard);
assert.deepEqual(exported.personaResult, persona);
assert.deepEqual(exported.baselineGap, baseline);
assert.equal(exported.guidNames[group], "Fixture group");
assert.equal(exported.guidNames[user], "Fixture user");
assert.equal(exported.guidNames[app], "Fixture app");
assert.equal(exported.guidNames[ADMIN_ROLE_IDS.globalAdmin.toLowerCase()], "Global Admin");
assert.equal(exported.guidNames[unresolved], undefined);
assert.equal(isAnalysisResultsExport(exported), true);
assert.equal(isAnalysisResultsExport({ policies: context.policies }), false);

const withoutOptional = JSON.parse(JSON.stringify(buildAnalysisExport(
  result, null, null, null, null, null, null,
)));
assert.deepEqual(withoutOptional.tenant, {});
for (const key of ["compositeScore", "cisResult", "scorecard", "personaResult", "baselineGap"]) {
  assert.equal(key in withoutOptional, false, `${key} should be omitted`);
}
assert.equal(withoutOptional.guidNames[group], undefined);
assert.equal(isAnalysisResultsExport(withoutOptional), true);
console.log("JSON analysis export checks passed");

assert.equal(context.policyPlans, undefined);
assert.equal(context.eamState, undefined);
assert.equal(context.policySignInMatches, undefined);
const signInRow = (id: string, result: string, resourceDisplayName: string) => ({
  Id: id, CreatedDateTime: "2026-12-01T10:00:00Z", ResourceDisplayName: resourceDisplayName,
  AppliedConditionalAccessPolicies: [{ Id: "policy-1", Result: result }],
});
const collected = buildTenantContextFromOfflineExport({
  policies: [{ id: "policy-1", displayName: "Fixture policy", state: "enabled" }],
  policyPlans: [{ Id: "plan-1", DisplayName: "Fixture plan", Rules: [] }],
  authenticationMethodsPolicy: { authenticationMethodConfigurations: [{
    "@odata.type": "#microsoft.graph.externalAuthenticationMethodConfiguration", id: "eam", state: "enabled",
  }] },
  policySignInLog: { rowsScanned: 9, recentWindowComplete: true, rows: [
    signInRow("blocked", "failure", "Fixture resource"),
    signInRow("audience", "success", "Windows Azure Active Directory"),
  ] },
  signInApps: [{ appId: "https://fixture.example/api" }, { appId: app }],
});
assert.equal(collected.policyPlans?.[0].displayName, "Fixture plan");
assert.equal(collected.eamState?.state, "enabled");
assert.equal(collected.policySignInMatches?.rowsScanned, 9);
assert.equal(collected.policySignInMatches?.byPolicy.get("policy-1")?.matches[0].status, "blocked");
assert.ok(collected.policySignInMatches?.baselineAudienceEvidence.has("policy-1"));
assert.deepEqual(collected.unregisteredSignInApps?.apps.map((entry) => entry.appId), [app]);
console.log("Offline plan, EAM, sign-in match and app ID checks passed");

async function checkCISPowerPointExport() {
  const originalWriteFile = PptxGenJS.prototype.writeFile;
  let output: Uint8Array | undefined;
  PptxGenJS.prototype.writeFile = async function () {
    const data = await this.write({ outputType: "nodebuffer" });
    assert.ok(data instanceof Uint8Array);
    output = data;
    return "";
  };
  try {
    const artwork = fs.readFileSync("public/policy-analyzer-pptx.png");
    const logoBase64 = `data:image/png;base64,${artwork.toString("base64")}`;
    await exportToPowerPoint(result, cis, null, { logoBase64, tenantDisplayName: "Fixture tenant" });
    assert.ok(output);
    const branded = await JSZip.loadAsync(output);
    const cover = await branded.file("ppt/slides/slide1.xml")!.async("string");
    const rels = await branded.file("ppt/slides/_rels/slide1.xml.rels")!.async("string");
    assert.match(cover, /Fixture tenant/);
    const imageId = cover.match(/<a:blip r:embed="([^"]+)"/)?.[1];
    assert.ok(imageId, "cover must include the artwork");
    const relationship = [...rels.matchAll(/<Relationship\b[^>]*\/>/g)]
      .find((match) => match[0].includes(`Id="${imageId}"`))?.[0];
    const imageTarget = relationship?.match(/Target="\.\.\/media\/([^"]+)"/)?.[1];
    assert.ok(imageTarget);
    assert.deepEqual(await branded.file(`ppt/media/${imageTarget}`)!.async("nodebuffer"), artwork);
    assert.doesNotMatch(cover, /Your Logo Here/);
    const picture = cover.match(/<p:pic>[\s\S]*?<\/p:pic>/)?.[0];
    const position = picture?.match(/<a:off x="(\d+)" y="(\d+)"/);
    const extent = picture?.match(/<a:ext cx="(\d+)" cy="(\d+)"/);
    assert.ok(position && extent);
    assert.ok(Math.abs(Number(extent[1]) / Number(extent[2]) - 1365 / 768) < 0.01,
      "cover artwork preserves its aspect ratio");
    const title = [...cover.matchAll(/<p:sp>[\s\S]*?<\/p:sp>/g)]
      .find((match) => match[0].includes("Conditional Access"))?.[0];
    const titlePosition = title?.match(/<a:off x="(\d+)" y="(\d+)"/);
    const titleExtent = title?.match(/<a:ext cx="(\d+)" cy="(\d+)"/);
    assert.ok(titlePosition && titleExtent);
    assert.ok(Number(titlePosition[1]) + Number(titleExtent[1]) < Number(position[1]),
      "cover title and artwork do not overlap");

    for (const count of [0, 23, 70]) {
      const controls = Array.from({ length: count }, (_, i) => ({
        ...cis.controls[0],
        control: {
          ...cis.controls[0].control,
          id: `CIS-${i}`,
          title: count === 70
            ? `Control ${i}: ${"Verify the Conditional Access requirement across supported clients. ".repeat(8)}`
            : `Control ${i}: Ensure the Conditional Access requirement is configured`,
        },
      }));
      const fixture = { ...cis, controls, notApplicableCount: 3 };
      await exportToPowerPoint(result, fixture);
      assert.ok(output);
      const zip = await JSZip.loadAsync(output);
      const presentation = await zip.file("ppt/presentation.xml")!.async("string");
      const size = presentation.match(/<p:sldSz cx="(\d+)" cy="(\d+)"/)!;
      const width = Number(size[1]);
      const height = Number(size[2]);
      const pages: string[] = [];
      const names = Object.keys(zip.files).filter((name) => /^ppt\/slides\/slide\d+\.xml$/.test(name))
        .sort((a, b) => Number(a.match(/slide(\d+)/)![1]) - Number(b.match(/slide(\d+)/)![1]));
      for (const name of names) {
        const xml = await zip.file(name)!.async("string");
        if (!xml.includes(`CIS v${cis.benchmarkVersion} Alignment`)) continue;
        pages.push(xml);
        assert.match(xml, /<a:srgbClr val="0F172A"/, "continuations retain the dark background");
        for (const frame of xml.matchAll(/<p:graphicFrame>[\s\S]*?<\/p:graphicFrame>/g)) {
          const position = frame[0].match(/<a:off x="(\d+)" y="(\d+)"/)!;
          const rowHeight = [...frame[0].matchAll(/<a:tr h="(\d+)"/g)].reduce((sum, row) => sum + Number(row[1]), 0);
          const tableWidth = [...frame[0].matchAll(/<a:gridCol w="(\d+)"/g)].reduce((sum, col) => sum + Number(col[1]), 0);
          assert.ok(Number(position[2]) + rowHeight <= height - 0.5 * 914400, `${name}: table exceeds bottom margin`);
          assert.ok(Number(position[1]) + tableWidth <= width - 0.5 * 914400, `${name}: table exceeds right margin`);
        }
        for (const shape of xml.matchAll(/<p:sp>[\s\S]*?<\/p:sp>/g)) {
          const position = shape[0].match(/<a:off x="(\d+)" y="(\d+)"/);
          const extent = shape[0].match(/<a:ext cx="(\d+)" cy="(\d+)"/);
          if (!position || !extent) continue;
          assert.ok(Number(position[1]) + Number(extent[1]) <= width, `${name}: summary or title exceeds right edge`);
          assert.ok(Number(position[2]) + Number(extent[2]) <= height, `${name}: summary or title exceeds bottom edge`);
        }
      }
      assert.ok(pages.length > 0);
      assert.equal(pages.length === 1, count === 0, "large CIS results use continuation slides");
      const allRows = pages.join("");
      for (let i = 0; i < count; i++) {
        assert.equal(allRows.split(`<a:t>CIS-${i}</a:t>`).length - 1, 1, `control ${i} retained exactly once`);
      }
      const titles = [...allRows.matchAll(/<a:tr\b[\s\S]*?<\/a:tr>/g)].map((row) => {
        const cells = [...row[0].matchAll(/<a:tc>[\s\S]*?<\/a:tc>/g)];
        return [...cells[1][0].matchAll(/<a:t>([\s\S]*?)<\/a:t>/g)].map((text) => text[1]).join("");
      }).join(" ").replace(/\s+/g, " ").trim();
      assert.equal(titles, controls.map((control) => control.control.title).join(" ").replace(/\s+/g, " ").trim(),
        "every control title survives wrapping and continuation");
      if (pages.length > 1) {
        pages.forEach((xml, i) => assert.ok(xml.includes(`Alignment (${i + 1}/${pages.length})`)));
      }
    }
    console.log("CIS PowerPoint export checks passed (empty, 23 controls, 70 wrapping controls)");
  } finally {
    PptxGenJS.prototype.writeFile = originalWriteFile;
  }
}

async function checkDefaultPowerPointArtwork() {
  const originalWindow = Object.getOwnPropertyDescriptor(globalThis, "window");
  const originalFetch = globalThis.fetch;
  const originalReader = Object.getOwnPropertyDescriptor(globalThis, "FileReader");
  const artwork = fs.readFileSync("public/policy-analyzer-pptx.png");
  const urls: string[] = [];
  try {
    Object.defineProperty(globalThis, "window", { configurable: true, value: {
      location: { origin: "https://example.test", pathname: "/ca-policy-analyzer/" },
    } });
    globalThis.fetch = async (input) => {
      urls.push(String(input));
      return new Response(artwork, { headers: { "content-type": "image/png" } });
    };
    class TestFileReader {
      result: string | null = null;
      onloadend: (() => void) | null = null;
      async readAsDataURL(blob: Blob) {
        this.result = `data:${blob.type};base64,${Buffer.from(await blob.arrayBuffer()).toString("base64")}`;
        this.onloadend?.();
      }
    }
    Object.defineProperty(globalThis, "FileReader", { configurable: true, value: TestFileReader });
    assert.equal(await loadDefaultLogo(), `data:image/png;base64,${artwork.toString("base64")}`);
    assert.equal(urls[0], "https://example.test/ca-policy-analyzer/policy-analyzer-pptx.png");
  } finally {
    globalThis.fetch = originalFetch;
    if (originalWindow) Object.defineProperty(globalThis, "window", originalWindow);
    else Reflect.deleteProperty(globalThis, "window");
    if (originalReader) Object.defineProperty(globalThis, "FileReader", originalReader);
    else Reflect.deleteProperty(globalThis, "FileReader");
  }
}

async function checkMissingAppExcelExport() {
  const appContext = buildTenantContextFromOfflineExport({
    tenantId: "t", tenantDisplayName: "Fixture", policies: [],
    signInApps: [{ appId: app, appDisplayName: "Fixture client", resourceDisplayName: "Fixture resource",
      signInCount: 1, createdDateTime: "2026-12-01T10:00:00Z", conditionalAccessStatus: "success",
      status: { errorCode: 0 } }],
  });
  const gap = analyzeSignInAppGap(appContext);
  const analysis = withExtraFindings(appContext, analyzeAllPolicies(appContext), gap.findings);
  const originalCreate = URL.createObjectURL;
  const originalRevoke = URL.revokeObjectURL;
  const originalDocument = Object.getOwnPropertyDescriptor(globalThis, "document");
  let downloaded: Blob | undefined;
  try {
    URL.createObjectURL = (blob) => { assert.ok(blob instanceof Blob); downloaded = blob; return "blob:test"; };
    URL.revokeObjectURL = () => {};
    Object.defineProperty(globalThis, "document", { configurable: true, value: {
      createElement: () => ({ click: () => {} }),
    } });
    exportToExcel(analysis);
    assert.ok(downloaded);
    const workbook = XLSX.read(await downloaded.arrayBuffer(), { type: "array" });
    assert.ok(workbook.SheetNames.includes("Missing Service Principals"));
    const rows = XLSX.utils.sheet_to_json<Record<string, string>>(workbook.Sheets["Missing Service Principals"]);
    assert.equal(rows.length, 1);
    assert.equal(rows[0]["App name"], "Fixture client");
    assert.equal(rows[0]["App ID"], app);
    assert.equal(rows[0].Resource, "Fixture resource");
    assert.equal(rows[0]["Last sign-in"], "2026-12-01T10:00:00Z");
    assert.equal(rows[0]["CA status"], "success");
    assert.equal(rows[0].Severity, "INFO");
    assert.match(rows[0].Reason, /successful/);
    console.log("Missing service principals Excel export passed");
  } finally {
    URL.createObjectURL = originalCreate;
    URL.revokeObjectURL = originalRevoke;
    if (originalDocument) Object.defineProperty(globalThis, "document", originalDocument);
    else Reflect.deleteProperty(globalThis, "document");
  }
}

checkDefaultPowerPointArtwork().then(checkCISPowerPointExport).then(checkMissingAppExcelExport).catch((error: unknown) => {
  console.error(error);
  process.exitCode = 1;
});
