/**
 * Offline export JSON -> analysis -> single self-contained HTML report.
 *
 *   npm run report:offline -- <export.json> [--out <report.html>] [--force]
 *       [--templates <github-url> [--templates-fallback <github-url>]]
 *
 * Runs the same analysis as the web app (src/lib/full-analysis.ts) and renders
 * it with the same views. The report inlines its script, styles, font and data,
 * loads nothing over the network, and works from file://.
 *
 * The report contains tenant data. Default to secure-output and refuse to
 * write to a Git working tree, even with an explicit output path.
 */

import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { randomUUID } from "node:crypto";
import { fileURLToPath } from "node:url";
import { build } from "esbuild";
import postcss from "postcss";
import tailwind from "@tailwindcss/postcss";
import { buildTenantContextFromOfflineExport, isAnalysisResultsExport, type OfflineExportPayload } from "../src/lib/offline-import";
import { calculateCompositeScore } from "../src/lib/analyzer";
import { runFullAnalysis } from "../src/lib/full-analysis";
import { fetchGitHubTemplates, fetchLayeredGitHubTemplates } from "../src/lib/github-templates";
import { escapeForInlineScript, serializeReportData } from "../src/lib/report-serialization";
import { REPORT_DATA_ELEMENT_ID, type OfflineReportData } from "../src/report/report-data";
import { THEME_KEY } from "../src/components/storage-keys";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const MAX_EXPORT_BYTES = 20 * 1024 * 1024; // Same limit as the web app's upload.

interface Args {
  input: string;
  out?: string;
  force?: boolean;
  templates?: string;
  templatesFallback?: string;
}

function usage(message?: string): never {
  if (message) console.error(`Error: ${message}\n`);
  console.error(
    "Usage: npm run report:offline -- <export.json> [--out <report.html>] [--force]\n" +
    "         [--templates <github-url> [--templates-fallback <github-url>]]"
  );
  process.exit(message ? 1 : 0);
}

function parseArgs(argv: string[]): Args {
  const args: Partial<Args> = {};
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    const value = () => argv[++i] ?? usage(`${a} needs a value.`);
    if (a === "-h" || a === "--help") usage();
    else if (a === "-o" || a === "--out") args.out = value();
    else if (a === "--force") args.force = true;
    else if (a === "--templates") args.templates = value();
    else if (a === "--templates-fallback") args.templatesFallback = value();
    else if (a.startsWith("-")) usage(`Unknown option ${a}.`);
    else if (args.input) usage(`Unexpected argument ${a}.`);
    else args.input = a;
  }
  if (!args.input) usage("Missing export file.");
  if (args.templatesFallback && !args.templates) usage("--templates-fallback needs --templates.");
  return args as Args;
}

function assertOutsideWorktree(directory: string) {
  for (let dir = directory; ; dir = path.dirname(dir)) {
    // Linked worktrees have a .git file instead of a directory.
    if (path.relative(root, dir) === "" || fs.lstatSync(path.join(dir, ".git"), { throwIfNoEntry: false })) {
      throw new Error("The report contains tenant data. Choose an output path outside Git working trees.");
    }
    if (path.dirname(dir) === dir) return;
  }
}

function reportOutput(input: string, { out, force }: Args): string {
  const name = `${path.basename(input, path.extname(input))}.report.html`;
  const secure = process.platform === "win32" ? "C:\\temp\\secure-output" : path.join(os.tmpdir(), "secure-output");
  const output = path.resolve(out ?? path.join(secure, name));
  const directory = path.dirname(output);
  assertOutsideWorktree(directory);
  fs.mkdirSync(directory, { recursive: true, mode: 0o700 });
  // Resolve junctions and directory symlinks before writing any tenant data.
  const resolved = fs.realpathSync.native(directory);
  assertOutsideWorktree(resolved);
  const destination = path.join(resolved, path.basename(output));
  const existing = fs.lstatSync(destination, { bigint: true, throwIfNoEntry: false });
  if (existing) {
    const source = fs.statSync(input, { bigint: true });
    if (source.dev === existing.dev && source.ino === existing.ino) {
      throw new Error("The report cannot replace the input export, even with --force.");
    }
    if (!existing.isFile() || existing.nlink > 1) {
      throw new Error("The report destination must be a regular file, not a directory or link.");
    }
    if (!force) throw new Error("Report already exists. Choose a different path or use --force to replace it.");
  }
  return destination;
}

function writeReport(out: string, html: string, force: boolean) {
  // Never truncate an existing file. Replace only after the complete report is on disk.
  const target = force ? path.join(path.dirname(out), `.${randomUUID()}.tmp`) : out;
  const fd = fs.openSync(target, "wx", 0o600);
  try {
    try {
      fs.writeFileSync(fd, html, "utf8");
    } finally {
      fs.closeSync(fd);
    }
    if (force) fs.renameSync(target, out);
  } catch (error) {
    fs.rmSync(target, { force: true });
    throw error;
  }
}

async function bundleScript(): Promise<string> {
  const result = await build({
    absWorkingDir: root,
    entryPoints: ["src/report/report-app.tsx"],
    bundle: true,
    write: false,
    platform: "browser",
    format: "iife",
    target: "es2020",
    jsx: "automatic",
    minify: true,
    legalComments: "none",
    tsconfig: "tsconfig.json",
    logLevel: "error",
    define: {
      "process.env.NODE_ENV": '"production"',
      "process.env": "{}",
    },
  });
  return result.outputFiles[0].text;
}

async function buildCss(): Promise<string> {
  const from = path.join(root, "src/app/globals.css");
  const result = await postcss([tailwind({ base: root, optimize: { minify: true } })]).process(fs.readFileSync(from, "utf8"), { from });
  const font = fs.readFileSync(path.join(root, "src/app/fonts/Onest.ttf")).toString("base64");
  // next/font provides --font-onest in the web app.
  const fontFace =
    `@font-face{font-family:"Onest";src:url(data:font/ttf;base64,${font}) format("truetype");font-weight:100 900;font-display:swap}` +
    `:root{--font-onest:"Onest"}`;
  return fontFace + result.css;
}

function dataUri(file: string, type: string): string {
  return `data:${type};base64,${fs.readFileSync(path.join(root, file)).toString("base64")}`;
}

/** Keeps inline <script>/<style> content from closing its element early. */
function inlineSafe(text: string, tag: "script" | "style"): string {
  return text.replace(new RegExp(`</${tag}`, "gi"), `<\\/${tag}`);
}

function renderHtml(data: OfflineReportData, script: string, css: string): string {
  const title = `Policy Analyzer report - ${data.analysis.context.tenantDisplayName ?? "Offline tenant"}`;
  const escapeHtml = (s: string) => s.replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" })[c]!);
  // Mirrors the pre-paint theme script in src/app/layout.tsx.
  const themeScript = `(function(){try{var t=localStorage.getItem(${JSON.stringify(THEME_KEY)});var d=t==="dark"||(t!=="light"&&matchMedia("(prefers-color-scheme: dark)").matches);var c=document.documentElement.classList;c.toggle("dark",d);c.toggle("light",!d);}catch(e){document.documentElement.classList.add("dark");}})();`;
  const csp = [
    "default-src 'none'",
    "script-src 'unsafe-inline'",
    "style-src 'unsafe-inline'",
    "img-src data: blob:",
    "font-src data:",
    "connect-src 'none'",
    "base-uri 'none'",
    "form-action 'none'",
    "object-src 'none'",
  ].join("; ");
  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
<meta http-equiv="Content-Security-Policy" content="${csp}">
<meta name="referrer" content="no-referrer">
<title>${escapeHtml(title)}</title>
<script>${themeScript}</script>
<style>${inlineSafe(css, "style")}</style>
</head>
<body class="min-h-dvh">
<div id="root"><noscript>This report needs JavaScript.</noscript></div>
<script type="application/json" id="${REPORT_DATA_ELEMENT_ID}">${escapeForInlineScript(serializeReportData(data))}</script>
<script>${inlineSafe(script, "script")}</script>
</body>
</html>
`;
}

async function main() {
  const args = parseArgs(process.argv.slice(2));
  const input = path.resolve(args.input);

  const size = fs.statSync(input).size;
  if (size > MAX_EXPORT_BYTES) {
    throw new Error(`Offline export is too large (${Math.round(size / (1024 * 1024))}MB). Max supported size is 20MB.`);
  }
  const payload = JSON.parse(fs.readFileSync(input, "utf8").replace(/^\uFEFF/, "")) as OfflineExportPayload;
  if (isAnalysisResultsExport(payload)) {
    throw new Error("This is an analysis results export, not a raw policy export. Use the file written by ca-offline-export.ps1.");
  }
  const ctx = buildTenantContextFromOfflineExport(payload);
  if (ctx.policies.length === 0) throw new Error("No Conditional Access policies found in the export.");
  const out = reportOutput(input, args);

  const { templates, templatesFallback } = args;
  const analysis = await runFullAnalysis(ctx, {
    onStep: (step) => console.error(`- ${step}`),
    loadCustomTemplates: templates
      ? async () => {
          const custom = templatesFallback
            ? await fetchLayeredGitHubTemplates(templates, templatesFallback)
            : await fetchGitHubTemplates(templates);
          if (custom.error) console.error(`Templates: ${custom.error}`);
          if (custom.templates.length === 0) throw new Error(`No templates loaded from ${templates}.`);
          return custom;
        }
      : undefined,
  });

  console.error("- Building report");
  const [script, css] = await Promise.all([bundleScript(), buildCss()]);
  const pkg = JSON.parse(fs.readFileSync(path.join(root, "package.json"), "utf8")) as { version: string };
  const data: OfflineReportData = {
    generatedAt: new Date().toISOString(),
    sourceFile: path.basename(input),
    engineVersion: pkg.version,
    analysis,
    assets: {
      logoLight: dataUri("public/policy-analyzer-header-light.png", "image/png"),
      logoDark: dataUri("public/policy-analyzer-header-dark.png", "image/png"),
    },
  };

  writeReport(out, renderHtml(data, script, css), args.force ?? false);

  const score = calculateCompositeScore(analysis.result, analysis.cisResult, analysis.templateResult);
  const counts = new Map<string, number>();
  for (const f of analysis.result.findings) counts.set(f.severity, (counts.get(f.severity) ?? 0) + 1);
  const bySeverity = [...counts].map(([s, n]) => `${s} ${n}`).join(", ");
  console.log(
    `Wrote ${out}\n` +
    `${analysis.context.policies.length} policies, ${analysis.result.findings.length} findings` +
    `${bySeverity ? ` (${bySeverity})` : ""}, posture score ${score.overall}/100 (grade ${score.grade}).\n` +
    "The report contains tenant data: share it only with authorized people."
  );
}

main().catch((e: unknown) => {
  console.error(`Error: ${e instanceof Error ? e.message : String(e)}`);
  process.exit(1);
});
