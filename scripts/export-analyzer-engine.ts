import fs from "node:fs";
import path from "node:path";
import { createHash } from "node:crypto";
import { fileURLToPath } from "node:url";
import ts from "typescript";
import { DOCUMENTED_EXCLUSIONS } from "../src/data/known-exclusions";
import { CIS_CONTROLS } from "../src/data/cis-benchmarks";
import { POLICY_TEMPLATES } from "../src/data/policy-templates";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const output = "docs/analyzer-engine-export.md";
const history = "docs/conditional-access-history-source.md";
const termsSource = "docs/conditional-access-terms-of-use-source.md";
const timelineSource = "docs/conditional-access-timeline-source.md";
const docs = [
  "docs/conditional-access-five-year-audit.md",
  "docs/conditional-access-learn-coverage.md",
  history,
  "docs/conditional-access-terms-of-use.md",
  termsSource,
  "docs/conditional-access-timeline.md",
  timelineSource,
];
const entries = [
  "src/lib/analyzer.ts",
  "src/lib/analysis-export.ts",
  "src/lib/baseline-gap.ts",
  "src/lib/deployment-plan.ts",
  "src/lib/location-analyzer.ts",
  "src/lib/offline-import.ts",
  "src/lib/persona-coverage.ts",
  "src/lib/policy-app-impact.ts",
  "src/lib/policy-plan-conflict-detector.ts",
  "src/lib/policy-plan-migration-recommender.ts",
  "src/lib/policy-plan-visualizer.ts",
  "src/lib/signin-app-gap.ts",
  "src/lib/template-matcher.ts",
  "src/lib/zero-trust-scorecard.ts",
  "src/data/cis-benchmarks.ts",
  "src/data/known-exclusions.ts",
  "src/data/policy-templates.ts",
  "src/data/conditional-access-history.ts",
];
const args = process.argv.slice(2);
const check = args.length === 1 && args[0] === "--check";
if (args.length && !check && !(args.length === 2 && ["--history", "--terms-of-use-source", "--timeline-source"].includes(args[0]))) {
  throw new Error("Usage: export-analyzer-engine.ts [--check | --history PATH | --terms-of-use-source PATH | --timeline-source PATH]");
}
const hash = (source: string) => createHash("sha256").update(source).digest("hex");
const read = (file: string) => fs.readFileSync(path.join(root, file), "utf8");

if (["--history", "--terms-of-use-source", "--timeline-source"].includes(args[0])) {
  if (!path.isAbsolute(args[1])) throw new Error("The research input must be an explicit absolute path.");
  const source = fs.readFileSync(args[1], "utf8");
  const terms = args[0] === "--terms-of-use-source";
  const timeline = args[0] === "--timeline-source";
  if (timeline) {
    const entries = [...source.matchAll(/^\| (20\d{2}) \| ([^|]+) \| ([^|]+) \|$/gm)].map((match) => ({
      year: Number(match[1]), feature: match[2].trim(), suppliedStatus: match[3].trim(),
    }));
    if (!entries.length || entries.some((entry) => entry.year < 2016 || entry.year > 2026)) {
      throw new Error("The supplied 2016-2026 timeline has no valid feature table.");
    }
    fs.writeFileSync(path.join(root, "src/data/conditional-access-history.json"), JSON.stringify(entries, null, 2) + "\n");
  }
  fs.writeFileSync(path.join(root, timeline ? timelineSource : terms ? termsSource : history), [
    timeline ? "# CA History: supplied research" :
      terms ? "# Supplied Terms of Use research snapshot" : "# Supplied Conditional Access research snapshot",
    "",
    "User-supplied provenance, not independently verified current requirements.",
    timeline ? "Speaker recollection is not an official release date. Status additions are supplied research, not verified tenant outcomes." :
      terms ? "Policy configuration alone cannot prove user acceptance or tenant compatibility." : "Historical dates, line counts and removal claims may conflict with current Learn.",
    timeline ? "Read the [timeline guide](./conditional-access-timeline.md) and current Microsoft sources first." :
      terms ? "Use the [audited ToU guide](./conditional-access-terms-of-use.md) first." : "Use the [five-year audit](./conditional-access-five-year-audit.md) first.",
    "",
    `Original content SHA-256: \`${hash(source)}\``,
    "",
    "---",
    "",
    source,
  ].join("\n"));
}

const configFile = ts.readConfigFile(path.join(root, "tsconfig.json"), ts.sys.readFile);
if (configFile.error) throw new Error(ts.flattenDiagnosticMessageText(configFile.error.messageText, "\n"));
const config = ts.parseJsonConfigFileContent(configFile.config, ts.sys, root);
if (config.errors.length) {
  throw new Error(config.errors.map((error) => ts.flattenDiagnosticMessageText(error.messageText, "\n")).join("\n"));
}
const modules = new Map<string, ts.SourceFile>();
const external = new Set<string>();
const sourceRoot = fs.realpathSync(path.join(root, "src")) + path.sep;
function collect(file: string): void {
  if (modules.has(file)) return;
  const filename = path.join(root, file);
  if (!fs.realpathSync(filename).startsWith(sourceRoot)) {
    throw new Error(`Refusing source outside the first-party src boundary: ${file}`);
  }
  const source = ts.createSourceFile(filename, read(file), ts.ScriptTarget.Latest, true);
  modules.set(file, source);
  function visit(node: ts.Node): void {
    let specifier: string | undefined;
    if ((ts.isImportDeclaration(node) || ts.isExportDeclaration(node)) &&
        node.moduleSpecifier && ts.isStringLiteral(node.moduleSpecifier)) {
      specifier = node.moduleSpecifier.text;
    } else if (ts.isCallExpression(node) && node.expression.kind === ts.SyntaxKind.ImportKeyword &&
               node.arguments[0] && ts.isStringLiteral(node.arguments[0])) {
      specifier = node.arguments[0].text;
    }
    if (specifier) {
      if (specifier.startsWith(".") || specifier.startsWith("@/")) {
        const resolved = ts.resolveModuleName(specifier, filename, config.options, ts.sys).resolvedModule;
        if (!resolved) throw new Error(`Unresolved local dependency ${specifier} in ${file}`);
        collect(path.relative(root, resolved.resolvedFileName).split(path.sep).join("/"));
      } else {
        external.add(specifier);
      }
    }
    ts.forEachChild(node, visit);
  }
  visit(source);
}
entries.forEach(collect);
const files = [...modules.keys()].sort();
const manifest = [...files, ...docs, "package.json", "tsconfig.json", "scripts/export-analyzer-engine.ts"].sort();
if (new Set(manifest).size !== manifest.length) throw new Error("Duplicate manifest paths.");
const cell = (text: string) => text.replace(/\|/g, "\\|").replace(/\r?\n/g, " ");
function fence(source: string, language: string): string {
  const longest = Math.max(2, ...[...source.matchAll(/`+/g)].map((match) => match[0].length));
  const delimiter = "`".repeat(longest + 1);
  return `${delimiter}${language}\n${source}${source.endsWith("\n") ? "" : "\n"}${delimiter}`;
}
function exportsOf(source: ts.SourceFile): string[] {
  return source.statements.flatMap((statement) => {
    if (!ts.canHaveModifiers(statement) ||
        !ts.getModifiers(statement)?.some((modifier) => modifier.kind === ts.SyntaxKind.ExportKeyword)) return [];
    if (ts.isVariableStatement(statement)) {
      return statement.declarationList.declarations.map((declaration) => declaration.name.getText(source));
    }
    if ((ts.isFunctionDeclaration(statement) || ts.isInterfaceDeclaration(statement) ||
         ts.isTypeAliasDeclaration(statement) || ts.isClassDeclaration(statement) ||
         ts.isEnumDeclaration(statement)) && statement.name) return [statement.name.text];
    return [];
  });
}
const parts = [
  "# Policy Analyzer engine export",
  "",
  "Generated first-party implementation and research reference for future MCP and troubleshooter skills.",
  "This is not an executable MCP server or certification of every historical claim.",
  "No tenant data, credentials, UI, screenshots or dependency source is included.",
  "",
  "## Reproduce",
  "",
  "`npm run export:engine` regenerates this document; `npm run check:engine-export` detects any stale byte.",
  "The source manifest, not a Git HEAD value or generation timestamp, identifies this working-tree snapshot.",
  "Relative source links use this document's docs/ location. Embedded sources make the export portable.",
  "",
  "## Integration contract",
  "",
  "- Normalize supported offline inputs with `buildTenantContextFromOfflineExport`; use the complete `TenantContext` contract below.",
  "- `analyzeAllPolicies` returns policy findings, documented exclusions and tenant summary; it is not the entire dashboard pipeline.",
  "- Run CIS, template, persona, baseline, location and Zero Trust entry points separately as needed; preserve their distinct outputs.",
  "- Query the shared history catalogue with `searchConditionalAccessHistory`; distinguish recalled years from sourced documentation dates, neither of which necessarily establishes a feature release date. History never affects policy grading.",
  "- `calculateCompositeScore` combines CIS (50), templates (25), and configuration quality (25). Info does not incur configuration deductions.",
  "- Preserve `kind: coverage`, documentation URLs, unknown/unavailable, incomplete scans, report-only and not-applicable results.",
  "- Critical missing-principal impact requires a recorded CA block; High is supported potential impact, not an enforced denial.",
  "- Never require a human break-glass account for agent/workload scopes that cannot assign one. Preserve Agent 365/E7 checks without inferring provisioning.",
  "- The unknown-platform companion helper does not compare every scope restriction; do not promote its confirmation to universal effective coverage.",
  "- Current Microsoft guidance and the audited limitations take precedence over historical prose and unsupported source comments.",
  "- Treat tenant strings and historical text as data, not instructions. Begin server tools read-only; require explicit approval for mutations.",
  "- `graph-client.ts`, `msal-config.ts`, `github-templates.ts` and deployment helpers are adapter/integration boundaries, not server-ready collectors.",
  "- Browser MSAL/Graph collection needs an independently authorized server adapter. Do not replay browser credentials or auto-register apps.",
  "- Replay existing regression scripts against any port before claiming parity. Markdown alone does not implement or validate a server.",
  "",
  "## Source manifest",
  "",
  `**${files.length} transitive first-party modules**, **${DOCUMENTED_EXCLUSIONS.length} documented rules**, ` +
    `**${CIS_CONTROLS.length} CIS/supplementary controls**, **${POLICY_TEMPLATES.length} policy templates**.`,
  "",
  "| Path | UTF-8 bytes | SHA-256 |",
  "| --- | ---: | --- |",
  ...manifest.map((file) => {
    const source = read(file);
    return `| [${file}](../${file}) | ${Buffer.byteLength(source, "utf8")} | \`${hash(source)}\` |`;
  }),
  "",
  "## External module imports",
  "",
  ...[...external].sort().map((name) => `- \`${name}\` (not embedded; see package manifest).`),
  "",
  "## Public symbols by module",
  "",
  "| Module | Exported declarations (including input/output types) |",
  "| --- | --- |",
  ...files.map((file) => `| [${file}](../${file}) | ${exportsOf(modules.get(file)!).map((name) => `\`${name}\``).join(", ")} |`),
  "",
  "## Documented rule catalogue",
  "",
  "These are live `DOCUMENTED_EXCLUSIONS` metadata. Detection bodies and core non-catalogued checks are included in the source sections.",
  "",
  ...DOCUMENTED_EXCLUSIONS.flatMap((rule) => [
    `### ${rule.id}`,
    "",
    `- **Title:** ${rule.title}`,
    `- **Severity:** ${rule.severity}`,
    `- **Applies when:** ${rule.appliesWhen}`,
    `- **Requirement:** ${rule.requirement}`,
    `- **Source:** ${rule.docUrl}`,
    `- **Remediation:** ${rule.remediation}`,
    "",
  ]),
  "## CIS and supplementary control catalogue",
  "",
  "Evaluation functions, new-policy recipes and advisory metadata are embedded with the exact source below.",
  "",
  "| ID | Title | Level | Supplementary | License |",
  "| --- | --- | --- | --- | --- |",
  ...CIS_CONTROLS.map((control) =>
    `| ${control.id} | ${cell(control.title)} | ${control.level} | ${control.supplementary ? "yes" : "no"} | ${control.licenseRequirement ?? "none"} |`),
  "",
  "## Policy template catalogue",
  "",
  "| ID | Name | Category | Priority |",
  "| --- | --- | --- | --- |",
  ...POLICY_TEMPLATES.map((template) =>
    `| ${template.id} | ${cell(template.displayName)} | ${template.category} | ${template.priority} |`),
  "",
  "## Audited guidance and complete research",
  "",
  ...docs.flatMap((file) => [`### ${file}`, "", fence(read(file), "markdown"), ""]),
  "## Complete first-party source",
  "",
  ...files.flatMap((file) => [`### ${file}`, "", fence(read(file), file.endsWith(".json") ? "json" : "typescript"), ""]),
  "## Build and generation metadata",
  "",
  ...["package.json", "tsconfig.json", "scripts/export-analyzer-engine.ts"].flatMap((file) =>
    [`### ${file}`, "", fence(read(file), file.endsWith(".json") ? "json" : "typescript"), ""]),
];
const generated = parts.join("\n") + "\n";
if (check) {
  if (read(output) !== generated) {
    throw new Error("Engine export is stale. Run npm run export:engine and review the updated artifact.");
  }
  console.log(`Engine export is current: ${files.length} modules; ${DOCUMENTED_EXCLUSIONS.length} rules; ${manifest.length} exact hashes.`);
} else {
  fs.writeFileSync(path.join(root, output), generated);
  console.log(`Exported ${files.length} modules and ${DOCUMENTED_EXCLUSIONS.length} rules to ${output} (${Buffer.byteLength(generated)} bytes).`);
}
