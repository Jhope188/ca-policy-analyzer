"use client";

import { useState } from "react";
import { Copy, Plug } from "lucide-react";
import {
  getMcpInstructions, MCP_CLIENTS, MCP_VERSION, MCP_ENGINE_VERSION, WEBSITE_ENGINE_VERSION,
  type McpClient, type McpPlatform,
} from "@/data/mcp-installation";

const tools = [
  ["get_engine_status", "Check the installed engine and knowledge version, source hashes and limitations."],
  ["search_history", "Query the shared engine's CA History (2016-2026), distinguishing recalled years from official release dates."],
  ["search_rules / get_rule", "Find documented checks, severity, remediation and Microsoft Learn sources."],
  ["list_templates", "Explore baseline templates, scope and prerequisites."],
  ["draft_policy", "Build report-only policy JSON with unresolved IDs and prerequisites called out."],
  ["analyze_export", "Troubleshoot supplied CA exports with the actual analyzer, CIS, coverage and sampled sign-in evidence."],
];

export function McpSetup() {
  const [client, setClient] = useState<McpClient>("claude-desktop");
  const [platform, setPlatform] = useState<McpPlatform>("macos");
  const [copied, setCopied] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const instructions = getMcpInstructions(client, platform);
  const asset = `${process.env.NEXT_PUBLIC_BASE_PATH ?? ""}/mcp`;
  async function copy(id: string, text: string) {
    setError(null);
    setCopied(null);
    try {
      await navigator.clipboard.writeText(text);
      setCopied(id);
    } catch (cause) {
      console.error("Could not copy MCP setup text:", cause);
      setError("Copy failed. Select and copy the text below manually.");
    }
  }
  function code(id: string, label: string, text: string) {
    return (
      <section className="overflow-hidden rounded-xl border border-line bg-panel">
        <div className="flex items-center justify-between gap-3 border-b border-line px-4 py-2">
          <span className="break-all text-sm font-medium text-ink">{label}</span>
          <button type="button" onClick={() => void copy(id, text)}
            className="inline-flex min-h-11 shrink-0 items-center gap-2 rounded-lg px-3 text-sm text-ink hover:bg-bg"
            aria-label={`Copy ${label}`}>
            <Copy className="h-4 w-4" aria-hidden="true" />{copied === id ? "Copied" : "Copy"}
          </button>
        </div>
        <pre className="overflow-x-auto p-4 text-xs leading-6 text-ink"><code>{text}</code></pre>
      </section>
    );
  }
  return (
    <article aria-labelledby="mcp-heading" className="mx-auto max-w-4xl space-y-8 px-4 py-10 sm:px-8">
      <section className="space-y-3">
        <div className="flex flex-wrap items-center gap-3">
          <Plug className="h-6 w-6 text-acc" aria-hidden="true" />
          <h1 id="mcp-heading" className="text-2xl font-semibold text-ink">Policy Analyzer in your AI assistant</h1>
          <span className="rounded-full border border-line px-3 py-1 text-xs text-muted">MCP v{MCP_VERSION} - Engine v{MCP_ENGINE_VERSION}</span>
        </div>
        <p className="text-muted">Add the configuration to a compatible AI client. <code>npx</code> automatically downloads and launches <code>capolicyanalyzer-mcp</code> from npm: no manual package download, global installation or repository clone.</p>
        <p className="text-sm text-muted">Config-only setup: the MCP runs locally with the matching shared engine and reviewed guidance. History lives in that engine, not a separate MCP catalogue. This website provides setup and source references; it is not a hosted analysis endpoint.</p>
        {MCP_ENGINE_VERSION !== WEBSITE_ENGINE_VERSION && <p className="rounded-xl border border-line bg-panel p-4 text-sm text-ink">
          The website uses engine v{WEBSITE_ENGINE_VERSION}; the npm MCP uses its bundled engine v{MCP_ENGINE_VERSION}.
          Website updates are not automatically available in the MCP.
        </p>}
        <p className="rounded-xl border border-line bg-panel p-4 text-sm text-ink">
          Tenant-data notice: this MCP analyzes supplied exports locally and does not upload them to the Policy Analyzer website or npm.
          Your AI client and its model/provider may receive the exports you share and the returned findings; their storage, retention and privacy policies apply.
          npm receives package-download requests, not analysis payloads. Never include credentials or secrets.
          There is no tenant sign-in or automatic policy change. A separate Graph MCP has its own permissions and data handling.
        </p>
      </section>
      <section className="space-y-5" aria-labelledby="setup-heading">
        <h2 id="setup-heading" className="text-lg font-semibold text-ink">Set up your client</h2>
        <div className="grid gap-4 sm:grid-cols-2">
          <label className="space-y-2 text-sm text-ink">Your AI client
            <select aria-label="Your AI client" value={client} onChange={(event) => {
              const selected = MCP_CLIENTS.find((entry) => entry.value === event.target.value);
              if (selected) { setClient(selected.value); setCopied(null); }
            }} className="block min-h-11 w-full rounded-lg border border-line bg-panel px-3">
              {MCP_CLIENTS.map((entry) => <option key={entry.value} value={entry.value}>{entry.label}</option>)}
            </select>
          </label>
          <label className="space-y-2 text-sm text-ink">Operating system
            <select aria-label="Operating system" value={platform} onChange={(event) => {
              if (event.target.value === "macos" || event.target.value === "windows") {
                setPlatform(event.target.value); setCopied(null);
              }
            }} className="block min-h-11 w-full rounded-lg border border-line bg-panel px-3">
              <option value="macos">macOS</option><option value="windows">Windows (PowerShell)</option>
            </select>
          </label>
        </div>
        {client === "chatgpt" ? <section className="space-y-3 rounded-xl border border-line bg-panel p-4 text-sm text-ink">
          <h3 className="font-semibold">ChatGPT: not directly supported by this local release</h3>
          <p>{instructions.next} Do not enter this website, a tarball URL or an npm package name as a ChatGPT MCP endpoint.</p>
          <p>When a hosted version is released, use ChatGPT&apos;s Plugins &gt; Add custom MCP server (or the legacy Apps &gt; Create flow), enter the actual HTTPS MCP endpoint, configure authentication and review the discovered tools. Account/workspace permissions apply.</p>
          <a href="https://help.openai.com/en/articles/12584461-connecting-custom-mcp-servers-in-chatgpt" className="text-acc underline">Official ChatGPT connection requirements</a>
        </section> : <>
        {client === "deepseek-cline" && <section className="space-y-2 rounded-xl border border-line bg-panel p-4 text-sm text-ink">
          <h3 className="font-semibold">Use DeepSeek through an MCP-capable client</h3>
          <p>These instructions are for Cline in VS Code, not the DeepSeek website/mobile app. Install Cline, open its settings, select DeepSeek as the API provider, enter your API key in Cline&apos;s secure provider settings, and choose a tool-capable model. Never put that key in the MCP JSON.</p>
          <a href="https://docs.cline.bot/provider-config/deepseek" className="text-acc underline">Official Cline DeepSeek setup</a>
        </section>}
        <p className="text-sm text-muted">Prerequisite: Node.js 22+ with npm/npx available to your AI client, just like other npm-based MCPs. If already available, no installation is needed. Otherwise install Node.js from <a href="https://nodejs.org/" className="text-acc underline">nodejs.org</a>.</p>
        <p className="text-sm text-muted">1. {client === "claude-desktop" ? "Open Settings > Developer > Edit Config. Merge the server entry into your existing configuration; do not overwrite other servers."
          : client === "deepseek-cline" ? "Open Cline's MCP Servers panel, choose Configure MCP Servers, and merge this entry under mcpServers. Keep tool approvals enabled."
          : client === "vscode" ? "Open or create .vscode/mcp.json in your workspace, and merge this server entry. For setup across workspaces, use MCP: Add Server and select user/global configuration; follow that destination's schema."
          : "Run this command to add the server for all your Claude Code projects:"}</p>
        {instructions.configuration !== null && code("configuration", instructions.location, instructions.configuration)}
        <p className="text-sm text-muted">2. {instructions.next} The first launch needs internet access while npm obtains the package and its dependencies. Ask the assistant to call <code>get_engine_status</code> and confirm MCP v{MCP_VERSION} and engine v{MCP_ENGINE_VERSION}.</p>
        </>}
        {error && <p role="alert" className="text-sm text-red-600 dark:text-red-400">{error}</p>}
        <p role="status" aria-live="polite" className="text-sm text-muted">{copied ? "Setup text copied." : ""}</p>
      </section>
      <section className="space-y-3">
        <h2 className="text-lg font-semibold text-ink">What you can ask</h2>
        <ul className="list-disc space-y-2 pl-5 text-sm text-muted">
          <li>&quot;Explain the agent-policy break-glass rules and cite the sources.&quot;</li>
          <li>&quot;Analyze this raw CA export. Separate real denials, report-only impact, unknown evidence and coverage confirmations.&quot;</li>
          <li>&quot;Find a phishing-resistant administrator template and draft a report-only policy. Explain prerequisites and unresolved tenant IDs.&quot;</li>
        </ul>
        <dl className="space-y-3">{tools.map(([name, description]) => <div key={name} className="rounded-lg border border-line p-3">
          <dt className="text-sm font-semibold text-ink"><code>{name}</code></dt><dd className="mt-1 text-sm text-muted">{description}</dd>
        </div>)}</dl>
      </section>
      <section className="space-y-3" aria-labelledby="history-heading">
        <h2 id="history-heading" className="text-lg font-semibold text-ink">Ask CA History</h2>
        <p className="text-sm text-muted">Copy a question into your connected assistant. The 27 milestones are recollected introduction years, not official release dates; current Microsoft guidance takes precedence.</p>
        <div className="grid gap-3 sm:grid-cols-3">
          {[
            "When was report-only introduced? Distinguish the recalled year from official release dates.",
            "What Conditional Access features appeared in 2023?",
            "Does Conditional Access target the client app or the access-token resource?",
          ].map((question, index) => <button type="button" key={question}
            onClick={() => void copy(`history-${index}`, question)}
            className="min-h-11 rounded-xl border border-line bg-panel p-4 text-left text-sm text-ink hover:border-line2">
            <Copy className="mb-2 h-4 w-4 text-acc" aria-hidden="true" />
            {question}{copied === `history-${index}` && <span className="mt-2 block text-acc">Copied</span>}
          </button>)}
        </div>
      </section>
      <section className="space-y-3 text-sm text-muted">
        <h2 className="text-lg font-semibold text-ink">Updates and troubleshooting</h2>
        <p>The package-name configuration requests the npm release. Restart your client after an update and confirm <code>get_engine_status</code>; npm caching can delay upgrades. For reproducible answers on both devices, replace the package argument with <code>capolicyanalyzer-mcp@{MCP_VERSION}</code>. Running servers do not silently change. Previous packages are archived in npm and GitHub releases.</p>
        <p>If launch fails, check <code>node --version</code> and <code>{platform === "windows" ? "Get-Command npx" : "command -v npx"}</code>. Ensure your GUI client has Node/npm on PATH. Windows uses <code>cmd /c npx</code>. Check network access to this website and the npm registry; a download failure is not a successful analysis.</p>
        <p>Use raw policy/offline exports, not the analyzer&apos;s results JSON. Exports can include sensitive tenant information: review what you share with your client. Missing registrations, provider configuration and incomplete sign-in evidence cannot be inferred as confirmed gaps.</p>
        <div className="flex flex-wrap gap-4">
          <a href={`${asset}/manifest.json`} className="text-acc underline">Published MCP version and source manifest</a>
          <a href={`${asset}/analyzer-engine-export.md`} download className="text-acc underline">Published MCP engine Markdown export</a>
          <a href="https://github.com/Jhope188/ca-policy-analyzer/releases" className="text-acc underline">Release archive</a>
          <a href="https://modelcontextprotocol.io/docs/develop/connect-local-servers" className="text-acc underline">Claude Desktop setup reference</a>
          <a href="https://code.visualstudio.com/docs/agents/reference/mcp-configuration" className="text-acc underline">VS Code MCP reference</a>
        </div>
      </section>
    </article>
  );
}
