# capolicyanalyzer-mcp

Local stdio MCP for Conditional Access troubleshooting and policy drafts using
the actual Policy Analyzer engine. Requires Node.js 22+.

MCP 1.5.1 bundles engine 2.5.1. Persona, template and scorecard results read
policy plan rules, and Workload Identity controls aren't scored without Workload
ID Premium.

MCP 1.5.0 bundled engine 2.5.0, which checks policy plan rules like policies,
including a break-glass group included in a plan.
`analyze_export` reads the policy plans,
external authentication methods and sign-in matches in current offline exports,
and ignores sign-in summary rows whose app ID is not a GUID.

Engine 2.4.0 aligned the CIS checks with
CIS Microsoft 365 Foundations Benchmark 8.0.0. CIS scores can drop because only
enabled policies pass. Admin role controls need the role data collected by the
current offline export script; older exports report them as manual or failed.

It also includes informational
inventory findings for custom-control references in standalone policies. It also
includes explicit agent-identity
assignment checks, corrected agent policy drafts, and safeguards against
confusing agent risk with the policy subject. It also includes evidence-based missing
service principal grading, guest allow-list reviews, Authenticator registration
guidance and outcome-based phishing-resistant strength checks.
It also includes corrected FOCI exclusion reviews and
an informational BroCI historical-research check. The BroCI check covers three
clients only in the unregistered sign-in-app scan; it does not prove nested
authentication, an active bypass, or absence of other BroCI activity. Missing
metadata and actual sign-in impact remain unverified where appropriate.
It also fixes CIS 5.2.2.14 trusted-location scoring, reviews guest scope for
user-risk remediation, and limits the Teams platform exception review to missing
possible Teams groups.
It also corrects the risk remediation templates, adds a high-risk guest block,
and handles empty PowerShell SDK shells in imported policy templates.

Add the client configuration below: `npx` automatically obtains the npm package.
No manual tarball download, global installation or repository clone is required.
The [setup page](https://policyanalyzer.conditionalaccess.tech/mcp/) includes
client/OS selectors. The engine and knowledge are bundled in the npm release;
the website is not a hosted analysis endpoint.

## Claude Desktop

Open **Settings > Developer > Edit Config**. Merge, do not replace, your existing
`mcpServers` entries:

```json
{
  "mcpServers": {
    "capolicyanalyzer": {
      "command": "npx",
      "args": ["-y", "capolicyanalyzer-mcp"]
    }
  }
}
```

On Windows use `"command": "cmd"` and
`"args": ["/c", "npx", "-y", "capolicyanalyzer-mcp"]`.
The file is `~/Library/Application Support/Claude/claude_desktop_config.json`
on macOS or `%APPDATA%\Claude\claude_desktop_config.json` on Windows.
Quit the app completely, reopen, and ask it to call `get_engine_status`.

## VS Code

Merge into `.vscode/mcp.json`:

```json
{
  "servers": {
    "capolicyanalyzer": {
      "type": "stdio",
      "command": "npx",
      "args": ["-y", "capolicyanalyzer-mcp"]
    }
  }
}
```

Use the same Windows `cmd` wrapper as above. Run **MCP: List Servers**,
start the server, approve trust, and enable its tools. For global configuration,
use **MCP: Add Server** and the schema appropriate to the chosen destination.

## Claude Code

macOS:

```sh
claude mcp add --scope user capolicyanalyzer -- npx -y capolicyanalyzer-mcp
```

Windows PowerShell:

```powershell
claude mcp add --scope user capolicyanalyzer -- cmd /c npx -y capolicyanalyzer-mcp
```

Start a new session and check `/mcp`.

## DeepSeek through Cline

These instructions apply to Cline in VS Code, not the DeepSeek website/mobile
app. Install Cline, select **DeepSeek** in its API-provider settings, enter your
key in the provider settings and choose a tool-capable model. Do not put keys
in MCP JSON. See [Cline's DeepSeek guide](https://docs.cline.bot/provider-config/deepseek).

Open **MCP Servers > Configure MCP Servers** and merge:

```json
{
  "mcpServers": {
    "capolicyanalyzer": {
      "command": "npx",
      "args": ["-y", "capolicyanalyzer-mcp"],
      "disabled": false,
      "autoApprove": []
    }
  }
}
```

Windows uses the same `cmd /c npx` wrapper as Claude Desktop. Save, check the
connection and approve tools individually. Ask Cline to call `get_engine_status`.
See [Cline's MCP guide](https://docs.cline.bot/mcp/mcp-overview).

## ChatGPT

**Not directly supported by this local stdio release.** ChatGPT needs a reachable
HTTPS MCP endpoint or a supported secure tunnel. A website, npm package name
or tarball URL is not such an endpoint. No hosted endpoint/tunnel is included.

When a hosted version is available, use **Plugins > Add custom MCP server**
(or the legacy **Apps > Create** flow), enter its real HTTPS endpoint, configure
authentication and review discovered tools. Account/workspace permissions apply.
See [OpenAI's current requirements](https://help.openai.com/en/articles/12584461-connecting-custom-mcp-servers-in-chatgpt).

## Tools and resources

- `get_engine_status`: package/knowledge version, hashes and evidence boundaries.
- `search_history`: queries the shared engine's history catalogue by keyword/year,
  distinguishing recalled years from official dates. The MCP does not own a
  separate history catalogue or lookup implementation.
- `search_rules`, `get_rule`: implemented documented checks with official sources.
- `list_templates`: baseline templates and prerequisites.
- `draft_policy`: report-only JSON, unresolved tenant IDs and warnings; never deploys.
- `analyze_export`: the analyzer/CIS/templates/persona/sign-in-gap/scorecard pipeline
  on supplied raw policy exports (1-500 policies; up to 20 MB).
- Resources: `capolicyanalyzer://guidance`, `capolicyanalyzer://learn-coverage`,
  `capolicyanalyzer://engine` (large complete reference), `capolicyanalyzer://history`.

## How the assistant should use this MCP

The server supplies instructions and tool descriptions to encourage these routes;
the connected AI client ultimately controls tool selection.

- **"When was this feature released?"** Search CA History first. Label recollected
  years honestly; use official Microsoft sources to verify exact preview/GA dates
  or investigate features not found in the catalogue.
- **"What issues do I have?" / "Review this policy."** Run `analyze_export` on
  supplied raw data and lead with the actual engine findings, severity, evidence
  and remediation. Request an export when none is available. A single-policy
  review cannot establish tenant-wide coverage.
- **"How should I configure it?"** Explain applicable rules and Microsoft Learn
  sources, find a suitable template, and create a report-only draft when useful.
  Identify licensing, prerequisites, unresolved IDs and testing steps.

Microsoft Learn remains useful supporting authority, not a replacement for the
engine. Supplemental best-practice suggestions must be labeled separately from
engine findings and must not silently change scores or turn unknowns into gaps.
The shared Policy Analyzer engine owns the analysis logic; MCP exposes it.

## CA History questions

- "When was report-only introduced? Distinguish the recalled year from GA."
- "What Conditional Access features appeared in 2023?"
- "When did authentication strengths arrive, and when did they reach GA?"
- "Does Conditional Access protect the client app or the access-token resource?"

CA History uses a supplied presentation conversion dated July 29, 2026.
Original source attribution is preserved in the packaged history reference.
Its 27 presentation entries are speaker recollection, not verified release dates.
Separately sourced entries explain their evidence dates; a documentation date is
not necessarily a preview launch or GA date. Later status notes are separate supplied research.
Current Microsoft guidance takes precedence; history never changes scoring.

## Tenant-data notice

The MCP processes supplied exports locally. It does not upload tenant exports
or findings to the Policy Analyzer website or npm, and does not persist analysis
exports. npm receives package-download requests, not analysis payloads.

Your AI client/model provider may receive both the exports you share and the
returned results, including tenant IDs, names, users and sign-in evidence. Its
privacy, storage, retention and conversation/logging policies apply; local MCP
execution does not make the entire AI conversation offline or private.
Never include credentials/secrets. A separate Graph MCP has its own permissions
and data handling. This MCP has no Graph login, live Graph calls, policy mutation
or arbitrary file-reading tool. Supply raw exports, not analyzer results JSON.

Policies must contain IDs, display names and valid states. Invalid policies are
rejected, not silently omitted. Absent licensing, user registration and sign-in
data remain unknown. Critical denotes recorded CA denials in the missing-principal
assessment; migration review and coverage confirmations remain non-scoring Info.

## Versions and updates

The engine and reviewed knowledge are pinned together to the package version.
There is no silent knowledge replacement in a running server. Restart after
updates and verify `get_engine_status`; npm caching may delay upgrades.
Once published, use `"args": ["-y", "capolicyanalyzer-mcp@1.3.2"]`
for identical versions on both devices.
Earlier npm versions and GitHub release packages support rollback.
Maintainers publish a new npm version when bundled engine logic, templates,
guidance, CA History, MCP instructions/tools or runtime dependencies change.
Website-only styling and screenshots do not require an npm release. A website
deployment alone never updates the bundled engine on another device.
If launch fails, verify Node/npm are on the GUI client's PATH and internet
access to npm is available. First launch downloads the package/dependencies.

Maintainer setup and release checks are documented in the repository's
`docs/capolicyanalyzer-mcp.md`. This package is MIT licensed; see `LICENSE`.
Bundled dependency redistribution notices are preserved in
`data/THIRD_PARTY_NOTICES.txt`; installed dependencies retain their own licenses.
