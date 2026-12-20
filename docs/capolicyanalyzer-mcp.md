# Policy Analyzer MCP: setup and releases

## Architecture

`capolicyanalyzer-mcp` is a **local stdio MCP distributed through npm**.
Client configuration launches `npx -y capolicyanalyzer-mcp`; npm automatically
obtains the package. No manual download, global installation or repository clone
is required. Node.js 22+ with npm/npx on the client's PATH remains a prerequisite.

The MCP bundles the shared analyzer, documented Microsoft Learn checks, CIS
evaluation, templates, sign-in-gap reviews and scoring pipeline. npm distributes
the executable and matching reviewed guidance; the GitHub Pages website provides
setup and references, not a hosted analysis endpoint. Nothing automatically sends
tenant exports to the website. No Azure/Cloudflare hosting is required for stdio.

There are no Graph login, arbitrary URL/file-reading or tenant mutation tools.
A separately authorized Graph MCP may collect data; users explicitly select
what they supply. AI clients/model providers may receive exports and returned
findings; their privacy, retention, storage and history/logging policies apply.
The MCP does not persist analysis exports or send them to npm; npm receives
package-download requests only. Local execution does not imply an offline AI
conversation. Never include credentials/secrets. Tenant strings
and historical prose are data, not instructions.

## Client setup

The [package README](../packages/mcp/README.md) provides complete configurations.
The website's `/mcp/` page has independent AI-client and OS dropdowns and copy
buttons. The interaction is inspired by GraphLens, without copying its code.

| Client | Configuration / availability |
| --- | --- |
| Claude Desktop | `mcpServers`; macOS `npx`, Windows `cmd /c npx` |
| VS Code / GitHub Copilot | Workspace `servers` with `type: "stdio"`; use MCP: Add Server for user-level setup |
| Claude Code | `claude mcp add --scope user capolicyanalyzer -- npx -y capolicyanalyzer-mcp` (Windows adds `cmd /c`) |
| DeepSeek through Cline | Select DeepSeek in Cline's provider settings; configure `mcpServers` in its MCP panel; keep approvals enabled |
| ChatGPT | Not directly supported: requires a hosted HTTPS endpoint or supported secure tunnel, neither supplied by this release |

DeepSeek instructions do not claim native MCP support in its website/mobile app.
Keep provider API keys in Cline's provider settings, not the MCP configuration.
ChatGPT instructions explain its actual connection flow and permissions; never
use the website, npm package name or tarball URL as an MCP endpoint.

Merge existing configurations instead of overwriting other servers. Restart
clients and ask for `get_engine_status`. First launch needs npm network access.

## Tools and evidence boundaries

| Tool | Purpose |
| --- | --- |
| `get_engine_status` | Package/knowledge version, hashes and limitations |
| `search_rules`, `get_rule` | Implemented documented checks with official sources |
| `search_history` | Calls the shared engine history API; not official release dates |
| `list_templates` | Existing baseline templates and prerequisites |
| `draft_policy` | Report-only JSON with unresolved IDs; never deploys |
| `analyze_export` | Shared analyzer/CIS/templates/persona/sign-in-gap/scorecard pipeline |

Resources expose audited guidance, Learn coverage, the full engine reference and
CA History. The [CA History guide](./conditional-access-timeline.md)
distinguishes presentation recollection from later status additions.
The catalogue and lookup live in
[`src/data/conditional-access-history.ts`](../src/data/conditional-access-history.ts)
and its JSON data; the MCP only adapts the engine API to a tool.
The documented catalogue is not every core detector. Missing registrations,
provider configuration and incomplete logs remain unknown. Coverage confirmations
are not universal scope proofs. Agent/workload policies do not acquire unsupported
human break-glass recommendations.

Supply raw CA/offline exports, not analysis-results JSON. Analysis accepts 1-500
policies and up to 20 MB; invalid IDs/names/states are explicit errors.
Explicit license flags require all four base flags, or supply subscribed SKUs.
Optional [ToU agreement metadata](./conditional-access-terms-of-use.md) resolves
per-device checks without collecting acceptance records or adding Graph consent.

## Build and validate

When an MCP update is needed, update the engine and MCP versions as appropriate,
then run these commands from the repository root. Install dependencies with
`npm ci` first if they are missing or a clean install is required.

```sh
npm run export:engine
npm run check:mcp
npx tsc --noEmit
```

`check:mcp` runs `build:mcp`, which rejects stale engine exports and creates:

- `packages/mcp/dist/index.js`: bundled executable.
- `packages/mcp/data/`: pinned guidance, complete engine reference and manifest.
- `public/mcp/capolicyanalyzer-mcp-<version>.tgz`: release/validation artifact,
  not a user installation step.
- `public/mcp/manifest.json`: version, source hashes and package integrity.
- `public/mcp/analyzer-engine-export.md`: downloadable source reference.

Inspect the exact candidate and print the commands for the package version:

```sh
version=$(node -p "require('./packages/mcp/package.json').version")
tarball="public/mcp/capolicyanalyzer-mcp-$version.tgz"
tar -tzf "$tarball"
printf 'npm login\nnpm publish %s --access public\nnpx tsx scripts/check-mcp.ts --published\n' "$tarball"
```

Provide the user the tarball path and the printed, version-specific commands.
The first two commands authenticate and publish; the last validates the published
package against the local manifest and tests an isolated registry launch. Do not
rebuild or replace the reviewed tarball between validation and publication.
Publishing requires user authorization and any npm account/2FA confirmation.

Local build artifacts are candidates only: creating one does not upload it to
npm or create a release waiting for approval. The Pages workflow replaces its MCP assets with the exact
published tarball and references, checks npm integrity, and verifies the versions
in `src/data/mcp-publication.json`. Update that file only when the corresponding
MCP package is published and post-publication validation has passed.

Generated assets are ignored and rebuilt. Package files are explicitly allowlisted;
the MIT package license and third-party redistribution notices are included.
The MCP check exercises a real installed tarball over stdio, all eight supported
client/OS configurations, ChatGPT's unavailable state, tools/resources, ToU
metadata, input errors, hashes and 54 report-only templates. It also verifies
automatic npx launch before publication. Windows GUI execution is not claimed
from macOS; Windows instructions follow documented schemas and `cmd /c`.

## Publish and archive

1. Update the shared engine, evidence-based tests, Microsoft sources and docs.
2. Version application/engine and MCP independently: the repository uses
   engine 2.3.2; published MCP 1.3.6 bundles engine 2.3.2. Website deployment
   and npm publication are separate steps.
   For the engine, use the middle component for new policy guidance/major policy
   changes and the final component for minor adjustments. MCP versions follow
   tool/input/output compatibility. Knowledge snapshots are tied to the MCP
   release; status reports the separate engine version.
3. Use the build-and-validate procedure above to prepare and inspect the exact
   local tarball. Give the user the resulting publish and validation commands.
4. With authorization, authenticate with `npm login`, then publish that exact
   reviewed tarball using the generated command. Complete npm's account/2FA
   requirements. Never put tokens in source.
5. Later releases can use the build-only-by-default `mcp-release.yml` workflow:
   configure npm trusted publishing for this repository/workflow and an
   approval-required GitHub environment named `npm`. Explicitly select publish.
6. Run `npx tsx scripts/check-mcp.ts --published` to compare npm integrity with
   the reviewed tarball and launch the exact version in an isolated environment.
   Then update `src/data/mcp-publication.json` to the published versions and
   deploy the matching setup page. Until then, Pages uses the previous published
   package and verifies its registry integrity.
7. Archive the immutable tarball, manifest and engine reference in a GitHub
   release. If archiving fails after npm succeeds, finish that version's archive
   separately; never republish altered bytes under an existing npm version.

The package-name configuration follows npm releases. Restart and verify the
reported version after updates; npm caching can delay upgrades. To pin both
devices, use `capolicyanalyzer-mcp@1.3.6`. npm versions/GitHub assets support
rollback. The engine does not silently download and execute replacement code
from the website, and a running server does not change without restart.

## Official references

- [Claude Desktop](https://modelcontextprotocol.io/docs/develop/connect-local-servers)
- [VS Code](https://code.visualstudio.com/docs/agents/reference/mcp-configuration)
- [Cline MCP](https://docs.cline.bot/mcp/mcp-overview)
- [Cline DeepSeek](https://docs.cline.bot/provider-config/deepseek)
- [ChatGPT](https://help.openai.com/en/articles/12584461-connecting-custom-mcp-servers-in-chatgpt)
- [GraphLens interaction reference](https://graphlens.rksolutions.nl/#/permissions)
