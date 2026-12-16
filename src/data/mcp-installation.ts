import mcpPackage from "../../packages/mcp/package.json";
import appPackage from "../../package.json";
import publication from "./mcp-publication.json";

export const MCP_VERSION = publication.packageVersion;
export const MCP_ENGINE_VERSION = publication.engineVersion;
export const WEBSITE_ENGINE_VERSION = appPackage.version;
export const MCP_DISTRIBUTION = mcpPackage.capolicyanalyzer.distribution;
export const MCP_ARTIFACT = `capolicyanalyzer-mcp-${MCP_VERSION}.tgz`;
export const MCP_PACKAGE_SPEC = mcpPackage.name;
export type McpClient = "claude-desktop" | "vscode" | "claude-code" | "deepseek-cline" | "chatgpt";
export type McpPlatform = "macos" | "windows";
export const MCP_CLIENTS: { value: McpClient; label: string }[] = [
  { value: "claude-desktop", label: "Claude Desktop" },
  { value: "vscode", label: "VS Code (GitHub Copilot)" },
  { value: "claude-code", label: "Claude Code" },
  { value: "deepseek-cline", label: "DeepSeek (via Cline)" },
  { value: "chatgpt", label: "ChatGPT (hosted endpoint required)" },
];

export function getMcpInstructions(client: McpClient, platform: McpPlatform) {
  if (client === "chatgpt") {
    return {
      configuration: null,
      location: "ChatGPT",
      next: "This release is local stdio only. ChatGPT requires a reachable HTTPS MCP endpoint or a supported secure tunnel; neither is supplied by this release.",
    };
  }
  const launchArgs = ["-y", MCP_PACKAGE_SPEC];
  const command = platform === "windows" ? "cmd" : "npx";
  const args = platform === "windows" ? ["/c", "npx", ...launchArgs] : launchArgs;
  const entry = { command, args };
  if (client === "claude-code") {
    return {
      location: platform === "windows" ? "PowerShell" : "Terminal",
      configuration: `claude mcp add --scope user capolicyanalyzer -- ${command}${args.length ? " " + args.join(" ") : ""}`,
      next: "Start a new Claude Code session and run /mcp to check the server.",
    };
  }
  return {
    location: client === "deepseek-cline" ? "Cline: MCP Servers > Configure MCP Servers"
      : client === "vscode" ? ".vscode/mcp.json" : platform === "windows"
      ? "%APPDATA%\\Claude\\claude_desktop_config.json"
      : "~/Library/Application Support/Claude/claude_desktop_config.json",
    configuration: JSON.stringify(client === "vscode"
      ? { servers: { capolicyanalyzer: { type: "stdio", ...entry } } }
      : { mcpServers: { capolicyanalyzer: client === "deepseek-cline"
        ? { ...entry, disabled: false, autoApprove: [] } : entry } }, null, 2),
    next: client === "deepseek-cline"
      ? "Save the MCP configuration, check that Cline connects, and approve tool calls as needed. Ask Cline to call get_engine_status using your selected DeepSeek model."
      : client === "vscode"
      ? "Open MCP: List Servers from the Command Palette, start capolicyanalyzer, and approve the trust prompt. Enable its tools in Copilot Chat."
      : "Quit Claude Desktop completely and reopen it. Check the local MCP server in Settings > Developer.",
  };
}
