import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { createServer } from "./server";
import metadata from "../data/manifest.json";

if (process.argv.includes("--version")) {
  console.log(`${metadata.name} ${metadata.version}`);
} else {
  try {
    await createServer(new URL("../data/", import.meta.url)).connect(new StdioServerTransport());
  } catch (error) {
    console.error("capolicyanalyzer-mcp failed to start:", error);
    process.exitCode = 1;
  }
}
