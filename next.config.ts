import type { NextConfig } from "next";

const isGitHubPages = process.env.GITHUB_PAGES === "true";

const basePath = isGitHubPages ? "/ca-policy-analyzer" : "";

const nextConfig: NextConfig = {
  output: "export",
  trailingSlash: true,
  // Set GITHUB_PAGES=true for deployments under /ca-policy-analyzer/.
  basePath,
  // Client code that links to files in public/ (not routes) needs the base path too.
  env: { NEXT_PUBLIC_BASE_PATH: basePath },
  assetPrefix: isGitHubPages ? "/ca-policy-analyzer/" : undefined,
  images: {
    unoptimized: true, // Required for static export
  },
};

export default nextConfig;
