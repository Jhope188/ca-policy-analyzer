import type { Metadata } from "next";
import localFont from "next/font/local";
import "./globals.css";
import AuthProvider from "@/components/auth-provider";
import Header from "@/components/header";
import { THEME_KEY } from "@/components/storage-keys";

// Self-hosted by next/font at build time, so the CSP font-src 'self' holds.
const onest = localFont({
  src: "./fonts/Onest.ttf",
  variable: "--font-onest",
  weight: "100 900",
  display: "swap",
});

// Runs before first paint so the page never flashes the wrong theme. Mirrors
// applyTheme in components/theme-toggle.tsx.
const themeScript = `(function(){try{var t=localStorage.getItem(${JSON.stringify(THEME_KEY)});var d=t==="dark"||(t!=="light"&&matchMedia("(prefers-color-scheme: dark)").matches);var c=document.documentElement.classList;c.toggle("dark",d);c.toggle("light",!d);}catch(e){document.documentElement.classList.add("dark");}})();`;

export const metadata: Metadata = {
  title: "Policy Analyzer",
  description:
    "Analyze Conditional Access policies for best practices, FOCI risks, and known bypasses.",
};

// Security meta tags - GitHub Pages does not allow custom HTTP response headers
// (Fastly CDN, no server config access). These meta equivalents cover what is
// possible: CSP restricts resource loading; referrer-policy limits referrer
// leakage. X-Frame-Options, X-Content-Type-Options, Permissions-Policy, and
// HSTS require HTTP headers and cannot be set on GitHub Pages.
export const viewport = {
  width: "device-width",
  initialScale: 1,
  viewportFit: "cover",
};

export default function RootLayout({
  children,
}: Readonly<{
  children: React.ReactNode;
}>) {
  return (
    <html lang="en" suppressHydrationWarning>
      <head>
        <script dangerouslySetInnerHTML={{ __html: themeScript }} />
        {/*
          Content-Security-Policy via meta tag.
          GitHub Pages does not support custom HTTP headers - this is the only
          way to set a CSP on a static GitHub Pages deployment.
          Limitations: frame-ancestors and report-uri are ignored in meta CSPs.

          Allowed origins:
            - 'self'                    app assets
            - login.microsoftonline.com MSAL auth redirects & token endpoint
            - graph.microsoft.com       Microsoft Graph API calls
            - 'unsafe-inline' styles    Tailwind CSS-in-JS / Next.js inline styles
            - data:                     inline SVG data URIs used by Next.js Image
        */}
        <meta
          httpEquiv="Content-Security-Policy"
          content={[
            "default-src 'self'",
            // React's dev build needs eval for call stacks; `next build` sets production.
            `script-src 'self' 'unsafe-inline'${process.env.NODE_ENV === "development" ? " 'unsafe-eval'" : ""}`,
            "style-src 'self' 'unsafe-inline'",
            "img-src 'self' data: blob:",
            "font-src 'self' data:",
            "connect-src 'self' https://graph.microsoft.com https://login.microsoftonline.com https://*.microsoftonline.com https://api.github.com https://raw.githubusercontent.com",
            "frame-src 'none'",
            "object-src 'none'",
            "base-uri 'self'",
            "form-action 'self'",
          ].join("; ")}
        />
        {/* Referrer-Policy - do not send referrer to cross-origin requests */}
        <meta name="referrer" content="strict-origin-when-cross-origin" />
      </head>
      <body className={`${onest.variable} min-h-dvh`}>
        <AuthProvider>
          <Header />
          <main className="flex flex-col">{children}</main>
        </AuthProvider>
      </body>
    </html>
  );
}
