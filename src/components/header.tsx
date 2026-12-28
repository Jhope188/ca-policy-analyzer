"use client";

import { useEffect, useState } from "react";
import { useMsal, useIsAuthenticated } from "@azure/msal-react";
import { loginRequest } from "@/lib/msal-config";
import { LogIn, LogOut, Plug } from "lucide-react";
import Image from "next/image";
import Link from "next/link";
import lightLogo from "../../public/policy-analyzer-header-light.png";
import darkLogo from "../../public/policy-analyzer-header-dark.png";
import { ThemeToggle } from "./theme-toggle";
import { MODE_EVENT, MODE_KEY } from "./storage-keys";

export default function Header() {
  const { instance, accounts } = useMsal();
  const isAuthenticated = useIsAuthenticated();

  const handleLogin = () => {
    instance.loginRedirect(loginRequest).catch((e) => {
      console.error("Login failed:", e);
    });
  };

  const handleLogout = () => {
    instance.logoutRedirect({ postLogoutRedirectUri: "/" });
  };

  const account = accounts[0];
  // The sign-in screen has its own Connect button; the header only offers one once an
  // offline export is open, to switch to a live scan. page.tsx announces the mode.
  const [mode, setMode] = useState<string | null>(null);
  useEffect(() => {
    // eslint-disable-next-line react-hooks/set-state-in-effect -- storage is client-only; read once after mount
    setMode(localStorage.getItem(MODE_KEY));
    const onMode = (e: Event) => setMode((e as CustomEvent<string | null>).detail);
    window.addEventListener(MODE_EVENT, onMode);
    return () => window.removeEventListener(MODE_EVENT, onMode);
  }, []);

  return (
    <header className="border-b border-line bg-bg">
      <div className="mx-auto flex max-w-[1600px] flex-wrap items-center gap-x-3 gap-y-2 px-4 py-3 sm:px-8">
        <Link href="/" className="flex min-h-11 items-center gap-3 rounded-lg">
          <Image src={lightLogo} alt="" width={50} height={28} priority className="h-7 w-[50px] shrink-0 rounded-md dark:hidden" />
          <Image src={darkLogo} alt="" width={50} height={28} priority className="hidden h-7 w-[50px] shrink-0 rounded-md dark:block" />
          <span className="text-[15px] font-semibold tracking-[-0.02em] text-ink">Policy Analyzer</span>
          <span className="hidden text-[13px] text-muted sm:inline">conditionalaccess.tech</span>
        </Link>
        <div className="flex-1" />
        {isAuthenticated && account && (
          <span className="text-[13px] text-muted">
            {account.name ?? account.username}
          </span>
        )}
        <div className="flex shrink-0 items-center gap-2">
          <ThemeToggle />
          <Link href="/mcp" className="inline-flex min-h-11 items-center gap-2 rounded-xl border border-line bg-panel px-3.5 text-[13px] font-semibold text-ink hover:border-line2">
            <Plug className="h-4 w-4" aria-hidden="true" />MCP
          </Link>
        </div>
        {isAuthenticated && account ? (
          <button
            type="button"
            onClick={handleLogout}
            className="inline-flex min-h-11 items-center gap-2 rounded-full border border-line bg-panel px-3.5 text-[13px] font-semibold text-ink hover:border-line2"
          >
            <LogOut className="h-4 w-4" aria-hidden="true" />
            Disconnect
          </button>
        ) : mode === "offline" ? (
          <button
            type="button"
            onClick={handleLogin}
            className="inline-flex min-h-11 items-center gap-2 rounded-full bg-acc px-4 text-[13px] font-semibold text-onacc hover:bg-acc2"
          >
            <LogIn className="h-4 w-4" aria-hidden="true" />
            Connect tenant
          </button>
        ) : null}
      </div>
    </header>
  );
}
