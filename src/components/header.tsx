"use client";

import { useMsal, useIsAuthenticated } from "@azure/msal-react";
import { loginRequest } from "@/lib/msal-config";
import { LogIn, LogOut, User } from "lucide-react";
import Image from "next/image";
import brandLogo from "../../public/conditionalaccess-tech.png";
import { cn } from "@/lib/utils";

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

  return (
    <header className="sticky top-0 z-50 border-b border-gray-700/70 bg-gray-950/95 backdrop-blur-md">
      <div className="mx-auto flex h-20 max-w-[1600px] items-center justify-between gap-3 px-4 sm:px-6 lg:px-8">
        {/* Logo / Title */}
        <div className="flex items-center gap-3">
          <div className="relative h-12 w-12 shrink-0 overflow-hidden rounded-full bg-gray-900">
            <Image src={brandLogo} alt="" width={80} height={80} priority className="absolute -left-4 -top-2 max-w-none" />
          </div>
          <div>
            <h1 className="text-lg font-semibold text-white">
              Policy Analyzer
            </h1>
            <p className="text-xs text-gray-400">
              conditionalaccess.tech
            </p>
          </div>
        </div>

        {/* Auth section */}
        <div className="flex items-center gap-4">
          {isAuthenticated && account ? (
            <div className="flex items-center gap-3">
              <div className="hidden text-right sm:block">
                <p className="text-sm font-medium text-gray-200">
                  {account.name ?? account.username}
                </p>
                <p className="text-xs text-gray-500">
                  {account.tenantId?.slice(0, 8)}…
                </p>
              </div>
              <div className="flex h-8 w-8 items-center justify-center rounded-full bg-gray-700 text-xs font-bold text-white">
                {(account.name ?? account.username)?.[0]?.toUpperCase() ?? (
                  <User className="h-4 w-4" />
                )}
              </div>
              <button
                onClick={handleLogout}
                aria-label="Disconnect"
                className={cn(
                  "flex items-center gap-2 rounded-lg px-3 py-2 text-sm font-medium",
                  "text-gray-400 hover:bg-gray-800 hover:text-white transition-colors"
                )}
              >
                <LogOut className="h-4 w-4" />
                <span className="hidden sm:inline">Disconnect</span>
              </button>
            </div>
          ) : (
            <button
              onClick={handleLogin}
              className={cn(
                "flex items-center gap-2 rounded-lg px-4 py-2 text-sm font-medium",
                "bg-[#286e6a] text-white hover:bg-[#337e79] transition-colors"
              )}
            >
              <LogIn className="h-4 w-4" />
              Connect Tenant
            </button>
          )}
        </div>
      </div>
    </header>
  );
}
