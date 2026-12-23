"use client";

import React, { useEffect, useRef, useState } from "react";
import Link from "next/link";
import { usePathname } from "next/navigation";
import {
  Activity,
  Bell,
  ChevronDown,
  ClipboardList,
  Globe,
  LogOut,
  Server,
  Settings,
  ShieldAlert,
  Terminal,
  Users,
} from "lucide-react";
import { useAuth } from "@/lib/auth-context";

const NAV_ITEMS: Array<{
  href: string;
  label: string;
  icon: React.ComponentType<{ className?: string }>;
  adminOnly?: boolean;
  operateOnly?: boolean;
}> = [
  { href: "/", label: "Overview", icon: Activity },
  { href: "/servers", label: "Servers", icon: Server },
  { href: "/terminal", label: "SSH Terminal", icon: Terminal, operateOnly: true },
  { href: "/network", label: "Network", icon: Globe },
  { href: "/security", label: "Security", icon: ShieldAlert },
  { href: "/directory", label: "Directory (AD)", icon: Users },
  { href: "/alerts", label: "Alerts", icon: Bell },
  { href: "/audit", label: "Audit Log", icon: ClipboardList, adminOnly: true },
  { href: "/settings", label: "Settings", icon: Settings },
];

export function AppShell({ children }: { children: React.ReactNode }) {
  const pathname = usePathname();
  const { user, logout } = useAuth();
  const [menuOpen, setMenuOpen] = useState(false);
  const menuRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    const handleClickOutside = (e: MouseEvent) => {
      if (menuRef.current && !menuRef.current.contains(e.target as Node)) {
        setMenuOpen(false);
      }
    };
    document.addEventListener("mousedown", handleClickOutside);
    return () => document.removeEventListener("mousedown", handleClickOutside);
  }, []);

  const isNavActive = (href: string) => {
    if (href === "/") return pathname === "/";
    return pathname === href || pathname.startsWith(`${href}/`);
  };

  const currentSection =
    NAV_ITEMS.find((item) => isNavActive(item.href))?.label || "Console";

  const initials = (user?.name || "OP")
    .split(" ")
    .map((p) => p[0])
    .slice(0, 2)
    .join("")
    .toUpperCase();

  return (
    <div className="min-h-screen bg-[#f5f6f8] text-[#0f172a] flex flex-col">
      {/* Full-Width Sticky Top Navbar (Clean, Flat, Zero Pill Clutter) */}
      <header className="sticky top-0 z-30 flex h-13 w-full items-center justify-between border-b border-[#1e293b] bg-[#0f172a] px-4 sm:px-6 text-white">
        <div className="flex items-center gap-3 min-w-0">
          <Link
            href="/"
            className="flex items-center gap-2.5 shrink-0 transition-opacity hover:opacity-90"
          >
            <span className="flex h-6 w-6 items-center justify-center rounded bg-white text-[#0f172a]">
              <Terminal className="h-3.5 w-3.5" aria-hidden="true" />
            </span>
            <span className="text-sm font-semibold tracking-tight text-white">
              SentinelPulse
            </span>
          </Link>
          <span className="hidden sm:inline font-mono text-[11px] text-slate-400">
            v1.0
          </span>
          <span className="hidden md:inline text-slate-600">/</span>
          <span className="hidden md:inline truncate text-xs font-medium text-slate-200">
            {currentSection}
          </span>
        </div>

        <div className="flex items-center gap-4">
          <span className="hidden sm:inline-flex items-center gap-1.5 text-xs text-slate-300">
            <span className="h-1.5 w-1.5 rounded-full bg-emerald-400" aria-hidden="true" />
            <span className="font-mono text-[11px]">Live</span>
          </span>

          <span className="hidden sm:block h-4 w-px bg-slate-700/80" aria-hidden="true" />

          {/* Operator Dropdown Menu */}
          <div ref={menuRef} className="relative">
            <button
              type="button"
              onClick={() => setMenuOpen((prev) => !prev)}
              aria-expanded={menuOpen}
              className="flex items-center gap-2 rounded-md px-2 py-1 text-xs transition-colors duration-150 hover:bg-white/10 focus:outline-none focus-visible:ring-2 focus-visible:ring-white/40"
            >
              <span className="flex h-6 w-6 shrink-0 items-center justify-center rounded-full bg-slate-700 font-mono text-[10px] font-semibold text-white ring-1 ring-white/15">
                {initials}
              </span>
              <span className="hidden sm:inline font-medium text-slate-100">
                {user?.name || "Operator"}
              </span>
              <ChevronDown
                className={`h-3.5 w-3.5 text-slate-400 transition-transform duration-150 ${
                  menuOpen ? "rotate-180" : ""
                }`}
                aria-hidden="true"
              />
            </button>

            {menuOpen && (
              <div className="absolute right-0 mt-2 w-56 rounded-lg border border-[#e5e7eb] bg-white py-1.5 text-[#0f172a] shadow-lg ring-1 ring-black/5">
                <div className="border-b border-[#f1f5f9] px-3.5 py-2">
                  <div className="flex items-center justify-between gap-2">
                    <div className="truncate text-xs font-semibold text-[#0f172a]">
                      {user?.name || "Operator"}
                    </div>
                    <span className="rounded bg-[#f1f5f9] px-1.5 py-0.5 font-mono text-[10px] font-semibold uppercase text-[#334155]">
                      {user?.role || "viewer"}
                    </span>
                  </div>
                  <div className="mt-0.5 truncate font-mono text-[11px] text-[#475467]">
                    {user?.email}
                  </div>
                </div>
                <Link
                  href="/settings"
                  onClick={() => setMenuOpen(false)}
                  className="flex items-center gap-2 px-3.5 py-2 text-xs font-medium text-[#334155] hover:bg-[#f8fafc] hover:text-[#0f172a]"
                >
                  <Settings className="h-3.5 w-3.5 text-[#475467]" aria-hidden="true" />
                  Account &amp; 2FA Settings
                </Link>
                <button
                  type="button"
                  onClick={() => {
                    setMenuOpen(false);
                    void logout();
                  }}
                  className="flex w-full items-center gap-2 px-3.5 py-2 text-left text-xs font-medium text-rose-700 hover:bg-rose-50"
                >
                  <LogOut className="h-3.5 w-3.5" aria-hidden="true" />
                  Sign out
                </button>
              </div>
            )}
          </div>
        </div>
      </header>

      {/* Body: Sticky Left Sidebar + Main Content */}
      <div className="flex flex-1 min-w-0">
        {/* Sticky Left Sidebar (High-Contrast Active State) */}
        <aside className="sticky top-13 h-[calc(100vh-3.25rem)] w-16 md:w-56 shrink-0 overflow-y-auto border-r border-[#e5e7eb] bg-white flex flex-col py-4 px-2 md:px-3">
          <nav aria-label="Main navigation" className="space-y-1">
            <div className="hidden md:block px-2.5 pb-1.5 text-[11px] font-semibold uppercase tracking-wider text-[#475467]">
              Navigation
            </div>
            {NAV_ITEMS.filter((item) => {
              if (item.adminOnly && user?.role !== "admin") return false;
              if (item.operateOnly && user?.role !== "admin" && user?.role !== "operator") return false;
              return true;
            }).map((item) => {
              const Icon = item.icon;
              const active = isNavActive(item.href);
              return (
                <Link
                  key={item.href}
                  href={item.href}
                  title={item.label}
                  aria-current={active ? "page" : undefined}
                  className={`group flex items-center justify-center md:justify-start gap-2.5 rounded-lg px-2.5 py-2 text-[13px] transition-all duration-150 ease-out focus:outline-none focus-visible:ring-2 focus-visible:ring-[#0f172a] ${
                    active
                      ? "bg-[#0f172a] font-semibold text-white shadow-xs"
                      : "font-medium text-[#334155] hover:bg-[#f1f5f9] hover:text-[#0f172a]"
                  }`}
                >
                  <Icon
                    className={`h-4 w-4 shrink-0 transition-colors duration-150 ${
                      active ? "text-white" : "text-[#475467] group-hover:text-[#0f172a]"
                    }`}
                    aria-hidden="true"
                  />
                  <span className="hidden md:inline">{item.label}</span>
                </Link>
              );
            })}
          </nav>
        </aside>

        {/* Main Content */}
        <main className="flex-1 min-w-0">
          <div className="mx-auto max-w-6xl px-4 py-6 sm:px-6 lg:px-8">{children}</div>
        </main>
      </div>
    </div>
  );
}
