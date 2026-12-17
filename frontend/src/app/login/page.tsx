"use client";

import React, { useState } from "react";
import { ArrowRight, Eye, EyeOff, Lock, Mail, ShieldCheck, Terminal } from "lucide-react";
import { useAuth } from "@/lib/auth-context";

export default function LoginPage() {
  const { login } = useAuth();
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [requires2fa, setRequires2fa] = useState(false);
  const [totpCode, setTotpCode] = useState("");
  const [showPassword, setShowPassword] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  const handleLoginSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setSubmitting(true);
    try {
      const res = await login(
        email.trim(),
        password,
        requires2fa ? totpCode.trim() : undefined
      );
      if (res.requires_2fa) {
        setRequires2fa(true);
      }
    } catch (err) {
      setError(
        err instanceof Error ? err.message : "Autentikasi gagal. Periksa email atau password Anda."
      );
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="relative flex min-h-screen flex-col items-center justify-center overflow-hidden bg-[#121212] px-4 py-10">
      {/* Dual-Monitor Setup Backdrop Image (full uncropped with seamless edge vignette) */}
      <img
        src="/images/login-backdrop.jpg"
        alt=""
        aria-hidden="true"
        className="pointer-events-none absolute inset-0 h-full w-full object-contain object-center"
      />
      <div
        aria-hidden="true"
        className="pointer-events-none absolute inset-0 bg-[radial-gradient(ellipse_at_center,transparent_55%,#121212_95%)]"
      />

      {/* Translucent Top Navigation Bar */}
      <header className="pointer-events-none fixed inset-x-0 top-0 z-10 flex items-center justify-between px-6 py-4">
        <div className="flex items-center gap-2 text-white">
          <span className="flex h-6 w-6 items-center justify-center rounded bg-white/20 backdrop-blur-sm">
            <Terminal className="h-3.5 w-3.5" aria-hidden="true" />
          </span>
          <span className="text-sm font-semibold tracking-tight">SentinelPulse</span>
        </div>
        <div className="hidden sm:flex items-center gap-5 rounded-full border border-white/15 bg-black/40 px-4 py-1.5 text-xs font-medium text-white backdrop-blur-md">
          <span>Overview</span>
          <span>Servers</span>
          <span>Network</span>
          <span>Security</span>
          <span className="rounded bg-white/15 px-2 py-0.5 font-mono text-[11px] text-white">
            Console v1.0
          </span>
        </div>
      </header>

      {/* Centered Modern Split Card */}
      <div className="relative z-10 w-full max-w-[860px] overflow-hidden rounded-2xl bg-white shadow-[0_24px_70px_-15px_rgba(0,0,0,0.65)] grid grid-cols-1 md:grid-cols-12">
        {/* Left Column: Structured 3-Zone Auth Panel */}
        <div className="md:col-span-6 flex flex-col justify-between p-8 sm:p-10 min-h-[480px]">
          {/* Zone 1: Brand Mark */}
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-2.5">
              <span className="flex h-7 w-7 items-center justify-center rounded-md bg-[#111827] text-white">
                <Terminal className="h-3.5 w-3.5" aria-hidden="true" />
              </span>
              <span className="text-sm font-semibold tracking-tight text-[#111827]">
                SentinelPulse
              </span>
            </div>
            <span className="rounded-full border border-[#e4e7ec] bg-[#f9fafb] px-2.5 py-0.5 font-mono text-[11px] font-medium text-[#3f4a5a]">
              v1.0
            </span>
          </div>

          {/* Zone 2: Main Auth Form (Email + Password Required Together) */}
          <div className="my-auto py-6">
            <div className="mb-5">
              <h1 className="text-[22px] font-semibold tracking-tight text-[#111827]">
                Sign in to workspace
              </h1>
              <p className="mt-1 text-sm text-[#3f4a5a]">
                Monitor infrastructure health, network probes, and security events.
              </p>
            </div>

            {error && (
              <div
                role="alert"
                className="mb-4 rounded-lg border border-rose-200 bg-rose-50 px-3.5 py-2.5 text-xs font-medium text-rose-700"
              >
                {error}
              </div>
            )}

            <form onSubmit={(e) => void handleLoginSubmit(e)} className="space-y-4">
              <div>
                <label
                  htmlFor="login-email"
                  className="block text-xs font-medium text-[#344054] mb-1.5"
                >
                  Operator email
                </label>
                <div className="relative">
                  <Mail
                    className="pointer-events-none absolute left-3.5 top-1/2 h-4 w-4 -translate-y-1/2 text-[#64748b]"
                    aria-hidden="true"
                  />
                  <input
                    id="login-email"
                    type="email"
                    autoComplete="email"
                    required
                    autoFocus
                    value={email}
                    onChange={(e) => setEmail(e.target.value)}
                    placeholder="operator@company.com"
                    className="w-full rounded-lg border border-[#d0d5dd] bg-white pl-10 pr-3.5 py-2.5 text-sm text-[#111827] placeholder-[#64748b] transition-all focus:border-[#111827] focus:outline-none focus:ring-4 focus:ring-[#111827]/5"
                  />
                </div>
              </div>

              <div>
                <label
                  htmlFor="login-password"
                  className="block text-xs font-medium text-[#344054] mb-1.5"
                >
                  Password
                </label>
                <div className="relative">
                  <Lock
                    className="pointer-events-none absolute left-3.5 top-1/2 h-4 w-4 -translate-y-1/2 text-[#64748b]"
                    aria-hidden="true"
                  />
                  <input
                    id="login-password"
                    type={showPassword ? "text" : "password"}
                    autoComplete="current-password"
                    required
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                    placeholder="Enter your password"
                    className="w-full rounded-lg border border-[#d0d5dd] bg-white pl-10 pr-10 py-2.5 text-sm text-[#111827] placeholder-[#64748b] transition-all focus:border-[#111827] focus:outline-none focus:ring-4 focus:ring-[#111827]/5"
                  />
                  <button
                    type="button"
                    onClick={() => setShowPassword((prev) => !prev)}
                    aria-label={showPassword ? "Hide password" : "Show password"}
                    className="absolute inset-y-0 right-0 flex items-center pr-3 text-[#3f4a5a] hover:text-[#111827]"
                  >
                    {showPassword ? (
                      <EyeOff className="h-4 w-4" aria-hidden="true" />
                    ) : (
                      <Eye className="h-4 w-4" aria-hidden="true" />
                    )}
                  </button>
                </div>
              </div>

              {requires2fa && (
                <div>
                  <label
                    htmlFor="login-totp"
                    className="block text-xs font-medium text-[#344054] mb-1.5"
                  >
                    2FA Authenticator Code (6-digit)
                  </label>
                  <input
                    id="login-totp"
                    type="text"
                    inputMode="numeric"
                    pattern="[0-9]{6}"
                    maxLength={6}
                    required
                    autoFocus
                    value={totpCode}
                    onChange={(e) => setTotpCode(e.target.value.replace(/\D/g, ""))}
                    placeholder="123456"
                    className="w-full rounded-lg border border-[#d0d5dd] bg-white px-3.5 py-2.5 font-mono text-sm tracking-widest text-[#111827] placeholder-[#64748b] transition-all focus:border-[#111827] focus:outline-none focus:ring-4 focus:ring-[#111827]/5"
                  />
                </div>
              )}

              <button
                type="submit"
                disabled={submitting}
                className="group flex w-full items-center justify-center gap-2 rounded-lg bg-[#111827] px-4 py-2.5 text-sm font-medium text-white transition-colors hover:bg-[#1f2937] focus:outline-none focus:ring-2 focus:ring-[#111827] focus:ring-offset-2 disabled:opacity-50"
              >
                <span>{submitting ? "Signing in..." : "Sign in"}</span>
                {!submitting && (
                  <ArrowRight
                    className="h-4 w-4 transition-transform group-hover:translate-x-0.5"
                    aria-hidden="true"
                  />
                )}
              </button>
            </form>
          </div>

          {/* Zone 3: Security Footer */}
          <div className="flex items-center gap-2 border-t border-[#f1f3f6] pt-4 text-xs text-[#3f4a5a]">
            <ShieldCheck className="h-4 w-4 shrink-0 text-emerald-600" aria-hidden="true" />
            <span>Sanctum token auth · Rate-limited (5 req/min).</span>
          </div>
        </div>

        {/* Right Column: Full-Bleed Balanced Visual */}
        <div className="hidden md:block md:col-span-6 relative min-h-[480px] bg-[#050505]">
          <img
            src="/images/login-hero.jpg"
            alt="Eat Sleep Code Repeat"
            className="absolute inset-0 h-full w-full object-cover object-center"
          />
        </div>
      </div>
    </div>
  );
}
