"use client";

import React, { useCallback, useEffect, useState } from "react";
import {
  KeyRound,
  LockOpen,
  Monitor,
  Plus,
  RefreshCw,
  ShieldCheck,
  Trash2,
  UserCheck,
  UserMinus,
  Users,
} from "lucide-react";
import { api } from "@/lib/api";
import { formatRelativeTime } from "@/lib/format";
import { useAuth } from "@/lib/auth-context";
import { useVisibilityPolling } from "@/lib/use-visibility-polling";
import { ConfirmModal } from "@/components/ConfirmModal";
import type { ActiveDirectoryOverviewResponse } from "@/lib/types";

export default function ActiveDirectoryPage() {
  const { user } = useAuth();
  const isAdmin = user?.role === "admin";

  const [data, setData] = useState<ActiveDirectoryOverviewResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [tab, setTab] = useState<"users" | "groups" | "computers">("users");
  const [showJoinGuide, setShowJoinGuide] = useState(false);
  const [copiedDeploy, setCopiedDeploy] = useState(false);

  // Create AD User state
  const [showUserForm, setShowUserForm] = useState(false);
  const [username, setUsername] = useState("");
  const [displayName, setDisplayName] = useState("");
  const [password, setPassword] = useState("");
  const [email, setEmail] = useState("");
  const [department, setDepartment] = useState("");
  const [title, setTitle] = useState("");
  const [group, setGroup] = useState("");
  const [submitting, setSubmitting] = useState(false);

  // Create AD Group state
  const [showGroupForm, setShowGroupForm] = useState(false);
  const [groupName, setGroupName] = useState("");
  const [groupDesc, setGroupDesc] = useState("");

  // Reset Password / Delete modals
  const [resetTarget, setResetTarget] = useState<string | null>(null);
  const [resetPasswordVal, setResetPasswordVal] = useState("");
  const [deleteTarget, setDeleteTarget] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const loadAd = useCallback(async (silent = false) => {
    if (!silent) setLoading(true);
    try {
      setError(null);
      const res = await api.getAdOverview();
      setData(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Gagal memuat data Active Directory.");
    } finally {
      if (!silent) setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadAd();
  }, [loadAd]);

  useVisibilityPolling(
    () => loadAd(true),
    30000,
    !showUserForm && !showGroupForm && resetTarget === null && deleteTarget === null
  );

  const handleCreateUser = async (e: React.FormEvent) => {
    e.preventDefault();
    setSubmitting(true);
    setError(null);
    try {
      await api.createAdUser({
        username: username.trim(),
        display_name: displayName.trim(),
        password,
        email: email.trim() || undefined,
        department: department.trim() || undefined,
        title: title.trim() || undefined,
        group: group.trim() || undefined,
      });
      setNotice(`AD user ${username.trim()} created.`);
      setUsername("");
      setDisplayName("");
      setPassword("");
      setEmail("");
      setDepartment("");
      setTitle("");
      setGroup("");
      setShowUserForm(false);
      await loadAd(true);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Gagal membuat user AD.");
    } finally {
      setSubmitting(false);
    }
  };

  const handleCreateGroup = async (e: React.FormEvent) => {
    e.preventDefault();
    setSubmitting(true);
    setError(null);
    try {
      await api.createAdGroup({
        name: groupName.trim(),
        description: groupDesc.trim() || undefined,
      });
      setNotice(`AD security group ${groupName.trim()} created.`);
      setGroupName("");
      setGroupDesc("");
      setShowGroupForm(false);
      await loadAd(true);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Gagal membuat group AD.");
    } finally {
      setSubmitting(false);
    }
  };

  const handleToggleStatus = async (sam: string, nextEnabled: boolean) => {
    setError(null);
    try {
      await api.toggleAdUserStatus(sam, nextEnabled);
      setNotice(`${sam} ${nextEnabled ? "enabled" : "disabled"}.`);
      await loadAd(true);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Gagal mengubah status user.");
    }
  };

  const handleUnlock = async (sam: string) => {
    setError(null);
    try {
      await api.unlockAdUser(sam);
      setNotice(`${sam} unlocked.`);
      await loadAd(true);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Gagal unlock user.");
    }
  };

  const handleResetPassword = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!resetTarget) return;
    setBusy(true);
    setError(null);
    try {
      await api.resetAdUserPassword(resetTarget, resetPasswordVal);
      setNotice(`Password reset for ${resetTarget}.`);
      setResetTarget(null);
      setResetPasswordVal("");
    } catch (err) {
      setError(err instanceof Error ? err.message : "Gagal reset password.");
    } finally {
      setBusy(false);
    }
  };

  const handleDeleteUser = async () => {
    if (!deleteTarget) return;
    setBusy(true);
    setError(null);
    try {
      await api.deleteAdUser(deleteTarget);
      setNotice(`Deleted AD user ${deleteTarget}.`);
      setDeleteTarget(null);
      await loadAd(true);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Gagal menghapus user.");
    } finally {
      setBusy(false);
    }
  };

  if (loading && !data) {
    return (
      <div className="space-y-4" role="status" aria-busy="true">
        <div className="h-8 w-64 animate-pulse rounded bg-[#e4e7ec]" />
        <div className="grid grid-cols-2 gap-4 lg:grid-cols-4">
          {[1, 2, 3, 4].map((i) => (
            <div key={i} className="h-24 animate-pulse rounded-lg border border-[#e4e7ec] bg-white" />
          ))}
        </div>
      </div>
    );
  }

  const domain = data?.domain;

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h1 className="text-lg font-semibold tracking-tight text-[#111827]">
            Active Directory ({domain?.realm || "CORP.LOCAL"})
          </h1>
          <p className="text-xs text-[#3f4a5a]">
            Samba 4 Domain Controller · Users, Security Groups, Joined Windows Computers, &amp; Domain Join Guide.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={() => setShowJoinGuide((v) => !v)}
            className="inline-flex items-center gap-1.5 rounded-md border border-[#d0d5dd] bg-white px-3 py-1.5 text-xs font-medium text-[#111827] hover:bg-[#f9fafb]"
          >
            <Monitor className="h-3.5 w-3.5 text-[#3f4a5a]" />
            Windows Join Guide
          </button>
          <button
            type="button"
            onClick={() => void loadAd()}
            className="inline-flex items-center gap-1.5 rounded-md border border-[#d0d5dd] bg-white px-3 py-1.5 text-xs font-medium text-[#111827] hover:bg-[#f9fafb]"
          >
            <RefreshCw className="h-3.5 w-3.5 text-[#3f4a5a]" />
            Refresh
          </button>
          {isAdmin && (
            <button
              type="button"
              onClick={() => setShowUserForm((v) => !v)}
              className="inline-flex items-center gap-1.5 rounded-md bg-[#111827] px-3 py-1.5 text-xs font-medium text-white hover:bg-[#1f2937]"
            >
              <Plus className="h-3.5 w-3.5" />
              Add AD User
            </button>
          )}
        </div>
      </div>

      {/* Domain Controller Health Banner */}
      <div className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-[#e4e7ec] bg-white px-4 py-3 text-xs">
        <div className="flex items-center gap-2.5">
          <span
            className={`h-2.5 w-2.5 rounded-full ${
              domain?.connected ? "bg-emerald-600" : "bg-rose-600"
            }`}
          />
          <span className="font-semibold text-[#111827]">
            {domain?.connected ? "Domain Controller Connected" : "Domain Controller Unreachable"}
          </span>
          <span className="font-mono text-[#3f4a5a]">
            {domain?.use_tls ? "ldaps" : "ldap"}://{domain?.host}:{domain?.port} · {domain?.base_dn}
          </span>
        </div>
        {domain?.error && <span className="font-mono text-rose-700">{domain.error}</span>}
      </div>

      {notice && (
        <div
          role="status"
          className="flex items-center justify-between rounded-md border border-emerald-200 bg-emerald-50 px-3.5 py-2 text-xs text-emerald-800"
        >
          <span>{notice}</span>
          <button type="button" onClick={() => setNotice(null)} className="font-medium hover:underline">
            Dismiss
          </button>
        </div>
      )}

      {error && (
        <div
          role="alert"
          className="rounded-md border border-rose-200 bg-rose-50 px-3.5 py-2 text-xs text-rose-700"
        >
          {error}
        </div>
      )}

      {/* Windows Domain Join & Silent Auto-Enroll Guide */}
      {showJoinGuide && (
        <div className="rounded-lg border border-[#d0d5dd] bg-white p-4 text-xs space-y-3">
          <h2 className="font-semibold text-[#111827]">
            Cara Join PC Windows ke Domain {domain?.realm} &amp; Silent Agent Auto-Deploy
          </h2>
          <ol className="list-decimal pl-5 space-y-1 text-[#334155]">
            <li>
              Atur <strong>Preferred DNS Server</strong> di adapter jaringan PC Windows ke{" "}
              <code className="rounded bg-[#f3f4f6] px-1.5 py-0.5 font-mono text-[#111827]">
                {domain?.host}
              </code>
              .
            </li>
            <li>
              Buka <strong>Settings → System → About → Domain or workgroup → Change</strong> (atau{" "}
              <code className="rounded bg-[#f3f4f6] px-1.5 py-0.5 font-mono">sysdm.cpl</code>).
            </li>
            <li>
              Pilih <strong>Domain</strong> lalu isi{" "}
              <code className="rounded bg-[#f3f4f6] px-1.5 py-0.5 font-mono text-[#111827]">
                {domain?.realm?.toLowerCase()}
              </code>
              .
            </li>
            <li>
              Masukkan kredensial Domain Admin (contoh:{" "}
              <code className="rounded bg-[#f3f4f6] px-1.5 py-0.5 font-mono">Administrator</code>) lalu restart PC.
            </li>
          </ol>

          {isAdmin && domain?.enroll_token && (
            <div className="border-t border-[#e4e7ec] pt-3 space-y-1.5">
              <div className="flex items-center justify-between">
                <span className="font-semibold text-[#111827]">
                  1-Command Silent Auto-Enroll (Semua PC Karyawan / GPO Startup Script)
                </span>
                <button
                  type="button"
                  onClick={() => {
                    const origin = typeof window !== "undefined" ? window.location.origin : "";
                    const cmd = `powershell -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -Command "$env:SP_URL='${origin}';$env:SP_ENROLL_TOKEN='${domain.enroll_token}';irm '${origin}/api/v1/agent/install.ps1'|iex"`;
                    void navigator.clipboard.writeText(cmd);
                    setCopiedDeploy(true);
                    setTimeout(() => setCopiedDeploy(false), 2000);
                  }}
                  className="rounded border border-[#d0d5dd] bg-white px-2.5 py-1 text-[11px] font-medium text-[#111827] hover:bg-[#f9fafb]"
                >
                  {copiedDeploy ? "Copied!" : "Copy GPO Command"}
                </button>
              </div>
              <pre className="overflow-x-auto whitespace-pre-wrap break-all rounded-md border border-[#e4e7ec] bg-[#f9fafb] p-2.5 font-mono text-[11px] text-[#111827]">
                {`powershell -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -Command "$env:SP_URL='${typeof window !== "undefined" ? window.location.origin : ""}';$env:SP_ENROLL_TOKEN='${domain.enroll_token}';irm '${typeof window !== "undefined" ? window.location.origin : ""}/api/v1/agent/install.ps1'|iex"`}
              </pre>
            </div>
          )}
        </div>
      )}

      {/* KPI Cards */}
      <div className="grid grid-cols-2 gap-4 lg:grid-cols-4">
        <div className="rounded-lg border border-[#e4e7ec] bg-white p-4">
          <div className="text-xs text-[#3f4a5a]">AD Users</div>
          <div className="mt-1 font-mono text-2xl font-semibold text-[#111827]">
            {data?.summary.users ?? 0}
          </div>
          <div className="mt-1 text-[11px] text-[#3f4a5a]">
            {data?.summary.enabled_users ?? 0} active
          </div>
        </div>
        <div className="rounded-lg border border-[#e4e7ec] bg-white p-4">
          <div className="text-xs text-[#3f4a5a]">Locked Accounts</div>
          <div className="mt-1 font-mono text-2xl font-semibold text-[#111827]">
            {data?.summary.locked_users ?? 0}
          </div>
          <div className="mt-1 text-[11px] text-[#3f4a5a]">Bad password lockouts</div>
        </div>
        <div className="rounded-lg border border-[#e4e7ec] bg-white p-4">
          <div className="text-xs text-[#3f4a5a]">Security Groups</div>
          <div className="mt-1 font-mono text-2xl font-semibold text-[#111827]">
            {data?.summary.groups ?? 0}
          </div>
          <div className="mt-1 text-[11px] text-[#3f4a5a]">RBAC &amp; departmental groups</div>
        </div>
        <div className="rounded-lg border border-[#e4e7ec] bg-white p-4">
          <div className="text-xs text-[#3f4a5a]">Joined Computers</div>
          <div className="mt-1 font-mono text-2xl font-semibold text-[#111827]">
            {data?.summary.computers ?? 0}
          </div>
          <div className="mt-1 text-[11px] text-[#3f4a5a]">Domain Controllers &amp; PCs</div>
        </div>
      </div>

      {/* Create AD User Form */}
      {showUserForm && isAdmin && (
        <form
          onSubmit={(e) => void handleCreateUser(e)}
          className="rounded-lg border border-[#d0d5dd] bg-white p-5 space-y-4"
        >
          <h2 className="text-sm font-semibold text-[#111827]">Create Active Directory User</h2>
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
            <div>
              <label className="block text-xs text-[#344054] mb-1">Username (sAMAccountName) *</label>
              <input
                required
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                placeholder="budi.santoso"
                className="w-full rounded-md border border-[#d0d5dd] px-3 py-1.5 font-mono text-xs text-[#111827]"
              />
            </div>
            <div>
              <label className="block text-xs text-[#344054] mb-1">Display Name *</label>
              <input
                required
                value={displayName}
                onChange={(e) => setDisplayName(e.target.value)}
                placeholder="Budi Santoso"
                className="w-full rounded-md border border-[#d0d5dd] px-3 py-1.5 text-xs text-[#111827]"
              />
            </div>
            <div>
              <label className="block text-xs text-[#344054] mb-1">Initial Password (Complex) *</label>
              <input
                type="password"
                required
                minLength={8}
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder="Min 8 chars, upper+lower+digit+symbol"
                className="w-full rounded-md border border-[#d0d5dd] px-3 py-1.5 text-xs text-[#111827]"
              />
            </div>
            <div>
              <label className="block text-xs text-[#344054] mb-1">Email</label>
              <input
                type="email"
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                placeholder="budi@corp.local"
                className="w-full rounded-md border border-[#d0d5dd] px-3 py-1.5 text-xs text-[#111827]"
              />
            </div>
            <div>
              <label className="block text-xs text-[#344054] mb-1">Department / Title</label>
              <input
                value={department}
                onChange={(e) => setDepartment(e.target.value)}
                placeholder="IT Infrastructure"
                className="w-full rounded-md border border-[#d0d5dd] px-3 py-1.5 text-xs text-[#111827]"
              />
            </div>
            <div>
              <label className="block text-xs text-[#344054] mb-1">Initial Group</label>
              <select
                value={group}
                onChange={(e) => setGroup(e.target.value)}
                className="w-full rounded-md border border-[#d0d5dd] bg-white px-3 py-1.5 text-xs text-[#111827]"
              >
                <option value="">None (Domain Users only)</option>
                {(data?.groups || []).map((g) => (
                  <option key={g.dn} value={g.name}>
                    {g.name}
                  </option>
                ))}
              </select>
            </div>
          </div>
          <div className="flex justify-end gap-2">
            <button
              type="button"
              onClick={() => setShowUserForm(false)}
              className="rounded-md border border-[#d0d5dd] bg-white px-3 py-1.5 text-xs font-medium text-[#344054]"
            >
              Cancel
            </button>
            <button
              type="submit"
              disabled={submitting}
              className="rounded-md bg-[#111827] px-4 py-1.5 text-xs font-medium text-white hover:bg-[#1f2937] disabled:opacity-50"
            >
              {submitting ? "Creating..." : "Create User"}
            </button>
          </div>
        </form>
      )}

      {/* Tabs */}
      <div className="flex items-center justify-between border-b border-[#e4e7ec]">
        <div className="flex gap-1">
          {(
            [
              { id: "users", label: `Users (${data?.users.length ?? 0})`, icon: Users },
              { id: "groups", label: `Groups (${data?.groups.length ?? 0})`, icon: ShieldCheck },
              { id: "computers", label: `Computers (${data?.computers.length ?? 0})`, icon: Monitor },
            ] as const
          ).map((item) => {
            const Icon = item.icon;
            const active = tab === item.id;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => setTab(item.id)}
                className={`inline-flex items-center gap-1.5 border-b-2 px-3 py-2 text-xs font-medium transition-colors ${
                  active
                    ? "border-[#111827] text-[#111827]"
                    : "border-transparent text-[#3f4a5a] hover:text-[#111827]"
                }`}
              >
                <Icon className="h-3.5 w-3.5" />
                {item.label}
              </button>
            );
          })}
        </div>
        {tab === "groups" && isAdmin && (
          <button
            type="button"
            onClick={() => setShowGroupForm((v) => !v)}
            className="mb-1 inline-flex items-center gap-1 rounded-md border border-[#d0d5dd] bg-white px-2.5 py-1 text-xs font-medium text-[#111827] hover:bg-[#f9fafb]"
          >
            <Plus className="h-3 w-3" />
            New Group
          </button>
        )}
      </div>

      {/* Create Group Form */}
      {showGroupForm && tab === "groups" && isAdmin && (
        <form
          onSubmit={(e) => void handleCreateGroup(e)}
          className="flex flex-wrap items-end gap-3 rounded-lg border border-[#d0d5dd] bg-white p-4"
        >
          <div className="flex-1 min-w-[180px]">
            <label className="block text-xs text-[#344054] mb-1">Group Name *</label>
            <input
              required
              value={groupName}
              onChange={(e) => setGroupName(e.target.value)}
              placeholder="IT-Operations"
              className="w-full rounded-md border border-[#d0d5dd] px-3 py-1.5 text-xs text-[#111827]"
            />
          </div>
          <div className="flex-1 min-w-[220px]">
            <label className="block text-xs text-[#344054] mb-1">Description</label>
            <input
              value={groupDesc}
              onChange={(e) => setGroupDesc(e.target.value)}
              placeholder="Infrastructure & Server Admins"
              className="w-full rounded-md border border-[#d0d5dd] px-3 py-1.5 text-xs text-[#111827]"
            />
          </div>
          <button
            type="submit"
            disabled={submitting}
            className="rounded-md bg-[#111827] px-4 py-1.5 text-xs font-medium text-white hover:bg-[#1f2937]"
          >
            Create Group
          </button>
        </form>
      )}

      {/* Users Table */}
      {tab === "users" && (
        <section className="rounded-lg border border-[#e4e7ec] bg-white overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead>
              <tr className="border-b border-[#e4e7ec] bg-[#f9fafb] text-[11px] font-medium text-[#3f4a5a]">
                <th className="px-4 py-2.5">ACCOUNT</th>
                <th className="px-4 py-2.5">DEPARTMENT / GROUPS</th>
                <th className="px-4 py-2.5">STATUS</th>
                <th className="px-4 py-2.5">LAST LOGON</th>
                {isAdmin && <th className="px-4 py-2.5 text-right">ACTIONS</th>}
              </tr>
            </thead>
            <tbody className="divide-y divide-[#e4e7ec]">
              {(data?.users || []).map((u) => (
                <tr key={u.dn} className="hover:bg-[#f9fafb]">
                  <td className="px-4 py-3">
                    <div className="font-medium text-[#111827]">{u.display_name}</div>
                    <div className="font-mono text-[11px] text-[#3f4a5a]">
                      {u.sam_account_name} · {u.user_principal_name}
                    </div>
                  </td>
                  <td className="px-4 py-3">
                    <div className="text-[#334155]">{u.department || "—"}</div>
                    {u.groups.length > 0 && (
                      <div className="mt-1 flex flex-wrap gap-1">
                        {u.groups.slice(0, 4).map((g) => (
                          <span
                            key={g}
                            className="rounded border border-[#e4e7ec] bg-[#f9fafb] px-1.5 py-0.5 font-mono text-[10px] text-[#334155]"
                          >
                            {g}
                          </span>
                        ))}
                      </div>
                    )}
                  </td>
                  <td className="px-4 py-3">
                    <div className="flex items-center gap-1.5">
                      <span
                        className={`rounded-full px-2 py-0.5 font-mono text-[10px] font-medium uppercase ${
                          u.enabled
                            ? "border border-emerald-200 bg-emerald-50 text-emerald-700"
                            : "border border-[#e4e7ec] bg-[#f3f4f6] text-[#3f4a5a]"
                        }`}
                      >
                        {u.enabled ? "Enabled" : "Disabled"}
                      </span>
                      {u.locked && (
                        <span className="rounded-full border border-rose-200 bg-rose-50 px-2 py-0.5 font-mono text-[10px] font-medium uppercase text-rose-700">
                          Locked
                        </span>
                      )}
                    </div>
                  </td>
                  <td className="px-4 py-3 font-mono text-[11px] text-[#3f4a5a]">
                    {u.last_logon ? formatRelativeTime(u.last_logon) : "Never"}
                  </td>
                  {isAdmin && (
                    <td className="px-4 py-3 text-right">
                      <div className="inline-flex items-center gap-1.5">
                        {u.locked && (
                          <button
                            type="button"
                            onClick={() => void handleUnlock(u.sam_account_name)}
                            className="inline-flex items-center gap-1 rounded border border-[#e4e7ec] bg-white px-2 py-1 text-[11px] font-medium text-[#111827] hover:bg-[#f9fafb]"
                          >
                            <LockOpen className="h-3 w-3" /> Unlock
                          </button>
                        )}
                        <button
                          type="button"
                          onClick={() => void handleToggleStatus(u.sam_account_name, !u.enabled)}
                          title={u.enabled ? "Disable account" : "Enable account"}
                          className="inline-flex items-center gap-1 rounded border border-[#e4e7ec] bg-white px-2 py-1 text-[11px] font-medium text-[#334155] hover:bg-[#f9fafb]"
                        >
                          {u.enabled ? (
                            <>
                              <UserMinus className="h-3 w-3" /> Disable
                            </>
                          ) : (
                            <>
                              <UserCheck className="h-3 w-3" /> Enable
                            </>
                          )}
                        </button>
                        <button
                          type="button"
                          onClick={() => {
                            setResetTarget(u.sam_account_name);
                            setResetPasswordVal("");
                          }}
                          className="inline-flex items-center gap-1 rounded border border-[#e4e7ec] bg-white px-2 py-1 text-[11px] font-medium text-[#334155] hover:bg-[#f9fafb]"
                        >
                          <KeyRound className="h-3 w-3" /> Reset PW
                        </button>
                        {u.sam_account_name.toLowerCase() !== "administrator" && (
                          <button
                            type="button"
                            onClick={() => setDeleteTarget(u.sam_account_name)}
                            aria-label={`Delete ${u.sam_account_name}`}
                            className="rounded border border-[#e4e7ec] bg-white p-1 text-[#3f4a5a] hover:border-rose-300 hover:bg-rose-50 hover:text-rose-700"
                          >
                            <Trash2 className="h-3.5 w-3.5" />
                          </button>
                        )}
                      </div>
                    </td>
                  )}
                </tr>
              ))}
            </tbody>
          </table>
        </section>
      )}

      {/* Groups Table */}
      {tab === "groups" && (
        <section className="rounded-lg border border-[#e4e7ec] bg-white overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead>
              <tr className="border-b border-[#e4e7ec] bg-[#f9fafb] text-[11px] font-medium text-[#3f4a5a]">
                <th className="px-4 py-2.5">GROUP NAME</th>
                <th className="px-4 py-2.5">DESCRIPTION</th>
                <th className="px-4 py-2.5">MEMBERS</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#e4e7ec]">
              {(data?.groups || []).map((g) => (
                <tr key={g.dn} className="hover:bg-[#f9fafb]">
                  <td className="px-4 py-3 font-medium text-[#111827]">{g.name}</td>
                  <td className="px-4 py-3 text-[#334155]">{g.description || "—"}</td>
                  <td className="px-4 py-3">
                    <span className="font-mono text-[#111827]">{g.members_count}</span>
                    {g.members.length > 0 && (
                      <span className="ml-2 font-mono text-[11px] text-[#3f4a5a]">
                        ({g.members.slice(0, 5).join(", ")})
                      </span>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </section>
      )}

      {/* Computers Table */}
      {tab === "computers" && (
        <section className="rounded-lg border border-[#e4e7ec] bg-white overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead>
              <tr className="border-b border-[#e4e7ec] bg-[#f9fafb] text-[11px] font-medium text-[#3f4a5a]">
                <th className="px-4 py-2.5">COMPUTER</th>
                <th className="px-4 py-2.5">ROLE</th>
                <th className="px-4 py-2.5">OPERATING SYSTEM</th>
                <th className="px-4 py-2.5">LAST LOGON</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#e4e7ec]">
              {(data?.computers || []).map((c) => (
                <tr key={c.dn} className="hover:bg-[#f9fafb]">
                  <td className="px-4 py-3">
                    <div className="font-medium text-[#111827]">{c.name}</div>
                    <div className="font-mono text-[11px] text-[#3f4a5a]">
                      {c.dns_host_name || c.dn}
                    </div>
                  </td>
                  <td className="px-4 py-3 font-mono text-[11px]">
                    {c.is_dc ? (
                      <span className="rounded border border-[#111827] bg-[#111827] px-2 py-0.5 text-white">
                        Domain Controller
                      </span>
                    ) : (
                      <span className="rounded border border-[#e4e7ec] bg-[#f9fafb] px-2 py-0.5 text-[#334155]">
                        Workstation / Member
                      </span>
                    )}
                  </td>
                  <td className="px-4 py-3 text-[#334155]">
                    {c.os || "Windows / Samba"} {c.os_version ? `(${c.os_version})` : ""}
                  </td>
                  <td className="px-4 py-3 font-mono text-[11px] text-[#3f4a5a]">
                    {c.last_logon ? formatRelativeTime(c.last_logon) : "Never"}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </section>
      )}

      {/* Reset Password Modal */}
      {resetTarget && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/40 p-4">
          <form
            onSubmit={(e) => void handleResetPassword(e)}
            className="w-full max-w-md rounded-lg border border-[#e4e7ec] bg-white p-5 shadow-xl space-y-4"
          >
            <h2 className="text-sm font-semibold text-[#111827]">
              Reset AD Password — {resetTarget}
            </h2>
            <div>
              <label className="block text-xs text-[#344054] mb-1">
                New Password (min 8 chars, upper/lower/digit/symbol)
              </label>
              <input
                type="password"
                required
                minLength={8}
                value={resetPasswordVal}
                onChange={(e) => setResetPasswordVal(e.target.value)}
                className="w-full rounded-md border border-[#d0d5dd] px-3 py-1.5 text-xs text-[#111827]"
              />
            </div>
            <div className="flex justify-end gap-2">
              <button
                type="button"
                onClick={() => setResetTarget(null)}
                className="rounded-md border border-[#d0d5dd] bg-white px-3 py-1.5 text-xs font-medium text-[#344054]"
              >
                Cancel
              </button>
              <button
                type="submit"
                disabled={busy}
                className="rounded-md bg-[#111827] px-4 py-1.5 text-xs font-medium text-white hover:bg-[#1f2937] disabled:opacity-50"
              >
                {busy ? "Updating..." : "Reset Password"}
              </button>
            </div>
          </form>
        </div>
      )}

      <ConfirmModal
        isOpen={deleteTarget !== null}
        title={`Delete AD User — ${deleteTarget || ""}`}
        description="Akun ini akan dihapus permanen dari Active Directory (corp.local) dan tidak bisa login ke PC domain."
        confirmLabel="Delete AD User"
        variant="danger"
        busy={busy}
        onCancel={() => setDeleteTarget(null)}
        onConfirm={() => void handleDeleteUser()}
      />
    </div>
  );
}
