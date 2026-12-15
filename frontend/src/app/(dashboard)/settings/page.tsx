"use client";

import React, { useCallback, useEffect, useState } from "react";
import { Check, Copy, KeyRound, Plus, ShieldCheck, ShieldOff, Trash2, Users } from "lucide-react";
import { api } from "@/lib/api";
import { useAuth } from "@/lib/auth-context";
import type { User, UserRole } from "@/lib/types";
import { ConfirmModal } from "@/components/ConfirmModal";

export default function SettingsPage() {
  const { user, refreshUser } = useAuth();
  const isAdmin = user?.role === "admin";

  // Password form
  const [currentPassword, setCurrentPassword] = useState("");
  const [newPassword, setNewPassword] = useState("");
  const [confirmPassword, setConfirmPassword] = useState("");
  const [pwStatus, setPwStatus] = useState<{ type: "ok" | "err"; msg: string } | null>(null);
  const [pwSubmitting, setPwSubmitting] = useState(false);

  // 2FA state
  const [setupData, setSetupData] = useState<{ secret: string; otpauth_uri: string } | null>(null);
  const [totpCode, setTotpCode] = useState("");
  const [disablePassword, setDisablePassword] = useState("");
  const [twoFaStatus, setTwoFaStatus] = useState<{ type: "ok" | "err"; msg: string } | null>(null);
  const [twoFaBusy, setTwoFaBusy] = useState(false);
  const [copiedSecret, setCopiedSecret] = useState(false);

  // RBAC User Management state (Admin only)
  const [usersList, setUsersList] = useState<User[]>([]);
  const [usersLoading, setUsersLoading] = useState(false);
  const [showAddUser, setShowAddUser] = useState(false);
  const [newUserName, setNewUserName] = useState("");
  const [newUserEmail, setNewUserEmail] = useState("");
  const [newUserRole, setNewUserRole] = useState<UserRole>("operator");
  const [newUserPassword, setNewUserPassword] = useState("");
  const [userActionMsg, setUserActionMsg] = useState<{ type: "ok" | "err"; msg: string } | null>(null);
  const [deletingUser, setDeletingUser] = useState<User | null>(null);
  const [deletingUserBusy, setDeletingUserBusy] = useState(false);

  const loadUsers = useCallback(async () => {
    if (!isAdmin) return;
    setUsersLoading(true);
    try {
      const res = await api.listUsers();
      setUsersList(res.data);
    } finally {
      setUsersLoading(false);
    }
  }, [isAdmin]);

  useEffect(() => {
    void loadUsers();
  }, [loadUsers]);

  const handleChangePassword = async (e: React.FormEvent) => {
    e.preventDefault();
    setPwStatus(null);
    setPwSubmitting(true);
    try {
      await api.changePassword({
        current_password: currentPassword,
        new_password: newPassword,
        new_password_confirmation: confirmPassword,
      });
      setCurrentPassword("");
      setNewPassword("");
      setConfirmPassword("");
      setPwStatus({
        type: "ok",
        msg: "Password berhasil diperbarui. Sesi perangkat lain telah dicabut.",
      });
    } catch (err) {
      setPwStatus({
        type: "err",
        msg: err instanceof Error ? err.message : "Gagal memperbarui password.",
      });
    } finally {
      setPwSubmitting(false);
    }
  };

  const handleStart2fa = async () => {
    setTwoFaStatus(null);
    setTwoFaBusy(true);
    try {
      const res = await api.setupTwoFactor();
      setSetupData(res);
    } catch (err) {
      setTwoFaStatus({
        type: "err",
        msg: err instanceof Error ? err.message : "Gagal menyiapkan 2FA.",
      });
    } finally {
      setTwoFaBusy(false);
    }
  };

  const handleConfirm2fa = async (e: React.FormEvent) => {
    e.preventDefault();
    setTwoFaStatus(null);
    setTwoFaBusy(true);
    try {
      await api.confirmTwoFactor(totpCode.trim());
      await refreshUser();
      setSetupData(null);
      setTotpCode("");
      setTwoFaStatus({
        type: "ok",
        msg: "Two-Factor Authentication (TOTP) aktif untuk akun Anda.",
      });
    } catch (err) {
      setTwoFaStatus({
        type: "err",
        msg: err instanceof Error ? err.message : "Kode verifikasi tidak valid.",
      });
    } finally {
      setTwoFaBusy(false);
    }
  };

  const handleDisable2fa = async (e: React.FormEvent) => {
    e.preventDefault();
    setTwoFaStatus(null);
    setTwoFaBusy(true);
    try {
      await api.disableTwoFactor(disablePassword);
      await refreshUser();
      setDisablePassword("");
      setTwoFaStatus({
        type: "ok",
        msg: "Two-Factor Authentication dinonaktifkan.",
      });
    } catch (err) {
      setTwoFaStatus({
        type: "err",
        msg: err instanceof Error ? err.message : "Gagal menonaktifkan 2FA.",
      });
    } finally {
      setTwoFaBusy(false);
    }
  };

  const handleCopySecret = async (text: string) => {
    await navigator.clipboard.writeText(text);
    setCopiedSecret(true);
    setTimeout(() => setCopiedSecret(false), 2000);
  };

  const handleCreateUser = async (e: React.FormEvent) => {
    e.preventDefault();
    setUserActionMsg(null);
    try {
      await api.createUser({
        name: newUserName.trim(),
        email: newUserEmail.trim(),
        role: newUserRole,
        password: newUserPassword,
      });
      setNewUserName("");
      setNewUserEmail("");
      setNewUserPassword("");
      setNewUserRole("operator");
      setShowAddUser(false);
      setUserActionMsg({ type: "ok", msg: "Akun baru berhasil ditambahkan." });
      await loadUsers();
    } catch (err) {
      setUserActionMsg({
        type: "err",
        msg: err instanceof Error ? err.message : "Gagal menambahkan user.",
      });
    }
  };

  const handleRoleChange = async (targetUser: User, role: UserRole) => {
    setUserActionMsg(null);
    try {
      await api.updateUser(targetUser.id, { role });
      setUserActionMsg({
        type: "ok",
        msg: `Peran ${targetUser.email} diubah menjadi ${role.toUpperCase()}.`,
      });
      await loadUsers();
      if (targetUser.id === user?.id) {
        await refreshUser();
      }
    } catch (err) {
      setUserActionMsg({
        type: "err",
        msg: err instanceof Error ? err.message : "Gagal mengubah peran.",
      });
    }
  };

  const handleConfirmDeleteUser = async () => {
    if (!deletingUser) return;
    setDeletingUserBusy(true);
    setUserActionMsg(null);
    try {
      await api.deleteUser(deletingUser.id);
      setDeletingUser(null);
      setUserActionMsg({ type: "ok", msg: "Akun berhasil dihapus." });
      await loadUsers();
    } catch (err) {
      setDeletingUser(null);
      setUserActionMsg({
        type: "err",
        msg: err instanceof Error ? err.message : "Gagal menghapus user.",
      });
    } finally {
      setDeletingUserBusy(false);
    }
  };

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-xl font-semibold tracking-tight text-[#0f172a]">
          Account &amp; Security Settings
        </h1>
        <p className="mt-0.5 text-xs text-[#3f4a5a]">
          Manage operator password rotation, TOTP Two-Factor Authentication, and RBAC access control.
        </p>
      </div>

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
        {/* Change Password */}
        <section className="rounded-xl border border-[#e5e7eb] bg-white p-5 shadow-[0_1px_3px_rgba(15,23,42,0.04)]">
          <div className="flex items-center gap-2 border-b border-[#e5e7eb] pb-3 mb-4">
            <KeyRound className="h-4 w-4 text-[#0f172a]" aria-hidden="true" />
            <h2 className="text-sm font-semibold text-[#0f172a]">Change Password</h2>
          </div>

          {pwStatus && (
            <div
              role="alert"
              className={`mb-4 rounded-lg border px-3 py-2 text-xs ${
                pwStatus.type === "ok"
                  ? "border-emerald-200 bg-emerald-50 text-emerald-800"
                  : "border-rose-200 bg-rose-50 text-rose-700"
              }`}
            >
              {pwStatus.msg}
            </div>
          )}

          <form onSubmit={(e) => void handleChangePassword(e)} className="space-y-4">
            <div>
              <label htmlFor="pw-current" className="block text-xs font-medium text-[#334155] mb-1">
                Current password
              </label>
              <input
                id="pw-current"
                type="password"
                required
                value={currentPassword}
                onChange={(e) => setCurrentPassword(e.target.value)}
                className="w-full rounded-lg border border-[#d1d5db] bg-white px-3 py-2 text-xs text-[#0f172a] focus:border-[#0f172a] focus:outline-none"
              />
            </div>

            <div>
              <label htmlFor="pw-new" className="block text-xs font-medium text-[#334155] mb-1">
                New password (min. 8 characters)
              </label>
              <input
                id="pw-new"
                type="password"
                required
                minLength={8}
                value={newPassword}
                onChange={(e) => setNewPassword(e.target.value)}
                className="w-full rounded-lg border border-[#d1d5db] bg-white px-3 py-2 text-xs text-[#0f172a] focus:border-[#0f172a] focus:outline-none"
              />
            </div>

            <div>
              <label htmlFor="pw-confirm" className="block text-xs font-medium text-[#334155] mb-1">
                Confirm new password
              </label>
              <input
                id="pw-confirm"
                type="password"
                required
                minLength={8}
                value={confirmPassword}
                onChange={(e) => setConfirmPassword(e.target.value)}
                className="w-full rounded-lg border border-[#d1d5db] bg-white px-3 py-2 text-xs text-[#0f172a] focus:border-[#0f172a] focus:outline-none"
              />
            </div>

            <button
              type="submit"
              disabled={pwSubmitting}
              className="rounded-lg bg-[#0f172a] px-4 py-2 text-xs font-medium text-white hover:bg-[#1e293b] disabled:opacity-50"
            >
              {pwSubmitting ? "Updating..." : "Update Password"}
            </button>
          </form>
        </section>

        {/* Two-Factor Authentication */}
        <section className="rounded-xl border border-[#e5e7eb] bg-white p-5 shadow-[0_1px_3px_rgba(15,23,42,0.04)]">
          <div className="flex items-center justify-between border-b border-[#e5e7eb] pb-3 mb-4">
            <div className="flex items-center gap-2">
              <ShieldCheck className="h-4 w-4 text-[#0f172a]" aria-hidden="true" />
              <h2 className="text-sm font-semibold text-[#0f172a]">
                Two-Factor Authentication (TOTP)
              </h2>
            </div>
            <span
              className={`rounded-full border px-2.5 py-0.5 font-mono text-[11px] font-medium ${
                user?.two_factor_enabled
                  ? "border-emerald-200 bg-emerald-50 text-emerald-800"
                  : "border-[#e5e7eb] bg-[#f8fafc] text-[#3f4a5a]"
              }`}
            >
              {user?.two_factor_enabled ? "ENABLED" : "DISABLED"}
            </span>
          </div>

          {twoFaStatus && (
            <div
              role="alert"
              className={`mb-4 rounded-lg border px-3 py-2 text-xs ${
                twoFaStatus.type === "ok"
                  ? "border-emerald-200 bg-emerald-50 text-emerald-800"
                  : "border-rose-200 bg-rose-50 text-rose-700"
              }`}
            >
              {twoFaStatus.msg}
            </div>
          )}

          {user?.two_factor_enabled ? (
            <form onSubmit={(e) => void handleDisable2fa(e)} className="space-y-4">
              <p className="text-xs text-[#334155]">
                Akun Anda dilindungi oleh kode 6-digit TOTP setiap kali login. Masukkan password Anda untuk menonaktifkan 2FA.
              </p>
              <div>
                <label htmlFor="disable-2fa-pw" className="block text-xs font-medium text-[#334155] mb-1">
                  Confirm password
                </label>
                <input
                  id="disable-2fa-pw"
                  type="password"
                  required
                  value={disablePassword}
                  onChange={(e) => setDisablePassword(e.target.value)}
                  className="w-full rounded-lg border border-[#d1d5db] bg-white px-3 py-2 text-xs text-[#0f172a] focus:border-[#0f172a] focus:outline-none"
                />
              </div>
              <button
                type="submit"
                disabled={twoFaBusy}
                className="inline-flex items-center gap-1.5 rounded-lg border border-rose-300 bg-rose-50 px-3.5 py-2 text-xs font-medium text-rose-700 hover:bg-rose-100 disabled:opacity-50"
              >
                <ShieldOff className="h-3.5 w-3.5" aria-hidden="true" />
                {twoFaBusy ? "Disabling..." : "Disable 2FA"}
              </button>
            </form>
          ) : setupData ? (
            <form onSubmit={(e) => void handleConfirm2fa(e)} className="space-y-4">
              <p className="text-xs text-[#334155]">
                Tambahkan secret key berikut ke aplikasi authenticator Anda (Google Authenticator, Authy, 1Password, atau Bitwarden), lalu masukkan kode 6-digit untuk mengaktifkan.
              </p>

              <div className="rounded-lg border border-[#e5e7eb] bg-[#f8fafc] p-3 space-y-2">
                <div className="text-[11px] font-medium text-[#3f4a5a]">Base32 Setup Secret</div>
                <div className="flex items-center gap-2">
                  <code className="flex-1 overflow-x-auto font-mono text-xs font-semibold text-[#0f172a]">
                    {setupData.secret}
                  </code>
                  <button
                    type="button"
                    onClick={() => void handleCopySecret(setupData.secret)}
                    className="inline-flex items-center gap-1 rounded border border-[#d1d5db] bg-white px-2 py-1 text-[11px] font-medium text-[#334155] hover:bg-[#f9fafb]"
                  >
                    {copiedSecret ? <Check className="h-3 w-3 text-emerald-600" /> : <Copy className="h-3 w-3" />}
                    {copiedSecret ? "Copied" : "Copy"}
                  </button>
                </div>
              </div>

              <div>
                <label htmlFor="confirm-totp" className="block text-xs font-medium text-[#334155] mb-1">
                  6-digit verification code
                </label>
                <input
                  id="confirm-totp"
                  type="text"
                  inputMode="numeric"
                  pattern="[0-9]{6}"
                  maxLength={6}
                  required
                  value={totpCode}
                  onChange={(e) => setTotpCode(e.target.value.replace(/\D/g, ""))}
                  placeholder="123456"
                  className="w-full rounded-lg border border-[#d1d5db] bg-white px-3 py-2 font-mono text-xs tracking-widest text-[#0f172a] focus:border-[#0f172a] focus:outline-none"
                />
              </div>

              <div className="flex items-center gap-2">
                <button
                  type="submit"
                  disabled={twoFaBusy}
                  className="rounded-lg bg-[#0f172a] px-4 py-2 text-xs font-medium text-white hover:bg-[#1e293b] disabled:opacity-50"
                >
                  {twoFaBusy ? "Verifying..." : "Verify & Enable 2FA"}
                </button>
                <button
                  type="button"
                  onClick={() => setSetupData(null)}
                  className="rounded-lg border border-[#e5e7eb] bg-white px-3 py-2 text-xs font-medium text-[#334155] hover:bg-[#f9fafb]"
                >
                  Cancel
                </button>
              </div>
            </form>
          ) : (
            <div className="space-y-4">
              <p className="text-xs text-[#334155]">
                Tambahkan lapisan keamanan kedua menggunakan TOTP 6-digit dari aplikasi authenticator saat login ke SentinelPulse.
              </p>
              <button
                type="button"
                disabled={twoFaBusy}
                onClick={() => void handleStart2fa()}
                className="inline-flex items-center gap-1.5 rounded-lg bg-[#0f172a] px-4 py-2 text-xs font-medium text-white hover:bg-[#1e293b] disabled:opacity-50"
              >
                <ShieldCheck className="h-3.5 w-3.5" aria-hidden="true" />
                {twoFaBusy ? "Preparing..." : "Enable 2FA"}
              </button>
            </div>
          )}
        </section>
      </div>

      {/* RBAC User Management (Admin Only) */}
      {isAdmin && (
        <section className="overflow-hidden rounded-xl border border-[#e5e7eb] bg-white shadow-[0_1px_3px_rgba(15,23,42,0.04)]">
          <div className="flex flex-wrap items-center justify-between gap-3 border-b border-[#e5e7eb] px-5 py-3.5">
            <div className="flex items-center gap-2">
              <Users className="h-4 w-4 text-[#0f172a]" aria-hidden="true" />
              <div>
                <h2 className="text-sm font-semibold text-[#0f172a]">
                  User &amp; Role Management (RBAC)
                </h2>
                <p className="text-[11px] text-[#3f4a5a]">
                  Admin: penuh · Operator: kelola node/probe/alert · Viewer: read-only
                </p>
              </div>
            </div>
            <button
              type="button"
              onClick={() => setShowAddUser((v) => !v)}
              className="inline-flex items-center gap-1.5 rounded-lg bg-[#0f172a] px-3 py-1.5 text-xs font-medium text-white hover:bg-[#1e293b]"
            >
              <Plus className="h-3.5 w-3.5" />
              {showAddUser ? "Close" : "Add User"}
            </button>
          </div>

          {userActionMsg && (
            <div
              role="alert"
              className={`mx-5 mt-4 rounded-lg border px-3 py-2 text-xs ${
                userActionMsg.type === "ok"
                  ? "border-emerald-200 bg-emerald-50 text-emerald-800"
                  : "border-rose-200 bg-rose-50 text-rose-700"
              }`}
            >
              {userActionMsg.msg}
            </div>
          )}

          {showAddUser && (
            <form
              onSubmit={(e) => void handleCreateUser(e)}
              className="border-b border-[#e5e7eb] bg-[#f8fafc] p-5 space-y-4"
            >
              <div className="grid grid-cols-1 gap-4 sm:grid-cols-4">
                <div>
                  <label htmlFor="u-name" className="block text-xs font-medium text-[#334155] mb-1">
                    Name *
                  </label>
                  <input
                    id="u-name"
                    required
                    value={newUserName}
                    onChange={(e) => setNewUserName(e.target.value)}
                    placeholder="NOC Operator"
                    className="w-full rounded-lg border border-[#d1d5db] bg-white px-3 py-1.5 text-xs text-[#0f172a]"
                  />
                </div>
                <div>
                  <label htmlFor="u-email" className="block text-xs font-medium text-[#334155] mb-1">
                    Email *
                  </label>
                  <input
                    id="u-email"
                    type="email"
                    required
                    value={newUserEmail}
                    onChange={(e) => setNewUserEmail(e.target.value)}
                    placeholder="noc@company.com"
                    className="w-full rounded-lg border border-[#d1d5db] bg-white px-3 py-1.5 text-xs text-[#0f172a]"
                  />
                </div>
                <div>
                  <label htmlFor="u-role" className="block text-xs font-medium text-[#334155] mb-1">
                    Role
                  </label>
                  <select
                    id="u-role"
                    value={newUserRole}
                    onChange={(e) => setNewUserRole(e.target.value as UserRole)}
                    className="w-full rounded-lg border border-[#d1d5db] bg-white px-3 py-1.5 text-xs text-[#0f172a]"
                  >
                    <option value="admin">Admin</option>
                    <option value="operator">Operator</option>
                    <option value="viewer">Viewer (Read-Only)</option>
                  </select>
                </div>
                <div>
                  <label htmlFor="u-pass" className="block text-xs font-medium text-[#334155] mb-1">
                    Initial Password *
                  </label>
                  <input
                    id="u-pass"
                    type="password"
                    required
                    minLength={8}
                    value={newUserPassword}
                    onChange={(e) => setNewUserPassword(e.target.value)}
                    className="w-full rounded-lg border border-[#d1d5db] bg-white px-3 py-1.5 text-xs text-[#0f172a]"
                  />
                </div>
              </div>
              <div className="flex justify-end">
                <button
                  type="submit"
                  className="rounded-lg bg-[#0f172a] px-4 py-1.5 text-xs font-medium text-white hover:bg-[#1e293b]"
                >
                  Create User
                </button>
              </div>
            </form>
          )}

          <div className="overflow-x-auto">
            {usersLoading ? (
              <div className="p-6 text-center text-xs text-[#3f4a5a]">Loading users...</div>
            ) : (
              <table className="w-full text-left text-xs">
                <thead>
                  <tr className="border-b border-[#e5e7eb] bg-[#f8fafc] text-[11px] font-semibold uppercase tracking-wider text-[#3f4a5a]">
                    <th className="px-5 py-2.5">User</th>
                    <th className="px-4 py-2.5">Email</th>
                    <th className="px-4 py-2.5">2FA</th>
                    <th className="px-4 py-2.5">Role</th>
                    <th className="px-5 py-2.5 text-right">Actions</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#e5e7eb]">
                  {usersList.map((u) => (
                    <tr key={u.id} className="hover:bg-[#f8fafc]">
                      <td className="px-5 py-3 font-medium text-[#0f172a]">
                        {u.name}
                        {u.id === user?.id && (
                          <span className="ml-2 rounded bg-[#f1f5f9] px-1.5 py-0.5 font-mono text-[10px] text-[#334155]">
                            You
                          </span>
                        )}
                      </td>
                      <td className="px-4 py-3 font-mono text-[#334155]">{u.email}</td>
                      <td className="px-4 py-3 font-mono text-[11px]">
                        {u.two_factor_enabled ? (
                          <span className="text-emerald-700 font-medium">Enabled</span>
                        ) : (
                          <span className="text-[#3f4a5a]">Off</span>
                        )}
                      </td>
                      <td className="px-4 py-3">
                        <select
                          aria-label={`Role for ${u.email}`}
                          value={u.role}
                          onChange={(e) => void handleRoleChange(u, e.target.value as UserRole)}
                          className="rounded border border-[#d1d5db] bg-white px-2 py-1 font-mono text-xs text-[#0f172a]"
                        >
                          <option value="admin">admin</option>
                          <option value="operator">operator</option>
                          <option value="viewer">viewer</option>
                        </select>
                      </td>
                      <td className="px-5 py-3 text-right">
                        {u.id !== user?.id && (
                          <button
                            type="button"
                            onClick={() => setDeletingUser(u)}
                            aria-label={`Delete user ${u.email}`}
                            className="rounded border border-[#e5e7eb] bg-white p-1 text-[#3f4a5a] hover:border-rose-300 hover:bg-rose-50 hover:text-rose-700"
                          >
                            <Trash2 className="h-3.5 w-3.5" />
                          </button>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>
        </section>
      )}

      <ConfirmModal
        isOpen={deletingUser !== null}
        title={`Delete User — ${deletingUser?.email || ""}`}
        description="Akun ini akan langsung kehilangan akses ke SentinelPulse dan seluruh token Sanctum-nya akan dicabut."
        confirmLabel="Delete User"
        variant="danger"
        busy={deletingUserBusy}
        onCancel={() => setDeletingUser(null)}
        onConfirm={() => void handleConfirmDeleteUser()}
      />
    </div>
  );
}
