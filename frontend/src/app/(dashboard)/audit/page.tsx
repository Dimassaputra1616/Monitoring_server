"use client";

import React, { useCallback, useEffect, useState } from "react";
import { ClipboardList, Download, Search } from "lucide-react";
import { api } from "@/lib/api";
import { formatRelativeTime } from "@/lib/format";
import { useAuth } from "@/lib/auth-context";
import type { ActivityLogItem } from "@/lib/types";

export default function AuditLogPage() {
  const { user } = useAuth();
  const [logs, setLogs] = useState<ActivityLogItem[]>([]);
  const [page, setPage] = useState(1);
  const [totalPages, setTotalPages] = useState(1);
  const [totalItems, setTotalItems] = useState(0);
  const [actionFilter, setActionFilter] = useState("");
  const [search, setSearch] = useState("");
  const [loading, setLoading] = useState(true);

  const loadLogs = useCallback(async () => {
    if (user?.role !== "admin") {
      setLoading(false);
      return;
    }
    setLoading(true);
    try {
      const res = await api.listActivityLogs({
        action: actionFilter || undefined,
        search: search.trim() || undefined,
        page,
      });
      setLogs(res.data);
      setTotalPages(res.pagination.totalPages);
      setTotalItems(res.pagination.totalItems);
    } finally {
      setLoading(false);
    }
  }, [user?.role, actionFilter, search, page]);

  useEffect(() => {
    void loadLogs();
  }, [loadLogs]);

  if (user?.role !== "admin") {
    return (
      <div className="rounded-xl border border-[#e5e7eb] bg-white p-8 text-center">
        <h1 className="text-sm font-semibold text-[#0f172a]">Admin Access Required</h1>
        <p className="mt-1 text-xs text-[#3f4a5a]">
          Audit trail aktivitas operator hanya dapat diakses oleh peran Admin.
        </p>
      </div>
    );
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold tracking-tight text-[#0f172a]">
            Operator Audit Log
          </h1>
          <p className="mt-0.5 text-xs text-[#3f4a5a]">
            Complete activity trail of logins, server provisioning, key rotations, RBAC changes, and alert rules.
          </p>
        </div>
        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={() =>
              void api.exportActivityLogs(
                {
                  action: actionFilter || undefined,
                  search: search.trim() || undefined,
                },
                "csv"
              )
            }
            className="inline-flex items-center gap-1.5 rounded-md border border-[#d1d5db] bg-white px-2.5 py-1.5 text-xs font-medium text-[#0f172a] hover:bg-[#f9fafb]"
          >
            <Download className="h-3.5 w-3.5 text-[#3f4a5a]" aria-hidden="true" />
            Export CSV
          </button>
          <button
            type="button"
            onClick={() =>
              void api.exportActivityLogs(
                {
                  action: actionFilter || undefined,
                  search: search.trim() || undefined,
                },
                "json"
              )
            }
            className="inline-flex items-center gap-1.5 rounded-md border border-[#d1d5db] bg-white px-2.5 py-1.5 text-xs font-medium text-[#0f172a] hover:bg-[#f9fafb]"
          >
            <Download className="h-3.5 w-3.5 text-[#3f4a5a]" aria-hidden="true" />
            Export JSON
          </button>
        </div>
      </div>

      {/* Filters */}
      <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 max-w-2xl">
        <div className="relative">
          <Search
            className="pointer-events-none absolute left-3 top-2.5 h-3.5 w-3.5 text-[#3f4a5a]"
            aria-hidden="true"
          />
          <input
            type="search"
            aria-label="Search audit logs"
            value={search}
            onChange={(e) => {
              setPage(1);
              setSearch(e.target.value);
            }}
            placeholder="Search email, IP, or action description..."
            className="w-full rounded-lg border border-[#d1d5db] bg-white pl-8 pr-3 py-1.5 text-xs text-[#0f172a] placeholder-[#64748b] focus:border-[#0f172a] focus:outline-none"
          />
        </div>

        <select
          aria-label="Filter by action category"
          value={actionFilter}
          onChange={(e) => {
            setPage(1);
            setActionFilter(e.target.value);
          }}
          className="rounded-lg border border-[#d1d5db] bg-white px-3 py-1.5 text-xs text-[#0f172a] focus:border-[#0f172a] focus:outline-none"
        >
          <option value="">All action categories</option>
          <option value="auth.">Authentication &amp; 2FA</option>
          <option value="server.">Server Nodes &amp; Keys</option>
          <option value="security_event.">Security Resolutions</option>
          <option value="network_target.">Network Probes</option>
          <option value="alert_rule.">Alert Rules</option>
          <option value="user.">User &amp; RBAC Management</option>
        </select>
      </div>

      <section className="overflow-hidden rounded-xl border border-[#e5e7eb] bg-white shadow-[0_1px_3px_rgba(15,23,42,0.04)]">
        <div className="flex items-center justify-between border-b border-[#e5e7eb] bg-[#f8fafc] px-5 py-2.5 font-mono text-[11px] text-[#3f4a5a]">
          <span className="inline-flex items-center gap-1.5">
            <ClipboardList className="h-3.5 w-3.5" aria-hidden="true" />
            {totalItems} recorded events
          </span>
          <span>
            Page {page} of {Math.max(1, totalPages)}
          </span>
        </div>

        {loading ? (
          <div className="p-8 text-center text-xs text-[#3f4a5a]">Loading audit trail...</div>
        ) : logs.length === 0 ? (
          <div className="p-10 text-center text-xs text-[#3f4a5a]">
            No activity logs match the selected filter.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-[#e5e7eb] bg-[#f8fafc] text-[11px] font-semibold uppercase tracking-wider text-[#3f4a5a]">
                  <th className="px-5 py-2.5">Time</th>
                  <th className="px-4 py-2.5">Actor</th>
                  <th className="px-4 py-2.5">Action</th>
                  <th className="px-4 py-2.5">Description</th>
                  <th className="px-5 py-2.5 text-right">IP Address</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#e5e7eb]">
                {logs.map((log) => (
                  <tr key={log.id} className="hover:bg-[#f8fafc]">
                    <td className="px-5 py-3 font-mono text-[11px] text-[#3f4a5a] whitespace-nowrap">
                      {formatRelativeTime(log.created_at)}
                    </td>
                    <td className="px-4 py-3 font-mono text-xs text-[#0f172a]">
                      {log.user_email || "system"}
                    </td>
                    <td className="px-4 py-3 whitespace-nowrap">
                      <span
                        className={`rounded border px-2 py-0.5 font-mono text-[11px] font-medium ${
                          log.action.includes("failed") || log.action.includes("deleted")
                            ? "border-rose-200 bg-rose-50 text-rose-700"
                            : "border-[#e5e7eb] bg-[#f8fafc] text-[#0f172a]"
                        }`}
                      >
                        {log.action}
                      </span>
                    </td>
                    <td className="px-4 py-3 text-[#334155]">{log.description}</td>
                    <td className="px-5 py-3 text-right font-mono text-[11px] text-[#3f4a5a] whitespace-nowrap">
                      {log.ip_address || "—"}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}

        {totalPages > 1 && (
          <div className="flex items-center justify-end gap-2 border-t border-[#e5e7eb] px-5 py-2.5">
            <button
              type="button"
              disabled={page <= 1}
              onClick={() => setPage((p) => Math.max(1, p - 1))}
              className="rounded border border-[#e5e7eb] bg-white px-2.5 py-1 text-xs text-[#334155] disabled:opacity-40"
            >
              Prev
            </button>
            <button
              type="button"
              disabled={page >= totalPages}
              onClick={() => setPage((p) => p + 1)}
              className="rounded border border-[#e5e7eb] bg-white px-2.5 py-1 text-xs text-[#334155] disabled:opacity-40"
            >
              Next
            </button>
          </div>
        )}
      </section>
    </div>
  );
}
