"use client";

import React, { useCallback, useEffect, useState } from "react";
import Link from "next/link";
import {
  Activity,
  ChevronRight,
  Plus,
  RefreshCw,
  Server,
  ShieldAlert,
  ShieldCheck,
} from "lucide-react";
import { api } from "@/lib/api";
import { useVisibilityPolling } from "@/lib/use-visibility-polling";
import { formatRelativeTime, getEventTypeLabel } from "@/lib/format";
import type { DashboardSummaryResponse } from "@/lib/types";
import { ProvisionServerModal } from "@/components/ProvisionServerModal";
import { ServerStatusBadge, SeverityBadge } from "@/components/StatusBadge";
import { useAuth } from "@/lib/auth-context";

function InlineMeter({ value }: { value: number }) {
  const color =
    value >= 90 ? "bg-rose-600" : value >= 80 ? "bg-amber-500" : "bg-[#0f172a]";
  return (
    <div className="flex items-center gap-2.5">
      <div className="h-1.5 w-20 overflow-hidden rounded-full bg-[#e5e7eb]">
        <div
          className={`h-full rounded-full ${color} transition-all`}
          style={{ width: `${Math.min(100, Math.max(0, value))}%` }}
        />
      </div>
      <span className="font-mono text-xs font-medium tabular-nums text-[#0f172a] w-11 text-right">
        {value.toFixed(1)}%
      </span>
    </div>
  );
}

export default function CommandOverviewPage() {
  const { user } = useAuth();
  const canOperate = user?.role === "admin" || user?.role === "operator";
  const [summary, setSummary] = useState<DashboardSummaryResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [provisionOpen, setProvisionOpen] = useState(false);
  const [resolvingId, setResolvingId] = useState<number | null>(null);

  const fetchSummary = useCallback(async () => {
    try {
      setError(null);
      const data = await api.getDashboardSummary();
      setSummary(data);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Gagal memuat ringkasan dashboard.");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void fetchSummary();
  }, [fetchSummary]);

  useVisibilityPolling(fetchSummary, 25000, !provisionOpen);

  const handleResolve = async (eventId: number) => {
    setResolvingId(eventId);
    try {
      await api.resolveSecurityEvent(eventId);
      await fetchSummary();
    } finally {
      setResolvingId(null);
    }
  };

  if (loading) {
    return (
      <div className="space-y-4" role="status" aria-busy="true" aria-label="Loading dashboard">
        <div className="h-7 w-48 animate-pulse rounded bg-[#e5e7eb]" />
        <div className="h-24 animate-pulse rounded-xl border border-[#e5e7eb] bg-white" />
        <div className="h-64 animate-pulse rounded-xl border border-[#e5e7eb] bg-white" />
      </div>
    );
  }

  if (error || !summary) {
    return (
      <div role="alert" className="rounded-xl border border-rose-200 bg-rose-50 p-5">
        <h1 className="text-sm font-semibold text-rose-800">Telemetry feed disconnected</h1>
        <p className="mt-1 text-xs text-rose-700">{error}</p>
        <button
          type="button"
          onClick={() => {
            setLoading(true);
            void fetchSummary();
          }}
          className="mt-3 rounded-lg bg-[#0f172a] px-3 py-1.5 text-xs font-medium text-white"
        >
          Retry
        </button>
      </div>
    );
  }

  return (
    <div className="space-y-6">
      {/* Page Header */}
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-xl font-semibold tracking-tight text-[#0f172a]">
            Overview
          </h1>
          <p className="mt-0.5 text-xs text-[#475467]">
            Real-time fleet availability, resource utilization, and intrusion pulse.
          </p>
        </div>
        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={() => void fetchSummary()}
            className="inline-flex items-center gap-1.5 rounded-lg border border-[#e5e7eb] bg-white px-3 py-1.5 text-xs font-medium text-[#334155] shadow-2xs transition-all duration-150 hover:border-[#94a3b8] hover:bg-[#f8fafc] active:scale-[0.98]"
          >
            <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />
            Refresh
          </button>
          {canOperate && (
            <button
              type="button"
              onClick={() => setProvisionOpen(true)}
              className="inline-flex items-center gap-1.5 rounded-lg bg-[#0f172a] px-3.5 py-1.5 text-xs font-medium text-white shadow-2xs transition-all duration-150 hover:-translate-y-[0.5px] hover:bg-[#1e293b] hover:shadow-[0_4px_12px_rgba(15,23,42,0.18)] active:translate-y-0"
            >
              <Plus className="h-3.5 w-3.5" aria-hidden="true" />
              Add Node
            </button>
          )}
        </div>
      </div>

      {/* Unified Segmented Metric Strip */}
      <section
        aria-label="Fleet telemetry summary"
        className="grid grid-cols-2 lg:grid-cols-4 divide-y lg:divide-y-0 lg:divide-x divide-[#e5e7eb] rounded-xl border border-[#e5e7eb] bg-white shadow-[0_1px_3px_rgba(15,23,42,0.04)]"
      >
        <div className="p-4 sm:p-5">
          <div className="flex items-center justify-between">
            <span className="text-xs font-medium text-[#475467]">Nodes Online</span>
            <Server className="h-3.5 w-3.5 text-[#475467]" aria-hidden="true" />
          </div>
          <div className="mt-2 font-mono text-2xl font-semibold tabular-nums text-[#0f172a]">
            {summary.fleet.total - summary.fleet.offline}
            <span className="text-sm font-normal text-[#475467]">/{summary.fleet.total}</span>
          </div>
          <div className="mt-2 flex flex-wrap gap-2 text-[11px] font-medium">
            <span className="text-emerald-700">{summary.fleet.online} online</span>
            {summary.fleet.warning > 0 && (
              <span className="text-amber-700">{summary.fleet.warning} warn</span>
            )}
            {summary.fleet.critical > 0 && (
              <span className="text-rose-700">{summary.fleet.critical} crit</span>
            )}
            {summary.fleet.offline > 0 && (
              <span className="text-[#475467]">{summary.fleet.offline} off</span>
            )}
          </div>
        </div>

        <div className="p-4 sm:p-5">
          <div className="flex items-center justify-between">
            <span className="text-xs font-medium text-[#475467]">Fleet CPU Load</span>
            <Activity className="h-3.5 w-3.5 text-[#475467]" aria-hidden="true" />
          </div>
          <div className="mt-2 font-mono text-2xl font-semibold tabular-nums text-[#0f172a]">
            {summary.health_averages.cpu_usage}%
          </div>
          <div className="mt-2 flex gap-3 font-mono text-[11px] text-[#334155]">
            <span>RAM {summary.health_averages.ram_usage}%</span>
            <span>Disk {summary.health_averages.disk_usage}%</span>
          </div>
        </div>

        <div className="p-4 sm:p-5">
          <div className="flex items-center justify-between">
            <span className="text-xs font-medium text-[#475467]">Open Incidents</span>
            <ShieldAlert className="h-3.5 w-3.5 text-[#475467]" aria-hidden="true" />
          </div>
          <div className="mt-2 font-mono text-2xl font-semibold tabular-nums text-[#0f172a]">
            {summary.security.unresolved_total}
          </div>
          <div className="mt-2 flex gap-2.5 text-[11px] font-medium">
            <span className="text-rose-700">{summary.security.critical_unresolved} critical</span>
            <span className="text-amber-700">{summary.security.high_unresolved} high</span>
            <span className="text-[#475467]">{summary.security.incidents_24h} / 24h</span>
          </div>
        </div>

        <div className="p-4 sm:p-5">
          <div className="flex items-center justify-between">
            <span className="text-xs font-medium text-[#475467]">Fail2ban &amp; SSH</span>
            <ShieldCheck className="h-3.5 w-3.5 text-[#475467]" aria-hidden="true" />
          </div>
          <div className="mt-2 font-mono text-2xl font-semibold tabular-nums text-[#0f172a]">
            {summary.security.active_banned_ips}
            <span className="ml-1.5 text-xs font-normal text-[#475467]">banned IPs</span>
          </div>
          <div className="mt-2 font-mono text-[11px] text-[#334155]">
            {summary.security.failed_ssh_per_min} failed SSH / min
          </div>
        </div>
      </section>

      {/* Monitored Fleet Table */}
      <section
        aria-labelledby="fleet-heading"
        className="overflow-hidden rounded-xl border border-[#e5e7eb] bg-white shadow-[0_1px_3px_rgba(15,23,42,0.04)]"
      >
        <div className="flex items-center justify-between border-b border-[#e5e7eb] px-5 py-3.5">
          <h2 id="fleet-heading" className="text-sm font-semibold text-[#0f172a]">
            Server Nodes ({summary.servers.length})
          </h2>
          <Link
            href="/servers"
            className="group inline-flex items-center gap-1 text-xs font-medium text-[#0f172a] transition-colors hover:text-[#334155]"
          >
            Manage nodes
            <ChevronRight className="h-3.5 w-3.5 transition-transform duration-150 group-hover:translate-x-0.5" aria-hidden="true" />
          </Link>
        </div>

        {summary.servers.length === 0 ? (
          <div className="p-8 text-center">
            <p className="text-xs text-[#475467]">No server nodes registered yet.</p>
            <button
              type="button"
              onClick={() => setProvisionOpen(true)}
              className="mt-3 rounded-lg bg-[#0f172a] px-3.5 py-1.5 text-xs font-medium text-white"
            >
              Add First Node
            </button>
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-[#e5e7eb] bg-[#f8fafc] text-[11px] font-semibold uppercase tracking-wider text-[#475467]">
                  <th className="px-5 py-2.5">Node</th>
                  <th className="px-4 py-2.5">Status</th>
                  <th className="px-4 py-2.5">CPU</th>
                  <th className="px-4 py-2.5">RAM</th>
                  <th className="px-4 py-2.5">Disk</th>
                  <th className="px-4 py-2.5">Services</th>
                  <th className="px-5 py-2.5 text-right">Heartbeat</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#e5e7eb]">
                {summary.servers.map((srv) => {
                  const m = srv.latest_metric;
                  const svcs = m?.services_status || {};
                  const downCount = Object.values(svcs).filter(
                    (s) => s !== "active"
                  ).length;

                  return (
                    <tr key={srv.id} className="group transition-colors duration-150 hover:bg-[#f1f5f9]/75">
                      <td className="px-5 py-3.5">
                        <Link
                          href={`/servers/${srv.id}`}
                          className="font-mono font-semibold text-[#0f172a] group-hover:underline"
                        >
                          {srv.name}
                        </Link>
                        <div className="font-mono text-[11px] text-[#475467]">
                          {srv.ip_address || "pending"}
                        </div>
                      </td>
                      <td className="px-4 py-3.5 whitespace-nowrap">
                        <ServerStatusBadge status={srv.status} />
                      </td>
                      <td className="px-4 py-3.5 whitespace-nowrap">
                        {m ? <InlineMeter value={m.cpu_usage} /> : <span className="text-[#64748b]">—</span>}
                      </td>
                      <td className="px-4 py-3.5 whitespace-nowrap">
                        {m ? <InlineMeter value={m.ram_usage} /> : <span className="text-[#64748b]">—</span>}
                      </td>
                      <td className="px-4 py-3.5 whitespace-nowrap">
                        {m ? <InlineMeter value={m.disk_usage} /> : <span className="text-[#64748b]">—</span>}
                      </td>
                      <td className="px-4 py-3.5 font-mono text-[11px]">
                        {Object.keys(svcs).length === 0 ? (
                          <span className="text-[#64748b]">—</span>
                        ) : downCount > 0 ? (
                          <span className="font-semibold text-rose-700">{downCount} down</span>
                        ) : (
                          <span className="text-[#334155]">
                            {Object.keys(svcs).length} active
                          </span>
                        )}
                      </td>
                      <td className="px-5 py-3.5 text-right font-mono text-[11px] text-[#475467] whitespace-nowrap">
                        {formatRelativeTime(srv.last_seen_at)}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </section>

      {/* Bottom Split: Active Incidents + Recent Webhooks */}
      <div className="grid grid-cols-1 gap-6 xl:grid-cols-3">
        <section
          aria-labelledby="radar-heading"
          className="xl:col-span-2 overflow-hidden rounded-xl border border-[#e5e7eb] bg-white shadow-[0_1px_3px_rgba(15,23,42,0.04)]"
        >
          <div className="flex items-center justify-between border-b border-[#e5e7eb] px-5 py-3.5">
            <h2 id="radar-heading" className="text-sm font-semibold text-[#0f172a]">
              Active Security Events
            </h2>
            <Link
              href="/security"
              className="group inline-flex items-center gap-1 text-xs font-medium text-[#0f172a] transition-colors hover:text-[#334155]"
            >
              View all
              <ChevronRight className="h-3.5 w-3.5 transition-transform duration-150 group-hover:translate-x-0.5" aria-hidden="true" />
            </Link>
          </div>

          {summary.active_incidents.length === 0 ? (
            <div className="p-8 text-center text-xs text-[#475467]">
              No unresolved security incidents.
            </div>
          ) : (
            <ul role="list" className="divide-y divide-[#e5e7eb]">
              {summary.active_incidents.map((ev) => (
                <li
                  key={ev.id}
                  className="flex flex-col gap-2 px-5 py-3.5 hover:bg-[#f8fafc] transition-colors sm:flex-row sm:items-center sm:justify-between"
                >
                  <div className="min-w-0 space-y-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <SeverityBadge severity={ev.severity} />
                      <span className="text-xs font-semibold text-[#0f172a]">
                        {getEventTypeLabel(ev.event_type)}
                      </span>
                      {ev.server && (
                        <Link
                          href={`/servers/${ev.server.id}`}
                          className="font-mono text-xs font-medium text-[#334155] hover:text-[#0f172a] hover:underline"
                        >
                          {ev.server.name}
                        </Link>
                      )}
                      {ev.source_ip && (
                        <span className="rounded bg-[#f8fafc] border border-[#e5e7eb] px-1.5 py-0.5 font-mono text-[11px] font-medium text-[#0f172a]">
                          {ev.source_ip}
                        </span>
                      )}
                      <span className="font-mono text-[11px] text-[#475467]">
                        · {formatRelativeTime(ev.created_at)}
                      </span>
                    </div>
                    <p className="text-xs text-[#334155]">{ev.summary}</p>
                  </div>
                  {canOperate && (
                    <button
                      type="button"
                      disabled={resolvingId === ev.id}
                      onClick={() => void handleResolve(ev.id)}
                      className="shrink-0 rounded-lg border border-[#e5e7eb] bg-white px-3 py-1 text-xs font-medium text-[#334155] shadow-2xs transition-colors hover:bg-[#f9fafb] hover:border-[#d1d5db] hover:text-[#0f172a] disabled:opacity-50"
                    >
                      {resolvingId === ev.id ? "Resolving..." : "Resolve"}
                    </button>
                  )}
                </li>
              ))}
            </ul>
          )}
        </section>

        <section
          aria-labelledby="webhook-heading"
          className="overflow-hidden rounded-xl border border-[#e5e7eb] bg-white shadow-[0_1px_3px_rgba(15,23,42,0.04)]"
        >
          <div className="flex items-center justify-between border-b border-[#e5e7eb] px-5 py-3.5">
            <h2 id="webhook-heading" className="text-sm font-semibold text-[#0f172a]">
              Webhook Dispatches
            </h2>
            <Link
              href="/alerts"
              className="group inline-flex items-center gap-1 text-xs font-medium text-[#0f172a] transition-colors hover:text-[#334155]"
            >
              Rules
              <ChevronRight className="h-3.5 w-3.5 transition-transform duration-150 group-hover:translate-x-0.5" aria-hidden="true" />
            </Link>
          </div>
          {summary.recent_alerts.length === 0 ? (
            <div className="p-6 text-center text-xs text-[#475467]">
              No webhook dispatches yet.
            </div>
          ) : (
            <ul role="list" className="divide-y divide-[#e5e7eb]">
              {summary.recent_alerts.map((log) => (
                <li key={log.id} className="space-y-1 px-5 py-3.5 hover:bg-[#f8fafc] transition-colors">
                  <div className="flex items-center justify-between font-mono text-[11px]">
                    <span className="font-semibold text-[#0f172a]">
                      {log.server?.name || "Node"}
                    </span>
                    <span
                      className={
                        log.status === "sent"
                          ? "rounded-full bg-[#f8fafc] border border-[#e5e7eb] px-2 py-0.5 text-[10px] font-semibold text-[#0f172a]"
                          : "rounded-full bg-rose-50 border border-rose-200 px-2 py-0.5 text-[10px] font-semibold text-rose-700"
                      }
                    >
                      {log.status.toUpperCase()} {log.http_status_code ? `${log.http_status_code}` : ""}
                    </span>
                  </div>
                  <p className="text-xs text-[#334155] line-clamp-2">{log.message}</p>
                  <div className="font-mono text-[11px] text-[#475467]">
                    {formatRelativeTime(log.triggered_at)}
                  </div>
                </li>
              ))}
            </ul>
          )}
        </section>
      </div>

      <ProvisionServerModal
        isOpen={provisionOpen}
        onClose={() => setProvisionOpen(false)}
        onCreated={() => void fetchSummary()}
      />
    </div>
  );
}
