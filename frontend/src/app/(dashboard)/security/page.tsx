"use client";

import React, { useCallback, useEffect, useState } from "react";
import Link from "next/link";
import { CheckCircle2, ChevronDown, ChevronRight, Download, Search, ShieldBan } from "lucide-react";
import { api } from "@/lib/api";
import { useVisibilityPolling } from "@/lib/use-visibility-polling";
import { formatRelativeTime, getEventTypeLabel } from "@/lib/format";
import type { SecurityEventItem } from "@/lib/types";
import { SeverityBadge } from "@/components/StatusBadge";
import { ConfirmModal } from "@/components/ConfirmModal";
import { useAuth } from "@/lib/auth-context";

export default function SecurityPulsePage() {
  const { user } = useAuth();
  const canOperate = user?.role === "admin" || user?.role === "operator";
  const [events, setEvents] = useState<SecurityEventItem[]>([]);
  const [page, setPage] = useState(1);
  const [totalPages, setTotalPages] = useState(1);
  const [totalItems, setTotalItems] = useState(0);
  const [severity, setSeverity] = useState("");
  const [eventType, setEventType] = useState("");
  const [resolvedFilter, setResolvedFilter] = useState("false");
  const [search, setSearch] = useState("");
  const [loading, setLoading] = useState(true);
  const [expandedId, setExpandedId] = useState<number | null>(null);
  const [banTarget, setBanTarget] = useState<{
    serverId: string;
    serverName: string;
    ip: string;
  } | null>(null);
  const [banBusy, setBanBusy] = useState(false);
  const [banNotice, setBanNotice] = useState<string | null>(null);

  const loadEvents = useCallback(async (silent = false) => {
    if (!silent) {
      setLoading(true);
    }
    try {
      const res = await api.listSecurityEvents({
        severity: severity || undefined,
        event_type: eventType || undefined,
        resolved: resolvedFilter,
        search: search.trim() || undefined,
        page,
        pageSize: 20,
      });
      setEvents(res.data);
      setTotalPages(res.pagination.totalPages);
      setTotalItems(res.pagination.totalItems);
    } finally {
      if (!silent) {
        setLoading(false);
      }
    }
  }, [severity, eventType, resolvedFilter, search, page]);

  useEffect(() => {
    void loadEvents();
  }, [loadEvents]);

  useVisibilityPolling(() => loadEvents(true), 20000, banTarget === null);

  const handleResolve = async (id: number) => {
    await api.resolveSecurityEvent(id);
    await loadEvents();
  };

  const handleConfirmBanIp = async () => {
    if (!banTarget) return;
    setBanBusy(true);
    try {
      await api.banServerIp(banTarget.serverId, banTarget.ip);
      setBanNotice(
        `Remote ban queued for ${banTarget.ip} on ${banTarget.serverName}. Executes on next agent heartbeat.`
      );
      setBanTarget(null);
    } finally {
      setBanBusy(false);
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h1 className="text-lg font-semibold tracking-tight text-[#111827]">
            Security Events
          </h1>
          <p className="text-xs text-[#3f4a5a]">
            SSH brute-force tracking, unauthorized open ports, SHA-256 FIM alerts, and Fail2ban bans.
          </p>
        </div>
        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={() =>
              void api.exportSecurityEvents(
                {
                  severity: severity || undefined,
                  event_type: eventType || undefined,
                  resolved: resolvedFilter,
                  search: search.trim() || undefined,
                },
                "csv"
              )
            }
            className="inline-flex items-center gap-1.5 rounded-md border border-[#d0d5dd] bg-white px-2.5 py-1.5 text-xs font-medium text-[#111827] hover:bg-[#f9fafb]"
          >
            <Download className="h-3.5 w-3.5 text-[#3f4a5a]" aria-hidden="true" />
            Export CSV
          </button>
          <button
            type="button"
            onClick={() =>
              void api.exportSecurityEvents(
                {
                  severity: severity || undefined,
                  event_type: eventType || undefined,
                  resolved: resolvedFilter,
                  search: search.trim() || undefined,
                },
                "json"
              )
            }
            className="inline-flex items-center gap-1.5 rounded-md border border-[#d0d5dd] bg-white px-2.5 py-1.5 text-xs font-medium text-[#111827] hover:bg-[#f9fafb]"
          >
            <Download className="h-3.5 w-3.5 text-[#3f4a5a]" aria-hidden="true" />
            Export JSON
          </button>
        </div>
      </div>

      {banNotice && (
        <div
          role="status"
          className="rounded-md border border-emerald-200 bg-emerald-50 px-3.5 py-2.5 text-xs text-emerald-800 flex items-center justify-between"
        >
          <span>{banNotice}</span>
          <button
            type="button"
            onClick={() => setBanNotice(null)}
            className="text-emerald-700 hover:underline font-medium"
          >
            Dismiss
          </button>
        </div>
      )}

      {/* Filter Controls */}
      <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-4">
        <div className="relative">
          <Search
            className="pointer-events-none absolute left-3 top-2.5 h-3.5 w-3.5 text-[#3f4a5a]"
            aria-hidden="true"
          />
          <input
            type="search"
            aria-label="Search attacker IP or summary"
            value={search}
            onChange={(e) => {
              setPage(1);
              setSearch(e.target.value);
            }}
            placeholder="Search IP or summary..."
            className="w-full rounded-md border border-[#d0d5dd] bg-white pl-8 pr-3 py-1.5 text-xs text-[#111827] placeholder-[#64748b] focus:border-[#111827] focus:outline-none"
          />
        </div>

        <select
          aria-label="Filter by severity"
          value={severity}
          onChange={(e) => {
            setPage(1);
            setSeverity(e.target.value);
          }}
          className="rounded-md border border-[#d0d5dd] bg-white px-3 py-1.5 text-xs text-[#111827] focus:border-[#111827] focus:outline-none"
        >
          <option value="">All severities</option>
          <option value="critical">Critical</option>
          <option value="high">High</option>
          <option value="medium">Medium</option>
          <option value="low">Low</option>
        </select>

        <select
          aria-label="Filter by event type"
          value={eventType}
          onChange={(e) => {
            setPage(1);
            setEventType(e.target.value);
          }}
          className="rounded-md border border-[#d0d5dd] bg-white px-3 py-1.5 text-xs text-[#111827] focus:border-[#111827] focus:outline-none"
        >
          <option value="">All event types</option>
          <option value="ssh_bruteforce">SSH Brute-Force</option>
          <option value="new_open_port">Open Port Anomaly</option>
          <option value="file_modified">FIM Hash Mismatch</option>
          <option value="ip_banned">Fail2ban IP Ban</option>
          <option value="server_offline">Server Offline</option>
        </select>

        <select
          aria-label="Filter by resolution status"
          value={resolvedFilter}
          onChange={(e) => {
            setPage(1);
            setResolvedFilter(e.target.value);
          }}
          className="rounded-md border border-[#d0d5dd] bg-white px-3 py-1.5 text-xs text-[#111827] focus:border-[#111827] focus:outline-none"
        >
          <option value="false">Unresolved</option>
          <option value="true">Resolved</option>
          <option value="all">All statuses</option>
        </select>
      </div>

      {/* Events List */}
      <div className="rounded-lg border border-[#e4e7ec] bg-white">
        <div className="flex items-center justify-between border-b border-[#e4e7ec] bg-[#f9fafb] px-4 py-2.5 font-mono text-[11px] text-[#3f4a5a]">
          <span>{totalItems} events</span>
          <span>
            Page {page} of {Math.max(1, totalPages)}
          </span>
        </div>

        {loading ? (
          <div className="p-8 text-center text-xs text-[#3f4a5a]" role="status">
            Loading security events...
          </div>
        ) : events.length === 0 ? (
          <div className="p-10 text-center text-xs text-[#3f4a5a]">
            No security events match the selected filters.
          </div>
        ) : (
          <ul role="list" className="divide-y divide-[#e4e7ec]">
            {events.map((ev) => {
              const isExpanded = expandedId === ev.id;
              return (
                <li key={ev.id} className="px-4 py-3.5">
                  <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
                    <div className="space-y-1 min-w-0">
                      <div className="flex flex-wrap items-center gap-2">
                        <SeverityBadge severity={ev.severity} />
                        <span className="text-xs font-medium text-[#111827]">
                          {getEventTypeLabel(ev.event_type)}
                        </span>
                        {ev.server && (
                          <Link
                            href={`/servers/${ev.server.id}`}
                            className="font-mono text-xs text-[#475467] hover:text-[#111827] hover:underline"
                          >
                            {ev.server.name}
                          </Link>
                        )}
                        {ev.source_ip && (
                          <span className="rounded border border-[#e4e7ec] bg-[#f9fafb] px-1.5 py-0.5 font-mono text-[11px] text-amber-700 font-medium">
                            {ev.source_ip}
                          </span>
                        )}
                      </div>
                      <p className="text-xs text-[#475467]">{ev.summary}</p>
                      <div className="flex items-center gap-3 font-mono text-[11px] text-[#3f4a5a]">
                        <span>{formatRelativeTime(ev.created_at)}</span>
                        {ev.payload && (
                          <button
                            type="button"
                            onClick={() => setExpandedId(isExpanded ? null : ev.id)}
                            className="inline-flex items-center gap-1 text-[#475467] hover:text-[#111827]"
                          >
                            {isExpanded ? (
                              <ChevronDown className="h-3 w-3" />
                            ) : (
                              <ChevronRight className="h-3 w-3" />
                            )}
                            Payload
                          </button>
                        )}
                      </div>
                    </div>

                    <div className="shrink-0 flex items-center gap-2">
                      {ev.is_resolved ? (
                        <span className="inline-flex items-center gap-1 font-mono text-[11px] text-[#3f4a5a]">
                          <CheckCircle2 className="h-3.5 w-3.5 text-emerald-600" />
                          RESOLVED
                        </span>
                      ) : canOperate ? (
                        <>
                          {ev.source_ip && ev.server?.id && (
                            <button
                              type="button"
                              onClick={() =>
                                setBanTarget({
                                  serverId: ev.server!.id,
                                  serverName: ev.server!.name,
                                  ip: ev.source_ip!,
                                })
                              }
                              className="inline-flex items-center gap-1 rounded-md border border-rose-200 bg-white px-2.5 py-1 text-xs font-medium text-rose-700 hover:bg-rose-50"
                            >
                              <ShieldBan className="h-3 w-3" aria-hidden="true" />
                              Ban IP
                            </button>
                          )}
                          <button
                            type="button"
                            onClick={() => void handleResolve(ev.id)}
                            className="rounded-md border border-[#e4e7ec] bg-white px-2.5 py-1 text-xs font-medium text-[#344054] hover:bg-[#f9fafb] hover:border-[#d0d5dd]"
                          >
                            Resolve
                          </button>
                        </>
                      ) : null}
                    </div>
                  </div>

                  {isExpanded && ev.payload && (
                    <pre className="mt-3 overflow-x-auto rounded-md border border-[#e4e7ec] bg-[#f9fafb] p-3 font-mono text-[11px] text-[#111827]">
                      {JSON.stringify(ev.payload, null, 2)}
                    </pre>
                  )}
                </li>
              );
            })}
          </ul>
        )}

        {totalPages > 1 && (
          <div className="flex items-center justify-end gap-2 border-t border-[#e4e7ec] px-4 py-2.5">
            <button
              type="button"
              disabled={page <= 1}
              onClick={() => setPage((p) => Math.max(1, p - 1))}
              className="rounded border border-[#e4e7ec] bg-white px-2.5 py-1 text-xs text-[#344054] disabled:opacity-40"
            >
              Prev
            </button>
            <button
              type="button"
              disabled={page >= totalPages}
              onClick={() => setPage((p) => p + 1)}
              className="rounded border border-[#e4e7ec] bg-white px-2.5 py-1 text-xs text-[#344054] disabled:opacity-40"
            >
              Next
            </button>
          </div>
        )}
      </div>

      <ConfirmModal
        isOpen={banTarget !== null}
        title={banTarget ? `Ban IP ${banTarget.ip}` : "Ban IP"}
        description={
          banTarget
            ? `Kirim perintah blokir IP ${banTarget.ip} (via fail2ban/ufw) ke node ${banTarget.serverName}? Perintah akan dieksekusi pada heartbeat agent berikutnya.`
            : ""
        }
        confirmLabel="Queue IP Ban"
        variant="danger"
        busy={banBusy}
        onCancel={() => setBanTarget(null)}
        onConfirm={() => void handleConfirmBanIp()}
      />
    </div>
  );
}
