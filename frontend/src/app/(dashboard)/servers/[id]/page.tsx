"use client";

import React, { useCallback, useEffect, useState } from "react";
import Link from "next/link";
import { useParams } from "next/navigation";
import { ArrowLeft, CheckCircle2, KeyRound, Pencil, RefreshCw, ShieldAlert } from "lucide-react";
import { api } from "@/lib/api";
import { formatRelativeTime, getEventTypeLabel } from "@/lib/format";
import type {
  ProvisioningInfo,
  SecurityEventItem,
  ServerMetricsResponse,
  ServerNode,
} from "@/lib/types";
import {
  ServerStatusBadge,
  ServiceStateBadge,
  SeverityBadge,
} from "@/components/StatusBadge";
import { TelemetryChart } from "@/components/TelemetryChart";
import { ProvisionServerModal } from "@/components/ProvisionServerModal";
import { EditServerModal } from "@/components/EditServerModal";
import { ConfirmModal } from "@/components/ConfirmModal";

export default function ServerDetailPage() {
  const params = useParams<{ id: string }>();
  const serverId = params.id;

  const [server, setServer] = useState<ServerNode | null>(null);
  const [events, setEvents] = useState<SecurityEventItem[]>([]);
  const [metricsData, setMetricsData] = useState<ServerMetricsResponse | null>(null);
  const [range, setRange] = useState<"1h" | "24h" | "7d">("24h");
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [editingOpen, setEditingOpen] = useState(false);
  const [confirmRotateOpen, setConfirmRotateOpen] = useState(false);
  const [rotating, setRotating] = useState(false);
  const [rotatedProvisioning, setRotatedProvisioning] = useState<{
    server: ServerNode;
    info: ProvisioningInfo;
  } | null>(null);

  const loadDetail = useCallback(async () => {
    try {
      setError(null);
      const [srvRes, metRes] = await Promise.all([
        api.getServer(serverId),
        api.getServerMetrics(serverId, range),
      ]);
      setServer(srvRes.data);
      setEvents(srvRes.recent_security_events);
      setMetricsData(metRes);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Gagal memuat detail server.");
    } finally {
      setLoading(false);
    }
  }, [serverId, range]);

  useEffect(() => {
    void loadDetail();
  }, [loadDetail]);

  const handleApprovePorts = async () => {
    if (!server) return;
    await api.updateServer(server.id, { approve_current_ports: true });
    await loadDetail();
  };

  const handleRotateKey = async () => {
    if (!server) return;
    setRotating(true);
    try {
      const res = await api.rotateServerKey(server.id);
      setConfirmRotateOpen(false);
      setRotatedProvisioning({ server: res.data, info: res.provisioning });
    } finally {
      setRotating(false);
    }
  };

  const handleResolveEvent = async (eventId: number) => {
    await api.resolveSecurityEvent(eventId);
    await loadDetail();
  };

  if (loading) {
    return (
      <div className="space-y-4" role="status" aria-busy="true">
        <div className="h-7 w-48 animate-pulse rounded bg-[#e4e7ec]" />
        <div className="h-72 animate-pulse rounded-lg border border-[#e4e7ec] bg-white" />
      </div>
    );
  }

  if (error || !server) {
    return (
      <div role="alert" className="rounded-lg border border-rose-200 bg-rose-50 p-6 text-xs text-rose-700">
        {error || "Server not found."}
      </div>
    );
  }

  const latest = server.latest_metric;
  const sec = server.latest_security_snapshot;
  const unexpectedPorts = sec?.unexpected_ports || [];

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <Link
            href="/servers"
            className="inline-flex items-center gap-1 text-xs text-[#3f4a5a] hover:text-[#111827]"
          >
            <ArrowLeft className="h-3.5 w-3.5" /> Servers
          </Link>
          <div className="mt-1.5 flex flex-wrap items-center gap-2.5">
            <h1 className="font-mono text-lg font-semibold text-[#111827]">{server.name}</h1>
            <ServerStatusBadge status={server.status} />
          </div>
          <p className="mt-1 font-mono text-xs text-[#3f4a5a]">
            {server.ip_address || "N/A"} · {server.hostname || "N/A"} · Key{" "}
            {server.api_key_prefix} · Seen {formatRelativeTime(server.last_seen_at)}
          </p>
        </div>

        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={() => setEditingOpen(true)}
            className="inline-flex items-center gap-1.5 rounded-md border border-[#e4e7ec] bg-white px-3 py-1.5 text-xs font-medium text-[#344054] hover:bg-[#f9fafb] hover:border-[#d0d5dd]"
          >
            <Pencil className="h-3.5 w-3.5" />
            Edit
          </button>
          <button
            type="button"
            onClick={() => setConfirmRotateOpen(true)}
            className="inline-flex items-center gap-1.5 rounded-md border border-[#e4e7ec] bg-white px-3 py-1.5 text-xs font-medium text-[#344054] hover:bg-[#f9fafb] hover:border-[#d0d5dd]"
          >
            <KeyRound className="h-3.5 w-3.5" />
            Rotate Key
          </button>
          <button
            type="button"
            onClick={() => void loadDetail()}
            className="inline-flex items-center gap-1.5 rounded-md border border-[#e4e7ec] bg-white px-3 py-1.5 text-xs font-medium text-[#344054] hover:bg-[#f9fafb] hover:border-[#d0d5dd]"
          >
            <RefreshCw className="h-3.5 w-3.5" />
            Refresh
          </button>
        </div>
      </div>

      {/* Live Resource Strip */}
      <section className="grid grid-cols-2 sm:grid-cols-6 divide-y sm:divide-y-0 sm:divide-x divide-[#e4e7ec] rounded-lg border border-[#e4e7ec] bg-white">
        {[
          { label: "CPU", val: latest ? `${latest.cpu_usage.toFixed(1)}%` : "—" },
          { label: "RAM", val: latest ? `${latest.ram_usage.toFixed(1)}%` : "—" },
          { label: "Disk /", val: latest ? `${latest.disk_usage.toFixed(1)}%` : "—" },
          { label: "Load (1/5/15m)", val: latest ? latest.load_average : "—" },
          {
            label: "Net RX / TX",
            val: latest ? `${latest.net_rx_kbps.toFixed(0)} / ${latest.net_tx_kbps.toFixed(0)} kbps` : "—",
          },
          {
            label: "TCP Estab",
            val: latest ? `${latest.tcp_established}` : "—",
          },
        ].map((item) => (
          <div key={item.label} className="p-3.5">
            <div className="text-[11px] text-[#3f4a5a]">{item.label}</div>
            <div className="mt-1 font-mono text-sm font-semibold tabular-nums text-[#111827]">
              {item.val}
            </div>
          </div>
        ))}
      </section>

      {/* Historical Time-Series Chart */}
      <section className="rounded-lg border border-[#e4e7ec] bg-white p-4 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2 className="text-sm font-semibold text-[#111827]">
              Resource Telemetry
            </h2>
            {metricsData && (
              <p className="font-mono text-[11px] text-[#3f4a5a]">
                Avg CPU {metricsData.summary.avg_cpu}% (peak {metricsData.summary.max_cpu}%) · Avg
                RAM {metricsData.summary.avg_ram}% (peak {metricsData.summary.max_ram}%)
              </p>
            )}
          </div>
          <div
            className="inline-flex rounded-md border border-[#e4e7ec] bg-[#f9fafb] p-0.5"
            role="group"
            aria-label="Select time range"
          >
            {(["1h", "24h", "7d"] as const).map((r) => (
              <button
                key={r}
                type="button"
                onClick={() => setRange(r)}
                className={`rounded px-2.5 py-1 font-mono text-xs ${
                  range === r
                    ? "bg-white font-semibold text-[#111827] shadow-2xs"
                    : "text-[#3f4a5a] hover:text-[#111827]"
                }`}
              >
                {r.toUpperCase()}
              </button>
            ))}
          </div>
        </div>

        <TelemetryChart series={metricsData?.series || []} range={range} />
      </section>

      {/* Systemd Services & Security Posture */}
      <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
        <section className="rounded-lg border border-[#e4e7ec] bg-white p-4 space-y-3">
          <h2 className="text-sm font-semibold text-[#111827]">
            Systemd Services
          </h2>
          <table className="w-full text-left font-mono text-xs">
            <thead>
              <tr className="border-b border-[#e4e7ec] text-[11px] text-[#3f4a5a]">
                <th className="pb-2 font-medium">UNIT</th>
                <th className="pb-2 text-right font-medium">STATE</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#f1f3f6]">
              {(server.monitored_services || []).map((svc) => {
                const state = latest?.services_status?.[svc] || "unknown";
                return (
                  <tr key={svc}>
                    <td className="py-2.5 text-[#111827]">{svc}.service</td>
                    <td className="py-2.5 text-right">
                      <ServiceStateBadge state={state} />
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </section>

        <section className="rounded-lg border border-[#e4e7ec] bg-white p-4 space-y-3">
          <h2 className="text-sm font-semibold text-[#111827]">
            Security Posture &amp; Integrity
          </h2>

          <div className="grid grid-cols-3 gap-2 font-mono text-xs">
            <div className="rounded-md border border-[#e4e7ec] bg-[#f9fafb] p-2.5">
              <div className="text-[10px] text-[#3f4a5a]">UFW</div>
              <div className="mt-1 font-semibold uppercase text-[#111827]">
                {sec?.ufw_status || "unknown"}
              </div>
            </div>
            <div className="rounded-md border border-[#e4e7ec] bg-[#f9fafb] p-2.5">
              <div className="text-[10px] text-[#3f4a5a]">FAIL2BAN</div>
              <div className="mt-1 font-semibold text-amber-700">
                {sec?.fail2ban_banned_count ?? 0} banned
              </div>
            </div>
            <div className="rounded-md border border-[#e4e7ec] bg-[#f9fafb] p-2.5">
              <div className="text-[10px] text-[#3f4a5a]">SSH FAIL / MIN</div>
              <div className="mt-1 font-semibold text-rose-700">
                {sec?.failed_ssh_last_min ?? 0}
              </div>
            </div>
          </div>

          <div className="rounded-md border border-[#e4e7ec] bg-[#f9fafb] p-3 font-mono text-xs space-y-1.5">
            <div className="flex items-center justify-between">
              <span className="text-[#3f4a5a]">Open ports (ss -tulpn)</span>
              <span className="text-[#111827] font-medium">
                {(sec?.open_ports || []).join(", ") || "None"}
              </span>
            </div>
            <div className="flex items-center justify-between">
              <span className="text-[#3f4a5a]">Baseline ports</span>
              <span className="text-[#344054]">
                {(server.allowed_ports || []).join(", ") || "Auto-baseline"}
              </span>
            </div>
            {unexpectedPorts.length > 0 && (
              <div className="flex items-center justify-between pt-2 border-t border-[#e4e7ec]">
                <span className="text-rose-700 font-medium">
                  Foreign ports: {unexpectedPorts.join(", ")}
                </span>
                <button
                  type="button"
                  onClick={() => void handleApprovePorts()}
                  className="inline-flex items-center gap-1 rounded border border-[#d0d5dd] bg-white px-2 py-1 text-[11px] font-medium text-[#111827] hover:bg-[#f9fafb]"
                >
                  <CheckCircle2 className="h-3 w-3 text-emerald-600" /> Approve baseline
                </button>
              </div>
            )}
          </div>

          <div className="rounded-md border border-[#e4e7ec] bg-[#f9fafb] p-3 font-mono text-xs space-y-1">
            <div className="text-[#3f4a5a]">Watched FIM files (SHA-256)</div>
            <div className="text-[#111827]">
              {(server.watched_files || []).join(", ") || "/etc/passwd, /etc/ssh/sshd_config"}
            </div>
            {(sec?.modified_files?.length ?? 0) > 0 && (
              <div className="mt-1 flex items-center gap-1.5 text-rose-700 font-medium">
                <ShieldAlert className="h-3.5 w-3.5" />
                Modified: {sec?.modified_files.join(", ")}
              </div>
            )}
          </div>
        </section>
      </div>

      {/* Node Security Events */}
      <section className="rounded-lg border border-[#e4e7ec] bg-white">
        <div className="border-b border-[#e4e7ec] px-4 py-3">
          <h2 className="text-sm font-semibold text-[#111827]">
            Security Event History
          </h2>
        </div>
        {events.length === 0 ? (
          <div className="p-6 text-center text-xs text-[#3f4a5a]">
            No security incidents recorded on this node.
          </div>
        ) : (
          <ul role="list" className="divide-y divide-[#e4e7ec]">
            {events.map((ev) => (
              <li key={ev.id} className="flex flex-wrap items-center justify-between gap-3 px-4 py-3">
                <div className="space-y-1">
                  <div className="flex flex-wrap items-center gap-2">
                    <SeverityBadge severity={ev.severity} />
                    <span className="text-xs font-medium text-[#111827]">
                      {getEventTypeLabel(ev.event_type)}
                    </span>
                    {ev.source_ip && (
                      <span className="font-mono text-xs text-amber-700 font-medium">
                        {ev.source_ip}
                      </span>
                    )}
                    <span className="font-mono text-[11px] text-[#3f4a5a]">
                      · {formatRelativeTime(ev.created_at)}
                    </span>
                  </div>
                  <p className="text-xs text-[#475467]">{ev.summary}</p>
                </div>
                {ev.is_resolved ? (
                  <span className="font-mono text-[11px] text-[#3f4a5a]">RESOLVED</span>
                ) : (
                  <button
                    type="button"
                    onClick={() => void handleResolveEvent(ev.id)}
                    className="rounded-md border border-[#e4e7ec] bg-white px-2.5 py-1 text-xs font-medium text-[#344054] hover:bg-[#f9fafb] hover:border-[#d0d5dd]"
                  >
                    Resolve
                  </button>
                )}
              </li>
            ))}
          </ul>
        )}
      </section>

      <ProvisionServerModal
        isOpen={rotatedProvisioning !== null}
        initialProvisioning={rotatedProvisioning}
        onClose={() => setRotatedProvisioning(null)}
        onCreated={() => void loadDetail()}
      />

      <EditServerModal
        server={editingOpen ? server : null}
        onClose={() => setEditingOpen(false)}
        onUpdated={() => void loadDetail()}
      />

      <ConfirmModal
        isOpen={confirmRotateOpen}
        title={`Rotate API Key — ${server.name}`}
        description="API Key lama akan langsung dicabut dan agent di server ini perlu diperbarui."
        confirmLabel="Rotate Key"
        variant="default"
        busy={rotating}
        onCancel={() => setConfirmRotateOpen(false)}
        onConfirm={() => void handleRotateKey()}
      />
    </div>
  );
}
