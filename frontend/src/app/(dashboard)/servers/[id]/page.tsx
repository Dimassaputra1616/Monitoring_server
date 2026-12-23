"use client";

import React, { useCallback, useEffect, useState } from "react";
import Link from "next/link";
import { useParams } from "next/navigation";
import { ArrowLeft, Box, CheckCircle2, Cpu, KeyRound, Pencil, RefreshCw, RotateCcw, ShieldAlert, ShieldBan, Terminal } from "lucide-react";
import { api } from "@/lib/api";
import { useVisibilityPolling } from "@/lib/use-visibility-polling";
import { useAuth } from "@/lib/auth-context";
import { formatRelativeTime, getEventTypeLabel } from "@/lib/format";
import type {
  AgentCommandItem,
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
import { WebSshTerminal } from "@/components/WebSshTerminal";

export default function ServerDetailPage() {
  const { user } = useAuth();
  const canOperate = user?.role === "admin" || user?.role === "operator";
  const params = useParams<{ id: string }>();
  const serverId = params.id;

  const [server, setServer] = useState<ServerNode | null>(null);
  const [events, setEvents] = useState<SecurityEventItem[]>([]);
  const [commands, setCommands] = useState<AgentCommandItem[]>([]);
  const [metricsData, setMetricsData] = useState<ServerMetricsResponse | null>(null);
  const [range, setRange] = useState<"1h" | "24h" | "7d">("24h");
  const [chartMode, setChartMode] = useState<"resources" | "network">("resources");
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [editingOpen, setEditingOpen] = useState(false);
  const [sshOpen, setSshOpen] = useState(false);
  const [confirmRotateOpen, setConfirmRotateOpen] = useState(false);
  const [rotating, setRotating] = useState(false);
  const [pendingMitigation, setPendingMitigation] = useState<
    | { type: "restart_service"; service: string }
    | { type: "unban_ip"; ip: string }
    | null
  >(null);
  const [mitigationBusy, setMitigationBusy] = useState(false);
  const [mitigationNotice, setMitigationNotice] = useState<string | null>(null);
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
      setCommands(srvRes.recent_commands ?? []);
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

  useVisibilityPolling(
    loadDetail,
    20000,
    !editingOpen && !sshOpen && !confirmRotateOpen && pendingMitigation === null && rotatedProvisioning === null
  );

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

  const handleConfirmMitigation = async () => {
    if (!server || !pendingMitigation) return;
    setMitigationBusy(true);
    try {
      if (pendingMitigation.type === "restart_service") {
        await api.restartServerService(server.id, pendingMitigation.service);
        setMitigationNotice(
          `Queued service restart for ${pendingMitigation.service}. Executes on next agent heartbeat.`
        );
      } else {
        await api.unbanServerIp(server.id, pendingMitigation.ip);
        setMitigationNotice(
          `Queued IP unban for ${pendingMitigation.ip}. Executes on next agent heartbeat.`
        );
      }
      setPendingMitigation(null);
      await loadDetail();
    } finally {
      setMitigationBusy(false);
    }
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
          {canOperate && (
            <button
              type="button"
              onClick={() => setSshOpen(true)}
              className="inline-flex items-center gap-1.5 rounded-md bg-[#111827] px-3 py-1.5 text-xs font-medium text-white hover:bg-[#1f2937]"
            >
              <Terminal className="h-3.5 w-3.5" />
              SSH Terminal
            </button>
          )}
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
          <div className="flex flex-wrap items-center gap-2">
            <div
              className="inline-flex rounded-md border border-[#e4e7ec] bg-[#f9fafb] p-0.5"
              role="group"
              aria-label="Select chart mode"
            >
              {(["resources", "network"] as const).map((m) => (
                <button
                  key={m}
                  type="button"
                  onClick={() => setChartMode(m)}
                  className={`rounded px-2.5 py-1 text-xs capitalize transition-colors ${
                    chartMode === m
                      ? "bg-white font-semibold text-[#111827] shadow-2xs"
                      : "text-[#3f4a5a] hover:text-[#111827]"
                  }`}
                >
                  {m === "network" ? "Traffic" : "Resources"}
                </button>
              ))}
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
        </div>

        <TelemetryChart series={metricsData?.series || []} range={range} mode={chartMode} />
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
                      <div className="inline-flex items-center gap-2">
                        <ServiceStateBadge state={state} />
                        {canOperate && (
                          <button
                            type="button"
                            onClick={() => setPendingMitigation({ type: "restart_service", service: svc })}
                            title={`Restart ${svc}.service`}
                            className="inline-flex items-center gap-1 rounded border border-[#e4e7ec] bg-white px-2 py-0.5 font-sans text-[11px] font-medium text-[#334155] hover:bg-[#f9fafb] hover:border-[#d0d5dd]"
                          >
                            <RotateCcw className="h-3 w-3" aria-hidden="true" />
                            Restart
                          </button>
                        )}
                      </div>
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

      {/* Docker Containers & Top Processes */}
      <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
        <section className="rounded-lg border border-[#e4e7ec] bg-white p-4 space-y-3">
          <div className="flex items-center justify-between">
            <h2 className="inline-flex items-center gap-1.5 text-sm font-semibold text-[#111827]">
              <Box className="h-4 w-4 text-[#3f4a5a]" aria-hidden="true" />
              Docker Containers
            </h2>
            <span className="font-mono text-[11px] text-[#3f4a5a]">
              {server.latest_containers?.length ?? 0} running
            </span>
          </div>
          {!server.latest_containers || server.latest_containers.length === 0 ? (
            <div className="rounded-md border border-dashed border-[#e4e7ec] bg-[#f9fafb] p-4 text-center text-xs text-[#3f4a5a]">
              No active Docker containers reported on this node.
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead>
                  <tr className="border-b border-[#e4e7ec] text-[11px] font-medium uppercase tracking-wider text-[#3f4a5a]">
                    <th className="py-2 pr-3">Container</th>
                    <th className="py-2 pr-3">Status</th>
                    <th className="py-2 pr-3 text-right">CPU</th>
                    <th className="py-2 text-right">Memory</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#e4e7ec]">
                  {server.latest_containers.map((container, idx) => (
                    <tr key={`${container.id ?? container.name}-${idx}`}>
                      <td className="py-2 pr-3">
                        <div className="font-mono font-medium text-[#111827]">{container.name}</div>
                        {container.image && (
                          <div className="font-mono text-[11px] text-[#3f4a5a] truncate max-w-[200px]">
                            {container.image}
                          </div>
                        )}
                      </td>
                      <td className="py-2 pr-3 font-mono text-[11px] text-[#334155]">
                        {container.status || "running"}
                      </td>
                      <td className="py-2 pr-3 text-right font-mono text-[#111827]">
                        {container.cpu_percent.toFixed(1)}%
                      </td>
                      <td className="py-2 text-right font-mono text-[#334155]">
                        {container.mem_usage || `${container.mem_percent.toFixed(1)}%`}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>

        <section className="rounded-lg border border-[#e4e7ec] bg-white p-4 space-y-3">
          <div className="flex items-center justify-between">
            <h2 className="inline-flex items-center gap-1.5 text-sm font-semibold text-[#111827]">
              <Cpu className="h-4 w-4 text-[#3f4a5a]" aria-hidden="true" />
              Top Processes (CPU)
            </h2>
            <span className="font-mono text-[11px] text-[#3f4a5a]">
              Top {server.latest_processes?.length ?? 0}
            </span>
          </div>
          {!server.latest_processes || server.latest_processes.length === 0 ? (
            <div className="rounded-md border border-dashed border-[#e4e7ec] bg-[#f9fafb] p-4 text-center text-xs text-[#3f4a5a]">
              No process telemetry reported yet.
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead>
                  <tr className="border-b border-[#e4e7ec] text-[11px] font-medium uppercase tracking-wider text-[#3f4a5a]">
                    <th className="py-2 pr-3">PID / User</th>
                    <th className="py-2 pr-3">Command</th>
                    <th className="py-2 pr-3 text-right">CPU</th>
                    <th className="py-2 text-right">MEM</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#e4e7ec]">
                  {server.latest_processes.map((proc, idx) => (
                    <tr key={`${proc.pid ?? idx}-${proc.command}`}>
                      <td className="py-2 pr-3 font-mono text-[11px] text-[#334155] whitespace-nowrap">
                        {proc.pid ?? "-"} · {proc.user || "root"}
                      </td>
                      <td className="py-2 pr-3 font-mono text-[11px] text-[#111827] truncate max-w-[220px]">
                        {proc.command}
                      </td>
                      <td className="py-2 pr-3 text-right font-mono font-medium text-[#111827]">
                        {proc.cpu_percent.toFixed(1)}%
                      </td>
                      <td className="py-2 text-right font-mono text-[#334155]">
                        {proc.mem_percent.toFixed(1)}%
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>
      </div>

      {/* Remote Mitigation Commands */}
      <section className="rounded-lg border border-[#e4e7ec] bg-white">
        <div className="flex items-center justify-between border-b border-[#e4e7ec] px-4 py-3">
          <h2 className="inline-flex items-center gap-1.5 text-sm font-semibold text-[#111827]">
            <ShieldBan className="h-4 w-4 text-[#3f4a5a]" aria-hidden="true" />
            Remote Mitigation History
          </h2>
          <span className="font-mono text-[11px] text-[#3f4a5a]">
            {commands.length} recent commands
          </span>
        </div>
        {mitigationNotice && (
          <div
            role="status"
            className="mx-4 mt-3 flex items-center justify-between rounded-md border border-emerald-200 bg-emerald-50 px-3 py-2 text-xs text-emerald-800"
          >
            <span>{mitigationNotice}</span>
            <button
              type="button"
              onClick={() => setMitigationNotice(null)}
              className="font-medium text-emerald-700 hover:underline"
            >
              Dismiss
            </button>
          </div>
        )}
        {commands.length === 0 ? (
          <div className="p-6 text-center text-xs text-[#3f4a5a]">
            No remote mitigation commands issued for this node.
          </div>
        ) : (
          <ul role="list" className="divide-y divide-[#e4e7ec]">
            {commands.map((cmd) => (
              <li key={cmd.id} className="flex flex-wrap items-center justify-between gap-3 px-4 py-3">
                <div className="space-y-1">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="rounded border border-[#e4e7ec] bg-[#f9fafb] px-1.5 py-0.5 font-mono text-[11px] font-medium text-[#111827]">
                      {cmd.command_type}
                    </span>
                    <span className="font-mono text-xs font-medium text-amber-700">
                      {cmd.target_value}
                    </span>
                    {cmd.issuer && (
                      <span className="text-xs text-[#3f4a5a]">by {cmd.issuer.name}</span>
                    )}
                    <span className="font-mono text-[11px] text-[#3f4a5a]">
                      · {formatRelativeTime(cmd.created_at)}
                    </span>
                  </div>
                  {cmd.output && (
                    <p className="font-mono text-[11px] text-[#334155]">{cmd.output}</p>
                  )}
                </div>
                <div className="flex items-center gap-2">
                  {canOperate && cmd.command_type === "ban_ip" && (
                    <button
                      type="button"
                      onClick={() => setPendingMitigation({ type: "unban_ip", ip: cmd.target_value })}
                      className="rounded border border-[#e4e7ec] bg-white px-2 py-0.5 text-[11px] font-medium text-[#334155] hover:bg-[#f9fafb] hover:border-[#d0d5dd]"
                    >
                      Unban
                    </button>
                  )}
                  <span
                    className={`rounded-full px-2 py-0.5 font-mono text-[11px] font-medium uppercase ${
                      cmd.status === "executed"
                        ? "bg-emerald-50 text-emerald-700 border border-emerald-200"
                        : cmd.status === "failed"
                          ? "bg-rose-50 text-rose-700 border border-rose-200"
                          : "bg-[#f9fafb] text-[#334155] border border-[#e4e7ec]"
                    }`}
                  >
                    {cmd.status}
                  </span>
                </div>
              </li>
            ))}
          </ul>
        )}
      </section>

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

      <ConfirmModal
        isOpen={pendingMitigation !== null}
        title={
          pendingMitigation?.type === "restart_service"
            ? `Restart ${pendingMitigation.service}.service`
            : pendingMitigation?.type === "unban_ip"
              ? `Unban IP ${pendingMitigation.ip}`
              : "Confirm Action"
        }
        description={
          pendingMitigation?.type === "restart_service"
            ? `Kirim perintah restart service ${pendingMitigation.service} ke node ${server.name}? Perintah akan dieksekusi pada heartbeat agent berikutnya.`
            : pendingMitigation?.type === "unban_ip"
              ? `Kirim perintah hapus blokir IP ${pendingMitigation.ip} (fail2ban/ufw) ke node ${server.name}?`
              : ""
        }
        confirmLabel={
          pendingMitigation?.type === "restart_service" ? "Queue Restart" : "Queue Unban"
        }
        variant="default"
        busy={mitigationBusy}
        onCancel={() => setPendingMitigation(null)}
        onConfirm={() => void handleConfirmMitigation()}
      />

      <WebSshTerminal
        isOpen={sshOpen}
        serverId={server.id}
        serverName={server.name}
        defaultHost={server.ip_address || server.hostname || ""}
        onClose={() => setSshOpen(false)}
      />
    </div>
  );
}
