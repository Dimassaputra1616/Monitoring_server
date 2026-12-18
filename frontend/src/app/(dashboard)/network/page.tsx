"use client";

import React, { useCallback, useEffect, useState } from "react";
import Link from "next/link";
import { Activity, Network, Play, Plus, RefreshCw, Router, Terminal, Trash2 } from "lucide-react";
import { api } from "@/lib/api";
import { useVisibilityPolling } from "@/lib/use-visibility-polling";
import { formatRelativeTime, formatShortTimestamp } from "@/lib/format";
import { ConfirmModal } from "@/components/ConfirmModal";
import { useAuth } from "@/lib/auth-context";
import type {
  NetworkDiagnosticResult,
  NetworkOverviewResponse,
  NetworkTargetItem,
  NetworkTargetLogsResponse,
  ProbeStatus,
  ProbeType,
} from "@/lib/types";

function ProbeStatusBadge({ status }: { status: ProbeStatus }) {
  const map: Record<ProbeStatus, { label: string; dot: string; classes: string }> = {
    up: {
      label: "Up",
      dot: "bg-emerald-600",
      classes: "border-[#e4e7ec] bg-[#f9fafb] text-[#111827]",
    },
    degraded: {
      label: "Degraded",
      dot: "bg-amber-500",
      classes: "border-amber-200 bg-amber-50 text-amber-800",
    },
    down: {
      label: "Down",
      dot: "bg-rose-600",
      classes: "border-rose-200 bg-rose-50 text-rose-800",
    },
    unknown: {
      label: "Pending",
      dot: "bg-zinc-400",
      classes: "border-[#e4e7ec] bg-[#f3f4f6] text-[#3f4a5a]",
    },
  };
  const cfg = map[status] ?? map.unknown;
  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded-md border px-2 py-0.5 text-xs font-medium ${cfg.classes}`}
    >
      <span className={`h-1.5 w-1.5 rounded-full ${cfg.dot}`} aria-hidden="true" />
      {cfg.label}
    </span>
  );
}

function formatKbps(kbps: number): string {
  if (kbps >= 1000) {
    return `${(kbps / 1000).toFixed(2)} Mbps`;
  }
  return `${kbps.toFixed(1)} kbps`;
}

function buildSmoothLatencyPath(points: Array<{ x: number; y: number }>): string {
  if (points.length === 0) return "";
  if (points.length === 1) return `M ${points[0].x.toFixed(1)} ${points[0].y.toFixed(1)}`;
  let d = `M ${points[0].x.toFixed(1)} ${points[0].y.toFixed(1)}`;
  for (let i = 0; i < points.length - 1; i++) {
    const p0 = points[i];
    const p1 = points[i + 1];
    const midX = ((p0.x + p1.x) / 2).toFixed(1);
    d += ` C ${midX} ${p0.y.toFixed(1)}, ${midX} ${p1.y.toFixed(1)}, ${p1.x.toFixed(1)} ${p1.y.toFixed(1)}`;
  }
  return d;
}

export default function NetworkMonitoringPage() {
  const { user } = useAuth();
  const canOperate = user?.role === "admin" || user?.role === "operator";
  const [data, setData] = useState<NetworkOverviewResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [probingId, setProbingId] = useState<string | null>(null);
  const [deletingTarget, setDeletingTarget] = useState<NetworkTargetItem | null>(null);
  const [deletingBusy, setDeletingBusy] = useState(false);

  const [diagMode, setDiagMode] = useState<"traceroute" | "dns">("traceroute");
  const [diagHost, setDiagHost] = useState("1.1.1.1");
  const [diagRunning, setDiagRunning] = useState(false);
  const [diagResult, setDiagResult] = useState<NetworkDiagnosticResult | null>(null);
  const [diagError, setDiagError] = useState<string | null>(null);
  const [selectedTarget, setSelectedTarget] = useState<NetworkTargetItem | null>(null);
  const [probeFilter, setProbeFilter] = useState<"all" | "snmp">("all");
  const [targetLogs, setTargetLogs] = useState<NetworkTargetLogsResponse | null>(null);
  const [range, setRange] = useState<"1h" | "24h" | "7d">("24h");
  const [latencyHoverIdx, setLatencyHoverIdx] = useState<number | null>(null);

  // Create target form state
  const [showForm, setShowForm] = useState(false);
  const [name, setName] = useState("");
  const [probeType, setProbeType] = useState<ProbeType>("icmp");
  const [targetHost, setTargetHost] = useState("");
  const [targetPort, setTargetPort] = useState("");
  const [latencyThreshold, setLatencyThreshold] = useState("250");
  const [creating, setCreating] = useState(false);

  const loadOverview = useCallback(async () => {
    try {
      setError(null);
      const res = await api.getNetworkOverview();
      setData(res);
      setSelectedTarget((prev) => {
        if (!prev && res.targets.length > 0) return res.targets[0];
        if (prev) return res.targets.find((t) => t.id === prev.id) || res.targets[0] || null;
        return null;
      });
    } catch (err) {
      setError(err instanceof Error ? err.message : "Gagal memuat telemetri jaringan.");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadOverview();
  }, [loadOverview]);

  useVisibilityPolling(loadOverview, 25000, !showForm && deletingTarget === null);

  useEffect(() => {
    if (!selectedTarget) {
      setTargetLogs(null);
      return;
    }
    api
      .getNetworkTargetLogs(selectedTarget.id, range)
      .then(setTargetLogs)
      .catch(() => setTargetLogs(null));
  }, [selectedTarget, range]);

  const handleProbeNow = async (target: NetworkTargetItem) => {
    setProbingId(target.id);
    try {
      await api.probeNetworkTarget(target.id);
      await loadOverview();
      if (selectedTarget?.id === target.id) {
        const logs = await api.getNetworkTargetLogs(target.id, range);
        setTargetLogs(logs);
      }
    } finally {
      setProbingId(null);
    }
  };

  const handleConfirmDeleteTarget = async () => {
    if (!deletingTarget) return;
    setDeletingBusy(true);
    try {
      await api.deleteNetworkTarget(deletingTarget.id);
      if (selectedTarget?.id === deletingTarget.id) {
        setSelectedTarget(null);
      }
      setDeletingTarget(null);
      await loadOverview();
    } finally {
      setDeletingBusy(false);
    }
  };

  const handleRunDiagnostic = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!diagHost.trim()) return;
    setDiagRunning(true);
    setDiagError(null);
    try {
      const res = await api.runNetworkDiagnostic(diagMode, diagHost.trim());
      setDiagResult(res.data);
    } catch (err) {
      setDiagError(err instanceof Error ? err.message : "Gagal menjalankan diagnostic.");
    } finally {
      setDiagRunning(false);
    }
  };

  const handleCreateTarget = async (e: React.FormEvent) => {
    e.preventDefault();
    setCreating(true);
    try {
      const parsedPort = targetPort.trim() ? Number.parseInt(targetPort, 10) : null;
      await api.createNetworkTarget({
        name: name.trim(),
        probe_type: probeType,
        target_host: targetHost.trim(),
        target_port: parsedPort,
        latency_threshold_ms: Number.parseFloat(latencyThreshold) || 250,
        run_initial_probe: true,
      });
      setName("");
      setTargetHost("");
      setTargetPort("");
      setShowForm(false);
      await loadOverview();
    } finally {
      setCreating(false);
    }
  };

  if (loading) {
    return (
      <div className="space-y-4" role="status" aria-busy="true">
        <div className="h-7 w-48 animate-pulse rounded bg-[#e4e7ec]" />
        <div className="h-24 animate-pulse rounded-lg border border-[#e4e7ec] bg-white" />
        <div className="h-64 animate-pulse rounded-lg border border-[#e4e7ec] bg-white" />
      </div>
    );
  }

  if (error || !data) {
    return (
      <div role="alert" className="rounded-lg border border-rose-200 bg-rose-50 p-5 text-xs text-rose-700">
        {error || "Failed to load network telemetry."}
      </div>
    );
  }

  const s = data.summary;

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-lg font-semibold tracking-tight text-[#111827]">
            Network Monitoring
          </h1>
          <p className="text-xs text-[#3f4a5a]">
            ICMP latency &amp; packet loss, TCP port reachability, HTTP/SSL checks, and host NIC throughput.
          </p>
        </div>
        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={() => void loadOverview()}
            className="inline-flex items-center gap-1.5 rounded-md border border-[#e4e7ec] bg-white px-3 py-1.5 text-xs font-medium text-[#344054] hover:bg-[#f9fafb]"
          >
            <RefreshCw className="h-3.5 w-3.5" />
            Refresh
          </button>
          {canOperate && (
            <button
              type="button"
              onClick={() => setShowForm((v) => !v)}
              className="inline-flex items-center gap-1.5 rounded-md bg-[#111827] px-3 py-1.5 text-xs font-medium text-white hover:bg-[#1f2937]"
            >
              <Plus className="h-3.5 w-3.5" />
              {showForm ? "Close" : "Add Probe"}
            </button>
          )}
        </div>
      </div>

      {/* Segmented Network KPI Strip */}
      <section className="grid grid-cols-2 lg:grid-cols-4 divide-y lg:divide-y-0 lg:divide-x divide-[#e4e7ec] rounded-lg border border-[#e4e7ec] bg-white">
        <div className="p-4">
          <div className="text-xs text-[#3f4a5a]">Probe Targets</div>
          <div className="mt-1 font-mono text-2xl font-semibold tabular-nums text-[#111827]">
            {s.targets_up}
            <span className="text-sm font-normal text-[#3f4a5a]">/{s.targets_total} up</span>
          </div>
          <div className="mt-1.5 flex gap-2.5 text-[11px]">
            {s.targets_degraded > 0 && (
              <span className="text-amber-700 font-medium">{s.targets_degraded} degraded</span>
            )}
            {s.targets_down > 0 && (
              <span className="text-rose-700 font-medium">{s.targets_down} down</span>
            )}
            {s.targets_degraded === 0 && s.targets_down === 0 && (
              <span className="text-[#3f4a5a]">All endpoints reachable</span>
            )}
          </div>
        </div>

        <div className="p-4">
          <div className="text-xs text-[#3f4a5a]">Avg Probe Latency</div>
          <div className="mt-1 font-mono text-2xl font-semibold tabular-nums text-[#111827]">
            {s.avg_latency_ms}
            <span className="ml-1 text-xs font-normal text-[#3f4a5a]">ms</span>
          </div>
          <div className="mt-1.5 font-mono text-[11px] text-[#475467]">
            Avg packet loss: {s.avg_packet_loss}%
          </div>
        </div>

        <div className="p-4">
          <div className="text-xs text-[#3f4a5a]">Fleet Bandwidth</div>
          <div className="mt-1 font-mono text-lg font-semibold tabular-nums text-[#111827]">
            ↓ {formatKbps(s.fleet_rx_kbps)}
          </div>
          <div className="mt-1 font-mono text-[11px] text-[#475467]">
            ↑ TX {formatKbps(s.fleet_tx_kbps)} · {s.net_errors} pkt errors
          </div>
        </div>

        <div className="p-4">
          <div className="text-xs text-[#3f4a5a]">Active TCP Sockets</div>
          <div className="mt-1 font-mono text-2xl font-semibold tabular-nums text-[#111827]">
            {s.tcp_established}
            <span className="ml-1.5 text-xs font-normal text-[#3f4a5a]">ESTAB</span>
          </div>
          <div className="mt-1.5 font-mono text-[11px] text-[#475467]">
            TIME_WAIT: {s.tcp_time_wait}
          </div>
        </div>
      </section>

      {showForm && (
        <form
          onSubmit={(e) => void handleCreateTarget(e)}
          className="rounded-lg border border-[#d0d5dd] bg-white p-5 space-y-4"
        >
          <h2 className="text-sm font-semibold text-[#111827]">Add Network Probe Target</h2>
          <div className="grid grid-cols-1 gap-4 sm:grid-cols-4">
            <div>
              <label htmlFor="net-name" className="block text-xs text-[#344054] mb-1">
                Name *
              </label>
              <input
                id="net-name"
                required
                value={name}
                onChange={(e) => setName(e.target.value)}
                placeholder="Core Router / DNS"
                className="w-full rounded-md border border-[#d0d5dd] bg-white px-3 py-1.5 text-xs text-[#111827]"
              />
            </div>
            <div>
              <label htmlFor="net-type" className="block text-xs text-[#344054] mb-1">
                Probe Type
              </label>
              <select
                id="net-type"
                value={probeType}
                onChange={(e) => setProbeType(e.target.value as ProbeType)}
                className="w-full rounded-md border border-[#d0d5dd] bg-white px-3 py-1.5 text-xs text-[#111827]"
              >
                <option value="icmp">ICMP Ping</option>
                <option value="tcp">TCP Port</option>
                <option value="http">HTTP / HTTPS + SSL</option>
                <option value="dns">DNS Record Check</option>
                <option value="snmp">SNMP v2c Device</option>
              </select>
            </div>
            <div>
              <label htmlFor="net-host" className="block text-xs text-[#344054] mb-1">
                Target Host / URL *
              </label>
              <input
                id="net-host"
                required
                value={targetHost}
                onChange={(e) => setTargetHost(e.target.value)}
                placeholder={
                  probeType === "http"
                    ? "https://example.com"
                    : probeType === "dns"
                      ? "A:example.com"
                      : probeType === "snmp"
                        ? "public@192.168.1.1"
                        : "1.1.1.1"
                }
                className="w-full rounded-md border border-[#d0d5dd] bg-white px-3 py-1.5 font-mono text-xs text-[#111827]"
              />
            </div>
            <div className="grid grid-cols-2 gap-2">
              <div>
                <label htmlFor="net-port" className="block text-xs text-[#344054] mb-1">
                  Port
                </label>
                <input
                  id="net-port"
                  type="number"
                  value={targetPort}
                  onChange={(e) => setTargetPort(e.target.value)}
                  placeholder={probeType === "tcp" ? "5432" : probeType === "snmp" ? "161" : "—"}
                  className="w-full rounded-md border border-[#d0d5dd] bg-white px-3 py-1.5 font-mono text-xs text-[#111827]"
                />
              </div>
              <div>
                <label htmlFor="net-lat" className="block text-xs text-[#344054] mb-1">
                  Warn (ms)
                </label>
                <input
                  id="net-lat"
                  type="number"
                  value={latencyThreshold}
                  onChange={(e) => setLatencyThreshold(e.target.value)}
                  className="w-full rounded-md border border-[#d0d5dd] bg-white px-3 py-1.5 font-mono text-xs text-[#111827]"
                />
              </div>
            </div>
          </div>
          <div className="flex justify-end">
            <button
              type="submit"
              disabled={creating}
              className="rounded-md bg-[#111827] px-4 py-1.5 text-xs font-medium text-white hover:bg-[#1f2937] disabled:opacity-50"
            >
              {creating ? "Probing & Saving..." : "Save & Run Probe"}
            </button>
          </div>
        </form>
      )}

      {/* Probe Targets Table */}
      <section className="rounded-lg border border-[#e4e7ec] bg-white overflow-x-auto">
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#e4e7ec] px-4 py-3">
          <h2 className="text-sm font-semibold text-[#111827]">
            Synthetic Network Probes ({data.targets.length})
          </h2>
          <div className="inline-flex rounded-md border border-[#e4e7ec] bg-[#f9fafb] p-0.5 text-xs">
            <button
              type="button"
              onClick={() => setProbeFilter("all")}
              className={`rounded px-2.5 py-1 font-medium ${
                probeFilter === "all" ? "bg-white text-[#111827] shadow-xs" : "text-[#3f4a5a]"
              }`}
            >
              All Probes ({data.targets.length})
            </button>
            <button
              type="button"
              onClick={() => setProbeFilter("snmp")}
              className={`rounded px-2.5 py-1 font-medium ${
                probeFilter === "snmp" ? "bg-white text-[#111827] shadow-xs" : "text-[#3f4a5a]"
              }`}
            >
              SNMP Devices ({data.targets.filter((t) => t.probe_type === "snmp").length})
            </button>
          </div>
        </div>
        <table className="w-full text-left text-xs">
          <thead>
            <tr className="border-b border-[#e4e7ec] bg-[#f9fafb] text-[11px] font-medium text-[#3f4a5a]">
              <th className="px-4 py-2.5">TARGET</th>
              <th className="px-4 py-2.5">TYPE</th>
              <th className="px-4 py-2.5">STATUS</th>
              <th className="px-4 py-2.5">LATENCY</th>
              <th className="px-4 py-2.5">LOSS / SSL</th>
              <th className="px-4 py-2.5">CHECKED</th>
              <th className="px-4 py-2.5 text-right">ACTIONS</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-[#e4e7ec]">
            {data.targets
              .filter((t) => (probeFilter === "snmp" ? t.probe_type === "snmp" : true))
              .map((t) => {
              const isSelected = selectedTarget?.id === t.id;
              return (
                <tr
                  key={t.id}
                  onClick={() => setSelectedTarget(t)}
                  className={`cursor-pointer transition-colors ${
                    isSelected ? "bg-[#f1f3f6]" : "hover:bg-[#f9fafb]"
                  }`}
                >
                  <td className="px-4 py-3">
                    <div className="font-medium text-[#111827]">{t.name}</div>
                    <div className="font-mono text-[11px] text-[#3f4a5a]">
                      {t.target_host}
                      {t.target_port ? `:${t.target_port}` : ""}
                    </div>
                  </td>
                  <td className="px-4 py-3 font-mono text-[11px] uppercase text-[#475467]">
                    {t.probe_type}
                  </td>
                  <td className="px-4 py-3 whitespace-nowrap">
                    <ProbeStatusBadge status={t.status} />
                  </td>
                  <td className="px-4 py-3 font-mono tabular-nums text-[#111827]">
                    {t.last_latency_ms !== null ? `${t.last_latency_ms} ms` : "—"}
                  </td>
                  <td className="px-4 py-3 font-mono text-[11px] text-[#475467]">
                    {t.probe_type === "http" && t.ssl_days_remaining !== null
                      ? `SSL ${t.ssl_days_remaining}d`
                      : `${t.last_packet_loss}% loss`}
                    {t.last_status_code ? ` · HTTP ${t.last_status_code}` : ""}
                  </td>
                  <td className="px-4 py-3 font-mono text-[11px] text-[#3f4a5a] whitespace-nowrap">
                    {formatRelativeTime(t.last_checked_at)}
                  </td>
                  <td
                    className="px-4 py-3 text-right whitespace-nowrap"
                    onClick={(e) => e.stopPropagation()}
                  >
                    <div className="inline-flex items-center gap-1.5">
                      <button
                        type="button"
                        disabled={probingId === t.id}
                        onClick={() => void handleProbeNow(t)}
                        className="inline-flex items-center gap-1 rounded border border-[#e4e7ec] bg-white px-2 py-1 text-[11px] font-medium text-[#344054] hover:bg-[#f9fafb] disabled:opacity-50"
                      >
                        <Play className="h-3 w-3" />
                        {probingId === t.id ? "Probing..." : "Probe"}
                      </button>
                      <button
                        type="button"
                        onClick={() => setDeletingTarget(t)}
                        aria-label={`Delete target ${t.name}`}
                        className="rounded border border-[#e4e7ec] bg-white p-1 text-[#3f4a5a] hover:border-rose-300 hover:bg-rose-50 hover:text-rose-700"
                      >
                        <Trash2 className="h-3.5 w-3.5" />
                      </button>
                    </div>
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </section>

      {/* Latency History Chart for Selected Target */}
      {selectedTarget && (
        <section className="rounded-lg border border-[#e4e7ec] bg-white p-4 space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <h2 className="text-sm font-semibold text-[#111827]">
                Latency History — {selectedTarget.name}
              </h2>
              {targetLogs && (
                <p className="font-mono text-[11px] text-[#3f4a5a]">
                  Uptime {targetLogs.summary.uptime_pct}% · Avg {targetLogs.summary.avg_latency_ms} ms ·
                  Peak {targetLogs.summary.max_latency_ms} ms · Loss {targetLogs.summary.avg_packet_loss}%
                </p>
              )}
            </div>
            <div className="inline-flex rounded-md border border-[#e4e7ec] bg-[#f9fafb] p-0.5">
              {(["1h", "24h", "7d"] as const).map((r) => (
                <button
                  key={r}
                  type="button"
                  onClick={() => setRange(r)}
                  className={`rounded px-2.5 py-1 font-mono text-xs ${
                    range === r ? "bg-white font-semibold text-[#111827]" : "text-[#3f4a5a]"
                  }`}
                >
                  {r.toUpperCase()}
                </button>
              ))}
            </div>
          </div>

          {!targetLogs || targetLogs.series.length === 0 ? (
            <div className="rounded-lg border border-dashed border-[#e4e7ec] bg-[#f9fafb] p-6 text-center text-xs text-[#3f4a5a]">
              Belum ada histori probe untuk target ini. Klik tombol &ldquo;Probe&rdquo; untuk menjalankan pengecekan pertama.
            </div>
          ) : (
            <div className="relative overflow-hidden rounded-lg border border-[#e4e7ec] bg-white p-2">
              {(() => {
                const pts = targetLogs.series;
                const maxLat = Math.max(
                  50,
                  selectedTarget.latency_threshold_ms,
                  ...pts.map((p) => p.latency_ms ?? 0)
                );
                const w = 780;
                const h = 210;
                const pl = 48;
                const pr = 16;
                const pt = 16;
                const pb = 28;
                const iw = w - pl - pr;
                const ih = h - pt - pb;
                const baselineY = pt + ih;
                const gx = (i: number) =>
                  pts.length === 1 ? pl + iw / 2 : pl + (i / (pts.length - 1)) * iw;
                const gy = (val: number) => pt + ih - (Math.min(maxLat, val) / maxLat) * ih;
                const coords = pts.map((p, i) => ({ x: gx(i), y: gy(p.latency_ms ?? 0) }));
                const d = buildSmoothLatencyPath(coords);
                const areaD =
                  coords.length > 0
                    ? `${d} L ${coords[coords.length - 1].x.toFixed(1)} ${baselineY} L ${coords[0].x.toFixed(1)} ${baselineY} Z`
                    : "";
                const activeHover =
                  latencyHoverIdx !== null && pts[latencyHoverIdx]
                    ? pts[latencyHoverIdx]
                    : null;

                return (
                  <>
                    <svg
                      viewBox={`0 0 ${w} ${h}`}
                      className="h-52 w-full select-none"
                      onMouseLeave={() => setLatencyHoverIdx(null)}
                    >
                      <defs>
                        <linearGradient id="latencyAreaGrad" x1="0" y1="0" x2="0" y2="1">
                          <stop offset="0%" stopColor="#0f172a" stopOpacity="0.14" />
                          <stop offset="100%" stopColor="#0f172a" stopOpacity="0.0" />
                        </linearGradient>
                      </defs>

                      {[0, Math.round(maxLat / 2), Math.round(maxLat)].map((tick) => (
                        <g key={tick}>
                          <line x1={pl} y1={gy(tick)} x2={w - pr} y2={gy(tick)} stroke="#f1f5f9" />
                          <text
                            x={pl - 8}
                            y={gy(tick) + 3}
                            textAnchor="end"
                            className="fill-[#475467] font-mono text-[10px]"
                          >
                            {tick}ms
                          </text>
                        </g>
                      ))}

                      {/* Threshold Warning Line */}
                      <line
                        x1={pl}
                        y1={gy(selectedTarget.latency_threshold_ms)}
                        x2={w - pr}
                        y2={gy(selectedTarget.latency_threshold_ms)}
                        stroke="#fca5a5"
                        strokeDasharray="4 4"
                      />

                      {areaD && <path d={areaD} fill="url(#latencyAreaGrad)" />}
                      <path d={d} fill="none" stroke="#0f172a" strokeWidth={2.25} />

                      {latencyHoverIdx !== null && coords[latencyHoverIdx] && (
                        <g>
                          <line
                            x1={coords[latencyHoverIdx].x}
                            y1={pt}
                            x2={coords[latencyHoverIdx].x}
                            y2={baselineY}
                            stroke="#cbd5e1"
                            strokeDasharray="3 3"
                          />
                          <circle
                            cx={coords[latencyHoverIdx].x}
                            cy={coords[latencyHoverIdx].y}
                            r={4.5}
                            fill="#ffffff"
                            stroke="#0f172a"
                            strokeWidth={2.25}
                          />
                        </g>
                      )}

                      {[0, Math.floor(pts.length / 2), pts.length - 1]
                        .filter((v, i, a) => a.indexOf(v) === i && pts[v])
                        .map((idx) => (
                          <text
                            key={idx}
                            x={gx(idx)}
                            y={h - 8}
                            textAnchor={
                              idx === 0 ? "start" : idx === pts.length - 1 ? "end" : "middle"
                            }
                            className="fill-[#475467] font-mono text-[10px]"
                          >
                            {formatShortTimestamp(pts[idx].timestamp, range)}
                          </text>
                        ))}

                      {pts.map((p, idx) => {
                        const colW = iw / Math.max(1, pts.length);
                        return (
                          <rect
                            key={p.timestamp + idx}
                            x={gx(idx) - colW / 2}
                            y={pt}
                            width={Math.max(4, colW)}
                            height={ih}
                            fill="transparent"
                            onMouseEnter={() => setLatencyHoverIdx(idx)}
                          />
                        );
                      })}
                    </svg>

                    {activeHover && (
                      <div className="pointer-events-none absolute top-3 right-4 rounded-lg border border-[#e5e7eb] bg-[#0f172a] px-3 py-2 font-mono text-[11px] text-white shadow-lg">
                        <div className="text-slate-300 mb-1">
                          {formatShortTimestamp(activeHover.timestamp, range)}
                        </div>
                        <div>
                          Latency:{" "}
                          {activeHover.latency_ms !== null
                            ? `${activeHover.latency_ms} ms`
                            : "timeout"}
                        </div>
                        <div className="text-slate-300">
                          Loss: {activeHover.packet_loss}% · {activeHover.status.toUpperCase()}
                        </div>
                      </div>
                    )}
                  </>
                );
              })()}
            </div>
          )}
        </section>
      )}

      {/* SNMP Device Info & Interface Ports for Selected SNMP Target */}
      {selectedTarget && selectedTarget.probe_type === "snmp" && (
        <section className="rounded-lg border border-[#e4e7ec] bg-white p-4 space-y-4">
          <div className="flex flex-wrap items-start justify-between gap-3">
            <div>
              <h2 className="inline-flex items-center gap-1.5 text-sm font-semibold text-[#111827]">
                <Router className="h-4 w-4 text-[#3f4a5a]" aria-hidden="true" />
                SNMP Device Telemetry — {selectedTarget.snmp_snapshot?.sys_name || selectedTarget.name}
              </h2>
              {selectedTarget.snmp_snapshot?.sys_descr && (
                <p className="mt-0.5 font-mono text-[11px] text-[#3f4a5a]">
                  {selectedTarget.snmp_snapshot.sys_descr}
                </p>
              )}
            </div>
            {selectedTarget.snmp_snapshot?.uptime && (
              <span className="rounded-md border border-[#e4e7ec] bg-[#f9fafb] px-2.5 py-1 font-mono text-[11px] text-[#111827]">
                Uptime: {selectedTarget.snmp_snapshot.uptime}
              </span>
            )}
          </div>

          {!selectedTarget.snmp_snapshot?.interfaces || selectedTarget.snmp_snapshot.interfaces.length === 0 ? (
            <div className="rounded-md border border-dashed border-[#e4e7ec] bg-[#f9fafb] p-4 text-center text-xs text-[#3f4a5a]">
              No SNMP interface ports collected yet. Click Probe to poll this device.
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left font-mono text-xs">
                <thead>
                  <tr className="border-b border-[#e4e7ec] bg-[#f9fafb] text-[11px] text-[#3f4a5a]">
                    <th className="px-3 py-2 font-medium">PORT / INTERFACE</th>
                    <th className="px-3 py-2 font-medium">LINK</th>
                    <th className="px-3 py-2 font-medium text-right">SPEED</th>
                    <th className="px-3 py-2 font-medium text-right">RX</th>
                    <th className="px-3 py-2 font-medium text-right">TX</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#e4e7ec]">
                  {selectedTarget.snmp_snapshot.interfaces.map((iface) => (
                    <tr key={iface.index} className="hover:bg-[#f9fafb]">
                      <td className="px-3 py-2 font-medium text-[#111827]">{iface.name}</td>
                      <td className="px-3 py-2">
                        <span
                          className={`inline-flex items-center gap-1 rounded px-1.5 py-0.5 text-[11px] font-medium uppercase ${
                            iface.status === "up"
                              ? "border border-emerald-200 bg-emerald-50 text-emerald-700"
                              : "border border-[#e4e7ec] bg-[#f3f4f6] text-[#3f4a5a]"
                          }`}
                        >
                          {iface.status}
                        </span>
                      </td>
                      <td className="px-3 py-2 text-right text-[#334155]">
                        {iface.speed_mbps > 0 ? `${iface.speed_mbps} Mbps` : "—"}
                      </td>
                      <td className="px-3 py-2 text-right text-[#111827]">
                        {formatKbps(iface.rx_kbps)}
                      </td>
                      <td className="px-3 py-2 text-right text-[#334155]">
                        {formatKbps(iface.tx_kbps)}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>
      )}

      {/* Server NIC Throughput & TCP Sockets Table */}
      <section className="rounded-lg border border-[#e4e7ec] bg-white overflow-x-auto">
        <div className="border-b border-[#e4e7ec] px-4 py-3">
          <h2 className="text-sm font-semibold text-[#111827]">
            Host Network Interfaces &amp; TCP Sockets
          </h2>
        </div>
        <table className="w-full text-left font-mono text-xs">
          <thead>
            <tr className="border-b border-[#e4e7ec] bg-[#f9fafb] text-[11px] text-[#3f4a5a]">
              <th className="px-4 py-2.5 font-medium">SERVER</th>
              <th className="px-4 py-2.5 font-medium">RX / TX</th>
              <th className="px-4 py-2.5 font-medium">TCP ESTAB</th>
              <th className="px-4 py-2.5 font-medium">TIME_WAIT</th>
              <th className="px-4 py-2.5 font-medium">PKT ERRORS</th>
              <th className="px-4 py-2.5 font-medium">INTERFACES</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-[#e4e7ec]">
            {(() => {
              const maxHostTraffic = Math.max(
                100,
                ...data.server_interfaces.map((item) => Math.max(item.rx_kbps, item.tx_kbps))
              );
              return data.server_interfaces.map((srv) => {
                const rxPct = Math.min(100, (srv.rx_kbps / maxHostTraffic) * 100);
                const txPct = Math.min(100, (srv.tx_kbps / maxHostTraffic) * 100);
                return (
                  <tr key={srv.server_id} className="transition-colors hover:bg-[#f8fafc]">
                    <td className="px-4 py-3">
                      <Link href={`/servers/${srv.server_id}`} className="font-semibold text-[#111827] hover:underline">
                        {srv.server_name}
                      </Link>
                      <div className="text-[11px] text-[#3f4a5a]">{srv.ip_address || "pending"}</div>
                    </td>
                    <td className="px-4 py-3 text-[#111827] whitespace-nowrap">
                      <div className="space-y-1 min-w-[170px]">
                        <div className="flex items-center justify-between text-[11px]">
                          <span>↓ {formatKbps(srv.rx_kbps)}</span>
                          <span className="text-[#475467]">↑ {formatKbps(srv.tx_kbps)}</span>
                        </div>
                        <div className="grid grid-cols-2 gap-1.5">
                          <div className="h-1.5 overflow-hidden rounded-full bg-[#e5e7eb]">
                            <div className="h-full rounded-full bg-[#0f172a]" style={{ width: `${rxPct}%` }} />
                          </div>
                          <div className="h-1.5 overflow-hidden rounded-full bg-[#e5e7eb]">
                            <div className="h-full rounded-full bg-[#64748b]" style={{ width: `${txPct}%` }} />
                          </div>
                        </div>
                      </div>
                    </td>
                    <td className="px-4 py-3 text-[#111827]">{srv.tcp_established}</td>
                    <td className="px-4 py-3 text-[#475467]">{srv.tcp_time_wait}</td>
                    <td className="px-4 py-3">
                      <span className={srv.errors > 0 ? "text-rose-700 font-medium" : "text-[#3f4a5a]"}>
                        {srv.errors}
                      </span>
                    </td>
                    <td className="px-4 py-3 text-[11px] text-[#475467]">
                      {srv.interfaces.length > 0
                        ? srv.interfaces.map((i) => i.name).join(", ")
                        : "—"}
                    </td>
                  </tr>
                );
              });
            })()}
          </tbody>
        </table>
      </section>

      {/* Network Topology & On-Demand Diagnostics */}
      <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
        <section className="rounded-lg border border-[#e4e7ec] bg-white p-4 space-y-3">
          <div className="flex items-center justify-between">
            <h2 className="inline-flex items-center gap-1.5 text-sm font-semibold text-[#111827]">
              <Network className="h-4 w-4 text-[#3f4a5a]" aria-hidden="true" />
              Infrastructure &amp; Probe Topology
            </h2>
            <span className="font-mono text-[11px] text-[#3f4a5a]">
              {data.server_interfaces.length} nodes · {data.targets.length} endpoints
            </span>
          </div>
          <div className="space-y-3">
            {data.server_interfaces.length === 0 && data.targets.length === 0 ? (
              <div className="rounded-md border border-dashed border-[#e4e7ec] bg-[#f9fafb] p-4 text-center text-xs text-[#3f4a5a]">
                No servers or network probes configured yet.
              </div>
            ) : (
              <>
                {data.server_interfaces.map((srv) => {
                  const linked = data.targets.filter((t) => t.server_id === srv.server_id);
                  return (
                    <div
                      key={srv.server_id}
                      className="rounded-md border border-[#e4e7ec] bg-[#f9fafb] p-3 space-y-2"
                    >
                      <div className="flex items-center justify-between">
                        <Link
                          href={`/servers/${srv.server_id}`}
                          className="inline-flex items-center gap-2 text-xs font-semibold text-[#111827] hover:underline"
                        >
                          <span
                            className={`h-2 w-2 rounded-full ${
                              srv.status === "online"
                                ? "bg-emerald-600"
                                : srv.status === "warning"
                                  ? "bg-amber-500"
                                  : srv.status === "critical"
                                    ? "bg-rose-600"
                                    : "bg-zinc-400"
                            }`}
                          />
                          {srv.server_name}
                        </Link>
                        <span className="font-mono text-[11px] text-[#3f4a5a]">
                          {srv.ip_address || "pending"}
                        </span>
                      </div>
                      {linked.length > 0 && (
                        <div className="ml-3 border-l border-[#d0d5dd] pl-3 space-y-1">
                          {linked.map((t) => (
                            <div
                              key={t.id}
                              className="flex items-center justify-between text-[11px] font-mono"
                            >
                              <span className="text-[#334155]">
                                [{t.probe_type.toUpperCase()}] {t.name}
                              </span>
                              <span className="text-[#111827]">
                                {t.last_latency_ms !== null ? `${t.last_latency_ms} ms` : t.status}
                              </span>
                            </div>
                          ))}
                        </div>
                      )}
                    </div>
                  );
                })}
                {data.targets.filter((t) => !t.server_id).length > 0 && (
                  <div className="rounded-md border border-[#e4e7ec] bg-[#f9fafb] p-3 space-y-1.5">
                    <div className="flex items-center gap-1.5 text-xs font-semibold text-[#111827]">
                      <Activity className="h-3.5 w-3.5 text-[#3f4a5a]" aria-hidden="true" />
                      External Endpoints &amp; Network Devices
                    </div>
                    <div className="ml-2 border-l border-[#d0d5dd] pl-3 space-y-1">
                      {data.targets
                        .filter((t) => !t.server_id)
                        .map((t) => (
                          <div
                            key={t.id}
                            className="flex items-center justify-between text-[11px] font-mono"
                          >
                            <span className="text-[#334155]">
                              [{t.probe_type.toUpperCase()}] {t.name} ({t.target_host})
                            </span>
                            <ProbeStatusBadge status={t.status} />
                          </div>
                        ))}
                    </div>
                  </div>
                )}
              </>
            )}
          </div>
        </section>

        <section className="rounded-lg border border-[#e4e7ec] bg-white p-4 space-y-3">
          <div className="flex items-center justify-between">
            <h2 className="inline-flex items-center gap-1.5 text-sm font-semibold text-[#111827]">
              <Terminal className="h-4 w-4 text-[#3f4a5a]" aria-hidden="true" />
              Live Network Diagnostics
            </h2>
            <span className="font-mono text-[11px] text-[#3f4a5a]">
              Traceroute &amp; DNS Lookup
            </span>
          </div>
          {canOperate ? (
            <form onSubmit={(e) => void handleRunDiagnostic(e)} className="space-y-3">
              <div className="flex flex-wrap gap-2">
                <select
                  aria-label="Diagnostic mode"
                  value={diagMode}
                  onChange={(e) => setDiagMode(e.target.value as "traceroute" | "dns")}
                  className="rounded-md border border-[#d0d5dd] bg-white px-2.5 py-1.5 text-xs text-[#111827]"
                >
                  <option value="traceroute">Traceroute</option>
                  <option value="dns">DNS Lookup</option>
                </select>
                <input
                  type="text"
                  required
                  value={diagHost}
                  onChange={(e) => setDiagHost(e.target.value)}
                  placeholder="1.1.1.1 or example.com"
                  className="flex-1 min-w-[180px] rounded-md border border-[#d0d5dd] bg-white px-3 py-1.5 font-mono text-xs text-[#111827]"
                />
                <button
                  type="submit"
                  disabled={diagRunning}
                  className="rounded-md bg-[#111827] px-3 py-1.5 text-xs font-medium text-white hover:bg-[#1f2937] disabled:opacity-50"
                >
                  {diagRunning ? "Running..." : "Run"}
                </button>
              </div>
              {diagError && (
                <div className="rounded-md border border-rose-200 bg-rose-50 px-3 py-2 text-xs text-rose-700">
                  {diagError}
                </div>
              )}
              {diagResult ? (
                <div className="space-y-1.5">
                  <div className="flex items-center justify-between font-mono text-[11px] text-[#3f4a5a]">
                    <span>
                      {diagResult.mode.toUpperCase()} → {diagResult.host}
                    </span>
                    <span>{diagResult.duration_ms} ms</span>
                  </div>
                  <pre className="max-h-56 overflow-auto rounded-md border border-[#e4e7ec] bg-[#f9fafb] p-3 font-mono text-[11px] text-[#111827] whitespace-pre-wrap">
                    {diagResult.output}
                  </pre>
                </div>
              ) : (
                <div className="rounded-md border border-dashed border-[#e4e7ec] bg-[#f9fafb] p-4 text-center text-xs text-[#3f4a5a]">
                  Run an on-demand Traceroute or DNS Lookup from the monitoring server.
                </div>
              )}
            </form>
          ) : (
            <div className="rounded-md border border-dashed border-[#e4e7ec] bg-[#f9fafb] p-4 text-center text-xs text-[#3f4a5a]">
              On-demand network diagnostics require Operator or Admin permissions.
            </div>
          )}
        </section>
      </div>

      <ConfirmModal
        isOpen={deletingTarget !== null}
        title={`Delete Network Probe — ${deletingTarget?.name || ""}`}
        description="Target probe ini beserta histori latensi dan packet loss-nya akan dihapus."
        confirmLabel="Delete Probe"
        variant="danger"
        busy={deletingBusy}
        onCancel={() => setDeletingTarget(null)}
        onConfirm={() => void handleConfirmDeleteTarget()}
      />
    </div>
  );
}
