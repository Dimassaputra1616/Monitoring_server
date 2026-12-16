"use client";

import React, { useCallback, useEffect, useState } from "react";
import { Plus, Search } from "lucide-react";
import { api } from "@/lib/api";
import { useVisibilityPolling } from "@/lib/use-visibility-polling";
import type { ProvisioningInfo, ServerNode, ServerStatus } from "@/lib/types";
import { ServerFleetCard } from "@/components/ServerFleetCard";
import { ProvisionServerModal } from "@/components/ProvisionServerModal";
import { EditServerModal } from "@/components/EditServerModal";
import { ConfirmModal } from "@/components/ConfirmModal";
import { useAuth } from "@/lib/auth-context";

export default function ServersFleetPage() {
  const { user } = useAuth();
  const canOperate = user?.role === "admin" || user?.role === "operator";
  const [servers, setServers] = useState<ServerNode[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [search, setSearch] = useState("");
  const [statusFilter, setStatusFilter] = useState<ServerStatus | "all">("all");
  const [modalOpen, setModalOpen] = useState(false);
  const [editingServer, setEditingServer] = useState<ServerNode | null>(null);
  const [confirmAction, setConfirmAction] = useState<{
    type: "rotate" | "delete";
    server: ServerNode;
  } | null>(null);
  const [confirmBusy, setConfirmBusy] = useState(false);
  const [rotatedProvisioning, setRotatedProvisioning] = useState<{
    server: ServerNode;
    info: ProvisioningInfo;
  } | null>(null);

  const loadServers = useCallback(async () => {
    try {
      setError(null);
      const res = await api.listServers();
      setServers(res.data);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Gagal memuat daftar server.");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadServers();
  }, [loadServers]);

  useVisibilityPolling(loadServers, 25000, !modalOpen && confirmAction === null);

  const handleConfirmExecute = async () => {
    if (!confirmAction) return;
    setConfirmBusy(true);
    try {
      if (confirmAction.type === "rotate") {
        const res = await api.rotateServerKey(confirmAction.server.id);
        setRotatedProvisioning({ server: res.data, info: res.provisioning });
        setModalOpen(true);
      } else {
        await api.deleteServer(confirmAction.server.id);
      }
      setConfirmAction(null);
      await loadServers();
    } finally {
      setConfirmBusy(false);
    }
  };

  const filtered = servers.filter((srv) => {
    if (statusFilter !== "all" && srv.status !== statusFilter) return false;
    if (!search.trim()) return true;
    const q = search.toLowerCase();
    return (
      srv.name.toLowerCase().includes(q) ||
      (srv.ip_address || "").toLowerCase().includes(q) ||
      (srv.hostname || "").toLowerCase().includes(q)
    );
  });

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-lg font-semibold tracking-tight text-[#111827]">
            Servers
          </h1>
          <p className="text-xs text-[#3f4a5a]">
            Manage Linux nodes, edit monitored services, rotate SHA-256 agent keys, and copy systemd installers.
          </p>
        </div>
        {canOperate && (
          <button
            type="button"
            onClick={() => {
              setRotatedProvisioning(null);
              setModalOpen(true);
            }}
            className="inline-flex items-center gap-1.5 rounded-md bg-[#111827] px-3 py-1.5 text-xs font-medium text-white hover:bg-[#1f2937]"
          >
            <Plus className="h-3.5 w-3.5" aria-hidden="true" />
            Add Node
          </button>
        )}
      </div>

      {/* Filters */}
      <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
        <div className="relative flex-1 max-w-sm">
          <Search
            className="pointer-events-none absolute left-3 top-2.5 h-3.5 w-3.5 text-[#3f4a5a]"
            aria-hidden="true"
          />
          <input
            type="search"
            aria-label="Filter servers by name, hostname, or IP"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Filter by name, IP, or hostname..."
            className="w-full rounded-md border border-[#d0d5dd] bg-white pl-8 pr-3 py-1.5 text-xs text-[#111827] placeholder-[#64748b] focus:border-[#111827] focus:outline-none"
          />
        </div>

        <div
          className="inline-flex rounded-md border border-[#e4e7ec] bg-white p-0.5"
          role="group"
          aria-label="Filter by server status"
        >
          {(["all", "online", "warning", "critical", "offline"] as const).map((st) => (
            <button
              key={st}
              type="button"
              onClick={() => setStatusFilter(st)}
              className={`rounded px-2.5 py-1 text-xs capitalize transition-colors ${
                statusFilter === st
                  ? "bg-[#f1f3f6] font-medium text-[#111827]"
                  : "text-[#3f4a5a] hover:text-[#111827]"
              }`}
            >
              {st}
            </button>
          ))}
        </div>
      </div>

      {error && (
        <div role="alert" className="rounded-md border border-rose-200 bg-rose-50 p-4 text-xs text-rose-700">
          {error}
        </div>
      )}

      {loading ? (
        <div className="grid grid-cols-1 gap-4 md:grid-cols-2" role="status" aria-busy="true">
          {[0, 1, 2, 3].map((i) => (
            <div key={i} className="h-44 animate-pulse rounded-lg border border-[#e4e7ec] bg-white" />
          ))}
        </div>
      ) : filtered.length === 0 ? (
        <div className="rounded-lg border border-dashed border-[#d0d5dd] bg-white p-10 text-center text-xs text-[#3f4a5a]">
          No server nodes match the current filter.
        </div>
      ) : (
        <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
          {filtered.map((server) => (
            <ServerFleetCard
              key={server.id}
              server={server}
              onEdit={canOperate ? (s) => setEditingServer(s) : undefined}
              onRotateKey={canOperate ? (s) => setConfirmAction({ type: "rotate", server: s }) : undefined}
              onDelete={canOperate ? (s) => setConfirmAction({ type: "delete", server: s }) : undefined}
            />
          ))}
        </div>
      )}

      <ProvisionServerModal
        isOpen={modalOpen}
        initialProvisioning={rotatedProvisioning}
        onClose={() => {
          setModalOpen(false);
          setRotatedProvisioning(null);
        }}
        onCreated={() => void loadServers()}
      />

      <EditServerModal
        server={editingServer}
        onClose={() => setEditingServer(null)}
        onUpdated={() => void loadServers()}
      />

      <ConfirmModal
        isOpen={confirmAction !== null}
        title={
          confirmAction?.type === "rotate"
            ? `Rotate API Key — ${confirmAction.server.name}`
            : `Delete Server — ${confirmAction?.server.name || ""}`
        }
        description={
          confirmAction?.type === "rotate"
            ? "API Key lama akan langsung dicabut. Anda perlu memperbarui konfigurasi agent di server target."
            : "Seluruh riwayat metrik dan security event untuk server ini akan dihapus permanen."
        }
        confirmLabel={confirmAction?.type === "rotate" ? "Rotate Key" : "Delete Server"}
        variant={confirmAction?.type === "rotate" ? "default" : "danger"}
        busy={confirmBusy}
        onCancel={() => setConfirmAction(null)}
        onConfirm={() => void handleConfirmExecute()}
      />
    </div>
  );
}
