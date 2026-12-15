"use client";

import React, { useEffect, useRef, useState } from "react";
import { Save, X } from "lucide-react";
import { api } from "@/lib/api";
import type { ServerNode } from "@/lib/types";

interface EditServerModalProps {
  server: ServerNode | null;
  onClose: () => void;
  onUpdated: (server: ServerNode) => void;
}

export function EditServerModal({ server, onClose, onUpdated }: EditServerModalProps) {
  const closeRef = useRef<HTMLButtonElement>(null);
  const [name, setName] = useState("");
  const [ipAddress, setIpAddress] = useState("");
  const [hostname, setHostname] = useState("");
  const [servicesInput, setServicesInput] = useState("");
  const [portsInput, setPortsInput] = useState("");
  const [watchedFilesInput, setWatchedFilesInput] = useState("");
  const [saving, setSaving] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  useEffect(() => {
    if (server) {
      setName(server.name);
      setIpAddress(server.ip_address || "");
      setHostname(server.hostname || "");
      setServicesInput((server.monitored_services || []).join(", "));
      setPortsInput((server.allowed_ports || []).join(", "));
      setWatchedFilesInput(
        (server.watched_files || ["/etc/passwd", "/etc/ssh/sshd_config"]).join(", ")
      );
      setErrorMsg(null);
      setTimeout(() => closeRef.current?.focus(), 20);
    }
  }, [server]);

  if (!server) return null;

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setErrorMsg(null);
    setSaving(true);
    try {
      const services = servicesInput
        .split(",")
        .map((s) => s.trim())
        .filter(Boolean);
      const ports = portsInput
        .split(",")
        .map((p) => Number.parseInt(p.trim(), 10))
        .filter((n) => !Number.isNaN(n) && n >= 1 && n <= 65535);
      const watchedFiles = watchedFilesInput
        .split(",")
        .map((f) => f.trim())
        .filter(Boolean);

      const res = await api.updateServer(server.id, {
        name: name.trim(),
        ip_address: ipAddress.trim() || null,
        hostname: hostname.trim() || null,
        monitored_services: services.length > 0 ? services : ["ssh"],
        allowed_ports: ports,
        watched_files: watchedFiles,
      });

      onUpdated(res.data);
      onClose();
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : "Gagal memperbarui server.");
    } finally {
      setSaving(false);
    }
  };

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-labelledby="edit-server-title"
      className="fixed inset-0 z-50 flex items-center justify-center bg-[#0f172a]/45 p-4 backdrop-blur-[1px]"
    >
      <div className="w-full max-w-xl rounded-xl border border-[#e5e7eb] bg-white shadow-xl">
        <div className="flex items-center justify-between border-b border-[#e5e7eb] px-5 py-3.5">
          <h2 id="edit-server-title" className="text-sm font-semibold text-[#0f172a]">
            Edit Server — {server.name}
          </h2>
          <button
            ref={closeRef}
            type="button"
            onClick={onClose}
            aria-label="Close modal"
            className="rounded p-1 text-[#3f4a5a] hover:bg-[#f1f3f6] hover:text-[#0f172a]"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <form onSubmit={(e) => void handleSubmit(e)} className="space-y-4 p-5">
          {errorMsg && (
            <div
              role="alert"
              className="rounded-lg border border-rose-200 bg-rose-50 px-3 py-2 text-xs text-rose-700"
            >
              {errorMsg}
            </div>
          )}

          <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
            <div>
              <label htmlFor="edit-srv-name" className="block text-xs font-medium text-[#334155] mb-1">
                Server Alias Name *
              </label>
              <input
                id="edit-srv-name"
                required
                value={name}
                onChange={(e) => setName(e.target.value)}
                className="w-full rounded-lg border border-[#d1d5db] bg-white px-3 py-2 font-mono text-xs text-[#0f172a] focus:border-[#0f172a] focus:outline-none"
              />
            </div>
            <div>
              <label htmlFor="edit-srv-ip" className="block text-xs font-medium text-[#334155] mb-1">
                IP Address
              </label>
              <input
                id="edit-srv-ip"
                value={ipAddress}
                onChange={(e) => setIpAddress(e.target.value)}
                className="w-full rounded-lg border border-[#d1d5db] bg-white px-3 py-2 font-mono text-xs text-[#0f172a] focus:border-[#0f172a] focus:outline-none"
              />
            </div>
          </div>

          <div>
            <label htmlFor="edit-srv-host" className="block text-xs font-medium text-[#334155] mb-1">
              Hostname
            </label>
            <input
              id="edit-srv-host"
              value={hostname}
              onChange={(e) => setHostname(e.target.value)}
              className="w-full rounded-lg border border-[#d1d5db] bg-white px-3 py-2 font-mono text-xs text-[#0f172a] focus:border-[#0f172a] focus:outline-none"
            />
          </div>

          <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
            <div>
              <label htmlFor="edit-srv-svc" className="block text-xs font-medium text-[#334155] mb-1">
                Monitored Services (CSV)
              </label>
              <input
                id="edit-srv-svc"
                value={servicesInput}
                onChange={(e) => setServicesInput(e.target.value)}
                className="w-full rounded-lg border border-[#d1d5db] bg-white px-3 py-2 font-mono text-xs text-[#0f172a] focus:border-[#0f172a] focus:outline-none"
              />
            </div>
            <div>
              <label htmlFor="edit-srv-ports" className="block text-xs font-medium text-[#334155] mb-1">
                Allowed Ports (CSV)
              </label>
              <input
                id="edit-srv-ports"
                value={portsInput}
                onChange={(e) => setPortsInput(e.target.value)}
                className="w-full rounded-lg border border-[#d1d5db] bg-white px-3 py-2 font-mono text-xs text-[#0f172a] focus:border-[#0f172a] focus:outline-none"
              />
            </div>
          </div>

          <div>
            <label htmlFor="edit-srv-fim" className="block text-xs font-medium text-[#334155] mb-1">
              Watched FIM Files (CSV)
            </label>
            <input
              id="edit-srv-fim"
              value={watchedFilesInput}
              onChange={(e) => setWatchedFilesInput(e.target.value)}
              className="w-full rounded-lg border border-[#d1d5db] bg-white px-3 py-2 font-mono text-xs text-[#0f172a] focus:border-[#0f172a] focus:outline-none"
            />
          </div>

          <div className="flex items-center justify-end gap-2 border-t border-[#e5e7eb] pt-4">
            <button
              type="button"
              onClick={onClose}
              className="rounded-lg border border-[#e5e7eb] bg-white px-3.5 py-1.5 text-xs font-medium text-[#334155] hover:bg-[#f9fafb]"
            >
              Cancel
            </button>
            <button
              type="submit"
              disabled={saving}
              className="inline-flex items-center gap-1.5 rounded-lg bg-[#0f172a] px-3.5 py-1.5 text-xs font-medium text-white hover:bg-[#1e293b] disabled:opacity-50"
            >
              <Save className="h-3.5 w-3.5" aria-hidden="true" />
              {saving ? "Saving..." : "Save Changes"}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}
