"use client";

import React, { useEffect, useState } from "react";
import { Server as ServerIcon } from "lucide-react";
import { api } from "@/lib/api";
import { useAuth } from "@/lib/auth-context";
import { WebSshTerminal } from "@/components/WebSshTerminal";
import type { ServerNode } from "@/lib/types";

export default function SshTerminalPage() {
  const { user } = useAuth();
  const canOperate = user?.role === "admin" || user?.role === "operator";

  const [servers, setServers] = useState<ServerNode[]>([]);
  const [selectedId, setSelectedId] = useState<string>("");

  useEffect(() => {
    api
      .listServers()
      .then((res) => {
        setServers(res.data);
        if (res.data.length > 0) {
          setSelectedId(res.data[0].id);
        }
      })
      .catch(() => {});
  }, []);

  if (!canOperate) {
    return (
      <div className="rounded-xl border border-[#e5e7eb] bg-white p-8 text-center">
        <h1 className="text-sm font-semibold text-[#0f172a]">Operator Access Required</h1>
        <p className="mt-1 text-xs text-[#3f4a5a]">
          Web SSH Terminal hanya dapat digunakan oleh peran Admin atau Operator.
        </p>
      </div>
    );
  }

  const activeServer = servers.find((s) => s.id === selectedId) || null;

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-lg font-semibold tracking-tight text-[#111827]">
            SSH Terminal
          </h1>
          <p className="text-xs text-[#3f4a5a]">
            Interactive browser SSH console over WebSocket (`xterm-256color`) with full session audit logging.
          </p>
        </div>

        <div className="flex items-center gap-2">
          <ServerIcon className="h-3.5 w-3.5 text-[#3f4a5a]" aria-hidden="true" />
          <label htmlFor="ssh-node-select" className="text-xs font-medium text-[#344054]">
            Target Node:
          </label>
          <select
            id="ssh-node-select"
            value={selectedId}
            onChange={(e) => setSelectedId(e.target.value)}
            className="rounded-md border border-[#d0d5dd] bg-white px-3 py-1.5 font-mono text-xs text-[#111827]"
          >
            {servers.length === 0 ? (
              <option value="">Custom Host / IP</option>
            ) : (
              servers.map((srv) => (
                <option key={srv.id} value={srv.id}>
                  {srv.name} ({srv.ip_address || srv.hostname || "no-ip"})
                </option>
              ))
            )}
          </select>
        </div>
      </div>

      <WebSshTerminal
        embedded
        isOpen
        serverId={activeServer?.id || ""}
        serverName={activeServer?.name || "Custom Host"}
        defaultHost={activeServer?.ip_address || activeServer?.hostname || ""}
      />
    </div>
  );
}
