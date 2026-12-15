import React from "react";
import Link from "next/link";
import { ArrowUpRight, KeyRound, Pencil, Trash2 } from "lucide-react";
import { ServerStatusBadge, ServiceStateBadge } from "./StatusBadge";
import { formatRelativeTime } from "@/lib/format";
import type { ServerNode } from "@/lib/types";

interface ServerFleetCardProps {
  server: ServerNode;
  onEdit?: (server: ServerNode) => void;
  onRotateKey?: (server: ServerNode) => void;
  onDelete?: (server: ServerNode) => void;
}

function ResourceBar({ label, value }: { label: string; value: number }) {
  const barColor =
    value >= 90
      ? "bg-rose-600"
      : value >= 80
      ? "bg-amber-500"
      : "bg-[#111827]";

  return (
    <div>
      <div className="flex items-center justify-between text-[11px]">
        <span className="text-[#3f4a5a]">{label}</span>
        <span className="font-mono tabular-nums font-medium text-[#111827]">
          {value.toFixed(1)}%
        </span>
      </div>
      <div className="mt-1 h-1 w-full overflow-hidden rounded-full bg-[#e4e7ec]">
        <div
          className={`h-full ${barColor} transition-all`}
          style={{ width: `${Math.min(100, Math.max(0, value))}%` }}
        />
      </div>
    </div>
  );
}

export function ServerFleetCard({
  server,
  onEdit,
  onRotateKey,
  onDelete,
}: ServerFleetCardProps) {
  const metric = server.latest_metric;
  const sec = server.latest_security_snapshot;
  const services = metric?.services_status || {};

  return (
    <article className="flex flex-col justify-between rounded-xl border border-[#e4e7ec] bg-white p-4 shadow-[0_1px_2px_rgba(15,23,42,0.03)] transition-all duration-200 ease-out hover:-translate-y-0.5 hover:border-[#cbd5e1] hover:shadow-[0_10px_24px_-10px_rgba(15,23,42,0.12)]">
      <div>
        <div className="flex items-start justify-between gap-2">
          <div className="min-w-0">
            <Link
              href={`/servers/${server.id}`}
              className="group inline-flex items-center gap-1 text-sm font-semibold text-[#111827]"
            >
              <span className="truncate font-mono group-hover:underline">{server.name}</span>
              <ArrowUpRight className="h-3.5 w-3.5 text-[#3f4a5a] transition-transform duration-150 group-hover:translate-x-0.5 group-hover:-translate-y-0.5 group-hover:text-[#111827]" />
            </Link>
            <div className="mt-0.5 truncate font-mono text-xs text-[#3f4a5a]">
              {server.ip_address || "IP pending"} · {server.hostname || "hostname pending"}
            </div>
          </div>
          <ServerStatusBadge status={server.status} />
        </div>

        {metric ? (
          <div className="mt-4 grid grid-cols-3 gap-4">
            <ResourceBar label="CPU" value={metric.cpu_usage} />
            <ResourceBar label="RAM" value={metric.ram_usage} />
            <ResourceBar label="Disk" value={metric.disk_usage} />
          </div>
        ) : (
          <div className="mt-4 rounded-md border border-dashed border-[#e4e7ec] bg-[#f9fafb] px-3 py-2.5 text-center text-xs text-[#3f4a5a]">
            Waiting for first agent heartbeat...
          </div>
        )}

        {Object.keys(services).length > 0 && (
          <div className="mt-3.5 flex flex-wrap gap-x-3 gap-y-1.5 border-t border-[#f1f3f6] pt-3">
            {Object.entries(services).map(([svc, state]) => (
              <span
                key={svc}
                className="inline-flex items-center gap-1.5 font-mono text-[11px] text-[#475467]"
              >
                <span>{svc}:</span>
                <ServiceStateBadge state={state} />
              </span>
            ))}
          </div>
        )}
      </div>

      <div className="mt-3.5 flex flex-wrap items-center justify-between gap-2 border-t border-[#e4e7ec] pt-3 text-[11px] text-[#3f4a5a]">
        <div className="flex items-center gap-3 font-mono">
          <span>Seen {formatRelativeTime(server.last_seen_at)}</span>
          {sec && <span>{sec.fail2ban_banned_count} banned</span>}
          {(server.unresolved_events_count ?? 0) > 0 && (
            <span className="text-rose-700 font-medium">
              {server.unresolved_events_count} open incident
            </span>
          )}
        </div>

        {(onEdit || onRotateKey || onDelete) && (
          <div className="flex items-center gap-1.5">
            {onEdit && (
              <button
                type="button"
                onClick={() => onEdit(server)}
                title="Edit server settings"
                className="inline-flex items-center gap-1 rounded-md border border-[#e4e7ec] bg-[#f9fafb] px-2 py-1 text-[11px] font-medium text-[#344054] transition-all duration-150 hover:border-[#94a3b8] hover:bg-white hover:text-[#111827] active:scale-[0.97]"
              >
                <Pencil className="h-3 w-3" aria-hidden="true" />
                Edit
              </button>
            )}
            {onRotateKey && (
              <button
                type="button"
                onClick={() => onRotateKey(server)}
                title="Rotate Agent API Key & Show Installer"
                className="inline-flex items-center gap-1 rounded-md border border-[#e4e7ec] bg-[#f9fafb] px-2 py-1 text-[11px] font-medium text-[#344054] transition-all duration-150 hover:border-[#94a3b8] hover:bg-white hover:text-[#111827] active:scale-[0.97]"
              >
                <KeyRound className="h-3 w-3" aria-hidden="true" />
                Key
              </button>
            )}
            {onDelete && (
              <button
                type="button"
                onClick={() => onDelete(server)}
                aria-label={`Delete server ${server.name}`}
                className="rounded-md border border-[#e4e7ec] bg-[#f9fafb] p-1 text-[#3f4a5a] transition-all duration-150 hover:border-rose-300 hover:bg-rose-50 hover:text-rose-700 active:scale-[0.97]"
              >
                <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
              </button>
            )}
          </div>
        )}
      </div>
    </article>
  );
}
