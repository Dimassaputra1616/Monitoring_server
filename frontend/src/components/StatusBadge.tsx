import React from "react";
import type { EventSeverity, ServerStatus } from "@/lib/types";

export function ServerStatusBadge({ status }: { status: ServerStatus }) {
  const styles: Record<
    ServerStatus,
    { label: string; dot: string; classes: string }
  > = {
    online: {
      label: "Online",
      dot: "bg-emerald-600",
      classes: "border-[#e4e7ec] bg-[#f9fafb] text-[#111827]",
    },
    warning: {
      label: "Warning",
      dot: "bg-amber-500",
      classes: "border-amber-200 bg-amber-50 text-amber-800",
    },
    critical: {
      label: "Critical",
      dot: "bg-rose-600",
      classes: "border-rose-200 bg-rose-50 text-rose-800",
    },
    offline: {
      label: "Offline",
      dot: "bg-zinc-400",
      classes: "border-[#e4e7ec] bg-[#f3f4f6] text-[#3f4a5a]",
    },
  };

  const cfg = styles[status] ?? styles.offline;

  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded-md border px-2 py-0.5 text-xs font-medium ${cfg.classes}`}
    >
      <span className={`h-1.5 w-1.5 rounded-full ${cfg.dot}`} aria-hidden="true" />
      {cfg.label}
    </span>
  );
}

export function SeverityBadge({ severity }: { severity: EventSeverity }) {
  const styles: Record<EventSeverity, { label: string; classes: string }> = {
    critical: {
      label: "Critical",
      classes: "border-rose-200 bg-rose-50 text-rose-700",
    },
    high: {
      label: "High",
      classes: "border-orange-200 bg-orange-50 text-orange-700",
    },
    medium: {
      label: "Medium",
      classes: "border-amber-200 bg-amber-50 text-amber-700",
    },
    low: {
      label: "Low",
      classes: "border-[#e4e7ec] bg-[#f9fafb] text-[#475467]",
    },
  };

  const cfg = styles[severity] ?? styles.low;

  return (
    <span
      className={`inline-flex items-center rounded border px-1.5 py-0.5 text-[11px] font-medium ${cfg.classes}`}
    >
      {cfg.label}
    </span>
  );
}

export function ServiceStateBadge({ state }: { state: string }) {
  const normalized = state.toLowerCase();
  if (normalized === "active") {
    return (
      <span className="inline-flex items-center gap-1.5 text-xs text-[#111827]">
        <span className="h-1.5 w-1.5 rounded-full bg-emerald-600" aria-hidden="true" />
        active
      </span>
    );
  }
  if (normalized === "inactive" || normalized === "failed" || normalized === "dead") {
    return (
      <span className="inline-flex items-center gap-1.5 text-xs text-rose-700">
        <span className="h-1.5 w-1.5 rounded-full bg-rose-600" aria-hidden="true" />
        {normalized}
      </span>
    );
  }
  return (
    <span className="inline-flex items-center gap-1.5 text-xs text-[#3f4a5a]">
      <span className="h-1.5 w-1.5 rounded-full bg-zinc-400" aria-hidden="true" />
      {normalized || "unknown"}
    </span>
  );
}
