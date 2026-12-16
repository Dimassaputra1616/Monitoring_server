import type { AlertMetricType, SecurityEventType } from "./types";

export function formatRelativeTime(isoString: string | null | undefined): string {
  if (!isoString) return "Belum pernah";
  const date = new Date(isoString);
  if (Number.isNaN(date.getTime())) return "Tidak diketahui";

  const diffSec = Math.max(0, Math.floor((Date.now() - date.getTime()) / 1000));
  if (diffSec < 10) return "Baru saja";
  if (diffSec < 60) return `${diffSec}d lalu`;
  const diffMin = Math.floor(diffSec / 60);
  if (diffMin < 60) return `${diffMin}m lalu`;
  const diffHour = Math.floor(diffMin / 60);
  if (diffHour < 24) return `${diffHour}j lalu`;
  const diffDay = Math.floor(diffHour / 24);
  return `${diffDay}h lalu`;
}

export function formatShortTimestamp(
  isoString: string,
  range: "1h" | "24h" | "7d" = "24h"
): string {
  const date = new Date(isoString);
  if (Number.isNaN(date.getTime())) return "";
  if (range === "7d") {
    return date.toLocaleDateString("id-ID", {
      day: "2-digit",
      month: "short",
      hour: "2-digit",
      minute: "2-digit",
    });
  }
  return date.toLocaleTimeString("id-ID", {
    hour: "2-digit",
    minute: "2-digit",
  });
}

export function getEventTypeLabel(type: SecurityEventType | string): string {
  switch (type) {
    case "ssh_bruteforce":
      return "SSH Brute-Force";
    case "new_open_port":
      return "Open Port Anomaly";
    case "file_modified":
      return "FIM Hash Mismatch";
    case "ip_banned":
      return "Fail2ban IP Ban";
    case "server_offline":
      return "Heartbeat Lost";
    case "service_down":
      return "Service Failure";
    default:
      return type;
  }
}

export function getMetricTypeLabel(type: AlertMetricType | string): string {
  switch (type) {
    case "cpu_usage":
      return "CPU Usage (%)";
    case "ram_usage":
      return "RAM Usage (%)";
    case "disk_usage":
      return "Disk Usage (%)";
    case "ssh_bruteforce":
      return "Failed SSH Logins / Min";
    case "service_inactive":
      return "Critical Service Down";
    case "server_offline":
      return "Server Offline (Minutes)";
    case "new_open_port":
      return "Unauthorized Open Port";
    case "file_modified":
      return "FIM File Modified";
    case "network_target_down":
      return "Network Probe Down";
    case "network_latency_high":
      return "Network Latency High (ms)";
    case "ssl_expiring_soon":
      return "SSL Certificate Expiring (Days)";
    default:
      return type;
  }
}
