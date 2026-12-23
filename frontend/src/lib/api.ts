import type {
  ActiveDirectoryOverviewResponse,
  ActivityLogItem,
  AgentCommandItem,
  AlertLogItem,
  AlertMetricType,
  AlertRuleItem,
  DashboardSummaryResponse,
  NetworkDiagnosticResult,
  NetworkOverviewResponse,
  NetworkTargetItem,
  NetworkTargetLogsResponse,
  PaginatedResponse,
  ProbeType,
  ProvisioningInfo,
  SecurityEventItem,
  ServerMetricsResponse,
  ServerNode,
  User,
  UserRole,
} from "./types";

const API_BASE_URL = (
  process.env.NEXT_PUBLIC_API_BASE_URL || "/api/v1"
).replace(/\/$/, "");

export const AUTH_TOKEN_KEY = "sentinelpulse_auth_token";

export class ApiClientError extends Error {
  status: number;
  code: string;

  constructor(message: string, status: number, code = "API_ERROR") {
    super(message);
    this.name = "ApiClientError";
    this.status = status;
    this.code = code;
  }
}

function getStoredToken(): string | null {
  if (typeof window === "undefined") return null;
  return window.localStorage.getItem(AUTH_TOKEN_KEY);
}

async function request<T>(path: string, options: RequestInit = {}): Promise<T> {
  const token = getStoredToken();
  const headers = new Headers(options.headers);
  headers.set("Accept", "application/json");
  if (options.body && !headers.has("Content-Type")) {
    headers.set("Content-Type", "application/json");
  }
  if (token) {
    headers.set("Authorization", `Bearer ${token}`);
  }

  const response = await fetch(`${API_BASE_URL}${path}`, {
    ...options,
    headers,
  });

  if (response.status === 204) {
    return undefined as T;
  }

  const data = await response.json().catch(() => ({}));

  if (!response.ok) {
    if (response.status === 401 && typeof window !== "undefined" && !path.includes("/auth/login")) {
      window.localStorage.removeItem(AUTH_TOKEN_KEY);
    }
    const errObj = data?.error;
    throw new ApiClientError(
      errObj?.message || data?.message || `Request gagal (HTTP ${response.status})`,
      response.status,
      errObj?.code || "HTTP_ERROR"
    );
  }

  return data as T;
}

export const api = {
  login(email: string, password: string, totpCode?: string) {
    return request<{ requires_2fa?: boolean; token?: string; user?: User }>("/auth/login", {
      method: "POST",
      body: JSON.stringify({
        email,
        password,
        totp_code: totpCode || undefined,
        device_name: "web-command-center",
      }),
    });
  },

  me() {
    return request<{ user: User }>("/auth/me");
  },

  logout() {
    return request<{ status: string }>("/auth/logout", { method: "POST" });
  },

  changePassword(input: {
    current_password: string;
    new_password: string;
    new_password_confirmation: string;
  }) {
    return request<{ status: string }>("/auth/password", {
      method: "POST",
      body: JSON.stringify(input),
    });
  },

  setupTwoFactor() {
    return request<{ secret: string; otpauth_uri: string }>("/auth/2fa/setup", {
      method: "POST",
    });
  },

  confirmTwoFactor(code: string) {
    return request<{ user: User }>("/auth/2fa/confirm", {
      method: "POST",
      body: JSON.stringify({ code }),
    });
  },

  disableTwoFactor(password: string) {
    return request<{ user: User }>("/auth/2fa/disable", {
      method: "POST",
      body: JSON.stringify({ password }),
    });
  },

  getDashboardSummary() {
    return request<DashboardSummaryResponse>("/dashboard/summary");
  },

  listServers() {
    return request<{ data: ServerNode[] }>("/servers");
  },

  createServer(input: {
    name: string;
    hostname?: string;
    ip_address?: string;
    monitored_services: string[];
    allowed_ports?: number[];
    watched_files?: string[];
  }) {
    return request<{ data: ServerNode; provisioning: ProvisioningInfo }>("/servers", {
      method: "POST",
      body: JSON.stringify(input),
    });
  },

  getServer(id: string) {
    return request<{
      data: ServerNode;
      recent_security_events: SecurityEventItem[];
      recent_commands?: AgentCommandItem[];
    }>(`/servers/${id}`);
  },

  banServerIp(serverId: string, ip: string) {
    return request<{ status: string; data: AgentCommandItem }>(
      `/servers/${serverId}/commands/ban-ip`,
      {
        method: "POST",
        body: JSON.stringify({ ip }),
      }
    );
  },

  unbanServerIp(serverId: string, ip: string) {
    return request<{ status: string; data: AgentCommandItem }>(
      `/servers/${serverId}/commands/unban-ip`,
      {
        method: "POST",
        body: JSON.stringify({ ip }),
      }
    );
  },

  restartServerService(serverId: string, service: string) {
    return request<{ status: string; data: AgentCommandItem }>(
      `/servers/${serverId}/commands/restart-service`,
      {
        method: "POST",
        body: JSON.stringify({ service }),
      }
    );
  },

  updateServer(
    id: string,
    input: Partial<{
      name: string;
      hostname: string | null;
      ip_address: string | null;
      monitored_services: string[];
      allowed_ports: number[];
      watched_files: string[];
      approve_current_ports: boolean;
    }>
  ) {
    return request<{ data: ServerNode }>(`/servers/${id}`, {
      method: "PATCH",
      body: JSON.stringify(input),
    });
  },

  deleteServer(id: string) {
    return request<{ status: string }>(`/servers/${id}`, { method: "DELETE" });
  },

  rotateServerKey(id: string) {
    return request<{ data: ServerNode; provisioning: ProvisioningInfo }>(
      `/servers/${id}/rotate-key`,
      { method: "POST" }
    );
  },

  getServerMetrics(id: string, range: "1h" | "24h" | "7d") {
    return request<ServerMetricsResponse>(`/servers/${id}/metrics?range=${range}`);
  },

  listSecurityEvents(params: {
    severity?: string;
    event_type?: string;
    resolved?: string;
    server_id?: string;
    search?: string;
    page?: number;
    pageSize?: number;
  }) {
    const qs = new URLSearchParams();
    Object.entries(params).forEach(([k, v]) => {
      if (v !== undefined && v !== "") qs.set(k, String(v));
    });
    const suffix = qs.toString() ? `?${qs.toString()}` : "";
    return request<PaginatedResponse<SecurityEventItem>>(`/security-events${suffix}`);
  },

  resolveSecurityEvent(id: number) {
    return request<{ data: SecurityEventItem }>(`/security-events/${id}/resolve`, {
      method: "PATCH",
    });
  },

  listAlertRules() {
    return request<{ data: AlertRuleItem[] }>("/alert-rules");
  },

  createAlertRule(input: {
    server_id?: string | null;
    name: string;
    metric_type: AlertMetricType;
    operator: string;
    threshold: number;
    duration_minutes: number;
    severity: "medium" | "high" | "critical";
    channel_type: "webhook" | "n8n" | "telegram";
    webhook_url: string;
    cooldown_minutes: number;
    is_active?: boolean;
  }) {
    return request<{ data: AlertRuleItem }>("/alert-rules", {
      method: "POST",
      body: JSON.stringify(input),
    });
  },

  updateAlertRule(id: number, input: Partial<AlertRuleItem>) {
    return request<{ data: AlertRuleItem }>(`/alert-rules/${id}`, {
      method: "PATCH",
      body: JSON.stringify(input),
    });
  },

  deleteAlertRule(id: number) {
    return request<{ status: string }>(`/alert-rules/${id}`, { method: "DELETE" });
  },

  testAlertRule(id: number) {
    return request<{ data: AlertLogItem }>(`/alert-rules/${id}/test`, { method: "POST" });
  },

  listAlertLogs(page = 1) {
    return request<PaginatedResponse<AlertLogItem>>(`/alert-logs?page=${page}&pageSize=20`);
  },

  getNetworkOverview() {
    return request<NetworkOverviewResponse>("/network/overview");
  },

  createNetworkTarget(input: {
    server_id?: string | null;
    name: string;
    probe_type: ProbeType;
    target_host: string;
    target_port?: number | null;
    timeout_ms?: number;
    latency_threshold_ms?: number;
    run_initial_probe?: boolean;
  }) {
    return request<{ data: NetworkTargetItem }>("/network/targets", {
      method: "POST",
      body: JSON.stringify(input),
    });
  },

  probeNetworkTarget(id: string) {
    return request<{ data: NetworkTargetItem }>(`/network/targets/${id}/probe`, {
      method: "POST",
    });
  },

  deleteNetworkTarget(id: string) {
    return request<{ status: string }>(`/network/targets/${id}`, {
      method: "DELETE",
    });
  },

  getNetworkTargetLogs(id: string, range: "1h" | "24h" | "7d") {
    return request<NetworkTargetLogsResponse>(`/network/targets/${id}/logs?range=${range}`);
  },

  runNetworkDiagnostic(mode: "dns" | "traceroute", host: string) {
    return request<{ data: NetworkDiagnosticResult }>("/network/diagnostics", {
      method: "POST",
      body: JSON.stringify({ mode, host }),
    });
  },

  listUsers() {
    return request<{ data: User[] }>("/users");
  },

  createUser(input: {
    name: string;
    email: string;
    role: UserRole;
    password: string;
  }) {
    return request<{ data: User }>("/users", {
      method: "POST",
      body: JSON.stringify(input),
    });
  },

  updateUser(id: number, input: { name?: string; role?: UserRole }) {
    return request<{ data: User }>(`/users/${id}`, {
      method: "PATCH",
      body: JSON.stringify(input),
    });
  },

  deleteUser(id: number) {
    return request<{ status: string }>(`/users/${id}`, {
      method: "DELETE",
    });
  },

  listActivityLogs(params: { action?: string; search?: string; page?: number }) {
    const qs = new URLSearchParams();
    if (params.action) qs.set("action", params.action);
    if (params.search) qs.set("search", params.search);
    if (params.page) qs.set("page", String(params.page));
    qs.set("pageSize", "25");
    return request<PaginatedResponse<ActivityLogItem>>(`/activity-logs?${qs.toString()}`);
  },

  async exportSecurityEvents(
    params: {
      severity?: string;
      event_type?: string;
      resolved?: string;
      server_id?: string;
      search?: string;
    },
    format: "csv" | "json"
  ) {
    const qs = new URLSearchParams();
    Object.entries(params).forEach(([k, v]) => {
      if (v !== undefined && v !== "") qs.set(k, String(v));
    });
    qs.set("format", format);
    return downloadExport(`/security-events/export?${qs.toString()}`, `sentinelpulse-security-events.${format}`);
  },

  async exportActivityLogs(
    params: { action?: string; search?: string },
    format: "csv" | "json"
  ) {
    const qs = new URLSearchParams();
    if (params.action) qs.set("action", params.action);
    if (params.search) qs.set("search", params.search);
    qs.set("format", format);
    return downloadExport(`/activity-logs/export?${qs.toString()}`, `sentinelpulse-audit-logs.${format}`);
  },

  getAdOverview() {
    return request<ActiveDirectoryOverviewResponse>("/ad/overview");
  },

  createAdUser(input: {
    username: string;
    display_name: string;
    password: string;
    email?: string;
    department?: string;
    title?: string;
    group?: string;
  }) {
    return request<{ data: Record<string, unknown> }>("/ad/users", {
      method: "POST",
      body: JSON.stringify(input),
    });
  },

  toggleAdUserStatus(username: string, enabled: boolean) {
    return request<{ status: string; enabled: boolean }>(
      `/ad/users/${encodeURIComponent(username)}/status`,
      {
        method: "PATCH",
        body: JSON.stringify({ enabled }),
      }
    );
  },

  unlockAdUser(username: string) {
    return request<{ status: string }>(
      `/ad/users/${encodeURIComponent(username)}/unlock`,
      { method: "POST" }
    );
  },

  resetAdUserPassword(username: string, password: string) {
    return request<{ status: string }>(
      `/ad/users/${encodeURIComponent(username)}/reset-password`,
      {
        method: "POST",
        body: JSON.stringify({ password }),
      }
    );
  },

  deleteAdUser(username: string) {
    return request<{ status: string }>(
      `/ad/users/${encodeURIComponent(username)}`,
      { method: "DELETE" }
    );
  },

  createAdGroup(input: { name: string; description?: string }) {
    return request<{ data: Record<string, unknown> }>("/ad/groups", {
      method: "POST",
      body: JSON.stringify(input),
    });
  },

  addAdGroupMember(group: string, username: string) {
    return request<{ status: string }>(
      `/ad/groups/${encodeURIComponent(group)}/members`,
      {
        method: "POST",
        body: JSON.stringify({ username }),
      }
    );
  },

  removeAdGroupMember(group: string, username: string) {
    return request<{ status: string }>(
      `/ad/groups/${encodeURIComponent(group)}/members/${encodeURIComponent(username)}`,
      { method: "DELETE" }
    );
  },
};

async function downloadExport(path: string, fallbackFilename: string): Promise<void> {
  const token = getStoredToken();
  const headers: Record<string, string> = {};
  if (token) {
    headers.Authorization = `Bearer ${token}`;
  }
  const response = await fetch(`${API_BASE_URL}${path}`, { headers });
  if (!response.ok) {
    throw new ApiClientError(`Export gagal (HTTP ${response.status})`, response.status);
  }
  const blob = await response.blob();
  const disposition = response.headers.get("Content-Disposition") || "";
  const match = disposition.match(/filename="?([^"]+)"?/i);
  const filename = match?.[1] || fallbackFilename;

  const url = window.URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = filename;
  document.body.appendChild(link);
  link.click();
  link.remove();
  window.URL.revokeObjectURL(url);
}
