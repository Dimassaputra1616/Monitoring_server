export type ServerStatus = "online" | "warning" | "critical" | "offline";
export type EventSeverity = "low" | "medium" | "high" | "critical";
export type SecurityEventType =
  | "ssh_bruteforce"
  | "new_open_port"
  | "file_modified"
  | "ip_banned"
  | "server_offline"
  | "service_down";

export type AlertMetricType =
  | "cpu_usage"
  | "ram_usage"
  | "disk_usage"
  | "ssh_bruteforce"
  | "service_inactive"
  | "server_offline"
  | "new_open_port"
  | "file_modified"
  | "network_target_down"
  | "network_latency_high"
  | "ssl_expiring_soon";

export type UserRole = "admin" | "operator" | "viewer";

export interface User {
  id: number;
  name: string;
  email: string;
  role: UserRole;
  two_factor_enabled?: boolean;
  created_at?: string;
}

export interface NetworkInterfaceStat {
  name: string;
  rx_kbps: number;
  tx_kbps: number;
  rx_bytes?: number;
  tx_bytes?: number;
  errors: number;
}

export interface MetricSnapshot {
  id: number;
  server_id: string;
  cpu_usage: number;
  ram_usage: number;
  disk_usage: number;
  swap_usage: number;
  load_average: string;
  net_rx_kbps: number;
  net_tx_kbps: number;
  net_errors: number;
  tcp_established: number;
  tcp_time_wait: number;
  services_status: Record<string, string>;
  network_interfaces?: NetworkInterfaceStat[] | null;
  created_at: string;
}

export interface SecuritySnapshot {
  failed_ssh_last_min: number;
  top_attacker_ips: string[];
  attempted_usernames?: string[];
  fail2ban_banned_count: number;
  ufw_status?: string;
  open_ports: number[];
  unexpected_ports?: number[];
  modified_files: string[];
  updated_at?: string;
}

export interface ContainerStat {
  id?: string;
  name: string;
  image?: string;
  status?: string;
  cpu_percent: number;
  mem_percent: number;
  mem_usage?: string;
}

export interface ProcessStat {
  pid?: number;
  user?: string;
  cpu_percent: number;
  mem_percent: number;
  command: string;
}

export interface AgentCommandItem {
  id: number;
  server_id: string;
  issued_by_user_id: number | null;
  command_type: string;
  target_value: string;
  status: "pending" | "dispatched" | "executed" | "failed" | string;
  output: string | null;
  dispatched_at: string | null;
  executed_at: string | null;
  created_at: string;
  issuer?: {
    id: number;
    name: string;
    email: string;
  } | null;
}

export interface ServerNode {
  id: string;
  name: string;
  hostname: string | null;
  ip_address: string | null;
  api_key_prefix: string;
  status: ServerStatus;
  monitored_services: string[];
  allowed_ports: number[] | null;
  watched_files: string[] | null;
  latest_security_snapshot: SecuritySnapshot | null;
  latest_containers?: ContainerStat[] | null;
  latest_processes?: ProcessStat[] | null;
  last_seen_at: string | null;
  created_at: string;
  updated_at: string;
  latest_metric?: MetricSnapshot | null;
  unresolved_events_count?: number;
}

export interface ProvisioningInfo {
  api_key: string;
  api_key_prefix: string;
  install_command: string;
  windows_install_command?: string;
}

export interface SecurityEventItem {
  id: number;
  server_id: string;
  event_type: SecurityEventType;
  severity: EventSeverity;
  source_ip: string | null;
  summary: string;
  payload: Record<string, unknown> | null;
  is_resolved: boolean;
  resolved_at: string | null;
  created_at: string;
  server?: Pick<ServerNode, "id" | "name" | "ip_address" | "status">;
}

export interface AlertRuleItem {
  id: number;
  server_id: string | null;
  name: string;
  metric_type: AlertMetricType;
  operator: string;
  threshold: number;
  duration_minutes: number;
  severity: "medium" | "high" | "critical";
  channel_type: "webhook" | "n8n" | "telegram";
  webhook_url: string;
  cooldown_minutes: number;
  is_active: boolean;
  last_triggered_at: string | null;
  server?: Pick<ServerNode, "id" | "name" | "ip_address"> | null;
}

export interface AlertLogItem {
  id: number;
  alert_rule_id: number | null;
  server_id: string;
  metric_type: string;
  metric_value: string | null;
  message: string;
  webhook_url: string;
  status: "sent" | "failed" | "suppressed";
  http_status_code: number | null;
  response_body: string | null;
  triggered_at: string;
  server?: Pick<ServerNode, "id" | "name" | "ip_address">;
  rule?: Pick<AlertRuleItem, "id" | "name" | "severity" | "channel_type"> | null;
}

export interface DashboardSummaryResponse {
  fleet: {
    total: number;
    online: number;
    warning: number;
    critical: number;
    offline: number;
  };
  health_averages: {
    cpu_usage: number;
    ram_usage: number;
    disk_usage: number;
  };
  security: {
    incidents_24h: number;
    unresolved_total: number;
    critical_unresolved: number;
    high_unresolved: number;
    active_banned_ips: number;
    failed_ssh_per_min: number;
  };
  servers: ServerNode[];
  active_incidents: SecurityEventItem[];
  recent_alerts: AlertLogItem[];
}

export interface MetricSeriesPoint {
  timestamp: string;
  cpu_usage: number;
  ram_usage: number;
  disk_usage: number;
  swap_usage: number;
  load_average: string;
  net_rx_kbps?: number;
  net_tx_kbps?: number;
  tcp_established?: number;
}

export interface ServerMetricsResponse {
  server_id: string;
  range: "1h" | "24h" | "7d";
  summary: {
    samples_count: number;
    avg_cpu: number;
    max_cpu: number;
    avg_ram: number;
    max_ram: number;
    latest_disk: number;
  };
  series: MetricSeriesPoint[];
}

export interface PaginatedResponse<T> {
  data: T[];
  pagination: {
    page: number;
    pageSize: number;
    totalItems: number;
    totalPages: number;
  };
}

export type ProbeType = "icmp" | "tcp" | "http" | "dns" | "snmp";

export interface NetworkDiagnosticResult {
  mode: "dns" | "traceroute";
  host: string;
  duration_ms: number;
  output: string;
  records: Array<Record<string, unknown>>;
}
export type ProbeStatus = "up" | "degraded" | "down" | "unknown";

export interface SnmpInterfaceStat {
  index: number;
  name: string;
  status: "up" | "down" | string;
  speed_mbps: number;
  rx_kbps: number;
  tx_kbps: number;
  in_octets: number;
  out_octets: number;
}

export interface SnmpSnapshot {
  sys_name?: string;
  sys_descr?: string;
  uptime?: string;
  interfaces?: SnmpInterfaceStat[];
  updated_at?: string;
}

export interface NetworkTargetItem {
  id: string;
  server_id: string | null;
  name: string;
  probe_type: ProbeType;
  target_host: string;
  target_port: number | null;
  interval_seconds: number;
  timeout_ms: number;
  latency_threshold_ms: number;
  status: ProbeStatus;
  last_latency_ms: number | null;
  last_packet_loss: number;
  last_status_code: number | null;
  ssl_days_remaining: number | null;
  last_error: string | null;
  snmp_snapshot?: SnmpSnapshot | null;
  last_checked_at: string | null;
  is_active: boolean;
  server?: Pick<ServerNode, "id" | "name" | "ip_address"> | null;
}

export interface ServerNetworkSummary {
  server_id: string;
  server_name: string;
  ip_address: string | null;
  status: ServerStatus;
  rx_kbps: number;
  tx_kbps: number;
  errors: number;
  tcp_established: number;
  tcp_time_wait: number;
  interfaces: NetworkInterfaceStat[];
  updated_at: string | null;
}

export interface NetworkOverviewResponse {
  summary: {
    targets_total: number;
    targets_up: number;
    targets_degraded: number;
    targets_down: number;
    avg_latency_ms: number;
    avg_packet_loss: number;
    fleet_rx_kbps: number;
    fleet_tx_kbps: number;
    tcp_established: number;
    tcp_time_wait: number;
    net_errors: number;
  };
  targets: NetworkTargetItem[];
  server_interfaces: ServerNetworkSummary[];
}

export interface ActivityLogItem {
  id: number;
  user_id: number | null;
  user_email: string | null;
  action: string;
  target_type: string | null;
  target_id: string | null;
  description: string;
  ip_address: string | null;
  user_agent: string | null;
  created_at: string;
  user?: Pick<User, "id" | "name" | "email" | "role"> | null;
}

export interface NetworkTargetLogsResponse {
  target: NetworkTargetItem;
  range: "1h" | "24h" | "7d";
  summary: {
    samples_count: number;
    uptime_pct: number;
    avg_latency_ms: number;
    max_latency_ms: number;
    avg_packet_loss: number;
  };
  series: Array<{
    timestamp: string;
    status: ProbeStatus;
    latency_ms: number | null;
    packet_loss: number;
  }>;
}

export interface ActiveDirectoryUser {
  dn: string;
  sam_account_name: string;
  display_name: string;
  user_principal_name: string;
  email: string | null;
  department: string | null;
  title: string | null;
  enabled: boolean;
  locked: boolean;
  groups: string[];
  last_logon: string | null;
  created_at: string | null;
}

export interface ActiveDirectoryGroup {
  dn: string;
  name: string;
  description: string | null;
  members_count: number;
  members: string[];
}

export interface ActiveDirectoryComputer {
  dn: string;
  name: string;
  dns_host_name: string | null;
  os: string | null;
  os_version: string | null;
  enabled: boolean;
  is_dc: boolean;
  last_logon: string | null;
  created_at: string | null;
}

export interface ActiveDirectoryOverviewResponse {
  domain: {
    enabled: boolean;
    connected: boolean;
    error: string | null;
    realm: string;
    netbios: string;
    base_dn: string;
    host: string;
    port: number;
    use_tls: boolean;
    enroll_token?: string;
  };
  summary: {
    users: number;
    enabled_users: number;
    locked_users: number;
    groups: number;
    computers: number;
  };
  users: ActiveDirectoryUser[];
  groups: ActiveDirectoryGroup[];
  computers: ActiveDirectoryComputer[];
}
