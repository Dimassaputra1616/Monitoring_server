<?php

namespace App\Services;

use App\Models\MetricLog;
use App\Models\SecurityEvent;
use App\Models\Server;
use Illuminate\Support\Carbon;

class AgentIngestionService
{
    public function __construct(
        private readonly AlertEvaluatorService $alertEvaluator,
    ) {}

    /**
     * Process an authenticated agent telemetry payload.
     *
     * @param  array<string, mixed>  $payload
     * @return array{metric_log: MetricLog, alerts_triggered: int, security_events_created: int}
     */
    public function ingest(Server $server, array $payload, ?string $requestIp = null): array
    {
        $metrics = (array) ($payload['metrics'] ?? []);
        $network = (array) ($payload['network'] ?? []);
        $security = (array) ($payload['security'] ?? []);
        $recordedAt = isset($payload['timestamp'])
            ? Carbon::parse((string) $payload['timestamp'])
            : now();

        $services = (array) ($metrics['services'] ?? []);

        $metricLog = MetricLog::query()->create([
            'server_id' => $server->id,
            'cpu_usage' => (float) ($metrics['cpu_usage'] ?? 0),
            'ram_usage' => (float) ($metrics['ram_usage'] ?? 0),
            'disk_usage' => (float) ($metrics['disk_usage'] ?? 0),
            'swap_usage' => (float) ($metrics['swap_usage'] ?? 0),
            'load_average' => (string) ($metrics['load_average'] ?? '0.00, 0.00, 0.00'),
            'net_rx_kbps' => (float) ($network['rx_kbps'] ?? 0),
            'net_tx_kbps' => (float) ($network['tx_kbps'] ?? 0),
            'net_errors' => (int) ($network['errors'] ?? 0),
            'tcp_established' => (int) ($network['tcp_established'] ?? 0),
            'tcp_time_wait' => (int) ($network['tcp_time_wait'] ?? 0),
            'services_status' => $services,
            'network_interfaces' => (array) ($network['interfaces'] ?? []),
            'created_at' => $recordedAt,
        ]);

        $eventsCreated = 0;

        // 1. SSH Brute-Force Radar
        $failedSsh = (int) ($security['failed_ssh_last_min'] ?? 0);
        $topAttackerIps = array_values(array_filter(
            (array) ($security['top_attacker_ips'] ?? []),
            fn ($ip) => is_string($ip) && filter_var($ip, FILTER_VALIDATE_IP) !== false
        ));

        if ($failedSsh >= 5) {
            $severity = match (true) {
                $failedSsh >= 40 => 'critical',
                $failedSsh >= 15 => 'high',
                default => 'medium',
            };
            $primaryIp = $topAttackerIps[0] ?? null;
            $ipText = count($topAttackerIps) > 0
                ? ' Top source IPs: '.implode(', ', array_slice($topAttackerIps, 0, 3)).'.'
                : '';

            $this->recordSecurityEventIfFresh(
                server: $server,
                eventType: 'ssh_bruteforce',
                severity: $severity,
                sourceIp: $primaryIp,
                summary: "SSH brute-force surge: {$failedSsh} failed authentication attempts in 60s.{$ipText}",
                payload: [
                    'failed_ssh_last_min' => $failedSsh,
                    'top_attacker_ips' => $topAttackerIps,
                    'attempted_usernames' => $security['attempted_usernames'] ?? [],
                ],
                dedupeMinutes: 5,
                createdCounter: $eventsCreated,
            );
        }

        // 2. Open Port Watcher
        $openPorts = array_values(array_unique(array_map('intval', (array) ($security['open_ports'] ?? []))));
        sort($openPorts);

        $allowedPorts = $server->allowed_ports;
        $unexpectedPorts = [];

        if ($allowedPorts === null && count($openPorts) > 0) {
            // Auto-establish baseline on first telemetry report if none configured yet
            $allowedPorts = $openPorts;
            $server->allowed_ports = $allowedPorts;
        } elseif (is_array($allowedPorts)) {
            $normalizedAllowed = array_map('intval', $allowedPorts);
            $unexpectedPorts = array_values(array_diff($openPorts, $normalizedAllowed));
            if (count($unexpectedPorts) > 0) {
                $portList = implode(', ', $unexpectedPorts);
                $this->recordSecurityEventIfFresh(
                    server: $server,
                    eventType: 'new_open_port',
                    severity: 'high',
                    sourceIp: null,
                    summary: "Unexpected listening port(s) exposed outside baseline: {$portList}.",
                    payload: [
                        'open_ports' => $openPorts,
                        'allowed_ports' => $normalizedAllowed,
                        'unexpected_ports' => $unexpectedPorts,
                    ],
                    dedupeMinutes: 30,
                    createdCounter: $eventsCreated,
                );
            }
        }

        // 3. File Integrity Monitoring (SHA-256)
        $agentModifiedFiles = array_values(array_filter(
            (array) ($security['modified_files'] ?? []),
            fn ($path) => is_string($path) && $path !== ''
        ));
        $incomingHashes = is_array($security['file_hashes'] ?? null) ? $security['file_hashes'] : [];
        $baselineHashes = $server->baseline_file_hashes;
        $serverDetectedModified = [];

        if ($baselineHashes === null && count($incomingHashes) > 0) {
            $server->baseline_file_hashes = $incomingHashes;
        } elseif (is_array($baselineHashes) && count($incomingHashes) > 0) {
            foreach ($incomingHashes as $filePath => $sha256) {
                if (! is_string($filePath) || ! is_string($sha256)) {
                    continue;
                }
                if (isset($baselineHashes[$filePath]) && $baselineHashes[$filePath] !== $sha256) {
                    $serverDetectedModified[] = $filePath;
                } elseif (! isset($baselineHashes[$filePath])) {
                    $baselineHashes[$filePath] = $sha256;
                    $server->baseline_file_hashes = $baselineHashes;
                }
            }
        }

        $allModifiedFiles = array_values(array_unique(array_merge($agentModifiedFiles, $serverDetectedModified)));
        if (count($allModifiedFiles) > 0) {
            $fileList = implode(', ', $allModifiedFiles);
            $this->recordSecurityEventIfFresh(
                server: $server,
                eventType: 'file_modified',
                severity: 'critical',
                sourceIp: null,
                summary: "Critical file integrity violation (SHA-256 mismatch): {$fileList}.",
                payload: [
                    'modified_files' => $allModifiedFiles,
                    'current_hashes' => $incomingHashes,
                ],
                dedupeMinutes: 30,
                createdCounter: $eventsCreated,
            );
        }

        // 4. Fail2ban / CrowdSec IP Ban Tracker
        $bannedCount = (int) ($security['fail2ban_banned_count'] ?? 0);
        $prevBanned = (int) ($server->latest_security_snapshot['fail2ban_banned_count'] ?? 0);
        if ($bannedCount > $prevBanned && ($bannedCount - $prevBanned) >= 1) {
            $delta = $bannedCount - $prevBanned;
            $this->recordSecurityEventIfFresh(
                server: $server,
                eventType: 'ip_banned',
                severity: $delta >= 10 ? 'medium' : 'low',
                sourceIp: $topAttackerIps[0] ?? null,
                summary: "Fail2ban/CrowdSec actively banned {$delta} new attacker IP(s) (total active bans: {$bannedCount}).",
                payload: [
                    'new_bans' => $delta,
                    'fail2ban_banned_count' => $bannedCount,
                    'top_attacker_ips' => $topAttackerIps,
                ],
                dedupeMinutes: 15,
                createdCounter: $eventsCreated,
            );
        }

        // 5. Update Server Status, Metadata & Security Snapshot
        if (! empty($payload['hostname']) && is_string($payload['hostname'])) {
            $server->hostname = $payload['hostname'];
        }
        $candidateIp = $payload['ip_address'] ?? null;
        if (! $server->ip_address && is_string($candidateIp) && filter_var($candidateIp, FILTER_VALIDATE_IP)) {
            $server->ip_address = $candidateIp;
        } elseif (! $server->ip_address && $requestIp && filter_var($requestIp, FILTER_VALIDATE_IP)) {
            $server->ip_address = $requestIp;
        }

        $server->latest_security_snapshot = [
            'failed_ssh_last_min' => $failedSsh,
            'top_attacker_ips' => $topAttackerIps,
            'attempted_usernames' => $security['attempted_usernames'] ?? [],
            'fail2ban_banned_count' => $bannedCount,
            'ufw_status' => $security['ufw_status'] ?? 'unknown',
            'open_ports' => $openPorts,
            'unexpected_ports' => $unexpectedPorts,
            'modified_files' => $allModifiedFiles,
            'updated_at' => now()->toIso8601String(),
        ];

        $server->latest_network_snapshot = [
            'rx_kbps' => (float) ($network['rx_kbps'] ?? 0),
            'tx_kbps' => (float) ($network['tx_kbps'] ?? 0),
            'errors' => (int) ($network['errors'] ?? 0),
            'tcp_established' => (int) ($network['tcp_established'] ?? 0),
            'tcp_time_wait' => (int) ($network['tcp_time_wait'] ?? 0),
            'tcp_syn_recv' => (int) ($network['tcp_syn_recv'] ?? 0),
            'interfaces' => (array) ($network['interfaces'] ?? []),
            'updated_at' => now()->toIso8601String(),
        ];

        $server->latest_containers = array_values((array) ($metrics['containers'] ?? []));
        $server->latest_processes = array_values((array) ($metrics['top_processes'] ?? []));

        $server->status = $this->computeServerStatus(
            server: $server,
            metricLog: $metricLog,
            services: $services,
            failedSsh: $failedSsh,
            unexpectedPorts: $unexpectedPorts,
            modifiedFiles: $allModifiedFiles,
        );
        $server->last_seen_at = now();
        $server->save();

        // 6. Evaluate Alert Rules & Dispatch Webhooks
        $alertsTriggered = $this->alertEvaluator->evaluateIngestion(
            server: $server,
            latestLog: $metricLog,
            metrics: $metrics,
            security: $security,
            anomalies: [
                'unexpected_ports' => $unexpectedPorts,
                'modified_files' => $allModifiedFiles,
            ],
        );

        return [
            'metric_log' => $metricLog,
            'alerts_triggered' => $alertsTriggered,
            'security_events_created' => $eventsCreated,
        ];
    }

    /**
     * @param  array<string, mixed>  $payload
     */
    private function recordSecurityEventIfFresh(
        Server $server,
        string $eventType,
        string $severity,
        ?string $sourceIp,
        string $summary,
        array $payload,
        int $dedupeMinutes,
        int &$createdCounter,
    ): void {
        $existing = SecurityEvent::query()
            ->where('server_id', $server->id)
            ->where('event_type', $eventType)
            ->where('is_resolved', false)
            ->where('created_at', '>=', now()->subMinutes($dedupeMinutes))
            ->latest('id')
            ->first();

        if ($existing) {
            $existing->update([
                'severity' => $severity,
                'source_ip' => $sourceIp ?? $existing->source_ip,
                'summary' => $summary,
                'payload' => $payload,
            ]);

            return;
        }

        SecurityEvent::query()->create([
            'server_id' => $server->id,
            'event_type' => $eventType,
            'severity' => $severity,
            'source_ip' => $sourceIp,
            'summary' => $summary,
            'payload' => $payload,
            'is_resolved' => false,
        ]);

        $createdCounter++;
    }

    /**
     * @param  array<string, mixed>  $services
     * @param  list<int>  $unexpectedPorts
     * @param  list<string>  $modifiedFiles
     */
    private function computeServerStatus(
        Server $server,
        MetricLog $metricLog,
        array $services,
        int $failedSsh,
        array $unexpectedPorts,
        array $modifiedFiles,
    ): string {
        $monitored = $server->monitored_services ?? array_keys($services);
        foreach ($monitored as $svc) {
            if (isset($services[$svc]) && in_array(strtolower((string) $services[$svc]), ['inactive', 'failed', 'dead'], true)) {
                return 'critical';
            }
        }

        if (
            $metricLog->cpu_usage >= 90.0
            || $metricLog->ram_usage >= 92.0
            || $metricLog->disk_usage >= 90.0
            || count($modifiedFiles) > 0
            || $failedSsh >= 25
        ) {
            return 'critical';
        }

        if (
            $metricLog->cpu_usage >= 75.0
            || $metricLog->ram_usage >= 80.0
            || $metricLog->disk_usage >= 80.0
            || $failedSsh >= 10
            || count($unexpectedPorts) > 0
        ) {
            return 'warning';
        }

        return 'online';
    }
}
