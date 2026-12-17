<?php

namespace App\Services;

use App\Models\SecurityAiSummary;
use App\Models\SecurityEvent;
use App\Models\Server;
use App\Models\User;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Log;
use Throwable;

class SecurityAiSummaryService
{
    public function isLlmConfigured(): bool
    {
        return (bool) config('services.ai.enabled', true)
            && trim((string) config('services.ai.api_key', '')) !== '';
    }

    public function generate(?User $user, int $windowHours = 24, ?string $serverId = null): SecurityAiSummary
    {
        $stats = $this->collectTelemetryWindow($windowHours, $serverId);
        $analysis = null;
        $provider = 'heuristic';
        $model = 'sentinelpulse-rules-v1';

        if ($this->isLlmConfigured()) {
            $llmResult = $this->requestLlmAnalysis($stats, $windowHours);
            if ($llmResult !== null) {
                $analysis = $llmResult;
                $provider = 'llm';
                $model = (string) config('services.ai.model', 'gpt-4o-mini');
            } else {
                $provider = 'heuristic_fallback';
            }
        }

        if ($analysis === null) {
            $analysis = $this->buildHeuristicAnalysis($stats, $windowHours);
        }

        return SecurityAiSummary::query()->create([
            'generated_by_user_id' => $user?->id,
            'server_id' => $serverId,
            'window_hours' => $windowHours,
            'provider' => $provider,
            'model' => $model,
            'risk_level' => $analysis['risk_level'],
            'summary' => $analysis['summary'],
            'patterns' => $analysis['patterns'],
            'recommendations' => $analysis['recommendations'],
            'stats_snapshot' => [
                'total_events' => $stats['total_events'],
                'unresolved_events' => $stats['unresolved_events'],
                'by_severity' => $stats['by_severity'],
                'by_type' => $stats['by_type'],
                'top_attacker_ips' => $stats['top_attacker_ips'],
                'unexpected_ports' => $stats['unexpected_ports'],
                'modified_files' => $stats['modified_files'],
                'servers_scanned' => $stats['servers_scanned'],
            ],
        ])->load(['generator:id,name,email', 'server:id,name,ip_address']);
    }

    /**
     * Aggregate security events and live server snapshots over the requested lookback window.
     *
     * @return array<string, mixed>
     */
    public function collectTelemetryWindow(int $windowHours, ?string $serverId = null): array
    {
        $since = now()->subHours($windowHours);

        $eventsQuery = SecurityEvent::query()
            ->with('server:id,name,ip_address,status')
            ->where('created_at', '>=', $since);

        if ($serverId !== null) {
            $eventsQuery->where('server_id', $serverId);
        }

        $events = $eventsQuery->latest('created_at')->limit(500)->get();

        $serversQuery = Server::query()->select(['id', 'name', 'ip_address', 'status', 'latest_security_snapshot']);
        if ($serverId !== null) {
            $serversQuery->where('id', $serverId);
        }
        $servers = $serversQuery->get();

        $bySeverity = ['critical' => 0, 'high' => 0, 'medium' => 0, 'low' => 0];
        $byType = [];
        $ipTracker = [];
        $usernameCounts = [];
        $unexpectedPorts = [];
        $modifiedFiles = [];
        $unresolvedEvents = 0;

        foreach ($events as $event) {
            $sev = strtolower((string) $event->severity);
            if (array_key_exists($sev, $bySeverity)) {
                $bySeverity[$sev]++;
            }
            $type = (string) $event->event_type;
            $byType[$type] = ($byType[$type] ?? 0) + 1;
            if (! $event->is_resolved) {
                $unresolvedEvents++;
            }

            $payload = is_array($event->payload) ? $event->payload : [];
            $srvId = $event->server?->id ?? $event->server_id;
            $srvName = $event->server?->name ?? 'unknown-node';

            if ($event->source_ip && filter_var($event->source_ip, FILTER_VALIDATE_IP)) {
                $this->recordAttackerIp($ipTracker, $event->source_ip, $srvId, $srvName, $type);
            }
            foreach ((array) ($payload['top_attacker_ips'] ?? []) as $ip) {
                if (is_string($ip) && filter_var($ip, FILTER_VALIDATE_IP)) {
                    $this->recordAttackerIp($ipTracker, $ip, $srvId, $srvName, $type);
                }
            }
            foreach ((array) ($payload['attempted_usernames'] ?? []) as $username) {
                if (is_string($username) && $username !== '') {
                    $cleanUser = preg_replace('/[^a-zA-Z0-9._-]/', '', $username) ?: 'unknown';
                    $usernameCounts[$cleanUser] = ($usernameCounts[$cleanUser] ?? 0) + 1;
                }
            }
            foreach ((array) ($payload['unexpected_ports'] ?? []) as $port) {
                $portInt = (int) $port;
                if ($portInt >= 1 && $portInt <= 65535) {
                    $key = "{$srvId}:{$portInt}";
                    $unexpectedPorts[$key] = [
                        'server_id' => $srvId,
                        'server_name' => $srvName,
                        'port' => $portInt,
                    ];
                }
            }
            foreach ((array) ($payload['modified_files'] ?? []) as $file) {
                if (is_string($file) && $file !== '') {
                    $key = "{$srvId}:{$file}";
                    $modifiedFiles[$key] = [
                        'server_id' => $srvId,
                        'server_name' => $srvName,
                        'path' => $file,
                    ];
                }
            }
        }

        // Also incorporate live unexpected ports / modified files from current server snapshots
        foreach ($servers as $srv) {
            $snap = is_array($srv->latest_security_snapshot) ? $srv->latest_security_snapshot : [];
            foreach ((array) ($snap['unexpected_ports'] ?? []) as $port) {
                $portInt = (int) $port;
                if ($portInt >= 1 && $portInt <= 65535) {
                    $key = "{$srv->id}:{$portInt}";
                    $unexpectedPorts[$key] = [
                        'server_id' => $srv->id,
                        'server_name' => $srv->name,
                        'port' => $portInt,
                    ];
                }
            }
            foreach ((array) ($snap['modified_files'] ?? []) as $file) {
                if (is_string($file) && $file !== '') {
                    $key = "{$srv->id}:{$file}";
                    $modifiedFiles[$key] = [
                        'server_id' => $srv->id,
                        'server_name' => $srv->name,
                        'path' => $file,
                    ];
                }
            }
        }

        uasort($ipTracker, fn (array $a, array $b) => $b['hits'] <=> $a['hits']);
        arsort($usernameCounts);

        return [
            'window_hours' => $windowHours,
            'total_events' => $events->count(),
            'unresolved_events' => $unresolvedEvents,
            'by_severity' => $bySeverity,
            'by_type' => $byType,
            'top_attacker_ips' => array_slice(array_values($ipTracker), 0, 8),
            'targeted_usernames' => array_slice(array_keys($usernameCounts), 0, 8),
            'unexpected_ports' => array_slice(array_values($unexpectedPorts), 0, 12),
            'modified_files' => array_slice(array_values($modifiedFiles), 0, 10),
            'servers_scanned' => $servers->count(),
            'offline_servers' => $servers->where('status', 'offline')->pluck('name')->values()->all(),
            'critical_servers' => $servers->where('status', 'critical')->pluck('name')->values()->all(),
        ];
    }

    /**
     * @param  array<string, array<string, mixed>>  $tracker
     */
    private function recordAttackerIp(
        array &$tracker,
        string $ip,
        string $serverId,
        string $serverName,
        string $eventType
    ): void {
        if (! isset($tracker[$ip])) {
            $tracker[$ip] = [
                'ip' => $ip,
                'hits' => 0,
                'server_id' => $serverId,
                'server_name' => $serverName,
                'event_types' => [],
            ];
        }
        $tracker[$ip]['hits']++;
        if (! in_array($eventType, $tracker[$ip]['event_types'], true)) {
            $tracker[$ip]['event_types'][] = $eventType;
        }
    }

    /**
     * @param  array<string, mixed>  $stats
     * @return array{risk_level: string, summary: string, patterns: array<int, array<string, mixed>>, recommendations: array<int, array<string, mixed>>}|null
     */
    private function requestLlmAnalysis(array $stats, int $windowHours): ?array
    {
        $apiUrl = (string) config('services.ai.api_url');
        $apiKey = (string) config('services.ai.api_key');
        $model = (string) config('services.ai.model', 'gpt-4o-mini');
        $timeout = max(5, (int) config('services.ai.timeout', 25));

        $systemPrompt = <<<'PROMPT'
You are SentinelPulse SecOps Analyst. Analyze aggregated Linux infrastructure security telemetry and respond strictly with valid JSON matching this schema:
{
  "risk_level": "low" | "medium" | "high" | "critical",
  "summary": "2-3 concise sentences summarizing attack patterns, anomalies, and current exposure.",
  "patterns": [
    {
      "category": "ssh_bruteforce" | "open_port" | "file_integrity" | "availability" | "baseline",
      "severity": "low" | "medium" | "high" | "critical",
      "title": "Short pattern title",
      "detail": "1 concise sentence with concrete numbers/IPs/ports."
    }
  ],
  "recommendations": [
    {
      "priority": "critical" | "high" | "medium" | "low",
      "action_type": "ban_ip" | "close_port" | "review_fim" | "hardening",
      "title": "Actionable recommendation title",
      "reason": "Why this reduces risk based on the telemetry",
      "firewall_rule": "Exact ufw or fail2ban command when applicable, or null",
      "target_ip": "IPv4/IPv6 if action_type is ban_ip else null",
      "server_id": "UUID from telemetry if tied to a server else null",
      "server_name": "Server name if tied to a server else null"
    }
  ]
}
PROMPT;

        $userPrompt = json_encode([
            'lookback_hours' => $windowHours,
            'telemetry' => $stats,
        ], JSON_UNESCAPED_SLASHES);

        try {
            $response = Http::withToken($apiKey)
                ->acceptJson()
                ->timeout($timeout)
                ->post($apiUrl, [
                    'model' => $model,
                    'temperature' => 0.2,
                    'response_format' => ['type' => 'json_object'],
                    'messages' => [
                        ['role' => 'system', 'content' => $systemPrompt],
                        ['role' => 'user', 'content' => $userPrompt],
                    ],
                ]);

            if (! $response->successful()) {
                Log::warning('AI summary LLM request failed', ['status' => $response->status()]);

                return null;
            }

            $content = (string) ($response->json('choices.0.message.content') ?? '');
            $content = trim(preg_replace('/^```(?:json)?\s*|\s*```$/m', '', $content) ?? '');
            $decoded = json_decode($content, true);

            if (! is_array($decoded) || empty($decoded['summary'])) {
                return null;
            }

            $risk = strtolower((string) ($decoded['risk_level'] ?? 'medium'));
            if (! in_array($risk, ['low', 'medium', 'high', 'critical'], true)) {
                $risk = 'medium';
            }

            return [
                'risk_level' => $risk,
                'summary' => (string) $decoded['summary'],
                'patterns' => is_array($decoded['patterns'] ?? null) ? array_values($decoded['patterns']) : [],
                'recommendations' => $this->sanitizeRecommendations(
                    is_array($decoded['recommendations'] ?? null) ? $decoded['recommendations'] : []
                ),
            ];
        } catch (Throwable $e) {
            Log::warning('AI summary LLM exception: '.$e->getMessage());

            return null;
        }
    }

    /**
     * Deterministic anomaly & firewall rule analyzer used when no LLM key is configured or as fallback.
     *
     * @param  array<string, mixed>  $stats
     * @return array{risk_level: string, summary: string, patterns: array<int, array<string, mixed>>, recommendations: array<int, array<string, mixed>>}
     */
    private function buildHeuristicAnalysis(array $stats, int $windowHours): array
    {
        $patterns = [];
        $recommendations = [];

        $sshCount = (int) ($stats['by_type']['ssh_bruteforce'] ?? 0);
        $portCount = (int) ($stats['by_type']['new_open_port'] ?? 0);
        $fimCount = (int) ($stats['by_type']['file_modified'] ?? 0);
        $offlineCount = (int) ($stats['by_type']['server_offline'] ?? 0);

        if ($sshCount > 0 || ! empty($stats['top_attacker_ips'])) {
            $topIps = array_column($stats['top_attacker_ips'], 'ip');
            $users = $stats['targeted_usernames'];
            $patterns[] = [
                'category' => 'ssh_bruteforce',
                'severity' => $sshCount >= 3 || count($topIps) >= 3 ? 'high' : 'medium',
                'title' => "SSH Brute-Force Activity ({$sshCount} burst event(s))",
                'detail' => sprintf(
                    'Observed %d brute-force incident(s) over the last %dh targeting %s from source IP(s): %s.',
                    $sshCount,
                    $windowHours,
                    ! empty($users) ? implode(', ', array_slice($users, 0, 4)) : 'system accounts',
                    ! empty($topIps) ? implode(', ', array_slice($topIps, 0, 4)) : 'unknown'
                ),
            ];

            foreach (array_slice($stats['top_attacker_ips'], 0, 3) as $attacker) {
                $ip = (string) $attacker['ip'];
                $recommendations[] = [
                    'priority' => $attacker['hits'] >= 2 ? 'high' : 'medium',
                    'action_type' => 'ban_ip',
                    'title' => "Block Repeat Attacker {$ip} on {$attacker['server_name']}",
                    'reason' => "Source IP {$ip} appeared in {$attacker['hits']} security event(s) during the last {$windowHours}h.",
                    'firewall_rule' => "sudo ufw insert 1 deny from {$ip} to any",
                    'target_ip' => $ip,
                    'server_id' => $attacker['server_id'],
                    'server_name' => $attacker['server_name'],
                ];
            }
        }

        if ($portCount > 0 || ! empty($stats['unexpected_ports'])) {
            $portsByServer = [];
            foreach ($stats['unexpected_ports'] as $entry) {
                $srvName = (string) $entry['server_name'];
                $portsByServer[$srvName]['server_id'] = $entry['server_id'];
                $portsByServer[$srvName]['ports'][] = (int) $entry['port'];
            }

            $portLabels = array_map(
                fn (string $srv, array $info) => "{$srv} (ports ".implode(', ', $info['ports']).')',
                array_keys($portsByServer),
                $portsByServer
            );

            $patterns[] = [
                'category' => 'open_port',
                'severity' => 'high',
                'title' => 'Unexpected Listening Port Exposure',
                'detail' => 'Ports outside approved baseline detected on '.implode('; ', $portLabels).'.',
            ];

            foreach ($portsByServer as $srvName => $info) {
                $firstPort = (int) ($info['ports'][0] ?? 0);
                $portList = implode(', ', $info['ports']);
                $recommendations[] = [
                    'priority' => 'high',
                    'action_type' => 'close_port',
                    'title' => "Restrict Unapproved Ports on {$srvName} ({$portList})",
                    'reason' => "Listening port(s) {$portList} are not part of {$srvName}'s approved baseline.",
                    'firewall_rule' => $firstPort > 0 ? "sudo ufw deny {$firstPort}/tcp" : null,
                    'target_ip' => null,
                    'server_id' => $info['server_id'],
                    'server_name' => $srvName,
                ];
            }
        }

        if ($fimCount > 0 || ! empty($stats['modified_files'])) {
            $paths = array_map(fn (array $f) => "{$f['server_name']}:{$f['path']}", $stats['modified_files']);
            $patterns[] = [
                'category' => 'file_integrity',
                'severity' => 'critical',
                'title' => 'Critical File Integrity Drift (SHA-256)',
                'detail' => 'Hash changes detected on: '.implode(', ', array_slice($paths, 0, 5)).'.',
            ];

            $firstFile = $stats['modified_files'][0] ?? null;
            $recommendations[] = [
                'priority' => 'critical',
                'action_type' => 'review_fim',
                'title' => 'Audit Modified Sensitive Configuration Files',
                'reason' => 'SHA-256 drift on files like /etc/passwd or /etc/ssh/sshd_config indicates either unrecorded admin edits or tampering.',
                'firewall_rule' => null,
                'target_ip' => null,
                'server_id' => $firstFile['server_id'] ?? null,
                'server_name' => $firstFile['server_name'] ?? null,
            ];
        }

        if ($offlineCount > 0 || ! empty($stats['offline_servers']) || ! empty($stats['critical_servers'])) {
            $impacted = array_unique(array_merge($stats['offline_servers'], $stats['critical_servers']));
            $patterns[] = [
                'category' => 'availability',
                'severity' => ! empty($stats['offline_servers']) ? 'critical' : 'high',
                'title' => 'Node Health / Heartbeat Degradation',
                'detail' => 'Impacted fleet nodes requiring attention: '.implode(', ', $impacted).'.',
            ];
        }

        if (empty($patterns)) {
            $patterns[] = [
                'category' => 'baseline',
                'severity' => 'low',
                'title' => 'Baseline Normal Across Fleet',
                'detail' => "No brute-force bursts, rogue open ports, or FIM violations observed across {$stats['servers_scanned']} monitored node(s) in the last {$windowHours}h.",
            ];
            $recommendations[] = [
                'priority' => 'low',
                'action_type' => 'hardening',
                'title' => 'Maintain SSH Key-Only Auth & Fail2ban Policy',
                'reason' => 'Keep PasswordAuthentication disabled and verify fail2ban sshd jail stays active.',
                'firewall_rule' => 'sudo ufw status verbose',
                'target_ip' => null,
                'server_id' => null,
                'server_name' => null,
            ];
        }

        $riskLevel = $this->computeRiskLevel($stats);

        $summary = sprintf(
            'Analyzed %d security event(s) (%d unresolved) across %d server(s) over the past %dh. Critical: %d, High: %d. %s',
            $stats['total_events'],
            $stats['unresolved_events'],
            $stats['servers_scanned'],
            $windowHours,
            $stats['by_severity']['critical'],
            $stats['by_severity']['high'],
            ! empty($recommendations)
                ? 'Top priority: '.$recommendations[0]['title'].'.'
                : 'No immediate firewall interventions required.'
        );

        return [
            'risk_level' => $riskLevel,
            'summary' => $summary,
            'patterns' => $patterns,
            'recommendations' => $recommendations,
        ];
    }

    /**
     * @param  array<string, mixed>  $stats
     */
    private function computeRiskLevel(array $stats): string
    {
        if ($stats['by_severity']['critical'] > 0 || ! empty($stats['modified_files']) || ! empty($stats['offline_servers'])) {
            return 'critical';
        }
        if ($stats['by_severity']['high'] > 0 || ! empty($stats['unexpected_ports']) || ($stats['by_type']['ssh_bruteforce'] ?? 0) >= 2) {
            return 'high';
        }
        if ($stats['total_events'] > 0 || ! empty($stats['critical_servers'])) {
            return 'medium';
        }

        return 'low';
    }

    /**
     * Ensure LLM-suggested recommendations never contain unsafe target IPs.
     *
     * @param  array<int, mixed>  $items
     * @return array<int, array<string, mixed>>
     */
    private function sanitizeRecommendations(array $items): array
    {
        $clean = [];
        foreach ($items as $item) {
            if (! is_array($item) || empty($item['title'])) {
                continue;
            }
            $ip = isset($item['target_ip']) && is_string($item['target_ip']) && filter_var($item['target_ip'], FILTER_VALIDATE_IP)
                ? $item['target_ip']
                : null;

            $clean[] = [
                'priority' => in_array($item['priority'] ?? '', ['critical', 'high', 'medium', 'low'], true)
                    ? $item['priority']
                    : 'medium',
                'action_type' => (string) ($item['action_type'] ?? 'hardening'),
                'title' => (string) $item['title'],
                'reason' => (string) ($item['reason'] ?? ''),
                'firewall_rule' => isset($item['firewall_rule']) && is_string($item['firewall_rule'])
                    ? $item['firewall_rule']
                    : null,
                'target_ip' => $ip,
                'server_id' => isset($item['server_id']) && is_string($item['server_id']) ? $item['server_id'] : null,
                'server_name' => isset($item['server_name']) && is_string($item['server_name']) ? $item['server_name'] : null,
            ];
        }

        return array_slice($clean, 0, 8);
    }
}
