<?php

namespace Database\Seeders;

use App\Models\AlertLog;
use App\Models\AlertRule;
use App\Models\MetricLog;
use App\Models\NetworkProbeLog;
use App\Models\NetworkTarget;
use App\Models\SecurityEvent;
use App\Models\Server;
use App\Models\User;
use Illuminate\Database\Seeder;
use Illuminate\Support\Facades\Hash;

class DatabaseSeeder extends Seeder
{
    public function run(): void
    {
        User::query()->updateOrCreate(
            ['email' => 'admin@sentinelpulse.local'],
            [
                'name' => 'SysAdmin Lead',
                'role' => User::ROLE_ADMIN,
                'password' => Hash::make('SentinelPulse!2026'),
            ]
        );

        if (Server::query()->count() === 0) {
            $this->seedServersAndEvents();
        }

        if (NetworkTarget::query()->count() === 0) {
            $this->seedNetworkTargets();
        }
    }

    private function seedServersAndEvents(): void
    {

        $fleetSpecs = [
            [
                'name' => 'prod-edge-gw-01',
                'hostname' => 'edge-gw-01.jkt.internal',
                'ip_address' => '103.150.191.14',
                'status' => 'online',
                'services' => ['ssh' => 'active', 'nginx' => 'active', 'cloudflared' => 'active', 'docker' => 'active'],
                'allowed_ports' => [22, 80, 443],
                'base_cpu' => 24.5,
                'base_ram' => 58.2,
                'base_disk' => 44.0,
                'last_seen' => now()->subSeconds(25),
                'snapshot' => [
                    'failed_ssh_last_min' => 3,
                    'top_attacker_ips' => ['185.220.101.4'],
                    'attempted_usernames' => ['root', 'admin'],
                    'fail2ban_banned_count' => 19,
                    'ufw_status' => 'active',
                    'open_ports' => [22, 80, 443],
                    'unexpected_ports' => [],
                    'modified_files' => [],
                ],
            ],
            [
                'name' => 'prod-app-api-02',
                'hostname' => 'app-api-02.jkt.internal',
                'ip_address' => '103.150.191.28',
                'status' => 'warning',
                'services' => ['ssh' => 'active', 'nginx' => 'active', 'docker' => 'active'],
                'allowed_ports' => [22, 80, 443],
                'base_cpu' => 78.4,
                'base_ram' => 81.6,
                'base_disk' => 62.5,
                'last_seen' => now()->subSeconds(42),
                'snapshot' => [
                    'failed_ssh_last_min' => 18,
                    'top_attacker_ips' => ['45.155.205.91', '185.220.101.4', '193.32.162.87'],
                    'attempted_usernames' => ['root', 'ubuntu', 'postgres', 'deploy'],
                    'fail2ban_banned_count' => 47,
                    'ufw_status' => 'active',
                    'open_ports' => [22, 80, 443, 8088],
                    'unexpected_ports' => [8088],
                    'modified_files' => [],
                ],
            ],
            [
                'name' => 'prod-db-pg-01',
                'hostname' => 'pg-primary-01.jkt.internal',
                'ip_address' => '10.24.0.15',
                'status' => 'critical',
                'services' => ['ssh' => 'active', 'postgresql' => 'active', 'docker' => 'inactive'],
                'allowed_ports' => [22, 5432],
                'base_cpu' => 91.2,
                'base_ram' => 88.9,
                'base_disk' => 86.4,
                'last_seen' => now()->subSeconds(18),
                'snapshot' => [
                    'failed_ssh_last_min' => 1,
                    'top_attacker_ips' => [],
                    'attempted_usernames' => [],
                    'fail2ban_banned_count' => 6,
                    'ufw_status' => 'active',
                    'open_ports' => [22, 5432],
                    'unexpected_ports' => [],
                    'modified_files' => ['/etc/ssh/sshd_config'],
                ],
            ],
            [
                'name' => 'staging-worker-01',
                'hostname' => 'stg-worker-01.sgp.internal',
                'ip_address' => '178.128.94.210',
                'status' => 'offline',
                'services' => ['ssh' => 'active', 'docker' => 'active'],
                'allowed_ports' => [22],
                'base_cpu' => 14.0,
                'base_ram' => 41.0,
                'base_disk' => 33.2,
                'last_seen' => now()->subMinutes(17),
                'snapshot' => [
                    'failed_ssh_last_min' => 0,
                    'top_attacker_ips' => [],
                    'attempted_usernames' => [],
                    'fail2ban_banned_count' => 4,
                    'ufw_status' => 'active',
                    'open_ports' => [22],
                    'unexpected_ports' => [],
                    'modified_files' => [],
                ],
            ],
        ];

        $createdServers = [];

        foreach ($fleetSpecs as $idx => $spec) {
            $keyPair = Server::generateApiKeyPair();
            $server = Server::query()->create([
                'name' => $spec['name'],
                'hostname' => $spec['hostname'],
                'ip_address' => $spec['ip_address'],
                'api_key_hash' => $keyPair['hash'],
                'api_key_prefix' => $keyPair['prefix'],
                'status' => $spec['status'],
                'monitored_services' => array_keys($spec['services']),
                'allowed_ports' => $spec['allowed_ports'],
                'watched_files' => ['/etc/passwd', '/etc/ssh/sshd_config'],
                'latest_security_snapshot' => $spec['snapshot'],
                'last_seen_at' => $spec['last_seen'],
            ]);

            $createdServers[$spec['name']] = $server;

            // Seed 72 points over 24 hours (every 20 mins) for smooth historical charts
            $rows = [];
            for ($i = 72; $i >= 0; $i--) {
                $ts = now()->subMinutes($i * 20);
                if ($spec['status'] === 'offline' && $i === 0) {
                    continue;
                }
                $wave = sin(($i + $idx * 5) / 6.0) * 8.5;
                $cpu = max(3.0, min(99.0, round($spec['base_cpu'] + $wave, 2)));
                $ram = max(12.0, min(98.0, round($spec['base_ram'] + ($wave * 0.4), 2)));
                $disk = max(10.0, min(97.0, round($spec['base_disk'] - ($i * 0.02), 2)));
                $l1 = round(($cpu / 100.0) * 3.2, 2);
                $l5 = round($l1 * 0.92, 2);
                $l15 = round($l1 * 0.85, 2);

                $rows[] = [
                    'server_id' => $server->id,
                    'cpu_usage' => $cpu,
                    'ram_usage' => $ram,
                    'disk_usage' => $disk,
                    'swap_usage' => round($ram > 80 ? 18.4 : 4.2, 2),
                    'load_average' => sprintf('%.2f, %.2f, %.2f', $l1, $l5, $l15),
                    'services_status' => json_encode($spec['services']),
                    'created_at' => $ts,
                ];
            }
            MetricLog::query()->insert($rows);
        }

        // Seed realistic Security Events
        SecurityEvent::query()->create([
            'server_id' => $createdServers['prod-app-api-02']->id,
            'event_type' => 'ssh_bruteforce',
            'severity' => 'high',
            'source_ip' => '45.155.205.91',
            'summary' => 'SSH brute-force surge: 18 failed authentication attempts in 60s. Top source IPs: 45.155.205.91, 185.220.101.4.',
            'payload' => [
                'failed_ssh_last_min' => 18,
                'top_attacker_ips' => ['45.155.205.91', '185.220.101.4', '193.32.162.87'],
                'attempted_usernames' => ['root', 'ubuntu', 'postgres', 'deploy'],
            ],
            'is_resolved' => false,
            'created_at' => now()->subMinutes(4),
        ]);

        SecurityEvent::query()->create([
            'server_id' => $createdServers['prod-app-api-02']->id,
            'event_type' => 'new_open_port',
            'severity' => 'high',
            'source_ip' => null,
            'summary' => 'Unexpected listening port(s) exposed outside baseline: 8088.',
            'payload' => [
                'open_ports' => [22, 80, 443, 8088],
                'allowed_ports' => [22, 80, 443],
                'unexpected_ports' => [8088],
            ],
            'is_resolved' => false,
            'created_at' => now()->subMinutes(19),
        ]);

        SecurityEvent::query()->create([
            'server_id' => $createdServers['prod-db-pg-01']->id,
            'event_type' => 'file_modified',
            'severity' => 'critical',
            'source_ip' => null,
            'summary' => 'Critical file integrity violation (SHA-256 mismatch): /etc/ssh/sshd_config.',
            'payload' => [
                'modified_files' => ['/etc/ssh/sshd_config'],
            ],
            'is_resolved' => false,
            'created_at' => now()->subMinutes(8),
        ]);

        SecurityEvent::query()->create([
            'server_id' => $createdServers['staging-worker-01']->id,
            'event_type' => 'server_offline',
            'severity' => 'critical',
            'source_ip' => null,
            'summary' => 'Heartbeat lost: server staging-worker-01 has been unreachable for 17 minutes.',
            'payload' => [
                'minutes_offline' => 17,
            ],
            'is_resolved' => false,
            'created_at' => now()->subMinutes(14),
        ]);

        SecurityEvent::query()->create([
            'server_id' => $createdServers['prod-edge-gw-01']->id,
            'event_type' => 'ip_banned',
            'severity' => 'low',
            'source_ip' => '185.220.101.4',
            'summary' => 'Fail2ban/CrowdSec actively banned 5 new attacker IP(s) (total active bans: 19).',
            'payload' => ['new_bans' => 5, 'fail2ban_banned_count' => 19],
            'is_resolved' => true,
            'resolved_at' => now()->subHours(2),
            'created_at' => now()->subHours(3),
        ]);

        // Seed PRD Default Alert Rules (Section 5.1.D)
        $cpuRule = AlertRule::query()->create([
            'name' => 'Sustained High CPU (> 85% for 3m)',
            'metric_type' => 'cpu_usage',
            'operator' => '>',
            'threshold' => 85,
            'duration_minutes' => 3,
            'severity' => 'high',
            'channel_type' => 'n8n',
            'webhook_url' => 'https://n8n.internal.example/webhook/sentinelpulse-alerts',
            'cooldown_minutes' => 15,
            'is_active' => true,
            'last_triggered_at' => now()->subMinutes(7),
        ]);

        AlertRule::query()->create([
            'name' => 'Memory Exhaustion (> 90%)',
            'metric_type' => 'ram_usage',
            'operator' => '>',
            'threshold' => 90,
            'duration_minutes' => 1,
            'severity' => 'critical',
            'channel_type' => 'n8n',
            'webhook_url' => 'https://n8n.internal.example/webhook/sentinelpulse-alerts',
            'cooldown_minutes' => 15,
            'is_active' => true,
        ]);

        AlertRule::query()->create([
            'name' => 'Root Disk Capacity (> 85%)',
            'metric_type' => 'disk_usage',
            'operator' => '>',
            'threshold' => 85,
            'duration_minutes' => 1,
            'severity' => 'high',
            'channel_type' => 'n8n',
            'webhook_url' => 'https://n8n.internal.example/webhook/sentinelpulse-alerts',
            'cooldown_minutes' => 30,
            'is_active' => true,
        ]);

        $sshRule = AlertRule::query()->create([
            'name' => 'SSH Brute-Force Surge (> 15/min)',
            'metric_type' => 'ssh_bruteforce',
            'operator' => '>',
            'threshold' => 15,
            'duration_minutes' => 1,
            'severity' => 'high',
            'channel_type' => 'telegram',
            'webhook_url' => 'https://n8n.internal.example/webhook/telegram-secops',
            'cooldown_minutes' => 15,
            'is_active' => true,
            'last_triggered_at' => now()->subMinutes(4),
        ]);

        AlertRule::query()->create([
            'name' => 'Critical Systemd Service Down',
            'metric_type' => 'service_inactive',
            'operator' => '==',
            'threshold' => 1,
            'duration_minutes' => 1,
            'severity' => 'critical',
            'channel_type' => 'telegram',
            'webhook_url' => 'https://n8n.internal.example/webhook/telegram-secops',
            'cooldown_minutes' => 15,
            'is_active' => true,
        ]);

        AlertRule::query()->create([
            'name' => 'Server Heartbeat Lost (> 3m Offline)',
            'metric_type' => 'server_offline',
            'operator' => '>',
            'threshold' => 3,
            'duration_minutes' => 1,
            'severity' => 'critical',
            'channel_type' => 'telegram',
            'webhook_url' => 'https://n8n.internal.example/webhook/telegram-secops',
            'cooldown_minutes' => 15,
            'is_active' => true,
        ]);

        AlertLog::query()->create([
            'alert_rule_id' => $sshRule->id,
            'server_id' => $createdServers['prod-app-api-02']->id,
            'metric_type' => 'ssh_bruteforce',
            'metric_value' => '18 failed logins/min',
            'message' => 'Detected 18 failed SSH login attempts in the last minute (threshold > 15). Top IPs: 45.155.205.91, 185.220.101.4',
            'webhook_url' => $sshRule->webhook_url,
            'status' => 'sent',
            'http_status_code' => 200,
            'response_body' => '{"ok":true}',
            'triggered_at' => now()->subMinutes(4),
        ]);

        AlertLog::query()->create([
            'alert_rule_id' => $cpuRule->id,
            'server_id' => $createdServers['prod-db-pg-01']->id,
            'metric_type' => 'cpu_usage',
            'metric_value' => '91.2%',
            'message' => 'CPU usage stayed > 85% for 3 consecutive intervals (current: 91.2%).',
            'webhook_url' => $cpuRule->webhook_url,
            'status' => 'sent',
            'http_status_code' => 200,
            'response_body' => '{"ok":true}',
            'triggered_at' => now()->subMinutes(7),
        ]);
    }

    private function seedNetworkTargets(): void
    {
        $targets = [
            [
                'name' => 'Cloudflare Anycast DNS',
                'probe_type' => 'icmp',
                'target_host' => '1.1.1.1',
                'target_port' => null,
                'status' => 'up',
                'latency' => 11.4,
                'loss' => 0.0,
                'code' => null,
                'ssl' => null,
            ],
            [
                'name' => 'Google Public DNS',
                'probe_type' => 'icmp',
                'target_host' => '8.8.8.8',
                'target_port' => null,
                'status' => 'up',
                'latency' => 16.8,
                'loss' => 0.0,
                'code' => null,
                'ssl' => null,
            ],
            [
                'name' => 'Core PostgreSQL Socket',
                'probe_type' => 'tcp',
                'target_host' => '10.24.0.15',
                'target_port' => 5432,
                'status' => 'up',
                'latency' => 2.1,
                'loss' => 0.0,
                'code' => null,
                'ssl' => null,
            ],
            [
                'name' => 'Public API Gateway HTTPS',
                'probe_type' => 'http',
                'target_host' => 'https://api.sentinelpulse.internal/health',
                'target_port' => 443,
                'status' => 'degraded',
                'latency' => 284.5,
                'loss' => 0.0,
                'code' => 200,
                'ssl' => 54,
            ],
        ];

        foreach ($targets as $idx => $spec) {
            $target = NetworkTarget::query()->create([
                'name' => $spec['name'],
                'probe_type' => $spec['probe_type'],
                'target_host' => $spec['target_host'],
                'target_port' => $spec['target_port'],
                'interval_seconds' => 60,
                'timeout_ms' => 3000,
                'latency_threshold_ms' => 250,
                'status' => $spec['status'],
                'last_latency_ms' => $spec['latency'],
                'last_packet_loss' => $spec['loss'],
                'last_status_code' => $spec['code'],
                'ssl_days_remaining' => $spec['ssl'],
                'last_checked_at' => now()->subSeconds(30),
                'is_active' => true,
            ]);

            $logs = [];
            for ($i = 36; $i >= 0; $i--) {
                $jitter = sin(($i + $idx * 3) / 4.0) * ($spec['latency'] * 0.18);
                $lat = max(0.5, round($spec['latency'] + $jitter, 2));
                $logs[] = [
                    'network_target_id' => $target->id,
                    'status' => $lat > 250 ? 'degraded' : 'up',
                    'latency_ms' => $lat,
                    'packet_loss' => 0.0,
                    'http_status_code' => $spec['code'],
                    'ssl_days_remaining' => $spec['ssl'],
                    'checked_at' => now()->subMinutes($i * 15),
                ];
            }
            NetworkProbeLog::query()->insert($logs);
        }
    }
}
