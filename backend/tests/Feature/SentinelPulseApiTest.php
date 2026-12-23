<?php

namespace Tests\Feature;

use App\Models\AgentCommand;
use App\Models\AlertLog;
use App\Models\AlertRule;
use App\Models\MetricLog;
use App\Models\NetworkProbeLog;
use App\Models\NetworkTarget;
use App\Models\SecurityEvent;
use App\Models\Server;
use App\Models\User;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Process;
use Tests\TestCase;

class SentinelPulseApiTest extends TestCase
{
    use RefreshDatabase;

    public function test_dashboard_login_and_server_provisioning_generates_hashed_key_and_installer(): void
    {
        $user = User::factory()->create([
            'email' => 'ops@sentinelpulse.local',
            'role' => User::ROLE_ADMIN,
            'password' => 'SecretPass123!',
        ]);

        $loginResp = $this->postJson('/api/v1/auth/login', [
            'email' => 'ops@sentinelpulse.local',
            'password' => 'SecretPass123!',
        ]);

        $loginResp->assertOk()
            ->assertJsonStructure(['token', 'user' => ['id', 'name', 'email']]);

        $token = $loginResp->json('token');

        $createResp = $this->withToken($token)->postJson('/api/v1/servers', [
            'name' => 'prod-web-01',
            'hostname' => 'web-01.internal',
            'ip_address' => '203.0.113.10',
            'monitored_services' => ['ssh', 'nginx', 'postgresql'],
            'allowed_ports' => [22, 80, 443],
        ]);

        $createResp->assertCreated()
            ->assertJsonPath('data.name', 'prod-web-01')
            ->assertJsonStructure([
                'data' => ['id', 'name', 'status', 'api_key_prefix'],
                'provisioning' => ['api_key', 'install_command'],
            ]);

        $plainKey = (string) $createResp->json('provisioning.api_key');
        $serverId = (string) $createResp->json('data.id');

        $server = Server::query()->findOrFail($serverId);
        $this->assertNotEquals($plainKey, $server->api_key_hash);
        $this->assertEquals(hash('sha256', $plainKey), $server->api_key_hash);
        $this->assertStringContainsString('/api/v1/agent/install.sh', (string) $createResp->json('provisioning.install_command'));
    }

    public function test_agent_ingestion_stores_metrics_detects_security_events_and_triggers_webhook_with_cooldown(): void
    {
        Http::fake([
            'https://hooks.example.test/*' => Http::response(['received' => true], 200),
        ]);

        $keyPair = Server::generateApiKeyPair();
        $server = Server::query()->create([
            'name' => 'prod-sec-01',
            'ip_address' => '198.51.100.25',
            'api_key_hash' => $keyPair['hash'],
            'api_key_prefix' => $keyPair['prefix'],
            'status' => 'offline',
            'monitored_services' => ['ssh', 'nginx', 'postgresql', 'docker'],
            'allowed_ports' => [22, 80, 443],
            'watched_files' => ['/etc/passwd', '/etc/ssh/sshd_config'],
        ]);

        AlertRule::query()->create([
            'name' => 'SSH Brute-Force Alert',
            'metric_type' => 'ssh_bruteforce',
            'operator' => '>',
            'threshold' => 15,
            'duration_minutes' => 1,
            'severity' => 'high',
            'channel_type' => 'n8n',
            'webhook_url' => 'https://hooks.example.test/n8n',
            'cooldown_minutes' => 15,
            'is_active' => true,
        ]);

        $payload = [
            'timestamp' => '2026-12-14T13:50:00+07:00',
            'metrics' => [
                'cpu_usage' => 24.5,
                'ram_usage' => 61.2,
                'disk_usage' => 48.0,
                'load_average' => '0.42, 0.38, 0.31',
                'services' => [
                    'ssh' => 'active',
                    'nginx' => 'active',
                    'postgresql' => 'active',
                    'docker' => 'active',
                ],
            ],
            'security' => [
                'failed_ssh_last_min' => 18,
                'top_attacker_ips' => ['185.220.101.4', '45.155.205.91'],
                'fail2ban_banned_count' => 12,
                'open_ports' => [22, 80, 443, 9001],
                'modified_files' => ['/etc/passwd'],
            ],
        ];

        $resp = $this->withToken($keyPair['plain'])
            ->postJson('/api/v1/agent/ingest', $payload);

        $resp->assertOk()
            ->assertExactJson([
                'status' => 'ok',
                'alerts_triggered' => 1,
                'pending_commands' => [],
            ]);

        $this->assertDatabaseCount('metric_logs', 1);
        $this->assertDatabaseHas('security_events', [
            'server_id' => $server->id,
            'event_type' => 'ssh_bruteforce',
            'source_ip' => '185.220.101.4',
        ]);
        $this->assertDatabaseHas('security_events', [
            'server_id' => $server->id,
            'event_type' => 'new_open_port',
        ]);
        $this->assertDatabaseHas('security_events', [
            'server_id' => $server->id,
            'event_type' => 'file_modified',
            'severity' => 'critical',
        ]);
        $this->assertDatabaseCount('alert_logs', 1);

        // Second ingest immediately should respect 15m cooldown (alerts_triggered = 0)
        $secondResp = $this->withToken($keyPair['plain'])
            ->postJson('/api/v1/agent/ingest', $payload);

        $secondResp->assertOk()
            ->assertExactJson([
                'status' => 'ok',
                'alerts_triggered' => 0,
                'pending_commands' => [],
            ]);
    }

    public function test_sustained_cpu_alert_requires_three_consecutive_breaches(): void
    {
        Http::fake([
            'https://hooks.example.test/*' => Http::response(['ok' => true], 200),
        ]);

        $keyPair = Server::generateApiKeyPair();
        Server::query()->create([
            'name' => 'prod-cpu-node',
            'api_key_hash' => $keyPair['hash'],
            'api_key_prefix' => $keyPair['prefix'],
            'status' => 'online',
            'monitored_services' => ['ssh'],
            'allowed_ports' => [22],
        ]);

        AlertRule::query()->create([
            'name' => 'CPU > 85% for 3m',
            'metric_type' => 'cpu_usage',
            'operator' => '>',
            'threshold' => 85,
            'duration_minutes' => 3,
            'severity' => 'high',
            'channel_type' => 'webhook',
            'webhook_url' => 'https://hooks.example.test/cpu',
            'cooldown_minutes' => 15,
            'is_active' => true,
        ]);

        $makePayload = fn (float $cpu) => [
            'metrics' => [
                'cpu_usage' => $cpu,
                'ram_usage' => 45.0,
                'disk_usage' => 30.0,
                'load_average' => '2.50, 2.10, 1.80',
                'services' => ['ssh' => 'active'],
            ],
            'security' => [
                'failed_ssh_last_min' => 0,
                'top_attacker_ips' => [],
                'fail2ban_banned_count' => 0,
                'open_ports' => [22],
                'modified_files' => [],
            ],
        ];

        $this->withToken($keyPair['plain'])->postJson('/api/v1/agent/ingest', $makePayload(91.0))
            ->assertJsonPath('alerts_triggered', 0);
        $this->withToken($keyPair['plain'])->postJson('/api/v1/agent/ingest', $makePayload(89.5))
            ->assertJsonPath('alerts_triggered', 0);
        $this->withToken($keyPair['plain'])->postJson('/api/v1/agent/ingest', $makePayload(93.2))
            ->assertJsonPath('alerts_triggered', 1);
    }

    public function test_agent_ingest_enforces_five_requests_per_minute_rate_limit(): void
    {
        $keyPair = Server::generateApiKeyPair();
        Server::query()->create([
            'name' => 'rate-limited-node',
            'api_key_hash' => $keyPair['hash'],
            'api_key_prefix' => $keyPair['prefix'],
            'status' => 'online',
            'monitored_services' => ['ssh'],
            'allowed_ports' => [22],
        ]);

        $payload = [
            'metrics' => [
                'cpu_usage' => 12.0,
                'ram_usage' => 30.0,
                'disk_usage' => 25.0,
                'load_average' => '0.10, 0.10, 0.10',
                'services' => ['ssh' => 'active'],
            ],
            'security' => [
                'failed_ssh_last_min' => 0,
                'top_attacker_ips' => [],
                'fail2ban_banned_count' => 0,
                'open_ports' => [22],
                'modified_files' => [],
            ],
        ];

        for ($i = 0; $i < 5; $i++) {
            $this->withToken($keyPair['plain'])->postJson('/api/v1/agent/ingest', $payload)->assertOk();
        }

        $this->withToken($keyPair['plain'])->postJson('/api/v1/agent/ingest', $payload)->assertStatus(429);
    }

    public function test_heartbeat_monitor_and_metric_pruning_commands_work(): void
    {
        Http::fake([
            'https://hooks.example.test/*' => Http::response(['ok' => true], 200),
        ]);

        $keyPair = Server::generateApiKeyPair();
        $server = Server::query()->create([
            'name' => 'stale-server-01',
            'api_key_hash' => $keyPair['hash'],
            'api_key_prefix' => $keyPair['prefix'],
            'status' => 'online',
            'monitored_services' => ['ssh'],
            'last_seen_at' => now()->subMinutes(6),
        ]);

        AlertRule::query()->create([
            'name' => 'Offline > 3m',
            'metric_type' => 'server_offline',
            'operator' => '>',
            'threshold' => 3,
            'duration_minutes' => 1,
            'severity' => 'critical',
            'channel_type' => 'webhook',
            'webhook_url' => 'https://hooks.example.test/offline',
            'cooldown_minutes' => 15,
            'is_active' => true,
        ]);

        MetricLog::query()->create([
            'server_id' => $server->id,
            'cpu_usage' => 10,
            'ram_usage' => 20,
            'disk_usage' => 30,
            'load_average' => '0.10, 0.10, 0.10',
            'services_status' => ['ssh' => 'active'],
            'created_at' => now()->subDays(35),
        ]);
        MetricLog::query()->create([
            'server_id' => $server->id,
            'cpu_usage' => 15,
            'ram_usage' => 25,
            'disk_usage' => 30,
            'load_average' => '0.15, 0.10, 0.10',
            'services_status' => ['ssh' => 'active'],
            'created_at' => now()->subDays(2),
        ]);

        $this->artisan('sentinelpulse:check-heartbeats')->assertSuccessful();

        $this->assertEquals('offline', $server->fresh()->status);
        $this->assertDatabaseHas('security_events', [
            'server_id' => $server->id,
            'event_type' => 'server_offline',
        ]);
        $this->assertEquals(1, AlertLog::query()->count());

        $this->artisan('sentinelpulse:prune-metrics')->assertSuccessful();
        $this->assertEquals(1, MetricLog::query()->count());
    }

    public function test_dashboard_summary_metrics_and_security_event_resolution(): void
    {
        $this->seed();

        $user = User::query()->where('email', 'admin@sentinelpulse.local')->firstOrFail();

        $summary = $this->actingAs($user, 'sanctum')->getJson('/api/v1/dashboard/summary');
        $summary->assertOk()
            ->assertJsonPath('fleet.total', 4)
            ->assertJsonStructure([
                'fleet' => ['total', 'online', 'warning', 'critical', 'offline'],
                'health_averages' => ['cpu_usage', 'ram_usage', 'disk_usage'],
                'security' => ['incidents_24h', 'unresolved_total', 'active_banned_ips'],
                'servers',
                'active_incidents',
            ]);

        $server = Server::query()->firstOrFail();
        $metrics = $this->actingAs($user, 'sanctum')
            ->getJson("/api/v1/servers/{$server->id}/metrics?range=24h");
        $metrics->assertOk()
            ->assertJsonPath('range', '24h')
            ->assertJsonStructure(['summary', 'series']);

        $event = SecurityEvent::query()->where('is_resolved', false)->firstOrFail();
        $resolve = $this->actingAs($user, 'sanctum')
            ->patchJson("/api/v1/security-events/{$event->id}/resolve");
        $resolve->assertOk()
            ->assertJsonPath('data.is_resolved', true);
    }

    public function test_network_monitoring_ingestion_targets_and_http_probe(): void
    {
        Http::fake([
            'https://probe.example.test/*' => Http::response(['status' => 'healthy'], 200),
        ]);

        $keyPair = Server::generateApiKeyPair();
        $server = Server::query()->create([
            'name' => 'net-edge-01',
            'ip_address' => '203.0.113.50',
            'api_key_hash' => $keyPair['hash'],
            'api_key_prefix' => $keyPair['prefix'],
            'status' => 'online',
            'monitored_services' => ['ssh'],
            'allowed_ports' => [22],
        ]);

        $this->withToken($keyPair['plain'])
            ->postJson('/api/v1/agent/ingest', [
                'metrics' => [
                    'cpu_usage' => 18.0,
                    'ram_usage' => 42.0,
                    'disk_usage' => 30.0,
                    'load_average' => '0.20, 0.18, 0.15',
                    'services' => ['ssh' => 'active'],
                ],
                'network' => [
                    'rx_kbps' => 1450.5,
                    'tx_kbps' => 820.25,
                    'errors' => 0,
                    'tcp_established' => 42,
                    'tcp_time_wait' => 7,
                    'interfaces' => [
                        ['name' => 'eth0', 'rx_kbps' => 1450.5, 'tx_kbps' => 820.25, 'errors' => 0],
                    ],
                ],
                'security' => [
                    'failed_ssh_last_min' => 0,
                    'top_attacker_ips' => [],
                    'fail2ban_banned_count' => 0,
                    'open_ports' => [22],
                    'modified_files' => [],
                ],
            ])
            ->assertOk();

        $this->assertDatabaseHas('metric_logs', [
            'server_id' => $server->id,
            'tcp_established' => 42,
            'tcp_time_wait' => 7,
        ]);

        $user = User::factory()->create(['role' => User::ROLE_ADMIN]);
        $createTarget = $this->actingAs($user, 'sanctum')
            ->postJson('/api/v1/network/targets', [
                'name' => 'Edge Health Check',
                'probe_type' => 'http',
                'target_host' => 'https://probe.example.test/health',
                'latency_threshold_ms' => 500,
                'run_initial_probe' => true,
            ]);

        $createTarget->assertCreated()
            ->assertJsonPath('data.status', 'up')
            ->assertJsonPath('data.last_status_code', 200);

        $targetId = (string) $createTarget->json('data.id');

        $this->actingAs($user, 'sanctum')
            ->getJson('/api/v1/network/overview')
            ->assertOk()
            ->assertJsonPath('summary.targets_up', 1)
            ->assertJsonPath('summary.tcp_established', 42);

        $this->actingAs($user, 'sanctum')
            ->getJson("/api/v1/network/targets/{$targetId}/logs?range=24h")
            ->assertOk()
            ->assertJsonPath('summary.uptime_pct', 100);
    }

    public function test_change_password_and_totp_two_factor_authentication_flow(): void
    {
        $user = User::factory()->create([
            'email' => 'secops@sentinelpulse.local',
            'password' => 'OldPassword123!',
        ]);

        // 1. Change password
        $this->actingAs($user, 'sanctum')
            ->postJson('/api/v1/auth/password', [
                'current_password' => 'OldPassword123!',
                'new_password' => 'NewStrongPass456!',
                'new_password_confirmation' => 'NewStrongPass456!',
            ])
            ->assertOk()
            ->assertJsonPath('status', 'password_updated');

        // 2. Setup and confirm 2FA
        $setup = $this->actingAs($user, 'sanctum')
            ->postJson('/api/v1/auth/2fa/setup')
            ->assertOk()
            ->assertJsonStructure(['secret', 'otpauth_uri']);

        $secret = (string) $setup->json('secret');
        $totp = app(\App\Services\TotpService::class);
        $validCode = $totp->calculateCode($secret, (int) floor(time() / 30));

        $this->actingAs($user, 'sanctum')
            ->postJson('/api/v1/auth/2fa/confirm', ['code' => $validCode])
            ->assertOk()
            ->assertJsonPath('user.two_factor_enabled', true);

        // 3. Login without TOTP code prompts requires_2fa
        $this->postJson('/api/v1/auth/login', [
            'email' => 'secops@sentinelpulse.local',
            'password' => 'NewStrongPass456!',
        ])->assertOk()->assertJsonPath('requires_2fa', true);

        // 4. Login with valid TOTP code issues Sanctum token
        $this->postJson('/api/v1/auth/login', [
            'email' => 'secops@sentinelpulse.local',
            'password' => 'NewStrongPass456!',
            'totp_code' => $validCode,
        ])->assertOk()->assertJsonStructure(['token', 'user']);

        // 5. Disable 2FA
        $this->actingAs($user, 'sanctum')
            ->postJson('/api/v1/auth/2fa/disable', ['password' => 'NewStrongPass456!'])
            ->assertOk()
            ->assertJsonPath('user.two_factor_enabled', false);
    }

    public function test_rbac_enforces_admin_operator_and_viewer_permissions(): void
    {
        $admin = User::factory()->create(['role' => User::ROLE_ADMIN]);
        $operator = User::factory()->create(['role' => User::ROLE_OPERATOR]);
        $viewer = User::factory()->create(['role' => User::ROLE_VIEWER]);

        // Viewer can read dashboard & servers
        $this->actingAs($viewer, 'sanctum')->getJson('/api/v1/dashboard/summary')->assertOk();
        $this->actingAs($viewer, 'sanctum')->getJson('/api/v1/servers')->assertOk();

        // Viewer is forbidden from creating/mutating servers or managing users
        $this->actingAs($viewer, 'sanctum')
            ->postJson('/api/v1/servers', ['name' => 'blocked-node'])
            ->assertStatus(403)
            ->assertJsonPath('error.code', 'FORBIDDEN');

        $this->actingAs($viewer, 'sanctum')->getJson('/api/v1/users')->assertStatus(403);

        // Operator can create servers, but cannot manage users
        $this->actingAs($operator, 'sanctum')
            ->postJson('/api/v1/servers', ['name' => 'operator-node'])
            ->assertCreated();

        $this->actingAs($operator, 'sanctum')->getJson('/api/v1/users')->assertStatus(403);

        // Admin can manage users
        $created = $this->actingAs($admin, 'sanctum')
            ->postJson('/api/v1/users', [
                'name' => 'NOC Viewer',
                'email' => 'noc@sentinelpulse.local',
                'role' => User::ROLE_VIEWER,
                'password' => 'ViewerPass123!',
            ])
            ->assertCreated()
            ->assertJsonPath('data.role', 'viewer');

        $newUserId = $created->json('data.id');

        $this->actingAs($admin, 'sanctum')
            ->patchJson("/api/v1/users/{$newUserId}", ['role' => User::ROLE_OPERATOR])
            ->assertOk()
            ->assertJsonPath('data.role', 'operator');

        $this->actingAs($admin, 'sanctum')
            ->deleteJson("/api/v1/users/{$newUserId}")
            ->assertOk();

        // Audit logs recorded user lifecycle and are restricted to admin
        $this->actingAs($operator, 'sanctum')->getJson('/api/v1/activity-logs')->assertStatus(403);
        $this->actingAs($admin, 'sanctum')
            ->getJson('/api/v1/activity-logs')
            ->assertOk()
            ->assertJsonPath('pagination.totalItems', 4);
    }

    public function test_phase2_docker_containers_top_processes_and_remote_ban_ip_flow(): void
    {
        $admin = User::factory()->create(['role' => User::ROLE_ADMIN]);
        $viewer = User::factory()->create(['role' => User::ROLE_VIEWER]);

        $keyPair = Server::generateApiKeyPair();
        $server = Server::query()->create([
            'name' => 'docker-node-01',
            'ip_address' => '10.10.1.50',
            'api_key_hash' => $keyPair['hash'],
            'api_key_prefix' => $keyPair['prefix'],
            'status' => 'online',
            'monitored_services' => ['ssh', 'docker'],
            'allowed_ports' => [22, 80],
        ]);

        // Viewer cannot issue remote mitigation commands
        $this->actingAs($viewer, 'sanctum')
            ->postJson("/api/v1/servers/{$server->id}/commands/ban-ip", ['ip' => '203.0.113.99'])
            ->assertStatus(403);

        // Admin queues ban_ip command
        $banResponse = $this->actingAs($admin, 'sanctum')
            ->postJson("/api/v1/servers/{$server->id}/commands/ban-ip", ['ip' => '203.0.113.99'])
            ->assertCreated()
            ->assertJsonPath('status', 'queued')
            ->assertJsonPath('data.command_type', 'ban_ip')
            ->assertJsonPath('data.target_value', '203.0.113.99');

        $commandId = $banResponse->json('data.id');

        // Agent ingests telemetry with containers + top_processes and receives pending_commands
        $ingestResponse = $this->withHeaders([
            'Authorization' => 'Bearer '.$keyPair['plain'],
        ])->postJson('/api/v1/agent/ingest', [
            'metrics' => [
                'cpu_usage' => 34.5,
                'ram_usage' => 51.2,
                'disk_usage' => 42.0,
                'load_average' => '0.45, 0.38, 0.31',
                'services' => ['ssh' => 'active', 'docker' => 'active'],
                'containers' => [
                    [
                        'id' => 'c1a2b3d4',
                        'name' => 'sentinel-api',
                        'image' => 'php:8.3-fpm',
                        'status' => 'Up 3 days',
                        'cpu_percent' => 4.2,
                        'mem_percent' => 12.5,
                        'mem_usage' => '128MiB / 1GiB',
                    ],
                ],
                'top_processes' => [
                    [
                        'pid' => 1420,
                        'user' => 'www-data',
                        'cpu_percent' => 14.8,
                        'mem_percent' => 3.4,
                        'command' => 'php-fpm: pool www',
                    ],
                ],
            ],
            'security' => [
                'failed_ssh_last_min' => 0,
                'top_attacker_ips' => [],
                'fail2ban_banned_count' => 1,
                'open_ports' => [22, 80],
                'modified_files' => [],
            ],
        ])->assertOk()
            ->assertJsonPath('pending_commands.0.id', $commandId)
            ->assertJsonPath('pending_commands.0.command_type', 'ban_ip')
            ->assertJsonPath('pending_commands.0.target_value', '203.0.113.99');

        // Agent acknowledges executed command
        $this->withHeaders([
            'Authorization' => 'Bearer '.$keyPair['plain'],
        ])->postJson("/api/v1/agent/commands/{$commandId}/ack", [
            'status' => 'executed',
            'output' => 'Banned 203.0.113.99 via ufw',
        ])->assertOk()
            ->assertJsonPath('command.status', 'executed');

        $this->assertDatabaseHas('agent_commands', [
            'id' => $commandId,
            'status' => 'executed',
        ]);

        // Server show returns containers, top_processes, and recent_commands
        $this->actingAs($admin, 'sanctum')
            ->getJson("/api/v1/servers/{$server->id}")
            ->assertOk()
            ->assertJsonPath('data.latest_containers.0.name', 'sentinel-api')
            ->assertJsonPath('data.latest_processes.0.command', 'php-fpm: pool www')
            ->assertJsonPath('recent_commands.0.status', 'executed');
    }

    public function test_phase2_network_target_down_triggers_webhook_alert(): void
    {
        Http::fake([
            'https://down.example.test/*' => Http::response(['error' => 'gateway down'], 503),
            'https://hooks.example.test/net' => Http::response(['ok' => true], 200),
        ]);

        $admin = User::factory()->create(['role' => User::ROLE_ADMIN]);
        $keyPair = Server::generateApiKeyPair();
        $server = Server::query()->create([
            'name' => 'edge-probe-01',
            'ip_address' => '10.10.2.10',
            'api_key_hash' => $keyPair['hash'],
            'api_key_prefix' => $keyPair['prefix'],
            'status' => 'online',
            'monitored_services' => ['ssh'],
            'allowed_ports' => [22],
        ]);

        $target = NetworkTarget::query()->create([
            'server_id' => $server->id,
            'name' => 'Checkout API',
            'probe_type' => 'http',
            'target_host' => 'https://down.example.test/health',
            'interval_seconds' => 60,
            'timeout_ms' => 3000,
            'latency_threshold_ms' => 500,
            'is_active' => true,
        ]);

        AlertRule::query()->create([
            'server_id' => $server->id,
            'name' => 'Probe Down Webhook',
            'metric_type' => 'network_target_down',
            'operator' => '==',
            'threshold' => 1,
            'duration_minutes' => 1,
            'severity' => 'critical',
            'channel_type' => 'webhook',
            'webhook_url' => 'https://hooks.example.test/net',
            'cooldown_minutes' => 15,
            'is_active' => true,
        ]);

        $this->actingAs($admin, 'sanctum')
            ->postJson("/api/v1/network/targets/{$target->id}/probe")
            ->assertOk()
            ->assertJsonPath('data.status', 'down');

        $this->assertDatabaseHas('alert_logs', [
            'server_id' => $server->id,
            'metric_type' => 'network_target_down',
            'status' => 'sent',
        ]);
    }

    public function test_remote_unban_ip_restart_service_and_ssl_expiring_alert(): void
    {
        Http::fake([
            'https://hooks.example.test/ssl' => Http::response(['ok' => true], 200),
        ]);

        $operator = User::factory()->create(['role' => User::ROLE_OPERATOR]);
        $viewer = User::factory()->create(['role' => User::ROLE_VIEWER]);

        $keyPair = Server::generateApiKeyPair();
        $server = Server::query()->create([
            'name' => 'web-edge-02',
            'ip_address' => '10.10.3.20',
            'api_key_hash' => $keyPair['hash'],
            'api_key_prefix' => $keyPair['prefix'],
            'status' => 'online',
            'monitored_services' => ['ssh', 'nginx'],
            'allowed_ports' => [22, 443],
        ]);

        // Viewer forbidden
        $this->actingAs($viewer, 'sanctum')
            ->postJson("/api/v1/servers/{$server->id}/commands/unban-ip", ['ip' => '203.0.113.99'])
            ->assertStatus(403);

        // Unmonitored service rejected
        $this->actingAs($operator, 'sanctum')
            ->postJson("/api/v1/servers/{$server->id}/commands/restart-service", ['service' => 'redis'])
            ->assertStatus(422);

        // Operator queues unban-ip & restart-service
        $this->actingAs($operator, 'sanctum')
            ->postJson("/api/v1/servers/{$server->id}/commands/unban-ip", ['ip' => '203.0.113.99'])
            ->assertCreated()
            ->assertJsonPath('data.command_type', 'unban_ip');

        $this->actingAs($operator, 'sanctum')
            ->postJson("/api/v1/servers/{$server->id}/commands/restart-service", ['service' => 'nginx'])
            ->assertCreated()
            ->assertJsonPath('data.command_type', 'restart_service')
            ->assertJsonPath('data.target_value', 'nginx');

        // Agent receives both pending commands on ingest
        $this->withHeaders([
            'Authorization' => 'Bearer '.$keyPair['plain'],
        ])->postJson('/api/v1/agent/ingest', [
            'metrics' => [
                'cpu_usage' => 15.0,
                'ram_usage' => 30.0,
                'disk_usage' => 25.0,
                'load_average' => '0.10, 0.12, 0.15',
                'services' => ['ssh' => 'active', 'nginx' => 'inactive'],
            ],
            'security' => [
                'failed_ssh_last_min' => 0,
                'top_attacker_ips' => [],
                'fail2ban_banned_count' => 0,
                'open_ports' => [22, 443],
                'modified_files' => [],
            ],
        ])->assertOk()
            ->assertJsonCount(2, 'pending_commands');

        // SSL expiring soon rule evaluation
        $target = NetworkTarget::query()->create([
            'server_id' => $server->id,
            'name' => 'Portal HTTPS',
            'probe_type' => 'http',
            'target_host' => 'https://portal.example.test',
            'interval_seconds' => 60,
            'timeout_ms' => 3000,
            'latency_threshold_ms' => 500,
            'is_active' => true,
        ]);

        AlertRule::query()->create([
            'server_id' => $server->id,
            'name' => 'SSL < 14d',
            'metric_type' => 'ssl_expiring_soon',
            'operator' => '<=',
            'threshold' => 14,
            'duration_minutes' => 1,
            'severity' => 'high',
            'channel_type' => 'webhook',
            'webhook_url' => 'https://hooks.example.test/ssl',
            'cooldown_minutes' => 15,
            'is_active' => true,
        ]);

        $probeLog = NetworkProbeLog::query()->create([
            'network_target_id' => $target->id,
            'status' => 'up',
            'latency_ms' => 42.5,
            'packet_loss' => 0,
            'http_status_code' => 200,
            'ssl_days_remaining' => 5,
            'checked_at' => now(),
        ]);

        $triggered = app(\App\Services\AlertEvaluatorService::class)->evaluateNetworkTarget($target, $probeLog);
        $this->assertEquals(1, $triggered);

        $this->assertDatabaseHas('alert_logs', [
            'server_id' => $server->id,
            'metric_type' => 'ssl_expiring_soon',
            'status' => 'sent',
        ]);
    }

    public function test_security_events_and_activity_logs_export_csv_and_json(): void
    {
        $admin = User::factory()->create(['role' => User::ROLE_ADMIN]);
        $operator = User::factory()->create(['role' => User::ROLE_OPERATOR]);

        $keyPair = Server::generateApiKeyPair();
        $server = Server::query()->create([
            'name' => 'export-node-01',
            'ip_address' => '10.10.4.10',
            'api_key_hash' => $keyPair['hash'],
            'api_key_prefix' => $keyPair['prefix'],
            'status' => 'critical',
            'monitored_services' => ['ssh'],
            'allowed_ports' => [22],
        ]);

        SecurityEvent::query()->create([
            'server_id' => $server->id,
            'event_type' => 'ssh_bruteforce',
            'severity' => 'critical',
            'source_ip' => '198.51.100.77',
            'summary' => '25 failed SSH logins',
            'is_resolved' => false,
            'created_at' => now(),
        ]);

        // Security events export (CSV + JSON)
        $csvRes = $this->actingAs($operator, 'sanctum')
            ->get('/api/v1/security-events/export?format=csv')
            ->assertOk();
        $this->assertStringContainsString('text/csv', (string) $csvRes->headers->get('content-type'));
        $this->assertStringContainsString('198.51.100.77', $csvRes->streamedContent());

        $this->actingAs($operator, 'sanctum')
            ->getJson('/api/v1/security-events/export?format=json')
            ->assertOk()
            ->assertJsonPath('count', 1)
            ->assertJsonPath('data.0.source_ip', '198.51.100.77');

        // Activity logs export is admin-only
        $this->actingAs($operator, 'sanctum')
            ->getJson('/api/v1/activity-logs/export?format=json')
            ->assertStatus(403);

        // Trigger one activity log via user creation
        $this->actingAs($admin, 'sanctum')
            ->postJson('/api/v1/users', [
                'name' => 'Audit Target',
                'email' => 'audit-target@sentinelpulse.local',
                'role' => User::ROLE_VIEWER,
                'password' => 'AuditPass123!',
            ])
            ->assertCreated();

        $auditCsv = $this->actingAs($admin, 'sanctum')
            ->get('/api/v1/activity-logs/export?format=csv')
            ->assertOk();
        $this->assertStringContainsString('user.created', $auditCsv->streamedContent());

        $this->actingAs($admin, 'sanctum')
            ->getJson('/api/v1/activity-logs/export?format=json')
            ->assertOk()
            ->assertJsonPath('count', 1);
    }

    public function test_network_dns_snmp_probes_and_on_demand_diagnostics(): void
    {
        Process::fake(function ($process) {
            $cmd = is_array($process->command) ? implode(' ', $process->command) : (string) $process->command;
            if (str_contains($cmd, 'snmpget')) {
                return Process::result(output: "Cisco IOS Software, C2960X\n45 days, 02:10:00.00\ncore-sw-01.lan");
            }
            if (str_contains($cmd, '1.3.6.1.2.1.2.2.1.2')) {
                return Process::result(output: ".1.3.6.1.2.1.2.2.1.2.1 GigabitEthernet0/0\n.1.3.6.1.2.1.2.2.1.2.2 GigabitEthernet0/1");
            }
            if (str_contains($cmd, '1.3.6.1.2.1.2.2.1.8')) {
                return Process::result(output: ".1.3.6.1.2.1.2.2.1.8.1 1\n.1.3.6.1.2.1.2.2.1.8.2 2");
            }
            if (str_contains($cmd, '1.3.6.1.2.1.2.2.1.5')) {
                return Process::result(output: ".1.3.6.1.2.1.2.2.1.5.1 1000000000\n.1.3.6.1.2.1.2.2.1.5.2 1000000000");
            }
            if (str_contains($cmd, '1.3.6.1.2.1.2.2.1.10')) {
                return Process::result(output: ".1.3.6.1.2.1.2.2.1.10.1 12500000\n.1.3.6.1.2.1.2.2.1.10.2 0");
            }
            if (str_contains($cmd, '1.3.6.1.2.1.2.2.1.16')) {
                return Process::result(output: ".1.3.6.1.2.1.2.2.1.16.1 8400000\n.1.3.6.1.2.1.2.2.1.16.2 0");
            }
            if (str_contains($cmd, 'traceroute')) {
                return Process::result(output: " 1  192.168.1.1  0.452 ms\n 2  1.1.1.1  4.120 ms");
            }

            return Process::result(output: '');
        });

        $operator = User::factory()->create(['role' => User::ROLE_OPERATOR]);
        $viewer = User::factory()->create(['role' => User::ROLE_VIEWER]);

        // Create SNMP target (Cisco switch) & probe it
        $this->actingAs($operator, 'sanctum')
            ->postJson('/api/v1/network/targets', [
                'name' => 'Core Cisco Switch',
                'probe_type' => 'snmp',
                'target_host' => 'public@192.168.1.1',
                'run_initial_probe' => true,
            ])
            ->assertCreated()
            ->assertJsonPath('data.probe_type', 'snmp')
            ->assertJsonPath('data.target_port', 161)
            ->assertJsonPath('data.snmp_snapshot.sys_name', 'core-sw-01.lan')
            ->assertJsonPath('data.snmp_snapshot.interfaces.0.name', 'GigabitEthernet0/0')
            ->assertJsonPath('data.snmp_snapshot.interfaces.0.status', 'up')
            ->assertJsonPath('data.snmp_snapshot.interfaces.1.status', 'down');

        // Create DNS target
        $this->actingAs($operator, 'sanctum')
            ->postJson('/api/v1/network/targets', [
                'name' => 'Primary DNS Check',
                'probe_type' => 'dns',
                'target_host' => 'A:localhost',
            ])
            ->assertCreated()
            ->assertJsonPath('data.probe_type', 'dns');

        // Viewer cannot run diagnostics
        $this->actingAs($viewer, 'sanctum')
            ->postJson('/api/v1/network/diagnostics', [
                'mode' => 'traceroute',
                'host' => '1.1.1.1',
            ])
            ->assertStatus(403);

        // Operator runs traceroute diagnostic
        $this->actingAs($operator, 'sanctum')
            ->postJson('/api/v1/network/diagnostics', [
                'mode' => 'traceroute',
                'host' => '1.1.1.1',
            ])
            ->assertOk()
            ->assertJsonPath('data.mode', 'traceroute')
            ->assertJsonPath('data.host', '1.1.1.1');

        // Operator runs DNS lookup diagnostic
        $this->actingAs($operator, 'sanctum')
            ->postJson('/api/v1/network/diagnostics', [
                'mode' => 'dns',
                'host' => 'localhost',
            ])
            ->assertOk()
            ->assertJsonPath('data.mode', 'dns');

        // Verify invalid host is rejected by validation
        $this->actingAs($operator, 'sanctum')
            ->postJson('/api/v1/network/diagnostics', [
                'mode' => 'traceroute',
                'host' => '1.1.1.1; cat /etc/passwd',
            ])
            ->assertStatus(422);
    }

    public function test_provisioning_install_command_uses_forwarded_tunnel_origin(): void
    {
        $admin = User::factory()->create([
            'role' => User::ROLE_ADMIN,
        ]);

        $response = $this->actingAs($admin, 'sanctum')
            ->withHeaders([
                'X-Forwarded-Host' => 'demo-pulse.trycloudflare.com',
                'X-Forwarded-Proto' => 'https',
            ])
            ->postJson('/api/v1/servers', [
                'name' => 'tunnel-edge-01',
                'ip_address' => '203.0.113.55',
            ]);

        $response->assertCreated();
        $installCommand = (string) $response->json('provisioning.install_command');

        $this->assertStringContainsString(
            'https://demo-pulse.trycloudflare.com/api/v1/agent/install.sh',
            $installCommand
        );
        $this->assertStringContainsString(
            '--api-url "https://demo-pulse.trycloudflare.com"',
            $installCommand
        );
    }

    public function test_ai_anomaly_summary_generates_heuristic_and_llm_recommendations_with_rbac(): void
    {
        $operator = User::factory()->create(['role' => User::ROLE_OPERATOR]);
        $viewer = User::factory()->create(['role' => User::ROLE_VIEWER]);

        $keyPair = Server::generateApiKeyPair();
        $server = Server::query()->create([
            'name' => 'prod-gateway-01',
            'ip_address' => '203.0.113.40',
            'api_key_hash' => $keyPair['hash'],
            'api_key_prefix' => $keyPair['prefix'],
            'status' => 'warning',
            'monitored_services' => ['ssh', 'nginx'],
            'allowed_ports' => [22, 80, 443],
            'latest_security_snapshot' => [
                'unexpected_ports' => [8088],
                'modified_files' => [],
            ],
        ]);

        SecurityEvent::query()->create([
            'server_id' => $server->id,
            'event_type' => 'ssh_bruteforce',
            'severity' => 'high',
            'source_ip' => '45.155.205.91',
            'summary' => 'SSH brute-force burst detected.',
            'payload' => [
                'failed_ssh_last_min' => 24,
                'top_attacker_ips' => ['45.155.205.91'],
                'attempted_usernames' => ['root', 'admin'],
            ],
            'is_resolved' => false,
            'created_at' => now()->subMinutes(10),
        ]);

        // Viewer cannot trigger generation
        $this->actingAs($viewer, 'sanctum')
            ->postJson('/api/v1/security-events/ai-summary', ['window_hours' => 24])
            ->assertStatus(403);

        // Heuristic mode when AI_API_KEY is not configured
        config(['services.ai.api_key' => null]);
        $heuristicResp = $this->actingAs($operator, 'sanctum')
            ->postJson('/api/v1/security-events/ai-summary', ['window_hours' => 24]);

        $heuristicResp->assertCreated()
            ->assertJsonPath('data.provider', 'heuristic')
            ->assertJsonPath('data.risk_level', 'high')
            ->assertJsonPath('ai_configured', false);

        $recs = $heuristicResp->json('data.recommendations');
        $this->assertNotEmpty($recs);
        $this->assertSame('ban_ip', $recs[0]['action_type']);
        $this->assertSame('45.155.205.91', $recs[0]['target_ip']);
        $this->assertStringContainsString('ufw insert 1 deny from 45.155.205.91', (string) $recs[0]['firewall_rule']);

        // Viewer can read cached summary
        $this->actingAs($viewer, 'sanctum')
            ->getJson('/api/v1/security-events/ai-summary')
            ->assertOk()
            ->assertJsonPath('data.provider', 'heuristic');

        // LLM mode via fake OpenAI-compatible response
        config([
            'services.ai.enabled' => true,
            'services.ai.api_key' => 'sk-test-fake',
            'services.ai.api_url' => 'https://llm.example.test/v1/chat/completions',
            'services.ai.model' => 'gpt-4o-mini',
        ]);

        Http::fake([
            'https://llm.example.test/*' => Http::response([
                'choices' => [[
                    'message' => [
                        'content' => json_encode([
                            'risk_level' => 'high',
                            'summary' => 'Coordinated SSH brute-force from 45.155.205.91 plus exposed port 8088 on prod-gateway-01.',
                            'patterns' => [[
                                'category' => 'ssh_bruteforce',
                                'severity' => 'high',
                                'title' => 'Targeted SSH Spray',
                                'detail' => '24 attempts from 45.155.205.91.',
                            ]],
                            'recommendations' => [[
                                'priority' => 'high',
                                'action_type' => 'ban_ip',
                                'title' => 'Block 45.155.205.91',
                                'reason' => 'Repeated SSH brute-force.',
                                'firewall_rule' => 'sudo ufw deny from 45.155.205.91',
                                'target_ip' => '45.155.205.91',
                                'server_id' => $server->id,
                                'server_name' => 'prod-gateway-01',
                            ]],
                        ]),
                    ],
                ]],
            ], 200),
        ]);

        $llmResp = $this->actingAs($operator, 'sanctum')
            ->postJson('/api/v1/security-events/ai-summary', ['window_hours' => 24]);

        $llmResp->assertCreated()
            ->assertJsonPath('data.provider', 'llm')
            ->assertJsonPath('data.model', 'gpt-4o-mini')
            ->assertJsonPath('ai_configured', true);
    }

    public function test_proxmox_agentless_guest_auto_sync_creates_and_updates_servers(): void
    {
        $pveKey = Server::generateApiKeyPair();
        Server::query()->create([
            'name' => 'proxmox-pve-01',
            'ip_address' => '10.62.38.210',
            'api_key_hash' => $pveKey['hash'],
            'api_key_prefix' => $pveKey['prefix'],
            'status' => 'online',
            'monitored_services' => ['ssh'],
            'allowed_ports' => [22],
        ]);

        // Existing full-agent LXC should NOT be duplicated by pve-sync
        $fullKey = Server::generateApiKeyPair();
        Server::query()->create([
            'name' => 'sentinelpulse-lxc',
            'ip_address' => '10.62.38.215',
            'api_key_hash' => $fullKey['hash'],
            'api_key_prefix' => $fullKey['prefix'],
            'status' => 'online',
            'monitored_services' => ['ssh'],
            'allowed_ports' => [22],
        ]);

        $this->withToken($pveKey['plain'])->postJson('/api/v1/agent/ingest', [
            'metrics' => [
                'cpu_usage' => 22.0,
                'ram_usage' => 45.0,
                'disk_usage' => 30.0,
                'load_average' => '0.50, 0.40, 0.30',
                'services' => ['ssh' => 'active'],
            ],
            'security' => [
                'failed_ssh_last_min' => 0,
                'top_attacker_ips' => [],
                'fail2ban_banned_count' => 0,
                'open_ports' => [22],
                'modified_files' => [],
            ],
            'proxmox_guests' => [
                [
                    'vmid' => 101,
                    'type' => 'qemu',
                    'name' => 'web-laravel',
                    'status' => 'running',
                    'cpu_usage' => 18.5,
                    'ram_usage' => 47.7,
                    'disk_usage' => 0.0,
                    'net_rx_kbps' => 120.4,
                    'net_tx_kbps' => 45.2,
                ],
                [
                    'vmid' => 103,
                    'type' => 'lxc',
                    'name' => 'sentinelpulse',
                    'status' => 'running',
                    'cpu_usage' => 5.0,
                    'ram_usage' => 25.0,
                    'disk_usage' => 32.0,
                ],
                [
                    'vmid' => 105,
                    'type' => 'qemu',
                    'name' => 'n8n-learn-automation',
                    'status' => 'stopped',
                    'cpu_usage' => 0.0,
                    'ram_usage' => 0.0,
                    'disk_usage' => 0.0,
                ],
            ],
        ])->assertOk();

        $this->assertDatabaseHas('servers', [
            'name' => 'web-laravel',
            'hostname' => 'pve-qemu-101',
            'api_key_prefix' => 'pve-sync',
            'status' => 'online',
        ]);
        $this->assertDatabaseHas('servers', [
            'name' => 'n8n-learn-automation',
            'hostname' => 'pve-qemu-105',
            'api_key_prefix' => 'pve-sync',
            'status' => 'offline',
        ]);
        // sentinelpulse-lxc must remain a single full-agent record
        $this->assertEquals(0, Server::query()->where('hostname', 'pve-lxc-103')->count());
        $this->assertEquals(4, Server::query()->count());
    }

    public function test_active_directory_endpoints_enforce_rbac_and_validation(): void
    {
        $admin = User::factory()->create(['role' => User::ROLE_ADMIN]);
        $operator = User::factory()->create(['role' => User::ROLE_OPERATOR]);

        $this->mock(\App\Services\ActiveDirectoryService::class, function ($mock): void {
            $mock->shouldReceive('overview')->once()->andReturn([
                'domain' => [
                    'enabled' => true,
                    'connected' => true,
                    'error' => null,
                    'realm' => 'CORP.LOCAL',
                    'netbios' => 'CORP',
                    'base_dn' => 'DC=corp,DC=local',
                    'host' => '10.62.38.216',
                    'port' => 636,
                    'use_tls' => true,
                ],
                'summary' => ['users' => 1, 'enabled_users' => 1, 'locked_users' => 0, 'groups' => 1, 'computers' => 1],
                'users' => [],
                'groups' => [],
                'computers' => [],
            ]);
            $mock->shouldReceive('createUser')->once()->andReturn([
                'dn' => 'CN=Budi Santoso,CN=Users,DC=corp,DC=local',
                'sam_account_name' => 'budi',
                'display_name' => 'Budi Santoso',
                'user_principal_name' => 'budi@corp.local',
            ]);
            $mock->shouldReceive('setUserEnabled')->once()->with('budi', false);
            $mock->shouldReceive('resetPassword')->once()->with('budi', 'NewPass@2026!');
        });

        $this->actingAs($operator, 'sanctum')
            ->getJson('/api/v1/ad/overview')
            ->assertOk()
            ->assertJsonPath('domain.realm', 'CORP.LOCAL');

        // Operator cannot mutate AD users
        $this->actingAs($operator, 'sanctum')
            ->postJson('/api/v1/ad/users', [
                'username' => 'budi',
                'display_name' => 'Budi Santoso',
                'password' => 'StrongPass@2026!',
            ])
            ->assertStatus(403);

        // Admin can create, disable, and reset password
        $this->actingAs($admin, 'sanctum')
            ->postJson('/api/v1/ad/users', [
                'username' => 'budi',
                'display_name' => 'Budi Santoso',
                'password' => 'StrongPass@2026!',
            ])
            ->assertCreated()
            ->assertJsonPath('data.sam_account_name', 'budi');

        $this->actingAs($admin, 'sanctum')
            ->patchJson('/api/v1/ad/users/budi/status', ['enabled' => false])
            ->assertOk()
            ->assertJsonPath('enabled', false);

        $this->actingAs($admin, 'sanctum')
            ->postJson('/api/v1/ad/users/budi/reset-password', ['password' => 'NewPass@2026!'])
            ->assertOk();
    }

    public function test_windows_silent_agent_installer_and_script_endpoints(): void
    {
        $admin = User::factory()->create(['role' => User::ROLE_ADMIN]);

        $createRes = $this->actingAs($admin, 'sanctum')
            ->postJson('/api/v1/servers', [
                'name' => 'pc-finance-01',
                'monitored_services' => ['WinDefend', 'mpssvc'],
            ])
            ->assertCreated();

        $this->assertStringContainsString(
            '/api/v1/agent/install.ps1',
            (string) $createRes->json('provisioning.windows_install_command')
        );

        $this->get('/api/v1/agent/install.ps1')
            ->assertOk()
            ->assertSee('Register-ScheduledTask');

        $this->get('/api/v1/agent/windows-script')
            ->assertOk()
            ->assertSee('Win32_Processor');

        // Auto-enroll endpoint rejects bad token and enrolls with valid token
        $this->postJson('/api/v1/agent/windows/enroll', [
            'enroll_token' => 'wrong-token',
            'hostname' => 'PC-HR-01',
        ])->assertStatus(401);

        $enrollRes = $this->postJson('/api/v1/agent/windows/enroll', [
            'enroll_token' => config('services.ad.enroll_token'),
            'hostname' => 'PC-HR-01',
            'ip_address' => '10.62.38.99',
        ])->assertCreated()
            ->assertJsonStructure(['server_id', 'hostname', 'api_key']);

        $this->assertDatabaseHas('servers', [
            'hostname' => 'PC-HR-01',
            'ip_address' => '10.62.38.99',
        ]);
    }
}
