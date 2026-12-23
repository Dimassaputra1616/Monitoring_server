<?php

namespace App\Http\Controllers\Api\V1;

use App\Http\Controllers\Controller;
use App\Models\AgentCommand;
use App\Models\MetricLog;
use App\Models\Server;
use App\Services\ActivityLogger;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Carbon;

class ServerController extends Controller
{
    public function index(): JsonResponse
    {
        $servers = Server::query()
            ->with('latestMetric')
            ->withCount([
                'securityEvents as unresolved_events_count' => fn ($q) => $q->where('is_resolved', false),
            ])
            ->orderBy('name')
            ->get()
            ->each(fn (Server $s) => $s->makeHidden([
                'baseline_file_hashes',
                'latest_containers',
                'latest_processes',
            ]));

        return response()->json([
            'data' => $servers,
        ]);
    }

    public function store(Request $request): JsonResponse
    {
        $validated = $request->validate([
            'name' => ['required', 'string', 'max:100'],
            'hostname' => ['nullable', 'string', 'max:150'],
            'ip_address' => ['nullable', 'ip'],
            'monitored_services' => ['nullable', 'array', 'min:1'],
            'monitored_services.*' => ['string', 'max:50'],
            'allowed_ports' => ['nullable', 'array'],
            'allowed_ports.*' => ['integer', 'min:1', 'max:65535'],
            'watched_files' => ['nullable', 'array'],
            'watched_files.*' => ['string', 'max:500'],
        ]);

        $keyPair = Server::generateApiKeyPair();
        $services = $validated['monitored_services'] ?? ['ssh', 'nginx', 'postgresql', 'docker'];
        $watchedFiles = $validated['watched_files'] ?? ['/etc/passwd', '/etc/ssh/sshd_config'];

        $server = Server::query()->create([
            'name' => $validated['name'],
            'hostname' => $validated['hostname'] ?? null,
            'ip_address' => $validated['ip_address'] ?? null,
            'api_key_hash' => $keyPair['hash'],
            'api_key_prefix' => $keyPair['prefix'],
            'status' => 'offline',
            'monitored_services' => array_values($services),
            'allowed_ports' => isset($validated['allowed_ports'])
                ? array_values(array_unique(array_map('intval', $validated['allowed_ports'])))
                : null,
            'watched_files' => array_values($watchedFiles),
        ]);

        ActivityLogger::record($request, 'server.created', "Provisioned server node {$server->name}.", 'server', $server->id);

        return response()->json([
            'data' => $server,
            'provisioning' => $this->buildProvisioningInfo($request, $server, $keyPair['plain']),
        ], 201);
    }

    public function show(Server $server): JsonResponse
    {
        $server->load('latestMetric');
        $server->loadCount([
            'securityEvents as unresolved_events_count' => fn ($q) => $q->where('is_resolved', false),
        ]);

        $recentEvents = $server->securityEvents()
            ->latest('created_at')
            ->limit(15)
            ->get();

        $recentCommands = $server->commands()
            ->with('issuer:id,name,email')
            ->latest('created_at')
            ->limit(15)
            ->get();

        return response()->json([
            'data' => $server,
            'recent_security_events' => $recentEvents,
            'recent_commands' => $recentCommands,
        ]);
    }

    public function banIp(Request $request, Server $server): JsonResponse
    {
        $validated = $request->validate([
            'ip' => ['required', 'ip'],
        ]);

        $command = AgentCommand::query()->create([
            'server_id' => $server->id,
            'issued_by_user_id' => $request->user()?->id,
            'command_type' => 'ban_ip',
            'target_value' => $validated['ip'],
            'status' => 'pending',
        ]);

        ActivityLogger::record(
            $request,
            'server.ban_ip_queued',
            "Queued remote IP ban for {$validated['ip']} on {$server->name}.",
            'server',
            $server->id,
            metadata: ['ip' => $validated['ip'], 'command_id' => $command->id],
        );

        return response()->json([
            'status' => 'queued',
            'data' => $command->load('issuer:id,name,email'),
        ], 201);
    }

    public function unbanIp(Request $request, Server $server): JsonResponse
    {
        $validated = $request->validate([
            'ip' => ['required', 'ip'],
        ]);

        $command = AgentCommand::query()->create([
            'server_id' => $server->id,
            'issued_by_user_id' => $request->user()?->id,
            'command_type' => 'unban_ip',
            'target_value' => $validated['ip'],
            'status' => 'pending',
        ]);

        ActivityLogger::record(
            $request,
            'server.unban_ip_queued',
            "Queued remote IP unban for {$validated['ip']} on {$server->name}.",
            'server',
            $server->id,
            metadata: ['ip' => $validated['ip'], 'command_id' => $command->id],
        );

        return response()->json([
            'status' => 'queued',
            'data' => $command->load('issuer:id,name,email'),
        ], 201);
    }

    public function restartService(Request $request, Server $server): JsonResponse
    {
        $validated = $request->validate([
            'service' => ['required', 'string', 'max:50', 'regex:/^[a-zA-Z0-9][a-zA-Z0-9_.@-]{0,49}$/'],
        ]);

        $allowedServices = array_map('strval', (array) ($server->monitored_services ?? []));
        if (! in_array($validated['service'], $allowedServices, true)) {
            return response()->json([
                'message' => "Service {$validated['service']} is not in monitored_services for this server.",
            ], 422);
        }

        $command = AgentCommand::query()->create([
            'server_id' => $server->id,
            'issued_by_user_id' => $request->user()?->id,
            'command_type' => 'restart_service',
            'target_value' => $validated['service'],
            'status' => 'pending',
        ]);

        ActivityLogger::record(
            $request,
            'server.restart_service_queued',
            "Queued remote service restart for {$validated['service']} on {$server->name}.",
            'server',
            $server->id,
            metadata: ['service' => $validated['service'], 'command_id' => $command->id],
        );

        return response()->json([
            'status' => 'queued',
            'data' => $command->load('issuer:id,name,email'),
        ], 201);
    }

    public function sshAudit(Request $request, Server $server): JsonResponse
    {
        $validated = $request->validate([
            'ssh_user' => ['required', 'string', 'max:64'],
            'host' => ['required', 'string', 'max:255'],
            'port' => ['required', 'integer', 'min:1', 'max:65535'],
        ]);

        ActivityLogger::record(
            $request,
            'server.web_ssh_opened',
            "Opened Web SSH session as {$validated['ssh_user']}@{$validated['host']}:{$validated['port']} on {$server->name}.",
            'server',
            $server->id,
            metadata: $validated,
        );

        return response()->json(['status' => 'logged']);
    }

    public function update(Request $request, Server $server): JsonResponse
    {
        $validated = $request->validate([
            'name' => ['sometimes', 'required', 'string', 'max:100'],
            'hostname' => ['nullable', 'string', 'max:150'],
            'ip_address' => ['nullable', 'ip'],
            'monitored_services' => ['sometimes', 'array', 'min:1'],
            'monitored_services.*' => ['string', 'max:50'],
            'allowed_ports' => ['nullable', 'array'],
            'allowed_ports.*' => ['integer', 'min:1', 'max:65535'],
            'watched_files' => ['nullable', 'array'],
            'watched_files.*' => ['string', 'max:500'],
            'approve_current_ports' => ['sometimes', 'boolean'],
        ]);

        if (! empty($validated['approve_current_ports'])) {
            $currentPorts = $server->latest_security_snapshot['open_ports'] ?? [];
            $validated['allowed_ports'] = array_values(array_unique(array_map('intval', (array) $currentPorts)));
            $snapshot = $server->latest_security_snapshot ?? [];
            $snapshot['unexpected_ports'] = [];
            $server->latest_security_snapshot = $snapshot;
        }
        unset($validated['approve_current_ports']);

        if (array_key_exists('allowed_ports', $validated) && is_array($validated['allowed_ports'])) {
            $ports = array_values(array_unique(array_map('intval', $validated['allowed_ports'])));
            sort($ports);
            $validated['allowed_ports'] = $ports;
        }

        $server->fill($validated)->save();

        ActivityLogger::record($request, 'server.updated', "Updated server configuration for {$server->name}.", 'server', $server->id);

        return response()->json([
            'data' => $server->fresh('latestMetric'),
        ]);
    }

    public function destroy(Request $request, Server $server): JsonResponse
    {
        $name = $server->name;
        $id = $server->id;
        $server->delete();

        ActivityLogger::record($request, 'server.deleted', "Deleted server node {$name}.", 'server', $id);

        return response()->json(['status' => 'deleted']);
    }

    public function rotateKey(Request $request, Server $server): JsonResponse
    {
        $keyPair = Server::generateApiKeyPair();

        $server->update([
            'api_key_hash' => $keyPair['hash'],
            'api_key_prefix' => $keyPair['prefix'],
        ]);

        ActivityLogger::record($request, 'server.key_rotated', "Rotated agent API key for {$server->name}.", 'server', $server->id);

        return response()->json([
            'data' => $server,
            'provisioning' => $this->buildProvisioningInfo($request, $server, $keyPair['plain']),
        ]);
    }

    public function metrics(Request $request, Server $server): JsonResponse
    {
        $range = $request->query('range', '24h');
        $since = match ($range) {
            '1h' => now()->subHour(),
            '7d' => now()->subDays(7),
            default => now()->subHours(24),
        };
        $normalizedRange = in_array($range, ['1h', '24h', '7d'], true) ? $range : '24h';

        $baseQuery = MetricLog::query()
            ->toBase()
            ->where('server_id', $server->id)
            ->where('created_at', '>=', $since);

        $stats = (clone $baseQuery)
            ->selectRaw('COUNT(*) AS samples_count, AVG(cpu_usage) AS avg_cpu, MAX(cpu_usage) AS max_cpu, AVG(ram_usage) AS avg_ram, MAX(ram_usage) AS max_ram')
            ->first();

        $latestDisk = (clone $baseQuery)
            ->orderByDesc('created_at')
            ->orderByDesc('id')
            ->limit(1)
            ->value('disk_usage');

        $logs = (clone $baseQuery)
            ->orderBy('created_at')
            ->get([
                'id',
                'cpu_usage',
                'ram_usage',
                'disk_usage',
                'swap_usage',
                'load_average',
                'net_rx_kbps',
                'net_tx_kbps',
                'tcp_established',
                'created_at',
            ]);

        $maxPoints = match ($normalizedRange) {
            '1h' => 60,
            '7d' => 168,
            default => 144,
        };

        $total = (int) ($stats->samples_count ?? 0);
        $step = $total > $maxPoints ? (int) ceil($total / $maxPoints) : 1;

        $series = [];
        foreach ($logs as $index => $log) {
            if ($index % $step === 0 || $index === $total - 1) {
                $series[] = [
                    'timestamp' => $log->created_at ? Carbon::parse((string) $log->created_at)->toIso8601String() : null,
                    'cpu_usage' => (float) $log->cpu_usage,
                    'ram_usage' => (float) $log->ram_usage,
                    'disk_usage' => (float) $log->disk_usage,
                    'swap_usage' => (float) $log->swap_usage,
                    'load_average' => $log->load_average,
                    'net_rx_kbps' => (float) $log->net_rx_kbps,
                    'net_tx_kbps' => (float) $log->net_tx_kbps,
                    'tcp_established' => (int) $log->tcp_established,
                ];
            }
        }

        return response()->json([
            'server_id' => $server->id,
            'range' => $normalizedRange,
            'summary' => [
                'samples_count' => $total,
                'avg_cpu' => round((float) ($stats->avg_cpu ?? 0), 1),
                'max_cpu' => round((float) ($stats->max_cpu ?? 0), 1),
                'avg_ram' => round((float) ($stats->avg_ram ?? 0), 1),
                'max_ram' => round((float) ($stats->max_ram ?? 0), 1),
                'latest_disk' => round((float) ($latestDisk ?? 0), 1),
            ],
            'series' => $series,
        ]);
    }

    /**
     * @return array{api_key: string, api_key_prefix: string, install_command: string, windows_install_command: string}
     */
    private function buildProvisioningInfo(Request $request, Server $server, string $plainKey): array
    {
        $baseUrl = $this->resolvePublicBaseUrl($request);
        $servicesCsv = implode(',', $server->monitored_services ?? ['ssh', 'nginx', 'postgresql', 'docker']);
        $watchCsv = implode(',', $server->watched_files ?? ['/etc/passwd', '/etc/ssh/sshd_config']);

        $installCommand = sprintf(
            'curl -fsSL %s/api/v1/agent/install.sh | sudo bash -s -- --api-url "%s" --api-key "%s" --services "%s" --watch-files "%s"',
            $baseUrl,
            $baseUrl,
            $plainKey,
            $servicesCsv,
            $watchCsv,
        );

        $windowsInstallCommand = sprintf(
            'powershell -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -Command "$env:SP_URL=\'%s\';$env:SP_KEY=\'%s\';$env:SP_SERVICES=\'%s\';irm \'%s/api/v1/agent/install.ps1\'|iex"',
            $baseUrl,
            $plainKey,
            $servicesCsv,
            $baseUrl,
        );

        return [
            'api_key' => $plainKey,
            'api_key_prefix' => $server->api_key_prefix,
            'install_command' => $installCommand,
            'windows_install_command' => $windowsInstallCommand,
        ];
    }

    private function resolvePublicBaseUrl(Request $request): string
    {
        if ($request->headers->has('X-Forwarded-Host')) {
            return rtrim($request->getSchemeAndHttpHost(), '/');
        }

        $configured = rtrim((string) config('app.url', ''), '/');
        $parsedHost = parse_url($configured, PHP_URL_HOST);

        if ($configured !== '' && ! in_array($parsedHost, ['localhost', '127.0.0.1', 'backend', null], true)) {
            return $configured;
        }

        return rtrim($request->getSchemeAndHttpHost(), '/');
    }
}
