<?php

namespace App\Http\Controllers\Api\V1;

use App\Http\Controllers\Controller;
use App\Models\NetworkProbeLog;
use App\Models\NetworkTarget;
use App\Models\Server;
use App\Services\ActivityLogger;
use App\Services\NetworkProbeService;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Carbon;
use Illuminate\Validation\Rule;

class NetworkController extends Controller
{
    public function overview(): JsonResponse
    {
        $targets = NetworkTarget::query()
            ->with('server:id,name,ip_address')
            ->orderBy('name')
            ->get();

        $servers = Server::query()
            ->select(['id', 'name', 'ip_address', 'status'])
            ->with('latestMetric')
            ->orderBy('name')
            ->get();

        $activeServers = $servers->where('status', '!=', 'offline');
        $totalRxKbps = round((float) $activeServers->sum(fn (Server $s) => (float) ($s->latestMetric?->net_rx_kbps ?? 0)), 2);
        $totalTxKbps = round((float) $activeServers->sum(fn (Server $s) => (float) ($s->latestMetric?->net_tx_kbps ?? 0)), 2);
        $totalTcpEstablished = (int) $activeServers->sum(fn (Server $s) => (int) ($s->latestMetric?->tcp_established ?? 0));
        $totalTcpTimeWait = (int) $activeServers->sum(fn (Server $s) => (int) ($s->latestMetric?->tcp_time_wait ?? 0));
        $totalNetErrors = (int) $activeServers->sum(fn (Server $s) => (int) ($s->latestMetric?->net_errors ?? 0));

        $probedTargets = $targets->whereNotNull('last_latency_ms');

        $summary = [
            'targets_total' => $targets->count(),
            'targets_up' => $targets->where('status', 'up')->count(),
            'targets_degraded' => $targets->where('status', 'degraded')->count(),
            'targets_down' => $targets->where('status', 'down')->count(),
            'avg_latency_ms' => round((float) ($probedTargets->avg('last_latency_ms') ?? 0), 2),
            'avg_packet_loss' => round((float) ($targets->avg('last_packet_loss') ?? 0), 2),
            'fleet_rx_kbps' => $totalRxKbps,
            'fleet_tx_kbps' => $totalTxKbps,
            'tcp_established' => $totalTcpEstablished,
            'tcp_time_wait' => $totalTcpTimeWait,
            'net_errors' => $totalNetErrors,
        ];

        $serverInterfaces = $servers->map(function (Server $srv) {
            $m = $srv->latestMetric;

            return [
                'server_id' => $srv->id,
                'server_name' => $srv->name,
                'ip_address' => $srv->ip_address,
                'status' => $srv->status,
                'rx_kbps' => (float) ($m?->net_rx_kbps ?? 0),
                'tx_kbps' => (float) ($m?->net_tx_kbps ?? 0),
                'errors' => (int) ($m?->net_errors ?? 0),
                'tcp_established' => (int) ($m?->tcp_established ?? 0),
                'tcp_time_wait' => (int) ($m?->tcp_time_wait ?? 0),
                'interfaces' => $m?->network_interfaces ?? [],
                'updated_at' => $m?->created_at?->toIso8601String(),
            ];
        })->values();

        return response()->json([
            'summary' => $summary,
            'targets' => $targets,
            'server_interfaces' => $serverInterfaces,
        ]);
    }

    public function indexTargets(): JsonResponse
    {
        $targets = NetworkTarget::query()
            ->with('server:id,name,ip_address')
            ->orderBy('name')
            ->get();

        return response()->json(['data' => $targets]);
    }

    public function storeTarget(Request $request, NetworkProbeService $probeService): JsonResponse
    {
        $validated = $request->validate([
            'server_id' => ['nullable', 'uuid', 'exists:servers,id'],
            'name' => ['required', 'string', 'max:120'],
            'probe_type' => ['required', 'string', Rule::in(['icmp', 'tcp', 'http', 'dns', 'snmp'])],
            'target_host' => ['required', 'string', 'max:255'],
            'target_port' => ['nullable', 'integer', 'min:1', 'max:65535'],
            'interval_seconds' => ['nullable', 'integer', 'min:15', 'max:3600'],
            'timeout_ms' => ['nullable', 'integer', 'min:500', 'max:15000'],
            'latency_threshold_ms' => ['nullable', 'numeric', 'min:1', 'max:10000'],
            'is_active' => ['nullable', 'boolean'],
            'run_initial_probe' => ['nullable', 'boolean'],
        ]);

        $target = NetworkTarget::query()->create([
            'server_id' => $validated['server_id'] ?? null,
            'name' => $validated['name'],
            'probe_type' => $validated['probe_type'],
            'target_host' => $validated['target_host'],
            'target_port' => $validated['target_port'] ?? match ($validated['probe_type']) {
                'tcp' => 80,
                'snmp' => 161,
                default => null,
            },
            'interval_seconds' => $validated['interval_seconds'] ?? 60,
            'timeout_ms' => $validated['timeout_ms'] ?? 3000,
            'latency_threshold_ms' => $validated['latency_threshold_ms'] ?? 250,
            'is_active' => $validated['is_active'] ?? true,
            'status' => 'unknown',
        ]);

        if (! empty($validated['run_initial_probe'])) {
            $probeService->probe($target);
        }

        ActivityLogger::record($request, 'network_target.created', "Added network probe {$target->name} ({$target->probe_type}: {$target->target_host}).", 'network_target', $target->id);

        return response()->json([
            'data' => $target->fresh('server:id,name,ip_address'),
        ], 201);
    }

    public function updateTarget(Request $request, NetworkTarget $target): JsonResponse
    {
        $validated = $request->validate([
            'name' => ['sometimes', 'required', 'string', 'max:120'],
            'probe_type' => ['sometimes', 'required', 'string', Rule::in(['icmp', 'tcp', 'http', 'dns', 'snmp'])],
            'target_host' => ['sometimes', 'required', 'string', 'max:255'],
            'target_port' => ['nullable', 'integer', 'min:1', 'max:65535'],
            'timeout_ms' => ['sometimes', 'integer', 'min:500', 'max:15000'],
            'latency_threshold_ms' => ['sometimes', 'numeric', 'min:1', 'max:10000'],
            'is_active' => ['sometimes', 'boolean'],
        ]);

        $target->fill($validated)->save();

        return response()->json([
            'data' => $target->fresh('server:id,name,ip_address'),
        ]);
    }

    public function destroyTarget(Request $request, NetworkTarget $target): JsonResponse
    {
        $name = $target->name;
        $id = $target->id;
        $target->delete();

        ActivityLogger::record($request, 'network_target.deleted', "Deleted network probe {$name}.", 'network_target', $id);

        return response()->json(['status' => 'deleted']);
    }

    public function probeNow(NetworkTarget $target, NetworkProbeService $probeService): JsonResponse
    {
        $log = $probeService->probe($target);

        return response()->json([
            'data' => $target->fresh('server:id,name,ip_address'),
            'probe_log' => $log,
        ]);
    }

    public function runDiagnostic(Request $request, NetworkProbeService $probeService): JsonResponse
    {
        $validated = $request->validate([
            'mode' => ['required', 'string', Rule::in(['dns', 'traceroute'])],
            'host' => ['required', 'string', 'max:253', 'regex:/^[a-zA-Z0-9.:-]+$/'],
        ]);

        $result = $probeService->runDiagnostic($validated['mode'], $validated['host']);

        return response()->json([
            'data' => $result,
        ]);
    }

    public function targetLogs(Request $request, NetworkTarget $target): JsonResponse
    {
        $range = $request->query('range', '24h');
        $since = match ($range) {
            '1h' => now()->subHour(),
            '7d' => now()->subDays(7),
            default => now()->subHours(24),
        };
        $normalizedRange = in_array($range, ['1h', '24h', '7d'], true) ? $range : '24h';

        $baseQuery = NetworkProbeLog::query()
            ->toBase()
            ->where('network_target_id', $target->id)
            ->where('checked_at', '>=', $since);

        $stats = (clone $baseQuery)
            ->selectRaw("COUNT(*) AS samples_count, SUM(CASE WHEN status IN ('up', 'degraded') THEN 1 ELSE 0 END) AS up_count, AVG(latency_ms) AS avg_latency_ms, MAX(latency_ms) AS max_latency_ms, AVG(packet_loss) AS avg_packet_loss")
            ->first();

        $logs = (clone $baseQuery)
            ->orderBy('checked_at')
            ->get([
                'status',
                'latency_ms',
                'packet_loss',
                'checked_at',
            ]);

        $total = (int) ($stats->samples_count ?? 0);
        $upCount = (int) ($stats->up_count ?? 0);
        $uptimePct = $total > 0 ? round(($upCount / $total) * 100, 2) : 0.0;

        $maxPoints = match ($normalizedRange) {
            '1h' => 60,
            '7d' => 180,
            default => 144,
        };
        $step = $total > $maxPoints ? (int) ceil($total / $maxPoints) : 1;

        $series = [];
        foreach ($logs as $index => $l) {
            if ($index % $step === 0 || $index === $total - 1) {
                $series[] = [
                    'timestamp' => $l->checked_at ? Carbon::parse((string) $l->checked_at)->toIso8601String() : null,
                    'status' => $l->status,
                    'latency_ms' => $l->latency_ms !== null ? (float) $l->latency_ms : null,
                    'packet_loss' => (float) $l->packet_loss,
                ];
            }
        }

        return response()->json([
            'target' => $target,
            'range' => $normalizedRange,
            'summary' => [
                'samples_count' => $total,
                'uptime_pct' => $uptimePct,
                'avg_latency_ms' => round((float) ($stats->avg_latency_ms ?? 0), 2),
                'max_latency_ms' => round((float) ($stats->max_latency_ms ?? 0), 2),
                'avg_packet_loss' => round((float) ($stats->avg_packet_loss ?? 0), 2),
            ],
            'series' => $series,
        ]);
    }
}
