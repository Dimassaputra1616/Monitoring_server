<?php

namespace App\Http\Controllers\Api\V1;

use App\Http\Controllers\Controller;
use App\Models\AlertLog;
use App\Models\SecurityEvent;
use App\Models\Server;
use Illuminate\Http\JsonResponse;

class DashboardController extends Controller
{
    public function summary(): JsonResponse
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

        $counts = [
            'total' => $servers->count(),
            'online' => $servers->where('status', 'online')->count(),
            'warning' => $servers->where('status', 'warning')->count(),
            'critical' => $servers->where('status', 'critical')->count(),
            'offline' => $servers->where('status', 'offline')->count(),
        ];

        $activeMetrics = $servers
            ->where('status', '!=', 'offline')
            ->pluck('latestMetric')
            ->filter();

        $healthAverages = [
            'cpu_usage' => round((float) ($activeMetrics->avg('cpu_usage') ?? 0), 1),
            'ram_usage' => round((float) ($activeMetrics->avg('ram_usage') ?? 0), 1),
            'disk_usage' => round((float) ($activeMetrics->avg('disk_usage') ?? 0), 1),
        ];

        $totalBannedIps = $servers->sum(
            fn (Server $s) => (int) ($s->latest_security_snapshot['fail2ban_banned_count'] ?? 0)
        );
        $failedSshLastMinFleet = $servers->sum(
            fn (Server $s) => $s->status === 'offline'
                ? 0
                : (int) ($s->latest_security_snapshot['failed_ssh_last_min'] ?? 0)
        );

        $since24h = now()->subHours(24);
        $eventStats = SecurityEvent::query()
            ->toBase()
            ->selectRaw('SUM(CASE WHEN created_at >= ? THEN 1 ELSE 0 END) AS incidents_24h', [$since24h])
            ->selectRaw('SUM(CASE WHEN NOT is_resolved THEN 1 ELSE 0 END) AS unresolved_total')
            ->selectRaw("SUM(CASE WHEN NOT is_resolved AND severity = 'critical' THEN 1 ELSE 0 END) AS critical_unresolved")
            ->selectRaw("SUM(CASE WHEN NOT is_resolved AND severity = 'high' THEN 1 ELSE 0 END) AS high_unresolved")
            ->first();

        $securitySummary = [
            'incidents_24h' => (int) ($eventStats->incidents_24h ?? 0),
            'unresolved_total' => (int) ($eventStats->unresolved_total ?? 0),
            'critical_unresolved' => (int) ($eventStats->critical_unresolved ?? 0),
            'high_unresolved' => (int) ($eventStats->high_unresolved ?? 0),
            'active_banned_ips' => $totalBannedIps,
            'failed_ssh_per_min' => $failedSshLastMinFleet,
        ];

        $recentEvents = SecurityEvent::query()
            ->with('server:id,name,ip_address,status')
            ->where('is_resolved', false)
            ->orderByRaw("CASE severity WHEN 'critical' THEN 1 WHEN 'high' THEN 2 WHEN 'medium' THEN 3 ELSE 4 END")
            ->latest('created_at')
            ->limit(8)
            ->get();

        $recentAlerts = AlertLog::query()
            ->with(['server:id,name', 'rule:id,name,severity'])
            ->latest('triggered_at')
            ->limit(6)
            ->get();

        return response()->json([
            'fleet' => $counts,
            'health_averages' => $healthAverages,
            'security' => $securitySummary,
            'servers' => $servers,
            'active_incidents' => $recentEvents,
            'recent_alerts' => $recentAlerts,
        ]);
    }
}
