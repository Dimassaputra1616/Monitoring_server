<?php

namespace App\Console\Commands;

use App\Models\SecurityEvent;
use App\Models\Server;
use App\Services\AlertEvaluatorService;
use Illuminate\Console\Command;

class CheckServerHeartbeatsCommand extends Command
{
    protected $signature = 'sentinelpulse:check-heartbeats';

    protected $description = 'Detect servers without heartbeat for > 3 minutes, mark OFFLINE, and trigger escalation alerts.';

    public function handle(AlertEvaluatorService $alertEvaluator): int
    {
        $thresholdMinutes = max(1, (int) config('sentinelpulse.offline_threshold_minutes', 3));
        $cutoff = now()->subMinutes($thresholdMinutes);

        $staleServers = Server::query()
            ->whereNotNull('last_seen_at')
            ->where('last_seen_at', '<', $cutoff)
            ->get();

        $markedOffline = 0;
        $alertsTriggered = 0;

        foreach ($staleServers as $server) {
            $minutesOffline = (int) max($thresholdMinutes, $server->last_seen_at->diffInMinutes(now()));

            if ($server->status !== 'offline') {
                $server->update(['status' => 'offline']);
                $markedOffline++;

                $hasOpenOfflineEvent = SecurityEvent::query()
                    ->where('server_id', $server->id)
                    ->where('event_type', 'server_offline')
                    ->where('is_resolved', false)
                    ->exists();

                if (! $hasOpenOfflineEvent) {
                    SecurityEvent::query()->create([
                        'server_id' => $server->id,
                        'event_type' => 'server_offline',
                        'severity' => 'critical',
                        'source_ip' => null,
                        'summary' => "Heartbeat lost: server {$server->name} has been unreachable for {$minutesOffline} minutes.",
                        'payload' => [
                            'last_seen_at' => $server->last_seen_at?->toIso8601String(),
                            'minutes_offline' => $minutesOffline,
                        ],
                        'is_resolved' => false,
                    ]);
                }
            }

            $alertsTriggered += $alertEvaluator->evaluateOffline($server, $minutesOffline);
        }

        $this->info("Checked heartbeats: {$markedOffline} newly marked offline, {$alertsTriggered} alerts dispatched.");

        return self::SUCCESS;
    }
}
