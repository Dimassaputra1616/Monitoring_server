<?php

namespace App\Console\Commands;

use App\Models\MetricLog;
use App\Models\NetworkProbeLog;
use Illuminate\Console\Command;

class PruneMetricLogsCommand extends Command
{
    protected $signature = 'sentinelpulse:prune-metrics {--days= : Override retention period in days}';

    protected $description = 'Prune metric_logs and network_probe_logs older than the configured retention period.';

    public function handle(): int
    {
        $daysOption = $this->option('days');
        $metricRetentionDays = $daysOption !== null
            ? max(1, (int) $daysOption)
            : max(1, (int) config('sentinelpulse.metric_retention_days', 30));

        $probeRetentionDays = $daysOption !== null
            ? max(1, (int) $daysOption)
            : max(1, (int) config('sentinelpulse.network_probe_retention_days', 14));

        $deletedMetrics = MetricLog::query()
            ->where('created_at', '<', now()->subDays($metricRetentionDays))
            ->delete();

        $deletedProbes = NetworkProbeLog::query()
            ->where('checked_at', '<', now()->subDays($probeRetentionDays))
            ->delete();

        $this->info("Pruned {$deletedMetrics} metric_logs (> {$metricRetentionDays}d) and {$deletedProbes} network_probe_logs (> {$probeRetentionDays}d).");

        return self::SUCCESS;
    }
}
