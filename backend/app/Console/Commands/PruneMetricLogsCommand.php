<?php

namespace App\Console\Commands;

use App\Models\MetricLog;
use Illuminate\Console\Command;

class PruneMetricLogsCommand extends Command
{
    protected $signature = 'sentinelpulse:prune-metrics {--days= : Override retention period in days}';

    protected $description = 'Prune metric_logs older than the configured retention period (default: 30 days).';

    public function handle(): int
    {
        $daysOption = $this->option('days');
        $retentionDays = $daysOption !== null
            ? max(1, (int) $daysOption)
            : max(1, (int) config('sentinelpulse.metric_retention_days', 30));

        $cutoff = now()->subDays($retentionDays);

        $deleted = MetricLog::query()
            ->where('created_at', '<', $cutoff)
            ->delete();

        $this->info("Pruned {$deleted} metric_logs rows older than {$retentionDays} days.");

        return self::SUCCESS;
    }
}
