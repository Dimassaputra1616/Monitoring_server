<?php

namespace App\Console\Commands;

use App\Models\NetworkTarget;
use App\Services\NetworkProbeService;
use Illuminate\Console\Command;

class ProbeNetworkTargetsCommand extends Command
{
    protected $signature = 'sentinelpulse:probe-network';

    protected $description = 'Run active ICMP, TCP, and HTTP/SSL network probes for all enabled targets.';

    public function handle(NetworkProbeService $probeService): int
    {
        $now = now();
        $targets = NetworkTarget::query()
            ->where('is_active', true)
            ->get()
            ->filter(function (NetworkTarget $target) use ($now): bool {
                if ($target->last_checked_at === null) {
                    return true;
                }

                $dueAfterSeconds = max(15, ((int) $target->interval_seconds) - 5);

                return $target->last_checked_at->lte($now->copy()->subSeconds($dueAfterSeconds));
            });

        $probed = 0;
        foreach ($targets as $target) {
            $probeService->probe($target);
            $probed++;
        }

        $this->info("Probed {$probed} active network target(s).");

        return self::SUCCESS;
    }
}
