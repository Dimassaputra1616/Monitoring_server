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
        $targets = NetworkTarget::query()
            ->where('is_active', true)
            ->get();

        $probed = 0;
        foreach ($targets as $target) {
            $probeService->probe($target);
            $probed++;
        }

        $this->info("Probed {$probed} active network target(s).");

        return self::SUCCESS;
    }
}
