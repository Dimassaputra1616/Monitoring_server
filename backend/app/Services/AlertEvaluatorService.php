<?php

namespace App\Services;

use App\Models\AlertLog;
use App\Models\AlertRule;
use App\Models\MetricLog;
use App\Models\NetworkProbeLog;
use App\Models\NetworkTarget;
use App\Models\Server;
use Illuminate\Database\Eloquent\Collection;

class AlertEvaluatorService
{
    public function __construct(
        private readonly WebhookDispatcherService $dispatcher,
    ) {}

    /**
     * Evaluate all active rules applicable to the server after an agent payload is ingested.
     *
     * @param  array<string, mixed>  $metrics
     * @param  array<string, mixed>  $security
     * @param  array{unexpected_ports: list<int>, modified_files: list<string>}  $anomalies
     */
    public function evaluateIngestion(
        Server $server,
        MetricLog $latestLog,
        array $metrics,
        array $security,
        array $anomalies,
    ): int {
        $rules = $this->getApplicableRules($server);
        $triggeredCount = 0;

        foreach ($rules as $rule) {
            $evaluation = $this->evaluateSingleRule($rule, $server, $latestLog, $metrics, $security, $anomalies);
            if (! $evaluation['breached']) {
                continue;
            }

            if ($this->isInCooldown($rule, $server)) {
                continue;
            }

            $dispatched = $this->dispatcher->dispatchQueued(
                rule: $rule,
                server: $server,
                message: $evaluation['message'],
                metricValue: $evaluation['value'],
                context: $evaluation['context'],
            );

            if ($dispatched) {
                $triggeredCount++;
            }
        }

        return $triggeredCount;
    }

    /**
     * Evaluate server_offline rules when a server exceeds the heartbeat timeout.
     */
    public function evaluateOffline(Server $server, int $minutesOffline): int
    {
        $rules = $this->getApplicableRules($server)
            ->where('metric_type', 'server_offline');

        $triggeredCount = 0;

        foreach ($rules as $rule) {
            $requiredMinutes = max(1, (int) ($rule->threshold > 0 ? $rule->threshold : 3));
            if ($minutesOffline < $requiredMinutes) {
                continue;
            }

            if ($this->isInCooldown($rule, $server)) {
                continue;
            }

            $dispatched = $this->dispatcher->dispatchQueued(
                rule: $rule,
                server: $server,
                message: "Server {$server->name} has not sent a heartbeat for {$minutesOffline} minutes.",
                metricValue: "{$minutesOffline}m offline",
                context: [
                    'last_seen_at' => $server->last_seen_at?->toIso8601String(),
                    'minutes_offline' => $minutesOffline,
                ],
            );

            if ($dispatched) {
                $triggeredCount++;
            }
        }

        return $triggeredCount;
    }

    /**
     * Evaluate network_target_down and network_latency_high rules after a network probe completes.
     */
    public function evaluateNetworkTarget(NetworkTarget $target, NetworkProbeLog $probeLog): int
    {
        $rules = AlertRule::query()
            ->where('is_active', true)
            ->whereIn('metric_type', ['network_target_down', 'network_latency_high', 'ssl_expiring_soon'])
            ->where(function ($query) use ($target): void {
                $query->whereNull('server_id');
                if ($target->server_id) {
                    $query->orWhere('server_id', $target->server_id);
                }
            })
            ->get();

        if ($rules->isEmpty()) {
            return 0;
        }

        $subjectServer = $target->server ?? new Server([
            'id' => $target->id,
            'name' => $target->name,
            'hostname' => $target->target_host,
            'ip_address' => $target->target_host,
            'status' => $target->status,
        ]);

        $triggeredCount = 0;

        foreach ($rules as $rule) {
            $breached = false;
            $metricValue = '';
            $message = '';

            if ($rule->metric_type === 'network_target_down' && $probeLog->status === 'down') {
                $breached = true;
                $metricValue = 'DOWN';
                $detail = $probeLog->error_message ? " ({$probeLog->error_message})" : '';
                $message = "Network probe {$target->name} ({$target->probe_type}://{$target->target_host}) is DOWN{$detail}.";
            } elseif (
                $rule->metric_type === 'network_latency_high'
                && $probeLog->latency_ms !== null
            ) {
                $threshold = $rule->threshold > 0 ? $rule->threshold : $target->latency_threshold_ms;
                if ($probeLog->latency_ms > $threshold) {
                    $breached = true;
                    $metricValue = round($probeLog->latency_ms, 1).' ms';
                    $message = "Network probe {$target->name} latency {$metricValue} exceeded {$threshold} ms.";
                }
            } elseif (
                $rule->metric_type === 'ssl_expiring_soon'
                && $probeLog->ssl_days_remaining !== null
            ) {
                $threshold = $rule->threshold > 0 ? (int) $rule->threshold : 14;
                if ($probeLog->ssl_days_remaining <= $threshold) {
                    $breached = true;
                    $metricValue = "{$probeLog->ssl_days_remaining}d left";
                    $message = "SSL certificate for {$target->name} ({$target->target_host}) expires in {$probeLog->ssl_days_remaining} days (threshold <= {$threshold} days).";
                }
            }

            if (! $breached) {
                continue;
            }

            $inCooldown = $subjectServer->exists
                ? $this->isInCooldown($rule, $subjectServer)
                : ($rule->cooldown_minutes > 0
                    && $rule->last_triggered_at !== null
                    && $rule->last_triggered_at->gte(now()->subMinutes($rule->cooldown_minutes)));

            if ($inCooldown) {
                continue;
            }

            $dispatched = $this->dispatcher->dispatchQueued(
                rule: $rule,
                server: $subjectServer,
                message: $message,
                metricValue: $metricValue,
                context: [
                    'network_target_id' => $target->id,
                    'probe_type' => $target->probe_type,
                    'target_host' => $target->target_host,
                    'latency_ms' => $probeLog->latency_ms,
                    'status' => $probeLog->status,
                ],
            );

            if ($dispatched) {
                $triggeredCount++;
            }
        }

        return $triggeredCount;
    }

    /**
     * @return Collection<int, AlertRule>
     */
    private function getApplicableRules(Server $server): Collection
    {
        return AlertRule::query()
            ->where('is_active', true)
            ->where(function ($query) use ($server): void {
                $query->whereNull('server_id')
                    ->orWhere('server_id', $server->id);
            })
            ->get();
    }

    private function isInCooldown(AlertRule $rule, Server $server): bool
    {
        if ($rule->cooldown_minutes <= 0) {
            return false;
        }

        return AlertLog::query()
            ->where('alert_rule_id', $rule->id)
            ->where('server_id', $server->id)
            ->where('status', 'sent')
            ->where('triggered_at', '>=', now()->subMinutes($rule->cooldown_minutes))
            ->exists();
    }

    /**
     * @param  array<string, mixed>  $metrics
     * @param  array<string, mixed>  $security
     * @param  array{unexpected_ports: list<int>, modified_files: list<string>}  $anomalies
     * @return array{breached: bool, value: string, message: string, context: array<string, mixed>}
     */
    private function evaluateSingleRule(
        AlertRule $rule,
        Server $server,
        MetricLog $latestLog,
        array $metrics,
        array $security,
        array $anomalies,
    ): array {
        $notBreached = ['breached' => false, 'value' => '', 'message' => '', 'context' => []];

        return match ($rule->metric_type) {
            'cpu_usage', 'ram_usage', 'disk_usage' => $this->evaluateResourceMetric($rule, $server, $latestLog),
            'ssh_bruteforce' => $this->evaluateSshBruteforce($rule, $security),
            'service_inactive' => $this->evaluateServiceInactive($server, $metrics),
            'new_open_port' => $this->evaluateNewOpenPort($anomalies['unexpected_ports']),
            'file_modified' => $this->evaluateFileModified($anomalies['modified_files']),
            default => $notBreached,
        };
    }

    /**
     * @return array{breached: bool, value: string, message: string, context: array<string, mixed>}
     */
    private function evaluateResourceMetric(AlertRule $rule, Server $server, MetricLog $latestLog): array
    {
        $column = $rule->metric_type;
        $duration = max(1, $rule->duration_minutes);

        if ($duration === 1) {
            $val = (float) $latestLog->{$column};
            if (! $this->compare($val, $rule->operator, (float) $rule->threshold)) {
                return ['breached' => false, 'value' => '', 'message' => '', 'context' => []];
            }

            $label = strtoupper(str_replace('_usage', '', $column));

            return [
                'breached' => true,
                'value' => number_format($val, 1).'%',
                'message' => "{$label} usage reached ".number_format($val, 1)."% (threshold {$rule->operator} {$rule->threshold}%).",
                'context' => ['samples' => [$val]],
            ];
        }

        // Consecutive window check (e.g. CPU > 85% for 3 consecutive minutes)
        $recentLogs = MetricLog::query()
            ->where('server_id', $server->id)
            ->where('created_at', '>=', now()->subMinutes($duration + 3))
            ->orderByDesc('created_at')
            ->orderByDesc('id')
            ->limit($duration)
            ->get();

        if ($recentLogs->count() < $duration) {
            return ['breached' => false, 'value' => '', 'message' => '', 'context' => []];
        }

        $samples = [];
        foreach ($recentLogs as $log) {
            $sampleVal = (float) $log->{$column};
            if (! $this->compare($sampleVal, $rule->operator, (float) $rule->threshold)) {
                return ['breached' => false, 'value' => '', 'message' => '', 'context' => []];
            }
            $samples[] = $sampleVal;
        }

        $latestVal = (float) $latestLog->{$column};
        $label = strtoupper(str_replace('_usage', '', $column));

        return [
            'breached' => true,
            'value' => number_format($latestVal, 1).'%',
            'message' => "{$label} usage stayed {$rule->operator} {$rule->threshold}% for {$duration} consecutive intervals (current: ".number_format($latestVal, 1).'%).',
            'context' => ['samples' => $samples, 'duration_minutes' => $duration],
        ];
    }

    /**
     * @param  array<string, mixed>  $security
     * @return array{breached: bool, value: string, message: string, context: array<string, mixed>}
     */
    private function evaluateSshBruteforce(AlertRule $rule, array $security): array
    {
        $failedCount = (int) ($security['failed_ssh_last_min'] ?? 0);
        if (! $this->compare((float) $failedCount, $rule->operator, (float) $rule->threshold)) {
            return ['breached' => false, 'value' => '', 'message' => '', 'context' => []];
        }

        $topIps = array_slice((array) ($security['top_attacker_ips'] ?? []), 0, 5);
        $ipSummary = count($topIps) > 0 ? ' Top IPs: '.implode(', ', $topIps) : '';

        return [
            'breached' => true,
            'value' => "{$failedCount} failed logins/min",
            'message' => "Detected {$failedCount} failed SSH login attempts in the last minute (threshold {$rule->operator} {$rule->threshold}).{$ipSummary}",
            'context' => [
                'failed_ssh_last_min' => $failedCount,
                'top_attacker_ips' => $topIps,
            ],
        ];
    }

    /**
     * @param  array<string, mixed>  $metrics
     * @return array{breached: bool, value: string, message: string, context: array<string, mixed>}
     */
    private function evaluateServiceInactive(Server $server, array $metrics): array
    {
        $services = (array) ($metrics['services'] ?? []);
        $monitored = $server->monitored_services ?? array_keys($services);
        $downServices = [];

        foreach ($monitored as $svc) {
            if (! array_key_exists($svc, $services)) {
                continue;
            }
            $state = strtolower((string) $services[$svc]);
            if (in_array($state, ['inactive', 'failed', 'dead'], true)) {
                $downServices[$svc] = $state;
            }
        }

        if (count($downServices) === 0) {
            return ['breached' => false, 'value' => '', 'message' => '', 'context' => []];
        }

        $names = implode(', ', array_keys($downServices));

        return [
            'breached' => true,
            'value' => $names,
            'message' => "Critical monitored service(s) down: {$names}.",
            'context' => ['down_services' => $downServices],
        ];
    }

    /**
     * @param  list<int>  $unexpectedPorts
     * @return array{breached: bool, value: string, message: string, context: array<string, mixed>}
     */
    private function evaluateNewOpenPort(array $unexpectedPorts): array
    {
        if (count($unexpectedPorts) === 0) {
            return ['breached' => false, 'value' => '', 'message' => '', 'context' => []];
        }

        $portList = implode(', ', $unexpectedPorts);

        return [
            'breached' => true,
            'value' => "Ports: {$portList}",
            'message' => "Unapproved listening port(s) detected outside baseline: {$portList}.",
            'context' => ['unexpected_ports' => $unexpectedPorts],
        ];
    }

    /**
     * @param  list<string>  $modifiedFiles
     * @return array{breached: bool, value: string, message: string, context: array<string, mixed>}
     */
    private function evaluateFileModified(array $modifiedFiles): array
    {
        if (count($modifiedFiles) === 0) {
            return ['breached' => false, 'value' => '', 'message' => '', 'context' => []];
        }

        $filesList = implode(', ', $modifiedFiles);

        return [
            'breached' => true,
            'value' => count($modifiedFiles).' file(s) altered',
            'message' => "File integrity mismatch (SHA-256) detected on: {$filesList}.",
            'context' => ['modified_files' => $modifiedFiles],
        ];
    }

    private function compare(float $actual, string $operator, float $threshold): bool
    {
        return match ($operator) {
            '>=' => $actual >= $threshold,
            '<' => $actual < $threshold,
            '<=' => $actual <= $threshold,
            '==', '=' => abs($actual - $threshold) < 0.0001,
            default => $actual > $threshold,
        };
    }
}
