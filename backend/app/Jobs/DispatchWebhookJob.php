<?php

namespace App\Jobs;

use App\Models\AlertLog;
use App\Models\AlertRule;
use App\Models\Server;
use Illuminate\Contracts\Queue\ShouldQueue;
use Illuminate\Foundation\Queue\Queueable;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Str;
use Throwable;

class DispatchWebhookJob implements ShouldQueue
{
    use Queueable;

    public int $tries = 3;

    public int $timeout = 15;

    /**
     * @param  array<string, mixed>  $payload
     * @param  array<string, mixed>  $httpBody
     */
    public function __construct(
        public readonly int $alertRuleId,
        public readonly string $serverId,
        public readonly string $metricType,
        public readonly string $metricValue,
        public readonly string $message,
        public readonly string $webhookUrl,
        public readonly string $severity,
        public readonly array $payload,
        public readonly array $httpBody,
    ) {}

    public function handle(): void
    {
        $status = 'failed';
        $httpCode = null;
        $responseBody = null;

        try {
            $response = Http::timeout(8)
                ->retry(2, 150, throw: false)
                ->withHeaders([
                    'User-Agent' => 'SentinelPulse-WebhookDispatcher/1.0',
                    'X-SentinelPulse-Event' => 'alert.triggered',
                    'X-SentinelPulse-Severity' => $this->severity,
                ])
                ->post($this->webhookUrl, $this->httpBody);

            $httpCode = $response->status();
            $responseBody = Str::limit($response->body(), 2000);
            $status = $response->successful() ? 'sent' : 'failed';
        } catch (Throwable $e) {
            $status = 'failed';
            $responseBody = Str::limit($e->getMessage(), 2000);
        }

        if ($status === 'sent') {
            AlertRule::query()
                ->where('id', $this->alertRuleId)
                ->update(['last_triggered_at' => now()]);
        }

        if (Server::query()->where('id', $this->serverId)->exists()) {
            AlertLog::query()->create([
                'alert_rule_id' => $this->alertRuleId,
                'server_id' => $this->serverId,
                'metric_type' => $this->metricType,
                'metric_value' => $this->metricValue,
                'message' => $this->message,
                'webhook_url' => $this->webhookUrl,
                'status' => $status,
                'http_status_code' => $httpCode,
                'response_body' => $responseBody,
                'payload' => $this->payload,
                'triggered_at' => now(),
            ]);
        }
    }
}
