<?php

namespace App\Services;

use App\Models\AlertLog;
use App\Models\AlertRule;
use App\Models\Server;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Str;
use Throwable;

class WebhookDispatcherService
{
    /**
     * Dispatch an alert payload to the configured webhook URL (n8n, Telegram, or generic JSON webhook)
     * and persist the delivery audit record in alert_logs.
     *
     * @param  array<string, mixed>  $context
     */
    public function dispatch(
        AlertRule $rule,
        Server $server,
        string $message,
        string $metricValue,
        array $context = [],
    ): AlertLog {
        $payload = [
            'event' => 'sentinelpulse.alert.triggered',
            'timestamp' => now()->toIso8601String(),
            'severity' => $rule->severity,
            'rule' => [
                'id' => $rule->id,
                'name' => $rule->name,
                'metric_type' => $rule->metric_type,
                'operator' => $rule->operator,
                'threshold' => $rule->threshold,
                'duration_minutes' => $rule->duration_minutes,
            ],
            'server' => [
                'id' => $server->id,
                'name' => $server->name,
                'hostname' => $server->hostname,
                'ip_address' => $server->ip_address,
                'status' => $server->status,
            ],
            'metric_value' => $metricValue,
            'message' => $message,
            'text' => $this->formatHumanText($rule, $server, $message, $metricValue),
            'context' => $context,
        ];

        $httpBody = $this->prepareChannelBody($rule, $payload);

        $status = 'failed';
        $httpCode = null;
        $responseBody = null;

        try {
            $response = Http::timeout(8)
                ->retry(2, 150, throw: false)
                ->withHeaders([
                    'User-Agent' => 'SentinelPulse-WebhookDispatcher/1.0',
                    'X-SentinelPulse-Event' => 'alert.triggered',
                    'X-SentinelPulse-Severity' => $rule->severity,
                ])
                ->post($rule->webhook_url, $httpBody);

            $httpCode = $response->status();
            $responseBody = Str::limit($response->body(), 2000);
            $status = $response->successful() ? 'sent' : 'failed';
        } catch (Throwable $e) {
            $status = 'failed';
            $responseBody = Str::limit($e->getMessage(), 2000);
        }

        if ($status === 'sent') {
            $rule->forceFill(['last_triggered_at' => now()])->save();
        }

        return AlertLog::query()->create([
            'alert_rule_id' => $rule->id,
            'server_id' => $server->id,
            'metric_type' => $rule->metric_type,
            'metric_value' => $metricValue,
            'message' => $message,
            'webhook_url' => $rule->webhook_url,
            'status' => $status,
            'http_status_code' => $httpCode,
            'response_body' => $responseBody,
            'payload' => $payload,
            'triggered_at' => now(),
        ]);
    }

    /**
     * @param  array<string, mixed>  $payload
     * @return array<string, mixed>
     */
    private function prepareChannelBody(AlertRule $rule, array $payload): array
    {
        // Support direct Telegram Bot API sendMessage URLs with ?chat_id=...
        if ($rule->channel_type === 'telegram' || str_contains($rule->webhook_url, 'api.telegram.org/bot')) {
            $query = parse_url($rule->webhook_url, PHP_URL_QUERY);
            parse_str((string) $query, $params);

            $telegramPayload = [
                'text' => $payload['text'],
                'disable_web_page_preview' => true,
            ];
            if (! empty($params['chat_id'])) {
                $telegramPayload['chat_id'] = $params['chat_id'];
            }

            return array_merge($payload, $telegramPayload);
        }

        return $payload;
    }

    private function formatHumanText(AlertRule $rule, Server $server, string $message, string $metricValue): string
    {
        $badge = strtoupper($rule->severity);
        $host = $server->ip_address ? "{$server->name} ({$server->ip_address})" : $server->name;

        return "[SentinelPulse {$badge}] {$rule->name}\n"
            ."Server: {$host}\n"
            ."Observed: {$metricValue}\n"
            ."Detail: {$message}";
    }
}
