<?php

return [
    'agent_rate_limit_per_minute' => (int) env('SENTINELPULSE_AGENT_RATE_LIMIT', 5),
    'offline_threshold_minutes' => (int) env('SENTINELPULSE_OFFLINE_MINUTES', 3),
    'metric_retention_days' => (int) env('SENTINELPULSE_RETENTION_DAYS', 30),
    'network_probe_retention_days' => (int) env('SENTINELPULSE_PROBE_RETENTION_DAYS', 14),
    'frontend_url' => env('FRONTEND_URL', 'http://localhost:3000'),
];
