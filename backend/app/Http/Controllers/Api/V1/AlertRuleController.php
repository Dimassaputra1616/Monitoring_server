<?php

namespace App\Http\Controllers\Api\V1;

use App\Http\Controllers\Controller;
use App\Models\AlertLog;
use App\Models\AlertRule;
use App\Models\Server;
use App\Services\ActivityLogger;
use App\Services\WebhookDispatcherService;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Illuminate\Validation\Rule;

class AlertRuleController extends Controller
{
    private const ALLOWED_METRICS = [
        'cpu_usage',
        'ram_usage',
        'disk_usage',
        'ssh_bruteforce',
        'service_inactive',
        'server_offline',
        'new_open_port',
        'file_modified',
        'network_target_down',
        'network_latency_high',
        'ssl_expiring_soon',
    ];

    public function index(): JsonResponse
    {
        $rules = AlertRule::query()
            ->with('server:id,name,ip_address')
            ->orderByDesc('is_active')
            ->orderBy('name')
            ->get();

        return response()->json([
            'data' => $rules,
        ]);
    }

    public function store(Request $request): JsonResponse
    {
        $validated = $request->validate([
            'server_id' => ['nullable', 'uuid', 'exists:servers,id'],
            'name' => ['required', 'string', 'max:120'],
            'metric_type' => ['required', 'string', Rule::in(self::ALLOWED_METRICS)],
            'operator' => ['nullable', 'string', Rule::in(['>', '>=', '<', '<=', '=='])],
            'threshold' => ['required', 'numeric', 'min:0', 'max:100000'],
            'duration_minutes' => ['nullable', 'integer', 'min:1', 'max:60'],
            'severity' => ['nullable', 'string', Rule::in(['medium', 'high', 'critical'])],
            'channel_type' => ['nullable', 'string', Rule::in(['webhook', 'n8n', 'telegram'])],
            'webhook_url' => ['required', 'url:http,https', 'max:2048'],
            'cooldown_minutes' => ['nullable', 'integer', 'min:0', 'max:1440'],
            'is_active' => ['nullable', 'boolean'],
        ]);

        $rule = AlertRule::query()->create([
            'server_id' => $validated['server_id'] ?? null,
            'name' => $validated['name'],
            'metric_type' => $validated['metric_type'],
            'operator' => $validated['operator'] ?? '>',
            'threshold' => $validated['threshold'],
            'duration_minutes' => $validated['duration_minutes'] ?? 1,
            'severity' => $validated['severity'] ?? 'high',
            'channel_type' => $validated['channel_type'] ?? 'webhook',
            'webhook_url' => $validated['webhook_url'],
            'cooldown_minutes' => $validated['cooldown_minutes'] ?? 15,
            'is_active' => $validated['is_active'] ?? true,
        ]);

        ActivityLogger::record($request, 'alert_rule.created', "Created alert rule {$rule->name}.", 'alert_rule', $rule->id);

        return response()->json([
            'data' => $rule->load('server:id,name,ip_address'),
        ], 201);
    }

    public function update(Request $request, AlertRule $alertRule): JsonResponse
    {
        $validated = $request->validate([
            'server_id' => ['nullable', 'uuid', 'exists:servers,id'],
            'name' => ['sometimes', 'required', 'string', 'max:120'],
            'metric_type' => ['sometimes', 'required', 'string', Rule::in(self::ALLOWED_METRICS)],
            'operator' => ['sometimes', 'string', Rule::in(['>', '>=', '<', '<=', '=='])],
            'threshold' => ['sometimes', 'numeric', 'min:0', 'max:100000'],
            'duration_minutes' => ['sometimes', 'integer', 'min:1', 'max:60'],
            'severity' => ['sometimes', 'string', Rule::in(['medium', 'high', 'critical'])],
            'channel_type' => ['sometimes', 'string', Rule::in(['webhook', 'n8n', 'telegram'])],
            'webhook_url' => ['sometimes', 'required', 'url:http,https', 'max:2048'],
            'cooldown_minutes' => ['sometimes', 'integer', 'min:0', 'max:1440'],
            'is_active' => ['sometimes', 'boolean'],
        ]);

        $alertRule->fill($validated)->save();

        ActivityLogger::record($request, 'alert_rule.updated', "Updated alert rule {$alertRule->name}.", 'alert_rule', $alertRule->id);

        return response()->json([
            'data' => $alertRule->fresh('server:id,name,ip_address'),
        ]);
    }

    public function destroy(Request $request, AlertRule $alertRule): JsonResponse
    {
        $name = $alertRule->name;
        $id = $alertRule->id;
        $alertRule->delete();

        ActivityLogger::record($request, 'alert_rule.deleted', "Deleted alert rule {$name}.", 'alert_rule', $id);

        return response()->json(['status' => 'deleted']);
    }

    public function test(AlertRule $alertRule, WebhookDispatcherService $dispatcher): JsonResponse
    {
        $server = $alertRule->server ?? Server::query()->first();

        if (! $server) {
            return response()->json([
                'error' => [
                    'code' => 'NO_SERVER_AVAILABLE',
                    'message' => 'Tambahkan minimal satu node server sebelum mengirim test webhook.',
                ],
            ], 422);
        }

        $log = $dispatcher->dispatch(
            rule: $alertRule,
            server: $server,
            message: 'Test notification dispatched manually from SentinelPulse Command Center.',
            metricValue: 'TEST_PING',
            context: ['is_test' => true],
        );

        return response()->json([
            'data' => $log,
        ]);
    }

    public function logs(Request $request): JsonResponse
    {
        $pageSize = min(100, max(5, (int) $request->query('pageSize', 25)));
        $paginator = AlertLog::query()
            ->with(['server:id,name,ip_address', 'rule:id,name,severity,channel_type'])
            ->latest('triggered_at')
            ->paginate($pageSize);

        return response()->json([
            'data' => $paginator->items(),
            'pagination' => [
                'page' => $paginator->currentPage(),
                'pageSize' => $paginator->perPage(),
                'totalItems' => $paginator->total(),
                'totalPages' => $paginator->lastPage(),
            ],
        ]);
    }
}
