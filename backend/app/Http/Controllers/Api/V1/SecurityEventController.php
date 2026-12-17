<?php

namespace App\Http\Controllers\Api\V1;

use App\Http\Controllers\Controller;
use App\Models\SecurityAiSummary;
use App\Models\SecurityEvent;
use App\Services\ActivityLogger;
use App\Services\SecurityAiSummaryService;
use Illuminate\Database\Eloquent\Builder;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\StreamedResponse;

class SecurityEventController extends Controller
{
    public function index(Request $request): JsonResponse
    {
        $query = $this->buildFilteredQuery($request);

        $pageSize = min(100, max(5, (int) $request->query('pageSize', 25)));
        $paginator = $query->latest('created_at')->paginate($pageSize);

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

    public function export(Request $request): StreamedResponse|JsonResponse
    {
        $format = strtolower((string) $request->query('format', 'csv'));
        $events = $this->buildFilteredQuery($request)
            ->latest('created_at')
            ->limit(2000)
            ->get();

        $filename = 'sentinelpulse-security-events-'.now()->format('Ymd-His');

        if ($format === 'json') {
            return response()->json([
                'exported_at' => now()->toIso8601String(),
                'count' => $events->count(),
                'data' => $events,
            ], 200, [
                'Content-Disposition' => "attachment; filename=\"{$filename}.json\"",
            ]);
        }

        return response()->streamDownload(function () use ($events): void {
            $handle = fopen('php://output', 'w');
            if ($handle === false) {
                return;
            }
            fputcsv($handle, [
                'ID',
                'Created At',
                'Server',
                'Server IP',
                'Severity',
                'Event Type',
                'Source IP',
                'Summary',
                'Resolved',
                'Resolved At',
            ]);
            foreach ($events as $ev) {
                fputcsv($handle, [
                    $ev->id,
                    $ev->created_at?->toIso8601String() ?? '',
                    $ev->server?->name ?? '',
                    $ev->server?->ip_address ?? '',
                    $ev->severity,
                    $ev->event_type,
                    $ev->source_ip ?? '',
                    $ev->summary,
                    $ev->is_resolved ? 'yes' : 'no',
                    $ev->resolved_at?->toIso8601String() ?? '',
                ]);
            }
            fclose($handle);
        }, "{$filename}.csv", [
            'Content-Type' => 'text/csv; charset=UTF-8',
        ]);
    }

    /**
     * @return Builder<SecurityEvent>
     */
    private function buildFilteredQuery(Request $request): Builder
    {
        $query = SecurityEvent::query()
            ->with('server:id,name,hostname,ip_address,status');

        if ($request->filled('severity')) {
            $severities = array_filter(explode(',', (string) $request->query('severity')));
            $query->whereIn('severity', $severities);
        }

        if ($request->filled('event_type')) {
            $query->where('event_type', (string) $request->query('event_type'));
        }

        if ($request->filled('server_id')) {
            $query->where('server_id', (string) $request->query('server_id'));
        }

        if ($request->has('resolved') && $request->query('resolved') !== 'all') {
            $resolved = filter_var($request->query('resolved'), FILTER_VALIDATE_BOOLEAN, FILTER_NULL_ON_FAILURE);
            if ($resolved !== null) {
                $query->where('is_resolved', $resolved);
            }
        }

        if ($request->filled('search')) {
            $term = (string) $request->query('search');
            $query->where(function ($sub) use ($term): void {
                $sub->where('summary', 'like', "%{$term}%")
                    ->orWhere('source_ip', 'like', "%{$term}%");
            });
        }

        return $query;
    }

    public function resolve(Request $request, SecurityEvent $securityEvent): JsonResponse
    {
        if (! $securityEvent->is_resolved) {
            $securityEvent->update([
                'is_resolved' => true,
                'resolved_at' => now(),
            ]);

            ActivityLogger::record(
                $request,
                'security_event.resolved',
                "Marked security event #{$securityEvent->id} ({$securityEvent->event_type}) as resolved.",
                'security_event',
                $securityEvent->id
            );
        }

        return response()->json([
            'data' => $securityEvent->fresh('server:id,name,hostname,ip_address,status'),
        ]);
    }

    public function latestAiSummary(Request $request, SecurityAiSummaryService $aiService): JsonResponse
    {
        $query = SecurityAiSummary::query()
            ->with(['generator:id,name,email', 'server:id,name,ip_address'])
            ->latest('created_at');

        if ($request->filled('server_id')) {
            $query->where('server_id', (string) $request->query('server_id'));
        }

        $recent = $query->limit(5)->get();

        return response()->json([
            'data' => $recent->first(),
            'history' => $recent,
            'ai_configured' => $aiService->isLlmConfigured(),
        ]);
    }

    public function generateAiSummary(Request $request, SecurityAiSummaryService $aiService): JsonResponse
    {
        $validated = $request->validate([
            'window_hours' => ['sometimes', 'integer', 'min:1', 'max:168'],
            'server_id' => ['nullable', 'uuid', 'exists:servers,id'],
        ]);

        $windowHours = (int) ($validated['window_hours'] ?? 24);
        $serverId = $validated['server_id'] ?? null;

        $summary = $aiService->generate($request->user(), $windowHours, $serverId);

        ActivityLogger::record(
            $request,
            'security.ai_summary_generated',
            "Generated {$summary->provider} anomaly summary ({$windowHours}h window, risk: {$summary->risk_level}).",
            'security_ai_summary',
            $summary->id,
            metadata: ['window_hours' => $windowHours, 'risk_level' => $summary->risk_level, 'provider' => $summary->provider]
        );

        return response()->json([
            'data' => $summary,
            'ai_configured' => $aiService->isLlmConfigured(),
        ], 201);
    }
}
