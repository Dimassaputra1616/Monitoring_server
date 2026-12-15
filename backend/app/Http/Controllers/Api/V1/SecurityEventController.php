<?php

namespace App\Http\Controllers\Api\V1;

use App\Http\Controllers\Controller;
use App\Models\SecurityEvent;
use App\Services\ActivityLogger;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;

class SecurityEventController extends Controller
{
    public function index(Request $request): JsonResponse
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
}
