<?php

namespace App\Http\Controllers\Api\V1;

use App\Http\Controllers\Controller;
use App\Models\ActivityLog;
use Illuminate\Database\Eloquent\Builder;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\StreamedResponse;

class ActivityLogController extends Controller
{
    public function index(Request $request): JsonResponse
    {
        $query = $this->buildFilteredQuery($request);

        $pageSize = min(100, max(10, (int) $request->query('pageSize', 25)));
        $paginator = $query->latest('created_at')->latest('id')->paginate($pageSize);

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
        $logs = $this->buildFilteredQuery($request)
            ->latest('created_at')
            ->latest('id')
            ->limit(2000)
            ->get();

        $filename = 'sentinelpulse-audit-logs-'.now()->format('Ymd-His');

        if ($format === 'json') {
            return response()->json([
                'exported_at' => now()->toIso8601String(),
                'count' => $logs->count(),
                'data' => $logs,
            ], 200, [
                'Content-Disposition' => "attachment; filename=\"{$filename}.json\"",
            ]);
        }

        return response()->streamDownload(function () use ($logs): void {
            $handle = fopen('php://output', 'w');
            if ($handle === false) {
                return;
            }
            fputcsv($handle, [
                'ID',
                'Timestamp',
                'Actor Email',
                'Role',
                'Action',
                'Description',
                'Target Type',
                'Target ID',
                'IP Address',
            ]);
            foreach ($logs as $log) {
                fputcsv($handle, [
                    $log->id,
                    $log->created_at?->toIso8601String() ?? '',
                    $log->user_email ?? $log->user?->email ?? '',
                    $log->user?->role ?? '',
                    $log->action,
                    $log->description,
                    $log->target_type ?? '',
                    $log->target_id ?? '',
                    $log->ip_address ?? '',
                ]);
            }
            fclose($handle);
        }, "{$filename}.csv", [
            'Content-Type' => 'text/csv; charset=UTF-8',
        ]);
    }

    /**
     * @return Builder<ActivityLog>
     */
    private function buildFilteredQuery(Request $request): Builder
    {
        $query = ActivityLog::query()->with('user:id,name,email,role');

        if ($request->filled('action')) {
            $query->where('action', 'like', (string) $request->query('action').'%');
        }

        if ($request->filled('search')) {
            $term = (string) $request->query('search');
            $query->where(function ($sub) use ($term): void {
                $sub->where('description', 'like', "%{$term}%")
                    ->orWhere('user_email', 'like', "%{$term}%")
                    ->orWhere('ip_address', 'like', "%{$term}%");
            });
        }

        return $query;
    }
}
