<?php

namespace App\Http\Controllers\Api\V1;

use App\Http\Controllers\Controller;
use App\Models\ActivityLog;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;

class ActivityLogController extends Controller
{
    public function index(Request $request): JsonResponse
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
}
