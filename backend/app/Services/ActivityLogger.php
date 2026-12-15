<?php

namespace App\Services;

use App\Models\ActivityLog;
use App\Models\User;
use Illuminate\Http\Request;
use Illuminate\Support\Str;

class ActivityLogger
{
    /**
     * Record an operator/admin action for security auditing.
     *
     * @param  array<string, mixed>|null  $metadata
     */
    public static function record(
        Request $request,
        string $action,
        string $description,
        ?string $targetType = null,
        string|int|null $targetId = null,
        ?User $actor = null,
        ?string $overrideEmail = null,
        ?array $metadata = null,
    ): ActivityLog {
        $resolvedUser = $actor ?? $request->user();

        return ActivityLog::query()->create([
            'user_id' => $resolvedUser?->id,
            'user_email' => $overrideEmail ?? $resolvedUser?->email,
            'action' => $action,
            'target_type' => $targetType,
            'target_id' => $targetId !== null ? (string) $targetId : null,
            'description' => $description,
            'ip_address' => $request->ip(),
            'user_agent' => Str::limit((string) $request->userAgent(), 500),
            'metadata' => $metadata,
            'created_at' => now(),
        ]);
    }
}
