<?php

namespace App\Models;

use Illuminate\Database\Eloquent\Factories\HasFactory;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\BelongsTo;

class SecurityAiSummary extends Model
{
    use HasFactory;

    protected $fillable = [
        'generated_by_user_id',
        'server_id',
        'window_hours',
        'provider',
        'model',
        'risk_level',
        'summary',
        'patterns',
        'recommendations',
        'stats_snapshot',
    ];

    protected function casts(): array
    {
        return [
            'window_hours' => 'integer',
            'patterns' => 'array',
            'recommendations' => 'array',
            'stats_snapshot' => 'array',
        ];
    }

    public function generator(): BelongsTo
    {
        return $this->belongsTo(User::class, 'generated_by_user_id');
    }

    public function server(): BelongsTo
    {
        return $this->belongsTo(Server::class);
    }
}
