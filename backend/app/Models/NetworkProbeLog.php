<?php

namespace App\Models;

use Illuminate\Database\Eloquent\Factories\HasFactory;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\BelongsTo;

class NetworkProbeLog extends Model
{
    use HasFactory;

    public $timestamps = false;

    protected $fillable = [
        'network_target_id',
        'status',
        'latency_ms',
        'packet_loss',
        'http_status_code',
        'ssl_days_remaining',
        'error_message',
        'checked_at',
    ];

    protected function casts(): array
    {
        return [
            'latency_ms' => 'float',
            'packet_loss' => 'float',
            'http_status_code' => 'integer',
            'ssl_days_remaining' => 'integer',
            'checked_at' => 'datetime',
        ];
    }

    public function target(): BelongsTo
    {
        return $this->belongsTo(NetworkTarget::class, 'network_target_id');
    }
}
