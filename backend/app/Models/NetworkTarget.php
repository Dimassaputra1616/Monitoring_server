<?php

namespace App\Models;

use Illuminate\Database\Eloquent\Concerns\HasUuids;
use Illuminate\Database\Eloquent\Factories\HasFactory;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\BelongsTo;
use Illuminate\Database\Eloquent\Relations\HasMany;

class NetworkTarget extends Model
{
    use HasFactory, HasUuids;

    protected $fillable = [
        'server_id',
        'name',
        'probe_type',
        'target_host',
        'target_port',
        'interval_seconds',
        'timeout_ms',
        'latency_threshold_ms',
        'status',
        'last_latency_ms',
        'last_packet_loss',
        'last_status_code',
        'ssl_days_remaining',
        'last_error',
        'snmp_snapshot',
        'last_checked_at',
        'is_active',
    ];

    protected function casts(): array
    {
        return [
            'target_port' => 'integer',
            'interval_seconds' => 'integer',
            'timeout_ms' => 'integer',
            'latency_threshold_ms' => 'float',
            'last_latency_ms' => 'float',
            'last_packet_loss' => 'float',
            'last_status_code' => 'integer',
            'ssl_days_remaining' => 'integer',
            'snmp_snapshot' => 'array',
            'last_checked_at' => 'datetime',
            'is_active' => 'boolean',
        ];
    }

    public function server(): BelongsTo
    {
        return $this->belongsTo(Server::class);
    }

    public function probeLogs(): HasMany
    {
        return $this->hasMany(NetworkProbeLog::class);
    }
}
