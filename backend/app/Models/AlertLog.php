<?php

namespace App\Models;

use Illuminate\Database\Eloquent\Factories\HasFactory;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\BelongsTo;

class AlertLog extends Model
{
    use HasFactory;

    public $timestamps = false;

    protected $fillable = [
        'alert_rule_id',
        'server_id',
        'metric_type',
        'metric_value',
        'message',
        'webhook_url',
        'status',
        'http_status_code',
        'response_body',
        'payload',
        'triggered_at',
    ];

    protected function casts(): array
    {
        return [
            'http_status_code' => 'integer',
            'payload' => 'array',
            'triggered_at' => 'datetime',
        ];
    }

    public function rule(): BelongsTo
    {
        return $this->belongsTo(AlertRule::class, 'alert_rule_id');
    }

    public function server(): BelongsTo
    {
        return $this->belongsTo(Server::class);
    }
}
