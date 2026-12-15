<?php

namespace App\Models;

use Illuminate\Database\Eloquent\Factories\HasFactory;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\BelongsTo;

class MetricLog extends Model
{
    use HasFactory;

    public $timestamps = false;

    protected $fillable = [
        'server_id',
        'cpu_usage',
        'ram_usage',
        'disk_usage',
        'swap_usage',
        'load_average',
        'net_rx_kbps',
        'net_tx_kbps',
        'net_errors',
        'tcp_established',
        'tcp_time_wait',
        'services_status',
        'network_interfaces',
        'created_at',
    ];

    protected function casts(): array
    {
        return [
            'cpu_usage' => 'float',
            'ram_usage' => 'float',
            'disk_usage' => 'float',
            'swap_usage' => 'float',
            'net_rx_kbps' => 'float',
            'net_tx_kbps' => 'float',
            'net_errors' => 'integer',
            'tcp_established' => 'integer',
            'tcp_time_wait' => 'integer',
            'services_status' => 'array',
            'network_interfaces' => 'array',
            'created_at' => 'datetime',
        ];
    }

    public function server(): BelongsTo
    {
        return $this->belongsTo(Server::class);
    }
}
