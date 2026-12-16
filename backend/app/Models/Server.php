<?php

namespace App\Models;

use Illuminate\Database\Eloquent\Concerns\HasUuids;
use Illuminate\Database\Eloquent\Factories\HasFactory;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\HasMany;
use Illuminate\Database\Eloquent\Relations\HasOne;
use Illuminate\Support\Str;

class Server extends Model
{
    use HasFactory, HasUuids;

    protected $fillable = [
        'name',
        'hostname',
        'ip_address',
        'api_key_hash',
        'api_key_prefix',
        'status',
        'monitored_services',
        'allowed_ports',
        'watched_files',
        'baseline_file_hashes',
        'latest_security_snapshot',
        'latest_network_snapshot',
        'latest_containers',
        'latest_processes',
        'last_seen_at',
    ];

    protected $hidden = [
        'api_key_hash',
    ];

    protected function casts(): array
    {
        return [
            'monitored_services' => 'array',
            'allowed_ports' => 'array',
            'watched_files' => 'array',
            'baseline_file_hashes' => 'array',
            'latest_security_snapshot' => 'array',
            'latest_network_snapshot' => 'array',
            'latest_containers' => 'array',
            'latest_processes' => 'array',
            'last_seen_at' => 'datetime',
        ];
    }

    /**
     * Generate a cryptographically secure API key and its SHA-256 hash.
     *
     * @return array{plain: string, hash: string, prefix: string}
     */
    public static function generateApiKeyPair(): array
    {
        $plain = 'sp_live_'.Str::random(40);

        return [
            'plain' => $plain,
            'hash' => hash('sha256', $plain),
            'prefix' => substr($plain, 0, 14).'...',
        ];
    }

    public function metricLogs(): HasMany
    {
        return $this->hasMany(MetricLog::class);
    }

    public function latestMetric(): HasOne
    {
        return $this->hasOne(MetricLog::class)->ofMany('id', 'max');
    }

    public function securityEvents(): HasMany
    {
        return $this->hasMany(SecurityEvent::class);
    }

    public function alertRules(): HasMany
    {
        return $this->hasMany(AlertRule::class);
    }

    public function alertLogs(): HasMany
    {
        return $this->hasMany(AlertLog::class);
    }

    public function commands(): HasMany
    {
        return $this->hasMany(AgentCommand::class);
    }
}
