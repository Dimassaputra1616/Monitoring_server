<?php

namespace App\Models;

use Illuminate\Database\Eloquent\Factories\HasFactory;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\BelongsTo;

class AgentCommand extends Model
{
    use HasFactory;

    protected $fillable = [
        'server_id',
        'issued_by_user_id',
        'command_type',
        'target_value',
        'status',
        'output',
        'dispatched_at',
        'executed_at',
    ];

    protected function casts(): array
    {
        return [
            'dispatched_at' => 'datetime',
            'executed_at' => 'datetime',
        ];
    }

    public function server(): BelongsTo
    {
        return $this->belongsTo(Server::class);
    }

    public function issuer(): BelongsTo
    {
        return $this->belongsTo(User::class, 'issued_by_user_id');
    }
}
