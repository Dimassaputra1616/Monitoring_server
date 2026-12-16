<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    public function up(): void
    {
        Schema::table('servers', function (Blueprint $table): void {
            $table->jsonb('latest_containers')->nullable()->after('latest_network_snapshot');
            $table->jsonb('latest_processes')->nullable()->after('latest_containers');
        });

        Schema::create('agent_commands', function (Blueprint $table): void {
            $table->id();
            $table->foreignUuid('server_id')->constrained('servers')->cascadeOnDelete();
            $table->foreignId('issued_by_user_id')->nullable()->constrained('users')->nullOnDelete();
            $table->string('command_type', 40)->index(); // ban_ip, unban_ip
            $table->string('target_value', 100);
            $table->string('status', 20)->default('pending')->index(); // pending, dispatched, completed, failed
            $table->text('output')->nullable();
            $table->timestamp('dispatched_at')->nullable();
            $table->timestamp('executed_at')->nullable();
            $table->timestamps();

            $table->index(['server_id', 'status'], 'agent_commands_server_status_idx');
        });
    }

    public function down(): void
    {
        Schema::dropIfExists('agent_commands');

        Schema::table('servers', function (Blueprint $table): void {
            $table->dropColumn(['latest_containers', 'latest_processes']);
        });
    }
};
