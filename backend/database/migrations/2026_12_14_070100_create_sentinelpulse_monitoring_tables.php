<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    public function up(): void
    {
        Schema::create('servers', function (Blueprint $table): void {
            $table->uuid('id')->primary();
            $table->string('name', 100);
            $table->string('hostname', 150)->nullable();
            $table->ipAddress('ip_address')->nullable();
            $table->string('api_key_hash', 255)->unique();
            $table->string('api_key_prefix', 24);
            $table->string('status', 20)->default('offline')->index();
            $table->jsonb('monitored_services')->default(json_encode(['ssh', 'nginx', 'postgresql', 'docker']));
            $table->jsonb('allowed_ports')->nullable();
            $table->jsonb('watched_files')->nullable();
            $table->jsonb('baseline_file_hashes')->nullable();
            $table->jsonb('latest_security_snapshot')->nullable();
            $table->timestamp('last_seen_at')->nullable()->index();
            $table->timestamps();
        });

        Schema::create('metric_logs', function (Blueprint $table): void {
            $table->id();
            $table->foreignUuid('server_id')->constrained('servers')->cascadeOnDelete();
            $table->decimal('cpu_usage', 5, 2);
            $table->decimal('ram_usage', 5, 2);
            $table->decimal('disk_usage', 5, 2);
            $table->decimal('swap_usage', 5, 2)->default(0);
            $table->string('load_average', 30);
            $table->jsonb('services_status');
            $table->timestamp('created_at')->useCurrent();

            $table->index(['server_id', 'created_at'], 'metric_logs_server_created_idx');
        });

        if (Schema::getConnection()->getDriverName() === 'pgsql') {
            DB::statement('CREATE INDEX metric_logs_server_created_desc_idx ON metric_logs (server_id, created_at DESC)');
        }

        Schema::create('security_events', function (Blueprint $table): void {
            $table->id();
            $table->foreignUuid('server_id')->constrained('servers')->cascadeOnDelete();
            $table->string('event_type', 50)->index();
            $table->string('severity', 20)->index();
            $table->ipAddress('source_ip')->nullable();
            $table->text('summary');
            $table->jsonb('payload')->nullable();
            $table->boolean('is_resolved')->default(false)->index();
            $table->timestamp('resolved_at')->nullable();
            $table->timestamps();

            $table->index(['server_id', 'is_resolved', 'created_at'], 'security_events_active_lookup_idx');
        });

        Schema::create('alert_rules', function (Blueprint $table): void {
            $table->id();
            $table->foreignUuid('server_id')->nullable()->constrained('servers')->cascadeOnDelete();
            $table->string('name', 120);
            $table->string('metric_type', 50)->index();
            $table->string('operator', 10)->default('>');
            $table->decimal('threshold', 8, 2)->default(0);
            $table->unsignedInteger('duration_minutes')->default(1);
            $table->string('severity', 20)->default('high');
            $table->string('channel_type', 30)->default('webhook');
            $table->text('webhook_url');
            $table->unsignedInteger('cooldown_minutes')->default(15);
            $table->boolean('is_active')->default(true)->index();
            $table->timestamp('last_triggered_at')->nullable();
            $table->timestamps();
        });

        Schema::create('alert_logs', function (Blueprint $table): void {
            $table->id();
            $table->foreignId('alert_rule_id')->nullable()->constrained('alert_rules')->nullOnDelete();
            $table->foreignUuid('server_id')->constrained('servers')->cascadeOnDelete();
            $table->string('metric_type', 50);
            $table->string('metric_value', 100)->nullable();
            $table->text('message');
            $table->text('webhook_url');
            $table->string('status', 20)->index();
            $table->unsignedSmallInteger('http_status_code')->nullable();
            $table->text('response_body')->nullable();
            $table->jsonb('payload')->nullable();
            $table->timestamp('triggered_at')->useCurrent()->index();
        });
    }

    public function down(): void
    {
        Schema::dropIfExists('alert_logs');
        Schema::dropIfExists('alert_rules');
        Schema::dropIfExists('security_events');
        Schema::dropIfExists('metric_logs');
        Schema::dropIfExists('servers');
    }
};
