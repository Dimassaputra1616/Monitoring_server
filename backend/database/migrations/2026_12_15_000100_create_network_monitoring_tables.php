<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    public function up(): void
    {
        Schema::table('metric_logs', function (Blueprint $table): void {
            $table->decimal('net_rx_kbps', 12, 2)->default(0)->after('load_average');
            $table->decimal('net_tx_kbps', 12, 2)->default(0)->after('net_rx_kbps');
            $table->unsignedInteger('net_errors')->default(0)->after('net_tx_kbps');
            $table->unsignedInteger('tcp_established')->default(0)->after('net_errors');
            $table->unsignedInteger('tcp_time_wait')->default(0)->after('tcp_established');
            $table->jsonb('network_interfaces')->nullable()->after('services_status');
        });

        Schema::table('servers', function (Blueprint $table): void {
            $table->jsonb('latest_network_snapshot')->nullable()->after('latest_security_snapshot');
        });

        Schema::create('network_targets', function (Blueprint $table): void {
            $table->uuid('id')->primary();
            $table->foreignUuid('server_id')->nullable()->constrained('servers')->nullOnDelete();
            $table->string('name', 120);
            $table->string('probe_type', 20)->default('icmp')->index(); // icmp, tcp, http
            $table->string('target_host', 255);
            $table->unsignedInteger('target_port')->nullable();
            $table->unsignedInteger('interval_seconds')->default(60);
            $table->unsignedInteger('timeout_ms')->default(3000);
            $table->decimal('latency_threshold_ms', 8, 2)->default(250);
            $table->string('status', 20)->default('unknown')->index(); // up, degraded, down, unknown
            $table->decimal('last_latency_ms', 8, 2)->nullable();
            $table->decimal('last_packet_loss', 5, 2)->default(0);
            $table->unsignedSmallInteger('last_status_code')->nullable();
            $table->integer('ssl_days_remaining')->nullable();
            $table->text('last_error')->nullable();
            $table->timestamp('last_checked_at')->nullable()->index();
            $table->boolean('is_active')->default(true)->index();
            $table->timestamps();
        });

        Schema::create('network_probe_logs', function (Blueprint $table): void {
            $table->id();
            $table->foreignUuid('network_target_id')->constrained('network_targets')->cascadeOnDelete();
            $table->string('status', 20)->index(); // up, degraded, down
            $table->decimal('latency_ms', 8, 2)->nullable();
            $table->decimal('packet_loss', 5, 2)->default(0);
            $table->unsignedSmallInteger('http_status_code')->nullable();
            $table->integer('ssl_days_remaining')->nullable();
            $table->text('error_message')->nullable();
            $table->timestamp('checked_at')->useCurrent();

            $table->index(['network_target_id', 'checked_at'], 'net_probe_target_checked_idx');
        });

        if (Schema::getConnection()->getDriverName() === 'pgsql') {
            DB::statement('CREATE INDEX net_probe_target_checked_desc_idx ON network_probe_logs (network_target_id, checked_at DESC)');
        }
    }

    public function down(): void
    {
        Schema::dropIfExists('network_probe_logs');
        Schema::dropIfExists('network_targets');

        Schema::table('servers', function (Blueprint $table): void {
            $table->dropColumn('latest_network_snapshot');
        });

        Schema::table('metric_logs', function (Blueprint $table): void {
            $table->dropColumn([
                'net_rx_kbps',
                'net_tx_kbps',
                'net_errors',
                'tcp_established',
                'tcp_time_wait',
                'network_interfaces',
            ]);
        });
    }
};
