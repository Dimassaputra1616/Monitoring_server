<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    public function up(): void
    {
        Schema::create('security_ai_summaries', function (Blueprint $table): void {
            $table->id();
            $table->foreignId('generated_by_user_id')->nullable()->constrained('users')->nullOnDelete();
            $table->foreignUuid('server_id')->nullable()->constrained('servers')->nullOnDelete();
            $table->unsignedSmallInteger('window_hours')->default(24);
            $table->string('provider', 50)->default('heuristic');
            $table->string('model', 100)->nullable();
            $table->string('risk_level', 20)->default('low');
            $table->text('summary');
            $table->json('patterns');
            $table->json('recommendations');
            $table->json('stats_snapshot');
            $table->timestamps();

            $table->index(['created_at']);
        });
    }

    public function down(): void
    {
        Schema::dropIfExists('security_ai_summaries');
    }
};
