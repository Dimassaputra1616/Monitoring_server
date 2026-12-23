<?php

use App\Http\Controllers\Api\V1\ActivityLogController;
use App\Http\Controllers\Api\V1\ActiveDirectoryController;
use App\Http\Controllers\Api\V1\AgentIngestController;
use App\Http\Controllers\Api\V1\AlertRuleController;
use App\Http\Controllers\Api\V1\AuthController;
use App\Http\Controllers\Api\V1\DashboardController;
use App\Http\Controllers\Api\V1\NetworkController;
use App\Http\Controllers\Api\V1\SecurityEventController;
use App\Http\Controllers\Api\V1\ServerController;
use App\Http\Controllers\Api\V1\UserController;
use App\Http\Middleware\AuthenticateServerAgent;
use Illuminate\Support\Facades\Route;

Route::prefix('v1')->group(function (): void {
    // Public Auth & Agent Distribution Endpoints
    Route::post('/auth/login', [AuthController::class, 'login'])->middleware('throttle:5,1');
    Route::get('/agent/install.sh', [AgentIngestController::class, 'installScript']);
    Route::get('/agent/script', [AgentIngestController::class, 'agentPythonScript']);
    Route::get('/agent/install.ps1', [AgentIngestController::class, 'windowsInstallScript']);
    Route::get('/agent/windows-script', [AgentIngestController::class, 'agentWindowsScript']);
    Route::post('/agent/windows/enroll', [AgentIngestController::class, 'enrollWindows'])->middleware('throttle:20,1');

    // Agent Telemetry Ingestion (SHA-256 Bearer Key + 5 req/min per server key)
    Route::post('/agent/ingest', [AgentIngestController::class, 'ingest'])
        ->middleware(AuthenticateServerAgent::class);
    Route::post('/agent/commands/{command}/ack', [AgentIngestController::class, 'ackCommand'])
        ->middleware(AuthenticateServerAgent::class);

    // Authenticated Command Center Endpoints (Laravel Sanctum)
    Route::middleware('auth:sanctum')->group(function (): void {
        Route::get('/auth/me', [AuthController::class, 'me']);
        Route::post('/auth/logout', [AuthController::class, 'logout']);
        Route::post('/auth/password', [AuthController::class, 'changePassword']);
        Route::post('/auth/2fa/setup', [AuthController::class, 'setupTwoFactor']);
        Route::post('/auth/2fa/confirm', [AuthController::class, 'confirmTwoFactor']);
        Route::post('/auth/2fa/disable', [AuthController::class, 'disableTwoFactor']);

        // Read-Only Endpoints (Accessible by Admin, Operator, and Viewer)
        Route::get('/dashboard/summary', [DashboardController::class, 'summary']);
        Route::get('/servers', [ServerController::class, 'index']);
        Route::get('/servers/{server}', [ServerController::class, 'show']);
        Route::get('/servers/{server}/metrics', [ServerController::class, 'metrics']);
        Route::get('/security-events', [SecurityEventController::class, 'index']);
        Route::get('/security-events/export', [SecurityEventController::class, 'export']);
        Route::get('/security-events/ai-summary', [SecurityEventController::class, 'latestAiSummary']);
        Route::get('/alert-rules', [AlertRuleController::class, 'index']);
        Route::get('/alert-logs', [AlertRuleController::class, 'logs']);
        Route::get('/network/overview', [NetworkController::class, 'overview']);
        Route::get('/network/targets', [NetworkController::class, 'indexTargets']);
        Route::get('/network/targets/{target}/logs', [NetworkController::class, 'targetLogs']);
        Route::get('/ad/overview', [ActiveDirectoryController::class, 'overview']);

        // Operational & Mutation Endpoints (Admin & Operator only)
        Route::middleware('role:admin,operator')->group(function (): void {
            Route::post('/servers', [ServerController::class, 'store']);
            Route::patch('/servers/{server}', [ServerController::class, 'update']);
            Route::delete('/servers/{server}', [ServerController::class, 'destroy']);
            Route::post('/servers/{server}/rotate-key', [ServerController::class, 'rotateKey']);
            Route::post('/servers/{server}/commands/ban-ip', [ServerController::class, 'banIp']);
            Route::post('/servers/{server}/commands/unban-ip', [ServerController::class, 'unbanIp']);
            Route::post('/servers/{server}/commands/restart-service', [ServerController::class, 'restartService']);
            Route::post('/servers/{server}/ssh-audit', [ServerController::class, 'sshAudit']);

            Route::patch('/security-events/{securityEvent}/resolve', [SecurityEventController::class, 'resolve']);
            Route::post('/security-events/ai-summary', [SecurityEventController::class, 'generateAiSummary']);

            Route::post('/alert-rules', [AlertRuleController::class, 'store']);
            Route::patch('/alert-rules/{alertRule}', [AlertRuleController::class, 'update']);
            Route::delete('/alert-rules/{alertRule}', [AlertRuleController::class, 'destroy']);
            Route::post('/alert-rules/{alertRule}/test', [AlertRuleController::class, 'test']);

            Route::post('/network/targets', [NetworkController::class, 'storeTarget']);
            Route::patch('/network/targets/{target}', [NetworkController::class, 'updateTarget']);
            Route::delete('/network/targets/{target}', [NetworkController::class, 'destroyTarget']);
            Route::post('/network/targets/{target}/probe', [NetworkController::class, 'probeNow']);
            Route::post('/network/diagnostics', [NetworkController::class, 'runDiagnostic']);
        });

        // User & Role Management + Audit Trail Endpoints (Admin only)
        Route::middleware('role:admin')->group(function (): void {
            Route::get('/users', [UserController::class, 'index']);
            Route::post('/users', [UserController::class, 'store']);
            Route::patch('/users/{user}', [UserController::class, 'update']);
            Route::delete('/users/{user}', [UserController::class, 'destroy']);
            Route::get('/activity-logs', [ActivityLogController::class, 'index']);
            Route::get('/activity-logs/export', [ActivityLogController::class, 'export']);

            // Active Directory Domain Controller Management (Admin only)
            Route::post('/ad/users', [ActiveDirectoryController::class, 'storeUser']);
            Route::patch('/ad/users/{username}/status', [ActiveDirectoryController::class, 'toggleUserStatus']);
            Route::post('/ad/users/{username}/unlock', [ActiveDirectoryController::class, 'unlockUser']);
            Route::post('/ad/users/{username}/reset-password', [ActiveDirectoryController::class, 'resetPassword']);
            Route::delete('/ad/users/{username}', [ActiveDirectoryController::class, 'destroyUser']);
            Route::post('/ad/groups', [ActiveDirectoryController::class, 'storeGroup']);
            Route::post('/ad/groups/{group}/members', [ActiveDirectoryController::class, 'addGroupMember']);
            Route::delete('/ad/groups/{group}/members/{username}', [ActiveDirectoryController::class, 'removeGroupMember']);
        });
    });
});
