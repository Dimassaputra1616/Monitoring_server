<?php

namespace App\Http\Middleware;

use App\Models\Server;
use Closure;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\RateLimiter;
use Symfony\Component\HttpFoundation\Response;

class AuthenticateServerAgent
{
    public function handle(Request $request, Closure $next): Response
    {
        $plainToken = $request->bearerToken();

        if (! is_string($plainToken) || trim($plainToken) === '') {
            return response()->json([
                'error' => [
                    'code' => 'MISSING_AGENT_KEY',
                    'message' => 'Missing Bearer API key in Authorization header.',
                ],
            ], 401);
        }

        $keyHash = hash('sha256', trim($plainToken));
        $server = Server::query()->where('api_key_hash', $keyHash)->first();

        if (! $server) {
            return response()->json([
                'error' => [
                    'code' => 'INVALID_AGENT_KEY',
                    'message' => 'Invalid or revoked server API key.',
                ],
            ], 401);
        }

        // PRD Section 8.3: Max 5 requests/minute per API Key on /api/v1/agent/ingest
        $rateKey = 'agent-ingest:'.$server->id;
        $maxAttempts = (int) config('sentinelpulse.agent_rate_limit_per_minute', 5);

        if (RateLimiter::tooManyAttempts($rateKey, $maxAttempts)) {
            $retryAfter = RateLimiter::availableIn($rateKey);

            return response()->json([
                'error' => [
                    'code' => 'RATE_LIMIT_EXCEEDED',
                    'message' => "Rate limit exceeded ({$maxAttempts} requests/minute per server key).",
                    'details' => ['retry_after_seconds' => $retryAfter],
                ],
            ], 429)->withHeaders([
                'Retry-After' => (string) $retryAfter,
            ]);
        }

        RateLimiter::hit($rateKey, 60);

        $request->attributes->set('agent_server', $server);

        return $next($request);
    }
}
