<?php

namespace App\Http\Controllers\Api\V1;

use App\Http\Controllers\Controller;
use App\Models\User;
use App\Services\ActivityLogger;
use App\Services\TotpService;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Hash;
use Illuminate\Validation\Rules\Password;

class AuthController extends Controller
{
    public function login(Request $request, TotpService $totp): JsonResponse
    {
        $validated = $request->validate([
            'email' => ['required', 'email', 'max:255'],
            'password' => ['required', 'string', 'max:255'],
            'totp_code' => ['nullable', 'string', 'max:12'],
            'device_name' => ['nullable', 'string', 'max:100'],
        ]);

        $user = User::query()->where('email', $validated['email'])->first();

        if (! $user || ! Hash::check($validated['password'], $user->password)) {
            ActivityLogger::record(
                request: $request,
                action: 'auth.login_failed',
                description: "Failed login attempt for email {$validated['email']}.",
                targetType: 'user',
                targetId: $user?->id,
                actor: $user,
                overrideEmail: $validated['email'],
            );

            return response()->json([
                'error' => [
                    'code' => 'INVALID_CREDENTIALS',
                    'message' => 'Email atau password tidak valid.',
                ],
            ], 401);
        }

        if ($user->two_factor_enabled && $user->two_factor_secret) {
            $code = (string) ($validated['totp_code'] ?? '');
            if (trim($code) === '') {
                return response()->json([
                    'requires_2fa' => true,
                ]);
            }

            if (! $totp->verifyCode($user->two_factor_secret, $code)) {
                return response()->json([
                    'error' => [
                        'code' => 'INVALID_TOTP_CODE',
                        'message' => 'Kode autentikator 2FA tidak valid atau sudah kedaluwarsa.',
                    ],
                ], 401);
            }
        }

        $tokenName = $validated['device_name'] ?? 'sentinelpulse-command-center';
        $plainTextToken = $user->createToken($tokenName)->plainTextToken;

        ActivityLogger::record(
            request: $request,
            action: 'auth.login',
            description: "Operator {$user->email} signed in.",
            targetType: 'user',
            targetId: $user->id,
            actor: $user,
        );

        return response()->json([
            'requires_2fa' => false,
            'token' => $plainTextToken,
            'user' => $this->serializeUser($user),
        ]);
    }

    public function me(Request $request): JsonResponse
    {
        /** @var User $user */
        $user = $request->user();

        return response()->json([
            'user' => $this->serializeUser($user),
        ]);
    }

    public function logout(Request $request): JsonResponse
    {
        /** @var User $user */
        $user = $request->user();
        $user->currentAccessToken()?->delete();

        return response()->json(['status' => 'logged_out']);
    }

    public function changePassword(Request $request): JsonResponse
    {
        /** @var User $user */
        $user = $request->user();

        $validated = $request->validate([
            'current_password' => ['required', 'string'],
            'new_password' => ['required', 'string', 'confirmed', Password::min(8)],
        ]);

        if (! Hash::check($validated['current_password'], $user->password)) {
            return response()->json([
                'error' => [
                    'code' => 'INVALID_CURRENT_PASSWORD',
                    'message' => 'Password saat ini tidak sesuai.',
                ],
            ], 422);
        }

        $user->update([
            'password' => Hash::make($validated['new_password']),
        ]);

        // Revoke all other active tokens on password rotation
        $currentId = $user->currentAccessToken()?->id;
        if ($currentId) {
            $user->tokens()->where('id', '!=', $currentId)->delete();
        }

        ActivityLogger::record(
            request: $request,
            action: 'auth.password_changed',
            description: "Operator {$user->email} rotated account password.",
            targetType: 'user',
            targetId: $user->id,
        );

        return response()->json(['status' => 'password_updated']);
    }

    public function setupTwoFactor(Request $request, TotpService $totp): JsonResponse
    {
        /** @var User $user */
        $user = $request->user();

        $secret = $totp->generateSecret();
        $user->update([
            'two_factor_secret' => $secret,
            'two_factor_enabled' => false,
        ]);

        return response()->json([
            'secret' => $secret,
            'otpauth_uri' => $totp->getOtpAuthUri('SentinelPulse', $user->email, $secret),
        ]);
    }

    public function confirmTwoFactor(Request $request, TotpService $totp): JsonResponse
    {
        /** @var User $user */
        $user = $request->user();

        $validated = $request->validate([
            'code' => ['required', 'string', 'max:12'],
        ]);

        if (! $user->two_factor_secret || ! $totp->verifyCode($user->two_factor_secret, $validated['code'])) {
            return response()->json([
                'error' => [
                    'code' => 'INVALID_TOTP_CODE',
                    'message' => 'Kode 6-digit tidak valid. Pastikan waktu perangkat sinkron.',
                ],
            ], 422);
        }

        $user->update(['two_factor_enabled' => true]);

        ActivityLogger::record(
            request: $request,
            action: 'auth.2fa_enabled',
            description: "Enabled TOTP Two-Factor Authentication for {$user->email}.",
            targetType: 'user',
            targetId: $user->id,
        );

        return response()->json([
            'user' => $this->serializeUser($user->fresh()),
        ]);
    }

    public function disableTwoFactor(Request $request): JsonResponse
    {
        /** @var User $user */
        $user = $request->user();

        $validated = $request->validate([
            'password' => ['required', 'string'],
        ]);

        if (! Hash::check($validated['password'], $user->password)) {
            return response()->json([
                'error' => [
                    'code' => 'INVALID_PASSWORD',
                    'message' => 'Password konfirmasi salah.',
                ],
            ], 422);
        }

        $user->update([
            'two_factor_secret' => null,
            'two_factor_enabled' => false,
        ]);

        ActivityLogger::record(
            request: $request,
            action: 'auth.2fa_disabled',
            description: "Disabled TOTP Two-Factor Authentication for {$user->email}.",
            targetType: 'user',
            targetId: $user->id,
        );

        return response()->json([
            'user' => $this->serializeUser($user->fresh()),
        ]);
    }

    /**
     * @return array{id: int, name: string, email: string, role: string, two_factor_enabled: bool}
     */
    private function serializeUser(User $user): array
    {
        return [
            'id' => $user->id,
            'name' => $user->name,
            'email' => $user->email,
            'role' => $user->role ?: User::ROLE_VIEWER,
            'two_factor_enabled' => (bool) $user->two_factor_enabled,
        ];
    }
}
