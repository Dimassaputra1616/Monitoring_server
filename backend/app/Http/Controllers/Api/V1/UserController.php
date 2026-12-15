<?php

namespace App\Http\Controllers\Api\V1;

use App\Http\Controllers\Controller;
use App\Models\User;
use App\Services\ActivityLogger;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Hash;
use Illuminate\Validation\Rule;
use Illuminate\Validation\Rules\Password;

class UserController extends Controller
{
    public function index(): JsonResponse
    {
        $users = User::query()
            ->orderBy('id')
            ->get(['id', 'name', 'email', 'role', 'two_factor_enabled', 'created_at']);

        return response()->json(['data' => $users]);
    }

    public function store(Request $request): JsonResponse
    {
        $validated = $request->validate([
            'name' => ['required', 'string', 'max:100'],
            'email' => ['required', 'email', 'max:255', 'unique:users,email'],
            'role' => ['required', 'string', Rule::in([User::ROLE_ADMIN, User::ROLE_OPERATOR, User::ROLE_VIEWER])],
            'password' => ['required', 'string', Password::min(8)],
        ]);

        $user = User::query()->create([
            'name' => $validated['name'],
            'email' => $validated['email'],
            'role' => $validated['role'],
            'password' => Hash::make($validated['password']),
        ]);

        ActivityLogger::record($request, 'user.created', "Created {$user->role} account {$user->email}.", 'user', $user->id);

        return response()->json([
            'data' => [
                'id' => $user->id,
                'name' => $user->name,
                'email' => $user->email,
                'role' => $user->role,
                'two_factor_enabled' => false,
                'created_at' => $user->created_at,
            ],
        ], 201);
    }

    public function update(Request $request, User $user): JsonResponse
    {
        $validated = $request->validate([
            'name' => ['sometimes', 'required', 'string', 'max:100'],
            'role' => ['sometimes', 'required', 'string', Rule::in([User::ROLE_ADMIN, User::ROLE_OPERATOR, User::ROLE_VIEWER])],
        ]);

        if (
            isset($validated['role'])
            && $user->isAdmin()
            && $validated['role'] !== User::ROLE_ADMIN
            && User::query()->where('role', User::ROLE_ADMIN)->count() <= 1
        ) {
            return response()->json([
                'error' => [
                    'code' => 'LAST_ADMIN_REQUIRED',
                    'message' => 'Minimal harus ada satu akun Admin aktif.',
                ],
            ], 422);
        }

        $user->fill($validated)->save();

        ActivityLogger::record($request, 'user.updated', "Updated user {$user->email} (role: {$user->role}).", 'user', $user->id);

        return response()->json([
            'data' => [
                'id' => $user->id,
                'name' => $user->name,
                'email' => $user->email,
                'role' => $user->role,
                'two_factor_enabled' => (bool) $user->two_factor_enabled,
                'created_at' => $user->created_at,
            ],
        ]);
    }

    public function destroy(Request $request, User $user): JsonResponse
    {
        /** @var User $actor */
        $actor = $request->user();

        if ($actor->id === $user->id) {
            return response()->json([
                'error' => [
                    'code' => 'CANNOT_DELETE_SELF',
                    'message' => 'Tidak dapat menghapus akun yang sedang digunakan.',
                ],
            ], 422);
        }

        if ($user->isAdmin() && User::query()->where('role', User::ROLE_ADMIN)->count() <= 1) {
            return response()->json([
                'error' => [
                    'code' => 'LAST_ADMIN_REQUIRED',
                    'message' => 'Tidak dapat menghapus satu-satunya akun Admin.',
                ],
            ], 422);
        }

        $email = $user->email;
        $id = $user->id;
        $user->tokens()->delete();
        $user->delete();

        ActivityLogger::record($request, 'user.deleted', "Deleted user account {$email}.", 'user', $id);

        return response()->json(['status' => 'deleted']);
    }
}
