<?php

namespace App\Http\Controllers\Api\V1;

use App\Http\Controllers\Controller;
use App\Services\ActiveDirectoryService;
use App\Services\ActivityLogger;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use RuntimeException;

class ActiveDirectoryController extends Controller
{
    public function __construct(
        private readonly ActiveDirectoryService $ad,
    ) {}

    public function overview(Request $request): JsonResponse
    {
        $overview = $this->ad->overview();
        if ($request->user()?->role === 'admin') {
            $overview['domain']['enroll_token'] = (string) config('services.ad.enroll_token', '');
        }

        return response()->json($overview);
    }

    public function storeUser(Request $request): JsonResponse
    {
        $validated = $request->validate([
            'username' => ['required', 'string', 'max:64', 'regex:/^[a-zA-Z0-9._-]+$/'],
            'display_name' => ['required', 'string', 'max:120'],
            'password' => ['required', 'string', 'min:8', 'max:128'],
            'email' => ['nullable', 'email', 'max:150'],
            'department' => ['nullable', 'string', 'max:100'],
            'title' => ['nullable', 'string', 'max:100'],
            'group' => ['nullable', 'string', 'max:100'],
        ]);

        try {
            $user = $this->ad->createUser($validated);
        } catch (RuntimeException $e) {
            return response()->json(['message' => $e->getMessage()], 422);
        }

        ActivityLogger::record(
            $request,
            'ad.user_created',
            "Created Active Directory user {$validated['username']}.",
            'ad_user',
            $validated['username'],
        );

        return response()->json(['data' => $user], 201);
    }

    public function toggleUserStatus(Request $request, string $username): JsonResponse
    {
        $validated = $request->validate([
            'enabled' => ['required', 'boolean'],
        ]);

        try {
            $this->ad->setUserEnabled($username, (bool) $validated['enabled']);
        } catch (RuntimeException $e) {
            return response()->json(['message' => $e->getMessage()], 422);
        }

        $verb = $validated['enabled'] ? 'Enabled' : 'Disabled';
        ActivityLogger::record($request, 'ad.user_status_changed', "{$verb} AD user {$username}.", 'ad_user', $username);

        return response()->json(['status' => 'ok', 'enabled' => (bool) $validated['enabled']]);
    }

    public function unlockUser(Request $request, string $username): JsonResponse
    {
        try {
            $this->ad->unlockUser($username);
        } catch (RuntimeException $e) {
            return response()->json(['message' => $e->getMessage()], 422);
        }

        ActivityLogger::record($request, 'ad.user_unlocked', "Unlocked AD user {$username}.", 'ad_user', $username);

        return response()->json(['status' => 'unlocked']);
    }

    public function resetPassword(Request $request, string $username): JsonResponse
    {
        $validated = $request->validate([
            'password' => ['required', 'string', 'min:8', 'max:128'],
        ]);

        try {
            $this->ad->resetPassword($username, $validated['password']);
        } catch (RuntimeException $e) {
            return response()->json(['message' => $e->getMessage()], 422);
        }

        ActivityLogger::record($request, 'ad.user_password_reset', "Reset AD password for {$username}.", 'ad_user', $username);

        return response()->json(['status' => 'password_reset']);
    }

    public function destroyUser(Request $request, string $username): JsonResponse
    {
        try {
            $this->ad->deleteUser($username);
        } catch (RuntimeException $e) {
            return response()->json(['message' => $e->getMessage()], 422);
        }

        ActivityLogger::record($request, 'ad.user_deleted', "Deleted AD user {$username}.", 'ad_user', $username);

        return response()->json(['status' => 'deleted']);
    }

    public function storeGroup(Request $request): JsonResponse
    {
        $validated = $request->validate([
            'name' => ['required', 'string', 'max:64', 'regex:/^[a-zA-Z0-9 ._-]+$/'],
            'description' => ['nullable', 'string', 'max:255'],
        ]);

        try {
            $group = $this->ad->createGroup($validated['name'], $validated['description'] ?? null);
        } catch (RuntimeException $e) {
            return response()->json(['message' => $e->getMessage()], 422);
        }

        ActivityLogger::record($request, 'ad.group_created', "Created AD security group {$validated['name']}.", 'ad_group', $validated['name']);

        return response()->json(['data' => $group], 201);
    }

    public function addGroupMember(Request $request, string $group): JsonResponse
    {
        $validated = $request->validate([
            'username' => ['required', 'string', 'max:64'],
        ]);

        try {
            $this->ad->addUserToGroup($validated['username'], $group);
        } catch (RuntimeException $e) {
            return response()->json(['message' => $e->getMessage()], 422);
        }

        ActivityLogger::record($request, 'ad.group_member_added', "Added {$validated['username']} to AD group {$group}.", 'ad_group', $group);

        return response()->json(['status' => 'added']);
    }

    public function removeGroupMember(Request $request, string $group, string $username): JsonResponse
    {
        try {
            $this->ad->removeUserFromGroup($username, $group);
        } catch (RuntimeException $e) {
            return response()->json(['message' => $e->getMessage()], 422);
        }

        ActivityLogger::record($request, 'ad.group_member_removed', "Removed {$username} from AD group {$group}.", 'ad_group', $group);

        return response()->json(['status' => 'removed']);
    }
}
