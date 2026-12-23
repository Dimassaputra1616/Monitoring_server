<?php

namespace App\Http\Controllers\Api\V1;

use App\Http\Controllers\Controller;
use App\Models\AgentCommand;
use App\Models\Server;
use App\Services\AgentIngestionService;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\Response;

class AgentIngestController extends Controller
{
    public function ingest(Request $request, AgentIngestionService $ingestionService): JsonResponse
    {
        $validated = $request->validate([
            'timestamp' => ['nullable', 'date'],
            'hostname' => ['nullable', 'string', 'max:150'],
            'ip_address' => ['nullable', 'ip'],
            'metrics' => ['required', 'array'],
            'metrics.cpu_usage' => ['required', 'numeric', 'min:0', 'max:100'],
            'metrics.ram_usage' => ['required', 'numeric', 'min:0', 'max:100'],
            'metrics.disk_usage' => ['required', 'numeric', 'min:0', 'max:100'],
            'metrics.swap_usage' => ['nullable', 'numeric', 'min:0', 'max:100'],
            'metrics.load_average' => ['required', 'string', 'max:30'],
            'metrics.services' => ['required', 'array'],
            'metrics.services.*' => ['string', 'max:30'],
            'metrics.containers' => ['nullable', 'array', 'max:50'],
            'metrics.containers.*.id' => ['nullable', 'string', 'max:64'],
            'metrics.containers.*.name' => ['required_with:metrics.containers', 'string', 'max:128'],
            'metrics.containers.*.image' => ['nullable', 'string', 'max:200'],
            'metrics.containers.*.status' => ['nullable', 'string', 'max:80'],
            'metrics.containers.*.cpu_percent' => ['nullable', 'numeric', 'min:0'],
            'metrics.containers.*.mem_percent' => ['nullable', 'numeric', 'min:0'],
            'metrics.containers.*.mem_usage' => ['nullable', 'string', 'max:64'],
            'metrics.top_processes' => ['nullable', 'array', 'max:20'],
            'metrics.top_processes.*.pid' => ['nullable', 'integer', 'min:1'],
            'metrics.top_processes.*.user' => ['nullable', 'string', 'max:64'],
            'metrics.top_processes.*.cpu_percent' => ['nullable', 'numeric', 'min:0'],
            'metrics.top_processes.*.mem_percent' => ['nullable', 'numeric', 'min:0'],
            'metrics.top_processes.*.command' => ['required_with:metrics.top_processes', 'string', 'max:200'],
            'network' => ['nullable', 'array'],
            'network.rx_kbps' => ['nullable', 'numeric', 'min:0'],
            'network.tx_kbps' => ['nullable', 'numeric', 'min:0'],
            'network.errors' => ['nullable', 'integer', 'min:0'],
            'network.tcp_established' => ['nullable', 'integer', 'min:0'],
            'network.tcp_time_wait' => ['nullable', 'integer', 'min:0'],
            'network.tcp_syn_recv' => ['nullable', 'integer', 'min:0'],
            'network.interfaces' => ['nullable', 'array'],
            'security' => ['required', 'array'],
            'security.failed_ssh_last_min' => ['required', 'integer', 'min:0'],
            'security.top_attacker_ips' => ['present', 'array'],
            'security.top_attacker_ips.*' => ['string', 'ip'],
            'security.attempted_usernames' => ['nullable', 'array'],
            'security.attempted_usernames.*' => ['string', 'max:64'],
            'security.fail2ban_banned_count' => ['required', 'integer', 'min:0'],
            'security.ufw_status' => ['nullable', 'string', 'max:30'],
            'security.open_ports' => ['present', 'array'],
            'security.open_ports.*' => ['integer', 'min:1', 'max:65535'],
            'security.modified_files' => ['present', 'array'],
            'security.modified_files.*' => ['string', 'max:500'],
            'security.file_hashes' => ['nullable', 'array'],
            'security.file_hashes.*' => ['string', 'size:64'],
            'proxmox_guests' => ['nullable', 'array', 'max:200'],
            'proxmox_guests.*.vmid' => ['required_with:proxmox_guests', 'integer', 'min:1'],
            'proxmox_guests.*.type' => ['required_with:proxmox_guests', 'string', 'in:qemu,lxc'],
            'proxmox_guests.*.name' => ['required_with:proxmox_guests', 'string', 'max:100'],
            'proxmox_guests.*.ip_address' => ['nullable', 'ip'],
            'proxmox_guests.*.status' => ['required_with:proxmox_guests', 'string', 'max:30'],
            'proxmox_guests.*.cpu_usage' => ['nullable', 'numeric', 'min:0', 'max:100'],
            'proxmox_guests.*.ram_usage' => ['nullable', 'numeric', 'min:0', 'max:100'],
            'proxmox_guests.*.disk_usage' => ['nullable', 'numeric', 'min:0', 'max:100'],
            'proxmox_guests.*.net_rx_kbps' => ['nullable', 'numeric', 'min:0'],
            'proxmox_guests.*.net_tx_kbps' => ['nullable', 'numeric', 'min:0'],
        ]);

        /** @var Server $server */
        $server = $request->attributes->get('agent_server');

        $result = $ingestionService->ingest($server, $validated, $request->ip());

        $pendingCommands = AgentCommand::query()
            ->where('server_id', $server->id)
            ->where('status', 'pending')
            ->orderBy('created_at')
            ->limit(10)
            ->get();

        if ($pendingCommands->isNotEmpty()) {
            AgentCommand::query()
                ->whereIn('id', $pendingCommands->pluck('id'))
                ->update([
                    'status' => 'dispatched',
                    'dispatched_at' => now(),
                ]);
        }

        return response()->json([
            'status' => 'ok',
            'alerts_triggered' => $result['alerts_triggered'],
            'pending_commands' => $pendingCommands->map(fn (AgentCommand $command): array => [
                'id' => $command->id,
                'command_type' => $command->command_type,
                'target_value' => $command->target_value,
            ])->values(),
        ]);
    }

    public function ackCommand(Request $request, AgentCommand $command): JsonResponse
    {
        /** @var Server $server */
        $server = $request->attributes->get('agent_server');

        if ($command->server_id !== $server->id) {
            return response()->json(['message' => 'Command does not belong to this server.'], Response::HTTP_FORBIDDEN);
        }

        $validated = $request->validate([
            'status' => ['required', 'string', 'in:executed,failed'],
            'output' => ['nullable', 'string', 'max:1000'],
        ]);

        $command->update([
            'status' => $validated['status'],
            'output' => $validated['output'] ?? null,
            'executed_at' => now(),
        ]);

        return response()->json([
            'status' => 'ok',
            'command' => $command,
        ]);
    }

    public function installScript(): Response
    {
        $path = base_path('../agent/install.sh');
        if (! is_file($path)) {
            $path = base_path('agent/install.sh');
        }
        abort_unless(is_file($path), 404, 'Agent installer script not found.');

        return response((string) file_get_contents($path), 200, [
            'Content-Type' => 'text/x-shellscript; charset=UTF-8',
        ]);
    }

    public function agentPythonScript(): Response
    {
        $path = base_path('../agent/sentinelpulse-agent.py');
        if (! is_file($path)) {
            $path = base_path('agent/sentinelpulse-agent.py');
        }
        abort_unless(is_file($path), 404, 'Agent Python script not found.');

        return response((string) file_get_contents($path), 200, [
            'Content-Type' => 'text/x-python; charset=UTF-8',
        ]);
    }

    public function windowsInstallScript(): Response
    {
        return $this->serveAgentFile('install-windows.ps1', 'text/plain; charset=UTF-8');
    }

    public function agentWindowsScript(): Response
    {
        return $this->serveAgentFile('sentinelpulse-windows-agent.ps1', 'text/plain; charset=UTF-8');
    }

    public function enrollWindows(Request $request): JsonResponse
    {
        $expectedToken = (string) config('services.ad.enroll_token', '');
        $providedToken = (string) ($request->header('X-Enroll-Token') ?: $request->input('enroll_token', ''));

        if ($expectedToken === '' || ! hash_equals($expectedToken, $providedToken)) {
            return response()->json(['message' => 'Invalid enrollment token.'], Response::HTTP_UNAUTHORIZED);
        }

        $validated = $request->validate([
            'hostname' => ['required', 'string', 'max:100'],
            'ip_address' => ['nullable', 'ip'],
            'services' => ['nullable', 'array'],
            'services.*' => ['string', 'max:50'],
        ]);

        $hostname = trim($validated['hostname']);
        $keyPair = Server::generateApiKeyPair();
        $services = ! empty($validated['services'])
            ? array_values($validated['services'])
            : ['WinDefend', 'mpssvc', 'Dnscache', 'W32Time'];

        $server = Server::query()->where('hostname', $hostname)->first();
        if ($server) {
            $server->update([
                'name' => $server->name ?: $hostname,
                'ip_address' => $validated['ip_address'] ?? $server->ip_address,
                'api_key_hash' => $keyPair['hash'],
                'api_key_prefix' => $keyPair['prefix'],
                'monitored_services' => $services,
            ]);
        } else {
            $server = Server::query()->create([
                'name' => $hostname,
                'hostname' => $hostname,
                'ip_address' => $validated['ip_address'] ?? $request->ip(),
                'api_key_hash' => $keyPair['hash'],
                'api_key_prefix' => $keyPair['prefix'],
                'status' => 'offline',
                'monitored_services' => $services,
                'allowed_ports' => [],
                'watched_files' => [],
            ]);
        }

        return response()->json([
            'server_id' => $server->id,
            'hostname' => $server->hostname,
            'api_key' => $keyPair['plain'],
        ], 201);
    }

    private function serveAgentFile(string $filename, string $contentType): Response
    {
        $path = base_path("../agent/{$filename}");
        if (! is_file($path)) {
            $path = base_path("agent/{$filename}");
        }
        abort_unless(is_file($path), 404, "Agent file {$filename} not found.");

        return response((string) file_get_contents($path), 200, [
            'Content-Type' => $contentType,
        ]);
    }
}
