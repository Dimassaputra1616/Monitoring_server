<?php

namespace App\Http\Controllers\Api\V1;

use App\Http\Controllers\Controller;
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
        ]);

        /** @var Server $server */
        $server = $request->attributes->get('agent_server');

        $result = $ingestionService->ingest($server, $validated, $request->ip());

        return response()->json([
            'status' => 'ok',
            'alerts_triggered' => $result['alerts_triggered'],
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
}
