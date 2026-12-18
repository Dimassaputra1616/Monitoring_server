<?php

namespace App\Services;

use App\Models\NetworkProbeLog;
use App\Models\NetworkTarget;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Process;
use Throwable;

class NetworkProbeService
{
    public function __construct(
        private readonly AlertEvaluatorService $alertEvaluator,
    ) {}

    /**
     * Execute a live network probe (ICMP Ping, TCP Socket, or HTTP/HTTPS + SSL Expiry)
     * against the target, persist a NetworkProbeLog, and update NetworkTarget state.
     */
    public function probe(NetworkTarget $target): NetworkProbeLog
    {
        $result = match ($target->probe_type) {
            'tcp' => $this->probeTcp($target),
            'http' => $this->probeHttp($target),
            'dns' => $this->probeDns($target),
            'snmp' => $this->probeSnmp($target),
            default => $this->probeIcmp($target),
        };

        $status = $result['status'];
        if (
            $status === 'up'
            && $result['latency_ms'] !== null
            && $result['latency_ms'] > $target->latency_threshold_ms
        ) {
            $status = 'degraded';
        }

        if ($status === 'up' && $result['packet_loss'] > 0 && $result['packet_loss'] < 100) {
            $status = 'degraded';
        }

        $checkedAt = now();

        $target->update([
            'status' => $status,
            'last_latency_ms' => $result['latency_ms'],
            'last_packet_loss' => $result['packet_loss'],
            'last_status_code' => $result['http_status_code'],
            'ssl_days_remaining' => $result['ssl_days_remaining'],
            'last_error' => $result['error_message'],
            'snmp_snapshot' => $result['snmp_snapshot'] ?? $target->snmp_snapshot,
            'last_checked_at' => $checkedAt,
        ]);

        $log = NetworkProbeLog::query()->create([
            'network_target_id' => $target->id,
            'status' => $status,
            'latency_ms' => $result['latency_ms'],
            'packet_loss' => $result['packet_loss'],
            'http_status_code' => $result['http_status_code'],
            'ssl_days_remaining' => $result['ssl_days_remaining'],
            'error_message' => $result['error_message'],
            'checked_at' => $checkedAt,
        ]);

        $this->alertEvaluator->evaluateNetworkTarget($target, $log);

        return $log;
    }

    /**
     * @return array{status: string, latency_ms: ?float, packet_loss: float, http_status_code: ?int, ssl_days_remaining: ?int, error_message: ?string}
     */
    private function probeIcmp(NetworkTarget $target): array
    {
        $host = trim($target->target_host);
        $timeoutSec = max(1, (int) ceil($target->timeout_ms / 1000));

        // Guard against invalid host strings
        if (! preg_match('/^[a-zA-Z0-9.\-:]+$/', $host)) {
            return [
                'status' => 'down',
                'latency_ms' => null,
                'packet_loss' => 100.0,
                'http_status_code' => null,
                'ssl_days_remaining' => null,
                'error_message' => 'Invalid target hostname or IP format.',
            ];
        }

        $proc = Process::timeout($timeoutSec + 4)->run([
            'ping',
            '-c',
            '3',
            '-i',
            '0.2',
            '-W',
            (string) $timeoutSec,
            $host,
        ]);

        $output = $proc->output()."\n".$proc->errorOutput();
        $packetLoss = 100.0;
        if (preg_match('/(\d+(?:\.\d+)?)%\s+packet loss/i', $output, $m)) {
            $packetLoss = (float) $m[1];
        }

        $avgLatency = null;
        if (preg_match('/(?:rtt|round-trip)\s+min\/avg\/max(?:\/mdev)?\s*=\s*[\d.]+\/([\d.]+)\//i', $output, $m)) {
            $avgLatency = round((float) $m[1], 2);
        }

        if ($packetLoss >= 100.0 || ! $proc->successful() && $avgLatency === null) {
            return [
                'status' => 'down',
                'latency_ms' => null,
                'packet_loss' => 100.0,
                'http_status_code' => null,
                'ssl_days_remaining' => null,
                'error_message' => trim($proc->errorOutput()) ?: '100% ICMP packet loss / host unreachable.',
            ];
        }

        return [
            'status' => $packetLoss > 0 ? 'degraded' : 'up',
            'latency_ms' => $avgLatency,
            'packet_loss' => $packetLoss,
            'http_status_code' => null,
            'ssl_days_remaining' => null,
            'error_message' => null,
        ];
    }

    /**
     * @return array{status: string, latency_ms: ?float, packet_loss: float, http_status_code: ?int, ssl_days_remaining: ?int, error_message: ?string}
     */
    private function probeTcp(NetworkTarget $target): array
    {
        $host = trim($target->target_host);
        $port = $target->target_port ?: 80;
        $timeoutSec = max(0.5, $target->timeout_ms / 1000.0);

        $start = hrtime(true);
        $errno = 0;
        $errstr = '';

        $address = str_contains($host, ':') ? "[{$host}]:{$port}" : "{$host}:{$port}";
        $fp = @stream_socket_client("tcp://{$address}", $errno, $errstr, $timeoutSec);
        $elapsedMs = round((hrtime(true) - $start) / 1_000_000, 2);

        if (! $fp) {
            return [
                'status' => 'down',
                'latency_ms' => null,
                'packet_loss' => 100.0,
                'http_status_code' => null,
                'ssl_days_remaining' => null,
                'error_message' => $errstr !== '' ? "TCP connect failed ({$errno}): {$errstr}" : 'TCP connection timed out.',
            ];
        }

        fclose($fp);

        return [
            'status' => 'up',
            'latency_ms' => $elapsedMs,
            'packet_loss' => 0.0,
            'http_status_code' => null,
            'ssl_days_remaining' => null,
            'error_message' => null,
        ];
    }

    /**
     * @return array{status: string, latency_ms: ?float, packet_loss: float, http_status_code: ?int, ssl_days_remaining: ?int, error_message: ?string}
     */
    private function probeHttp(NetworkTarget $target): array
    {
        $url = trim($target->target_host);
        if (! str_starts_with($url, 'http://') && ! str_starts_with($url, 'https://')) {
            $scheme = $target->target_port === 443 ? 'https' : 'http';
            $portSuffix = $target->target_port && ! in_array($target->target_port, [80, 443], true)
                ? ":{$target->target_port}"
                : '';
            $url = "{$scheme}://{$url}{$portSuffix}";
        }

        $timeoutSec = max(1, (int) ceil($target->timeout_ms / 1000));
        $start = hrtime(true);

        try {
            $response = Http::timeout($timeoutSec)
                ->withOptions(['allow_redirects' => true])
                ->get($url);

            $elapsedMs = round((hrtime(true) - $start) / 1_000_000, 2);
            $code = $response->status();
            $sslDays = str_starts_with($url, 'https://') ? $this->inspectSslDaysRemaining($url, $timeoutSec) : null;

            if ($code >= 500) {
                return [
                    'status' => 'down',
                    'latency_ms' => $elapsedMs,
                    'packet_loss' => 0.0,
                    'http_status_code' => $code,
                    'ssl_days_remaining' => $sslDays,
                    'error_message' => "HTTP {$code} Server Error",
                ];
            }

            if ($code >= 400) {
                return [
                    'status' => 'degraded',
                    'latency_ms' => $elapsedMs,
                    'packet_loss' => 0.0,
                    'http_status_code' => $code,
                    'ssl_days_remaining' => $sslDays,
                    'error_message' => "HTTP {$code} Client Error",
                ];
            }

            return [
                'status' => 'up',
                'latency_ms' => $elapsedMs,
                'packet_loss' => 0.0,
                'http_status_code' => $code,
                'ssl_days_remaining' => $sslDays,
                'error_message' => null,
            ];
        } catch (Throwable $e) {
            return [
                'status' => 'down',
                'latency_ms' => null,
                'packet_loss' => 100.0,
                'http_status_code' => null,
                'ssl_days_remaining' => null,
                'error_message' => $e->getMessage(),
            ];
        }
    }

    /**
     * @return array{status: string, latency_ms: ?float, packet_loss: float, http_status_code: ?int, ssl_days_remaining: ?int, error_message: ?string}
     */
    private function probeDns(NetworkTarget $target): array
    {
        $raw = trim($target->target_host);
        $recordType = 'A';
        $host = $raw;

        if (str_contains($raw, ':')) {
            [$prefix, $rest] = explode(':', $raw, 2);
            $upper = strtoupper(trim($prefix));
            if (in_array($upper, ['A', 'AAAA', 'MX', 'TXT', 'CNAME', 'NS'], true)) {
                $recordType = $upper;
                $host = trim($rest);
            }
        }

        $typeFlag = match ($recordType) {
            'AAAA' => DNS_AAAA,
            'MX' => DNS_MX,
            'TXT' => DNS_TXT,
            'CNAME' => DNS_CNAME,
            'NS' => DNS_NS,
            default => DNS_A,
        };

        $start = hrtime(true);
        $records = @dns_get_record($host, $typeFlag);
        $elapsedMs = round((hrtime(true) - $start) / 1_000_000, 2);

        if (is_array($records) && count($records) > 0) {
            return [
                'status' => 'up',
                'latency_ms' => $elapsedMs,
                'packet_loss' => 0.0,
                'http_status_code' => null,
                'ssl_days_remaining' => null,
                'error_message' => null,
            ];
        }

        return [
            'status' => 'down',
            'latency_ms' => $elapsedMs,
            'packet_loss' => 100.0,
            'http_status_code' => null,
            'ssl_days_remaining' => null,
            'error_message' => "No {$recordType} DNS records returned for {$host}.",
        ];
    }

    /**
     * @return array{status: string, latency_ms: ?float, packet_loss: float, http_status_code: ?int, ssl_days_remaining: ?int, error_message: ?string}
     */
    private function probeSnmp(NetworkTarget $target): array
    {
        $raw = trim($target->target_host);
        $community = 'public';
        $host = $raw;

        if (str_contains($raw, '@')) {
            [$commPart, $hostPart] = explode('@', $raw, 2);
            if ($commPart !== '' && preg_match('/^[a-zA-Z0-9_.-]{1,64}$/', $commPart)) {
                $community = $commPart;
            }
            $host = trim($hostPart);
        }

        if (! filter_var($host, FILTER_VALIDATE_IP) && ! preg_match('/^[a-zA-Z0-9.-]{1,253}$/', $host)) {
            return [
                'status' => 'down',
                'latency_ms' => null,
                'packet_loss' => 100.0,
                'http_status_code' => null,
                'ssl_days_remaining' => null,
                'error_message' => 'Invalid SNMP target host.',
            ];
        }

        $port = $target->target_port ?: 161;
        $hostPort = "{$host}:{$port}";
        $timeoutSec = max(1, (int) ceil($target->timeout_ms / 1000));
        $start = hrtime(true);

        $process = Process::timeout($timeoutSec + 2)->run([
            'snmpget',
            '-v2c',
            '-c',
            $community,
            '-Oqv',
            '-t',
            (string) $timeoutSec,
            '-r',
            '1',
            $hostPort,
            '1.3.6.1.2.1.1.1.0',
            '1.3.6.1.2.1.1.3.0',
            '1.3.6.1.2.1.1.5.0',
        ]);
        $elapsedMs = round((hrtime(true) - $start) / 1_000_000, 2);

        if ($process->successful()) {
            $lines = array_values(array_filter(
                array_map(fn (string $l) => trim($l, " \t\n\r\0\x0B\""), explode("\n", $process->output())),
                fn (string $l) => $l !== ''
            ));

            $sysDescr = $this->cleanSnmpValue($lines[0] ?? 'SNMP Device');
            $sysUptime = $this->cleanSnmpValue($lines[1] ?? '');
            $sysName = $this->cleanSnmpValue($lines[2] ?? $target->name);

            $interfaces = $this->collectSnmpInterfaces($target, $hostPort, $community, $timeoutSec);

            return [
                'status' => 'up',
                'latency_ms' => $elapsedMs,
                'packet_loss' => 0.0,
                'http_status_code' => null,
                'ssl_days_remaining' => null,
                'error_message' => null,
                'snmp_snapshot' => [
                    'sys_name' => $sysName,
                    'sys_descr' => mb_substr($sysDescr, 0, 250),
                    'uptime' => $sysUptime,
                    'interfaces' => $interfaces,
                    'updated_at' => now()->toIso8601String(),
                ],
            ];
        }

        $errText = trim($process->errorOutput() ?: $process->output() ?: 'SNMP agent unreachable or snmpget not installed.');

        return [
            'status' => 'down',
            'latency_ms' => null,
            'packet_loss' => 100.0,
            'http_status_code' => null,
            'ssl_days_remaining' => null,
            'error_message' => mb_substr($errText, 0, 250),
        ];
    }

    private function cleanSnmpValue(string $raw): string
    {
        $val = preg_replace('/^[A-Za-z0-9.:-]+=\s*(?:STRING:|INTEGER:|Gauge32:|Counter32:|Timeticks:\s*\(\d+\)\s*)?/i', '', $raw) ?? $raw;

        return trim($val, " \t\n\r\0\x0B\"");
    }

    /**
     * @return list<array{index: int, name: string, status: string, speed_mbps: float, rx_kbps: float, tx_kbps: float, in_octets: int, out_octets: int}>
     */
    private function collectSnmpInterfaces(
        NetworkTarget $target,
        string $hostPort,
        string $community,
        int $timeoutSec,
    ): array {
        $names = $this->snmpWalkMap($hostPort, $community, $timeoutSec, '1.3.6.1.2.1.2.2.1.2');
        if ($names === []) {
            return [];
        }

        $oper = $this->snmpWalkMap($hostPort, $community, $timeoutSec, '1.3.6.1.2.1.2.2.1.8');
        $speeds = $this->snmpWalkMap($hostPort, $community, $timeoutSec, '1.3.6.1.2.1.2.2.1.5');
        $inOctetsMap = $this->snmpWalkMap($hostPort, $community, $timeoutSec, '1.3.6.1.2.1.2.2.1.10');
        $outOctetsMap = $this->snmpWalkMap($hostPort, $community, $timeoutSec, '1.3.6.1.2.1.2.2.1.16');

        $prevByIndex = [];
        foreach ((array) ($target->snmp_snapshot['interfaces'] ?? []) as $prevIf) {
            if (is_array($prevIf) && isset($prevIf['index'])) {
                $prevByIndex[(int) $prevIf['index']] = $prevIf;
            }
        }
        $elapsedSec = $target->last_checked_at
            ? max(1.0, (float) now()->diffInSeconds($target->last_checked_at, true))
            : null;

        $interfaces = [];
        foreach ($names as $idx => $ifName) {
            $rawOper = strtolower((string) ($oper[$idx] ?? '2'));
            $isUp = $rawOper === '1' || str_contains($rawOper, 'up');
            $speedBps = (int) preg_replace('/\D/', '', (string) ($speeds[$idx] ?? '0'));
            $inOctets = (int) preg_replace('/\D/', '', (string) ($inOctetsMap[$idx] ?? '0'));
            $outOctets = (int) preg_replace('/\D/', '', (string) ($outOctetsMap[$idx] ?? '0'));

            $rxKbps = 0.0;
            $txKbps = 0.0;
            if ($elapsedSec !== null && isset($prevByIndex[$idx])) {
                $prevIn = (int) ($prevByIndex[$idx]['in_octets'] ?? 0);
                $prevOut = (int) ($prevByIndex[$idx]['out_octets'] ?? 0);
                $deltaIn = $inOctets >= $prevIn ? ($inOctets - $prevIn) : (4294967296 - $prevIn + $inOctets);
                $deltaOut = $outOctets >= $prevOut ? ($outOctets - $prevOut) : (4294967296 - $prevOut + $outOctets);
                $rxKbps = round(($deltaIn * 8) / ($elapsedSec * 1000), 2);
                $txKbps = round(($deltaOut * 8) / ($elapsedSec * 1000), 2);
            }

            $interfaces[] = [
                'index' => $idx,
                'name' => trim($ifName, '"'),
                'status' => $isUp ? 'up' : 'down',
                'speed_mbps' => $speedBps > 0 ? round($speedBps / 1_000_000, 1) : 0.0,
                'rx_kbps' => $rxKbps,
                'tx_kbps' => $txKbps,
                'in_octets' => $inOctets,
                'out_octets' => $outOctets,
            ];

            if (count($interfaces) >= 32) {
                break;
            }
        }

        return $interfaces;
    }

    /**
     * @return array<int, string>
     */
    private function snmpWalkMap(string $hostPort, string $community, int $timeoutSec, string $baseOid): array
    {
        $proc = Process::timeout($timeoutSec + 2)->run([
            'snmpwalk',
            '-v2c',
            '-c',
            $community,
            '-Oqn',
            '-t',
            (string) $timeoutSec,
            '-r',
            '1',
            $hostPort,
            $baseOid,
        ]);

        if (! $proc->successful()) {
            return [];
        }

        $result = [];
        foreach (explode("\n", $proc->output()) as $line) {
            $trimmed = trim($line);
            if ($trimmed === '') {
                continue;
            }
            if (preg_match('/^\.?[\d.]+\.(\d+)\s+(.+)$/', $trimmed, $m)) {
                $result[(int) $m[1]] = trim($m[2], " \t\n\r\0\x0B\"");
            }
        }

        return $result;
    }

    /**
     * Run on-demand DNS lookup or Traceroute diagnostic against a sanitized host.
     *
     * @return array{mode: string, host: string, duration_ms: float, output: string, records: list<array<string, mixed>>}
     */
    public function runDiagnostic(string $mode, string $host): array
    {
        $cleanHost = trim($host);
        if (! filter_var($cleanHost, FILTER_VALIDATE_IP) && ! preg_match('/^[a-zA-Z0-9.-]{1,253}$/', $cleanHost)) {
            return [
                'mode' => $mode,
                'host' => $cleanHost,
                'duration_ms' => 0.0,
                'output' => 'Invalid host or IP address.',
                'records' => [],
            ];
        }

        $start = hrtime(true);

        if ($mode === 'dns') {
            $rawRecords = @dns_get_record($cleanHost, DNS_A | DNS_AAAA | DNS_MX | DNS_TXT | DNS_NS);
            $elapsedMs = round((hrtime(true) - $start) / 1_000_000, 2);
            $records = is_array($rawRecords) ? array_values($rawRecords) : [];

            $lines = array_map(function (array $rec): string {
                $type = $rec['type'] ?? 'REC';
                $val = $rec['ip'] ?? $rec['ipv6'] ?? $rec['target'] ?? $rec['txt'] ?? json_encode($rec);
                $ttl = $rec['ttl'] ?? '-';

                return sprintf('%-6s TTL=%-6s %s', $type, $ttl, (string) $val);
            }, $records);

            return [
                'mode' => 'dns',
                'host' => $cleanHost,
                'duration_ms' => $elapsedMs,
                'output' => $lines ? implode("\n", $lines) : "No DNS records found for {$cleanHost}.",
                'records' => $records,
            ];
        }

        $process = Process::timeout(15)->run(['traceroute', '-n', '-m', '15', '-w', '2', $cleanHost]);
        if (! $process->successful() && trim($process->output()) === '') {
            $process = Process::timeout(15)->run(['tracepath', '-n', '-m', '15', $cleanHost]);
        }
        $elapsedMs = round((hrtime(true) - $start) / 1_000_000, 2);
        $output = trim($process->output() ?: $process->errorOutput() ?: 'Traceroute produced no output.');

        return [
            'mode' => 'traceroute',
            'host' => $cleanHost,
            'duration_ms' => $elapsedMs,
            'output' => $output,
            'records' => [],
        ];
    }

    private function inspectSslDaysRemaining(string $url, int $timeoutSec): ?int
    {
        $parts = parse_url($url);
        $host = $parts['host'] ?? null;
        if (! $host) {
            return null;
        }
        $port = $parts['port'] ?? 443;

        $ctx = stream_context_create([
            'ssl' => [
                'capture_peer_cert' => true,
                'verify_peer' => false,
                'verify_peer_name' => false,
            ],
        ]);

        $client = @stream_socket_client(
            "ssl://{$host}:{$port}",
            $errno,
            $errstr,
            min(4, $timeoutSec),
            STREAM_CLIENT_CONNECT,
            $ctx
        );

        if (! $client) {
            return null;
        }

        $params = stream_context_get_params($client);
        fclose($client);

        $cert = $params['options']['ssl']['peer_certificate'] ?? null;
        if (! $cert) {
            return null;
        }

        $parsed = openssl_x509_parse($cert);
        if (! is_array($parsed) || empty($parsed['validTo_time_t'])) {
            return null;
        }

        return (int) floor(((int) $parsed['validTo_time_t'] - time()) / 86400);
    }
}
