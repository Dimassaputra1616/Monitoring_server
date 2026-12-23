# SentinelPulse Lightweight Windows Telemetry & Security Agent (PowerShell 5.1+)
param(
    [string]$ConfigPath = "C:\ProgramData\SentinelPulse\agent.json"
)

$ErrorActionPreference = "SilentlyContinue"

if (-not (Test-Path $ConfigPath)) {
    exit 1
}

$cfg = Get-Content -Raw -Path $ConfigPath | ConvertFrom-Json
$apiUrl = ($cfg.api_url -replace '/+$', '')
if (-not $apiUrl.EndsWith('/api/v1/agent/ingest')) {
    $endpoint = "$apiUrl/api/v1/agent/ingest"
} else {
    $endpoint = $apiUrl
}

# 1. CPU, RAM, Disk C:
$cpu = 0.0
$cpuVals = Get-CimInstance Win32_Processor | Measure-Object -Property LoadPercentage -Average
if ($null -ne $cpuVals.Average) {
    $cpu = [math]::Round([double]$cpuVals.Average, 2)
}

$os = Get-CimInstance Win32_OperatingSystem
$ramUsage = 0.0
if ($os -and $os.TotalVisibleMemorySize -gt 0) {
    $usedMem = [double]($os.TotalVisibleMemorySize - $os.FreePhysicalMemory)
    $ramUsage = [math]::Round(($usedMem / [double]$os.TotalVisibleMemorySize) * 100.0, 2)
}

$disk = Get-CimInstance Win32_LogicalDisk -Filter "DeviceID='C:'"
$diskUsage = 0.0
if ($disk -and $disk.Size -gt 0) {
    $usedDisk = [double]($disk.Size - $disk.FreeSpace)
    $diskUsage = [math]::Round(($usedDisk / [double]$disk.Size) * 100.0, 2)
}

# Logged-in Windows/AD user
$cs = Get-CimInstance Win32_ComputerSystem
$loggedUser = if ($cs -and $cs.UserName) { $cs.UserName } else { "idle" }
$loadInfo = "Win | $loggedUser"
if ($loadInfo.Length -gt 30) {
    $loadInfo = $loadInfo.Substring(0, 30)
}

# 2. Monitored Windows Services
$servicesMap = @{}
$svcList = @("WinDefend", "mpssvc", "Dnscache", "W32Time")
if ($cfg.services -and $cfg.services.Count -gt 0) {
    $svcList = $cfg.services
}
foreach ($svcName in $svcList) {
    $svc = Get-Service -Name $svcName -ErrorAction SilentlyContinue
    if ($svc -and $svc.Status -eq 'Running') {
        $servicesMap[$svcName] = "active"
    } else {
        $servicesMap[$svcName] = "inactive"
    }
}

# 3. Top 5 Processes by CPU
$topProcs = @()
$procs = Get-Process | Where-Object { $null -ne $_.CPU } | Sort-Object CPU -Descending | Select-Object -First 5
foreach ($p in $procs) {
    $memPct = 0.0
    if ($os -and $os.TotalVisibleMemorySize -gt 0) {
        $memPct = [math]::Round((($p.WorkingSet64 / 1024.0) / [double]$os.TotalVisibleMemorySize) * 100.0, 2)
    }
    $topProcs += @{
        pid = [int]$p.Id
        user = $loggedUser
        cpu_percent = [math]::Round([double]$p.CPU, 1)
        mem_percent = $memPct
        command = [string]$p.ProcessName
    }
}

# 4. Network Throughput (delta) & TCP States
$stateFile = "C:\ProgramData\SentinelPulse\net_state.json"
$nowEpoch = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
$rxBytesTotal = 0L
$txBytesTotal = 0L
$errorsTotal = 0L
$ifaces = @()

$adapters = Get-NetAdapterStatistics -ErrorAction SilentlyContinue
foreach ($ad in $adapters) {
    $rxBytesTotal += [int64]$ad.ReceivedBytes
    $txBytesTotal += [int64]$ad.SentBytes
    $errorsTotal += ([int64]$ad.ReceivedPacketErrors + [int64]$ad.OutboundPacketErrors)
}

$rxKbps = 0.0
$txKbps = 0.0
if (Test-Path $stateFile) {
    $prev = Get-Content -Raw -Path $stateFile | ConvertFrom-Json
    $dt = [double]($nowEpoch - [int64]$prev.ts)
    if ($dt -gt 1) {
        $dRx = [math]::Max(0, $rxBytesTotal - [int64]$prev.rx)
        $dTx = [math]::Max(0, $txBytesTotal - [int64]$prev.tx)
        $rxKbps = [math]::Round(($dRx * 8.0) / ($dt * 1000.0), 2)
        $txKbps = [math]::Round(($dTx * 8.0) / ($dt * 1000.0), 2)
    }
}
@{ ts = $nowEpoch; rx = $rxBytesTotal; tx = $txBytesTotal } | ConvertTo-Json | Set-Content -Path $stateFile -Encoding UTF8

$tcpConns = Get-NetTCPConnection -ErrorAction SilentlyContinue
$tcpEstab = @($tcpConns | Where-Object { $_.State -eq 'Established' }).Count
$tcpTimeWait = @($tcpConns | Where-Object { $_.State -eq 'TimeWait' }).Count
$openPorts = @($tcpConns | Where-Object { $_.State -eq 'Listen' -and $_.LocalAddress -ne '127.0.0.1' -and $_.LocalAddress -ne '::1' } | Select-Object -ExpandProperty LocalPort -Unique | Sort-Object)

# 5. Primary IP & Security (Failed Logons 4625 + Windows Firewall)
$primaryIp = (Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object { $_.IPAddress -notlike '127.*' -and $_.IPAddress -notlike '169.254.*' } | Select-Object -First 1 -ExpandProperty IPAddress)
if (-not $primaryIp) { $primaryIp = $null }

$failedLogons = 0
$attackerIps = @()
try {
    $since = (Get-Date).AddMinutes(-1)
    $events = Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4625; StartTime = $since } -ErrorAction Stop
    $failedLogons = @($events).Count
    foreach ($ev in $events) {
        $ipVal = $ev.Properties[19].Value
        if ($ipVal -and $ipVal -ne '-' -and $ipVal -ne '::1' -and $ipVal -ne '127.0.0.1') {
            $attackerIps += [string]$ipVal
        }
    }
    $attackerIps = @($attackerIps | Select-Object -Unique | Select-Object -First 5)
} catch {}

$fwStatus = "inactive"
try {
    $fwProfiles = Get-NetFirewallProfile -ErrorAction Stop
    if (@($fwProfiles | Where-Object { $_.Enabled -eq $true }).Count -gt 0) {
        $fwStatus = "active"
    }
} catch {}

$payload = @{
    timestamp = (Get-Date).ToString("o")
    hostname = $env:COMPUTERNAME
    ip_address = $primaryIp
    metrics = @{
        cpu_usage = $cpu
        ram_usage = $ramUsage
        disk_usage = $diskUsage
        swap_usage = 0
        load_average = $loadInfo
        services = $servicesMap
        top_processes = $topProcs
    }
    network = @{
        rx_kbps = $rxKbps
        tx_kbps = $txKbps
        errors = $errorsTotal
        tcp_established = $tcpEstab
        tcp_time_wait = $tcpTimeWait
        interfaces = $ifaces
    }
    security = @{
        failed_ssh_last_min = $failedLogons
        top_attacker_ips = $attackerIps
        fail2ban_banned_count = 0
        ufw_status = $fwStatus
        open_ports = $openPorts
        modified_files = @()
    }
} | ConvertTo-Json -Depth 6

$headers = @{
    "Authorization" = "Bearer $($cfg.api_key)"
    "Content-Type"  = "application/json"
    "Accept"        = "application/json"
}

[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
Invoke-RestMethod -Uri $endpoint -Method Post -Headers $headers -Body $payload -TimeoutSec 10 | Out-Null
