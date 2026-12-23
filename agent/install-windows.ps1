# SentinelPulse Silent Windows Agent Installer (Per-Node or Bulk GPO Auto-Enroll)
param(
    [string]$ApiUrl = $env:SP_URL,
    [string]$ApiKey = $env:SP_KEY,
    [string]$EnrollToken = $env:SP_ENROLL_TOKEN,
    [string]$Services = $env:SP_SERVICES
)

$ErrorActionPreference = "Stop"

if ([string]::IsNullOrWhiteSpace($ApiUrl)) {
    throw "SP_URL is required."
}

$ApiUrl = $ApiUrl.TrimEnd('/')
if ([string]::IsNullOrWhiteSpace($Services)) {
    $Services = "WinDefend,mpssvc,Dnscache,W32Time"
}

$InstallDir = "C:\ProgramData\SentinelPulse"
$ConfigPath = Join-Path $InstallDir "agent.json"
$AgentScriptPath = Join-Path $InstallDir "sentinelpulse-windows-agent.ps1"
New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null

[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
$svcArray = $Services.Split(',') | ForEach-Object { $_.Trim() } | Where-Object { $_ -ne '' }

# Auto-enroll by COMPUTERNAME when SP_ENROLL_TOKEN is used and agent.json is not yet provisioned
if ([string]::IsNullOrWhiteSpace($ApiKey)) {
    if (Test-Path $ConfigPath) {
        $existing = Get-Content -Raw -Path $ConfigPath | ConvertFrom-Json
        if ($existing.api_key) {
            $ApiKey = $existing.api_key
        }
    }
    if ([string]::IsNullOrWhiteSpace($ApiKey)) {
        if ([string]::IsNullOrWhiteSpace($EnrollToken)) {
            throw "Either SP_KEY or SP_ENROLL_TOKEN is required."
        }
        $primaryIp = (Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object { $_.IPAddress -notlike '127.*' -and $_.IPAddress -notlike '169.254.*' } | Select-Object -First 1 -ExpandProperty IPAddress)
        $enrollBody = @{
            enroll_token = $EnrollToken
            hostname     = $env:COMPUTERNAME
            ip_address   = $primaryIp
            services     = @($svcArray)
        } | ConvertTo-Json -Depth 4
        $enrollRes = Invoke-RestMethod -Uri "$ApiUrl/api/v1/agent/windows/enroll" -Method Post -ContentType "application/json" -Body $enrollBody -TimeoutSec 15
        $ApiKey = $enrollRes.api_key
    }
}

Invoke-WebRequest -Uri "$ApiUrl/api/v1/agent/windows-script" -OutFile $AgentScriptPath -UseBasicParsing

$cfgObj = @{
    api_url  = $ApiUrl
    api_key  = $ApiKey
    services = @($svcArray)
}
$cfgObj | ConvertTo-Json -Depth 4 | Set-Content -Path $ConfigPath -Encoding UTF8

$TaskName = "SentinelPulseAgent"
$Action = New-ScheduledTaskAction -Execute "powershell.exe" -Argument "-NoProfile -NonInteractive -ExecutionPolicy Bypass -WindowStyle Hidden -File `"$AgentScriptPath`" -ConfigPath `"$ConfigPath`""
$Trigger = New-ScheduledTaskTrigger -Once -At (Get-Date).AddSeconds(5) -RepetitionInterval (New-TimeSpan -Minutes 1) -RepetitionDuration ([TimeSpan]::MaxValue)
$Settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -Hidden -ExecutionTimeLimit (New-TimeSpan -Seconds 55) -MultipleInstances IgnoreNew
$Principal = New-ScheduledTaskPrincipal -UserId "SYSTEM" -LogonType ServiceAccount -RunLevel Highest

Register-ScheduledTask -TaskName $TaskName -Action $Action -Trigger $Trigger -Settings $Settings -Principal $Principal -Force | Out-Null
Start-ScheduledTask -TaskName $TaskName
