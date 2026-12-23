# SentinelPulse Silent Windows Agent Installer
param(
    [string]$ApiUrl = $env:SP_URL,
    [string]$ApiKey = $env:SP_KEY,
    [string]$Services = $env:SP_SERVICES
)

$ErrorActionPreference = "Stop"

if ([string]::IsNullOrWhiteSpace($ApiUrl) -or [string]::IsNullOrWhiteSpace($ApiKey)) {
    throw "SP_URL and SP_KEY are required."
}

$ApiUrl = $ApiUrl.TrimEnd('/')
if ([string]::IsNullOrWhiteSpace($Services)) {
    $Services = "WinDefend,mpssvc,Dnscache,W32Time"
}

$InstallDir = "C:\ProgramData\SentinelPulse"
New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null

[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
$AgentScriptPath = Join-Path $InstallDir "sentinelpulse-windows-agent.ps1"
Invoke-WebRequest -Uri "$ApiUrl/api/v1/agent/windows-script" -OutFile $AgentScriptPath -UseBasicParsing

$svcArray = $Services.Split(',') | ForEach-Object { $_.Trim() } | Where-Object { $_ -ne '' }
$cfgObj = @{
    api_url  = $ApiUrl
    api_key  = $ApiKey
    services = @($svcArray)
}
$ConfigPath = Join-Path $InstallDir "agent.json"
$cfgObj | ConvertTo-Json -Depth 4 | Set-Content -Path $ConfigPath -Encoding UTF8

$TaskName = "SentinelPulseAgent"
$Action = New-ScheduledTaskAction -Execute "powershell.exe" -Argument "-NoProfile -NonInteractive -ExecutionPolicy Bypass -WindowStyle Hidden -File `"$AgentScriptPath`" -ConfigPath `"$ConfigPath`""
$Trigger = New-ScheduledTaskTrigger -Once -At (Get-Date).AddSeconds(5) -RepetitionInterval (New-TimeSpan -Minutes 1) -RepetitionDuration ([TimeSpan]::MaxValue)
$Settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -Hidden -ExecutionTimeLimit (New-TimeSpan -Seconds 55) -MultipleInstances IgnoreNew
$Principal = New-ScheduledTaskPrincipal -UserId "SYSTEM" -LogonType ServiceAccount -RunLevel Highest

Register-ScheduledTask -TaskName $TaskName -Action $Action -Trigger $Trigger -Settings $Settings -Principal $Principal -Force | Out-Null
Start-ScheduledTask -TaskName $TaskName
