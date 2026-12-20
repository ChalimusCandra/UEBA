<#
.SYNOPSIS
    UEBA Sentinel Day-2 Observability — Lightweight Windows Host Heartbeat Collector
.DESCRIPTION
    Mengirim metrik resource Windows (CPU %, core, RAM, Pagefile/Swap, Disk C:, uptime)
    ke endpoint POST /api/v1/system/host-metrics menggunakan Service API Key ber-scope
    minimal 'host_metrics_only'. Zero dependency (PowerShell 5.1+ bawaan Windows).

    Mode kerja:
      - Sekali jalan (default): cocok untuk pengujian manual (-DryRun atau kirim 1x).
      - Loop persisten (-LoopSeconds 60): cocok untuk Scheduled Task AtStartup sebagai
        SYSTEM agar tidak memicu 1.440 proses powershell.exe/hari di Sysmon/4688.
.EXAMPLE
    .\ueba_host_heartbeat.ps1 -DryRun
    .\ueba_host_heartbeat.ps1 -ConfigPath "C:\ProgramData\UEBA-Heartbeat\heartbeat.env" -LoopSeconds 60
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $false)][string]$ConfigPath = "C:\ProgramData\UEBA-Heartbeat\heartbeat.env",
    [Parameter(Mandatory = $false)][string]$ApiBase = "",
    [Parameter(Mandatory = $false)][string]$ApiKey = "",
    [Parameter(Mandatory = $false)][string]$HostName = "",
    [Parameter(Mandatory = $false)][string]$HostRole = "",
    [Parameter(Mandatory = $false)][string]$AgentId = "",
    [Parameter(Mandatory = $false)][string]$DiskDrive = "",
    [Parameter(Mandatory = $false)][int]$LoopSeconds = 0,
    [Parameter(Mandatory = $false)][switch]$InsecureTls,
    [Parameter(Mandatory = $false)][switch]$DryRun,
    [Parameter(Mandatory = $false)][switch]$VerboseStatus
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

try {
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
} catch {
}

function Load-DotEnvFile {
    param([string]$Path)
    $map = @{}
    if ([string]::IsNullOrWhiteSpace($Path) -or -not (Test-Path -LiteralPath $Path)) {
        return $map
    }
    foreach ($rawLine in Get-Content -LiteralPath $Path -Encoding UTF8) {
        $line = $rawLine.Trim()
        if ([string]::IsNullOrWhiteSpace($line) -or $line.StartsWith("#")) { continue }
        $idx = $line.IndexOf("=")
        if ($idx -lt 1) { continue }
        $k = $line.Substring(0, $idx).Trim()
        $v = $line.Substring($idx + 1).Trim()
        if (($v.StartsWith('"') -and $v.EndsWith('"')) -or ($v.StartsWith("'") -and $v.EndsWith("'"))) {
            if ($v.Length -ge 2) { $v = $v.Substring(1, $v.Length - 2) }
        }
        $map[$k] = $v
    }
    return $map
}

function Clamp-Percent {
    param([double]$Value)
    if ([double]::IsNaN($Value) -or [double]::IsInfinity($Value)) { return 0.0 }
    if ($Value -lt 0.0) { return 0.0 }
    if ($Value -gt 100.0) { return 100.0 }
    return [Math]::Round($Value, 2)
}

function Write-HeartbeatLog {
    param([string]$LogPath, [string]$Message)
    try {
        $dir = Split-Path -Parent $LogPath
        if ($dir -and -not (Test-Path -LiteralPath $dir)) {
            New-Item -ItemType Directory -Path $dir -Force | Out-Null
        }
        if ((Test-Path -LiteralPath $LogPath) -and ((Get-Item -LiteralPath $LogPath).Length -gt 524288)) {
            $bak = "$LogPath.1"
            Move-Item -LiteralPath $LogPath -Destination $bak -Force -ErrorAction SilentlyContinue
        }
        $ts = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
        Add-Content -LiteralPath $LogPath -Value "$ts $Message" -Encoding UTF8
    } catch {
    }
}

$envMap = Load-DotEnvFile -Path $ConfigPath
function Get-Setting {
    param([string]$ParamVal, [string]$Key, [string]$DefaultVal = "")
    if (-not [string]::IsNullOrWhiteSpace($ParamVal)) { return $ParamVal.Trim() }
    if ($envMap.ContainsKey($Key) -and -not [string]::IsNullOrWhiteSpace($envMap[$Key])) { return $envMap[$Key].Trim() }
    $procEnv = [Environment]::GetEnvironmentVariable($Key)
    if (-not [string]::IsNullOrWhiteSpace($procEnv)) { return $procEnv.Trim() }
    return $DefaultVal
}

$ResolvedApiBase = (Get-Setting $ApiBase "UEBA_API_BASE" "http://127.0.0.1:8000").TrimEnd("/")
$ResolvedApiKey = Get-Setting $ApiKey "UEBA_METRICS_API_KEY" ""
$ResolvedHostName = Get-Setting $HostName "UEBA_HOST_NAME" $env:COMPUTERNAME
$ResolvedHostRole = Get-Setting $HostRole "UEBA_HOST_ROLE" "endpoint"
$ResolvedAgentId = Get-Setting $AgentId "UEBA_AGENT_ID" ""
$ResolvedDiskDrive = (Get-Setting $DiskDrive "UEBA_DISK_DRIVE" "C:").ToUpper()
if (-not $ResolvedDiskDrive.EndsWith(":")) { $ResolvedDiskDrive = "$ResolvedDiskDrive`:" }
$ResolvedInsecure = $InsecureTls.IsPresent -or ((Get-Setting "" "UEBA_TLS_INSECURE" "false").ToLower() -eq "true")
$LogFilePath = Join-Path (Split-Path -Parent $ConfigPath) "heartbeat.log"
if ([string]::IsNullOrWhiteSpace($LogFilePath) -or $LogFilePath -eq "heartbeat.log") {
    $LogFilePath = "C:\ProgramData\UEBA-Heartbeat\heartbeat.log"
}

if (-not $DryRun -and [string]::IsNullOrWhiteSpace($ResolvedApiKey)) {
    throw "[ERROR] UEBA_METRICS_API_KEY belum diatur (gunakan Service Key ber-scope 'host_metrics_only')."
}

if ($ResolvedInsecure) {
    try {
        [System.Net.ServicePointManager]::ServerCertificateValidationCallback = { $true }
    } catch {
    }
}

function Collect-WindowsHostSnapshot {
    # 1. CPU % & Logical Cores
    $cpuCores = 1
    try {
        $cs = Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction Stop
        if ($cs.NumberOfLogicalProcessors -gt 0) { $cpuCores = [int]$cs.NumberOfLogicalProcessors }
    } catch {
    }

    $cpuPct = 0.0
    $cpuMeasured = $false
    try {
        $perf = Get-CimInstance -ClassName Win32_PerfFormattedData_PerfOS_Processor -Filter "Name='_Total'" -ErrorAction Stop
        if ($null -ne $perf -and $null -ne $perf.PercentProcessorTime) {
            $cpuPct = Clamp-Percent ([double]$perf.PercentProcessorTime)
            $cpuMeasured = $true
        }
    } catch {
    }
    if (-not $cpuMeasured) {
        try {
            $procs = @(Get-CimInstance -ClassName Win32_Processor -ErrorAction Stop)
            if ($procs.Count -gt 0) {
                $avgLoad = ($procs | Where-Object { $null -ne $_.LoadPercentage } | Measure-Object -Property LoadPercentage -Average).Average
                if ($null -ne $avgLoad) { $cpuPct = Clamp-Percent ([double]$avgLoad) }
            }
        } catch {
        }
    }

    # 2. RAM & Uptime
    $os = Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop
    $ramTotalMb = [Math]::Round(([double]$os.TotalVisibleMemorySize) / 1024.0, 1)
    $ramFreeMb = [Math]::Round(([double]$os.FreePhysicalMemory) / 1024.0, 1)
    $ramUsedMb = [Math]::Round([Math]::Max(0.0, $ramTotalMb - $ramFreeMb), 1)
    $ramPct = if ($ramTotalMb -gt 0) { Clamp-Percent (($ramUsedMb / $ramTotalMb) * 100.0) } else { 0.0 }

    $uptimeSec = 0
    if ($null -ne $os.LastBootUpTime) {
        $span = [DateTime]::UtcNow - $os.LastBootUpTime.ToUniversalTime()
        $uptimeSec = [int][Math]::Max(0, [Math]::Floor($span.TotalSeconds))
    }

    # 3. Pagefile / Swap (MB)
    $swapTotalMb = 0.0
    $swapUsedMb = 0.0
    try {
        $pfs = @(Get-CimInstance -ClassName Win32_PageFileUsage -ErrorAction Stop)
        foreach ($pf in $pfs) {
            if ($null -ne $pf.AllocatedBaseSize) { $swapTotalMb += [double]$pf.AllocatedBaseSize }
            if ($null -ne $pf.CurrentUsage) { $swapUsedMb += [double]$pf.CurrentUsage }
        }
    } catch {
    }
    $swapTotalMb = [Math]::Round($swapTotalMb, 1)
    $swapUsedMb = [Math]::Round($swapUsedMb, 1)
    $swapPct = if ($swapTotalMb -gt 0) { Clamp-Percent (($swapUsedMb / $swapTotalMb) * 100.0) } else { 0.0 }

    # 4. Disk (default C:) dalam GB
    $diskTotalGb = $null
    $diskUsedGb = $null
    $diskPct = $null
    try {
        $disk = Get-CimInstance -ClassName Win32_LogicalDisk -Filter "DeviceID='$ResolvedDiskDrive'" -ErrorAction Stop
        if ($null -ne $disk -and $disk.Size -gt 0) {
            $gb = 1024.0 * 1024.0 * 1024.0
            $diskTotalGb = [Math]::Round(([double]$disk.Size) / $gb, 2)
            $freeGb = ([double]$disk.FreeSpace) / $gb
            $diskUsedGb = [Math]::Round([Math]::Max(0.0, $diskTotalGb - $freeGb), 2)
            $diskPct = Clamp-Percent (($diskUsedGb / $diskTotalGb) * 100.0)
        }
    } catch {
    }

    $agentIdVal = if ([string]::IsNullOrWhiteSpace($ResolvedAgentId)) { $null } else { $ResolvedAgentId }
    $payload = [ordered]@{
        host_name    = $ResolvedHostName
        host_role    = $ResolvedHostRole
        agent_id     = $agentIdVal
        os_family    = "windows"
        cpu_percent  = $cpuPct
        cpu_cores    = $cpuCores
        ram_used_mb  = $ramUsedMb
        ram_total_mb = $ramTotalMb
        ram_percent  = $ramPct
        swap_used_mb = $swapUsedMb
        swap_total_mb = $swapTotalMb
        swap_percent = $swapPct
        disk_used_gb = $diskUsedGb
        disk_total_gb = $diskTotalGb
        disk_percent = $diskPct
        uptime_sec   = $uptimeSec
        extra        = [ordered]@{
            source     = "win_heartbeat_60s"
            disk_drive = $ResolvedDiskDrive
        }
    }
    return $payload
}

function Send-HeartbeatOnce {
    $payload = Collect-WindowsHostSnapshot
    $jsonBody = $payload | ConvertTo-Json -Depth 4 -Compress
    if ($DryRun) {
        Write-Output $jsonBody
        return
    }
    $targetUrl = "$ResolvedApiBase/api/v1/system/host-metrics"
    $headers = @{
        "X-API-Key" = $ResolvedApiKey
    }
    $utf8Bytes = [System.Text.Encoding]::UTF8.GetBytes($jsonBody)
    $null = Invoke-RestMethod -Uri $targetUrl -Method Post -Headers $headers `
        -ContentType "application/json; charset=utf-8" -Body $utf8Bytes -TimeoutSec 10
    if ($VerboseStatus) {
        Write-Host "[OK] Heartbeat terkirim: host=$($payload.host_name) cpu=$($payload.cpu_percent)% ram=$($payload.ram_percent)% swap=$($payload.swap_percent)% disk=$($payload.disk_percent)%"
    }
}

if ($LoopSeconds -gt 0 -and -not $DryRun) {
    $sleepSec = [Math]::Max(30, $LoopSeconds)
    Write-HeartbeatLog -LogPath $LogFilePath -Message "[START] UEBAWinHostHeartbeat aktif (host=$ResolvedHostName, interval=${sleepSec}s, target=$ResolvedApiBase)"
    $lastFailLog = [DateTime]::MinValue
    while ($true) {
        $sw = [System.Diagnostics.Stopwatch]::StartNew()
        try {
            Send-HeartbeatOnce
        } catch {
            if (([DateTime]::UtcNow - $lastFailLog).TotalSeconds -ge 300) {
                Write-HeartbeatLog -LogPath $LogFilePath -Message "[WARN] Gagal mengirim heartbeat: $($_.Exception.Message)"
                $lastFailLog = [DateTime]::UtcNow
            }
        }
        $sw.Stop()
        $waitSec = [Math]::Max(5, [int][Math]::Round($sleepSec - $sw.Elapsed.TotalSeconds))
        Start-Sleep -Seconds $waitSec
    }
} else {
    Send-HeartbeatOnce
}
