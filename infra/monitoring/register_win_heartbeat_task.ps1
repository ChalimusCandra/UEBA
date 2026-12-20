#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Installer / Pengelola Scheduled Task Layer-2 Heartbeat Windows (UEBAWinHostHeartbeat)
.DESCRIPTION
    Menyalin ueba_host_heartbeat.ps1 ke C:\ProgramData\UEBA-Heartbeat\, menyimpan
    heartbeat.env dengan ACL ketat (SYSTEM + Administrators saja agar user non-admin
    tidak dapat membaca API key), lalu mendaftarkan 1 proses persisten AtStartup
    (-LoopSeconds 60) agar overhead rendah & tidak melahirkan 1.440 powershell.exe/hari.
.EXAMPLE
    .\register_win_heartbeat_task.ps1 -Install -StartNow -ApiBase "https://manager.tailcbb0f7.ts.net" -ApiKey "ueba_svc_..." -HostName "WIN-NEW-03"
    .\register_win_heartbeat_task.ps1 -Status
    .\register_win_heartbeat_task.ps1 -RunOnceTest
    .\register_win_heartbeat_task.ps1 -Uninstall
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $false)][switch]$Install,
    [Parameter(Mandatory = $false)][switch]$Uninstall,
    [Parameter(Mandatory = $false)][switch]$Status,
    [Parameter(Mandatory = $false)][switch]$StartNow,
    [Parameter(Mandatory = $false)][switch]$RunOnceTest,
    [Parameter(Mandatory = $false)][string]$ApiBase = "",
    [Parameter(Mandatory = $false)][string]$ApiKey = "",
    [Parameter(Mandatory = $false)][string]$HostName = "",
    [Parameter(Mandatory = $false)][string]$HostRole = "endpoint",
    [Parameter(Mandatory = $false)][string]$AgentId = "",
    [Parameter(Mandatory = $false)][string]$DiskDrive = "C:",
    [Parameter(Mandatory = $false)][int]$IntervalSeconds = 60,
    [Parameter(Mandatory = $false)][switch]$InsecureTls,
    [Parameter(Mandatory = $false)][string]$TaskName = "UEBAWinHostHeartbeat",
    [Parameter(Mandatory = $false)][string]$InstallDir = "C:\ProgramData\UEBA-Heartbeat"
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$ScriptSrc = Join-Path $PSScriptRoot "ueba_host_heartbeat.ps1"
$ScriptDst = Join-Path $InstallDir "ueba_host_heartbeat.ps1"
$EnvPath = Join-Path $InstallDir "heartbeat.env"
$LogPath = Join-Path $InstallDir "heartbeat.log"

if ($Uninstall) {
    $existing = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
    if ($existing) {
        Stop-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
        Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false
        Write-Host "[OK] Scheduled Task '$TaskName' dihentikan & dicabut." -ForegroundColor Green
    } else {
        Write-Host "[INFO] Scheduled Task '$TaskName' tidak ditemukan." -ForegroundColor Yellow
    }
    exit 0
}

if ($Status) {
    $task = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
    if ($task) {
        $info = Get-ScheduledTaskInfo -TaskName $TaskName
        [PSCustomObject]@{
            TaskName   = $task.TaskName
            State      = $task.State
            LastRun    = $info.LastRunTime
            LastResult = $info.LastTaskResult
            EnvExists  = (Test-Path -LiteralPath $EnvPath)
        } | Format-Table -AutoSize
        if (Test-Path -LiteralPath $LogPath) {
            Write-Host "`n--- 10 baris terakhir heartbeat.log ---" -ForegroundColor Cyan
            Get-Content -LiteralPath $LogPath -Tail 10
        }
    } else {
        Write-Host "[INFO] Scheduled Task '$TaskName' belum terpasang." -ForegroundColor Yellow
    }
    exit 0
}

if ($RunOnceTest) {
    if (-not (Test-Path -LiteralPath $ScriptDst)) {
        throw "Script belum terpasang di $ScriptDst. Jalankan dengan -Install terlebih dahulu."
    }
    & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $ScriptDst -ConfigPath $EnvPath -VerboseStatus
    exit $LASTEXITCODE
}

if (-not $Install) {
    Write-Host "Gunakan salah satu mode: -Install [-StartNow], -Status, -RunOnceTest, atau -Uninstall." -ForegroundColor Yellow
    exit 1
}

if (-not (Test-Path -LiteralPath $ScriptSrc)) {
    throw "Berkas sumber tidak ditemukan: $ScriptSrc"
}

if ([string]::IsNullOrWhiteSpace($ApiBase)) {
    $ApiBase = (Read-Host "Masukkan UEBA_API_BASE (contoh: https://manager.tailcbb0f7.ts.net)").Trim()
}
if ([string]::IsNullOrWhiteSpace($ApiKey)) {
    $ApiKey = (Read-Host "Masukkan Service API Key (scope host_metrics_only)").Trim()
}
if ([string]::IsNullOrWhiteSpace($ApiBase) -or [string]::IsNullOrWhiteSpace($ApiKey)) {
    throw "ApiBase dan ApiKey wajib diisi."
}
if ([string]::IsNullOrWhiteSpace($HostName)) {
    $HostName = $env:COMPUTERNAME
}

# 1. Buat direktori & amankan ACL (hanya SYSTEM & Administrators)
if (-not (Test-Path -LiteralPath $InstallDir)) {
    New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null
}
& icacls.exe $InstallDir /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F" /Q | Out-Null

# 2. Salin skrip & tulis heartbeat.env
Copy-Item -LiteralPath $ScriptSrc -Destination $ScriptDst -Force
$tlsVal = if ($InsecureTls) { "true" } else { "false" }
$envLines = @(
    "# Konfigurasi Layer-2 Heartbeat Windows UEBA Sentinel (ACL terbatas SYSTEM/Admin)",
    "UEBA_API_BASE=""$($ApiBase.TrimEnd('/'))""",
    "UEBA_METRICS_API_KEY=""$ApiKey""",
    "UEBA_HOST_NAME=""$HostName""",
    "UEBA_HOST_ROLE=""$HostRole""",
    "UEBA_AGENT_ID=""$AgentId""",
    "UEBA_DISK_DRIVE=""$($DiskDrive.ToUpper())""",
    "UEBA_TLS_INSECURE=""$tlsVal"""
)
$Utf8NoBom = New-Object System.Text.UTF8Encoding($false)
[System.IO.File]::WriteAllLines($EnvPath, $envLines, $Utf8NoBom)
& icacls.exe $EnvPath /inheritance:r /grant:r "*S-1-5-18:F" "*S-1-5-32-544:F" /Q | Out-Null
& icacls.exe $ScriptDst /inheritance:r /grant:r "*S-1-5-18:F" "*S-1-5-32-544:F" /Q | Out-Null

# 3. Hentikan instance lama jika ada, lalu daftarkan Scheduled Task AtStartup sebagai SYSTEM
$oldTask = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
if ($oldTask) {
    Stop-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
    Start-Sleep -Seconds 1
}

$loopSec = [Math]::Max(30, $IntervalSeconds)
$argStr = "-NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy Bypass -File `"$ScriptDst`" -ConfigPath `"$EnvPath`" -LoopSeconds $loopSec"
$action = New-ScheduledTaskAction -Execute "powershell.exe" -Argument $argStr -WorkingDirectory $InstallDir
$trigger = New-ScheduledTaskTrigger -AtStartup
$principal = New-ScheduledTaskPrincipal -UserId "NT AUTHORITY\SYSTEM" -LogonType ServiceAccount -RunLevel Highest
$settings = New-ScheduledTaskSettingsSet `
    -AllowStartIfOnBatteries `
    -DontStopIfGoingOnBatteries `
    -StartWhenAvailable `
    -ExecutionTimeLimit ([TimeSpan]::Zero) `
    -RestartCount 999 `
    -RestartInterval (New-TimeSpan -Minutes 1) `
    -MultipleInstances IgnoreNew

Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger $trigger -Principal $principal -Settings $settings -Force | Out-Null
Write-Host "[OK] Scheduled Task '$TaskName' terpasang (host_name=$HostName, interval=${loopSec}s, user=SYSTEM)." -ForegroundColor Green

# 4. Uji kirim 1x secara sinkron agar segera terlihat di dashboard
try {
    & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $ScriptDst -ConfigPath $EnvPath -VerboseStatus
} catch {
    Write-Host "[WARN] Uji kirim perdana gagal: $($_.Exception.Message)" -ForegroundColor Yellow
}

if ($StartNow) {
    Start-ScheduledTask -TaskName $TaskName
    Start-Sleep -Seconds 2
    $info = Get-ScheduledTask -TaskName $TaskName
    Write-Host "[OK] Task '$TaskName' dijalankan (State=$($info.State))." -ForegroundColor Green
} else {
    Write-Host "[INFO] Jalankan manual dengan: Start-ScheduledTask -TaskName '$TaskName' (atau otomatis saat boot berikutnya)." -ForegroundColor Cyan
}
