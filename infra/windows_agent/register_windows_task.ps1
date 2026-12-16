<#
.SYNOPSIS
    Registrasi Scheduled Task 24/7 untuk UEBA Windows Daemon (khusus Windows VPS / Server 24/7)
.DESCRIPTION
    Mendaftarkan atau mencabut Scheduled Task Windows agar "ueba_windows_daemon.py --daemon"
    otomatis berjalan di latar belakang saat startup sebagai SYSTEM (khusus mode 24/7 VPS).
    Tidak dijalankan otomatis pada setup VirtualBox On-Demand.
#>

[CmdletBinding()]
param(
    [Parameter(Mandatory = $false)][switch]$Install,
    [Parameter(Mandatory = $false)][switch]$Uninstall,
    [Parameter(Mandatory = $false)][switch]$Status,
    [Parameter(Mandatory = $false)][switch]$StartNow,
    [Parameter(Mandatory = $false)][switch]$SkipHealthTask,
    [Parameter(Mandatory = $false)][string]$TaskName = "UEBAWindowsActivityDaemon",
    [Parameter(Mandatory = $false)][string]$HealthTaskName = "UEBAWinLocalHealthServer",
    [Parameter(Mandatory = $false)][string]$PythonExe = "",
    [Parameter(Mandatory = $false)][string]$DaemonScriptPath = "",
    [Parameter(Mandatory = $false)][string]$HealthScriptPath = ""
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Host "[ERROR] Jalankan PowerShell sebagai Administrator." -ForegroundColor Red
    exit 1
}

if (-not ($Install -or $Uninstall -or $Status)) {
    Write-Host "Gunakan salah satu switch: -Install [-StartNow], -Uninstall, atau -Status" -ForegroundColor Yellow
    exit 1
}

if ($Status) {
    foreach ($tn in @($HealthTaskName, $TaskName)) {
        $task = Get-ScheduledTask -TaskName $tn -ErrorAction SilentlyContinue
        if ($null -eq $task) {
            Write-Host "[STATUS] Scheduled Task '$tn' belum terdaftar." -ForegroundColor Yellow
            continue
        }
        $info = Get-ScheduledTaskInfo -TaskName $tn
        [PSCustomObject]@{
            TaskName       = $task.TaskName
            State          = $task.State
            LastRunTime    = $info.LastRunTime
            LastTaskResult = $info.LastTaskResult
        } | Format-List
    }
    exit 0
}

if ($Uninstall) {
    foreach ($tn in @($TaskName, $HealthTaskName)) {
        $existing = Get-ScheduledTask -TaskName $tn -ErrorAction SilentlyContinue
        if ($null -eq $existing) {
            Write-Host "[INFO] Scheduled Task '$tn' tidak ditemukan (sudah bersih)." -ForegroundColor Gray
            continue
        }
        Stop-ScheduledTask -TaskName $tn -ErrorAction SilentlyContinue
        Unregister-ScheduledTask -TaskName $tn -Confirm:$false
        Write-Host "[OK] Scheduled Task '$tn' berhasil dihentikan dan dihapus." -ForegroundColor Green
    }
    exit 0
}

# -Install
if ([string]::IsNullOrWhiteSpace($PythonExe)) {
    $pyCmd = Get-Command python.exe, py.exe -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($null -eq $pyCmd) {
        Write-Host "[ERROR] python.exe tidak ditemukan di PATH. Berikan parameter -PythonExe." -ForegroundColor Red
        exit 1
    }
    $PythonExe = $pyCmd.Source
}
if (-not (Test-Path $PythonExe)) {
    Write-Host "[ERROR] Path Python tidak valid: $PythonExe" -ForegroundColor Red
    exit 1
}

if ([string]::IsNullOrWhiteSpace($DaemonScriptPath)) {
    $deployed = "C:\UEBA-Lab\Scripts\ueba_windows_daemon.py"
    $local    = Join-Path $PSScriptRoot "ueba_windows_daemon.py"
    if (Test-Path $deployed) {
        $DaemonScriptPath = $deployed
    } elseif (Test-Path $local) {
        $DaemonScriptPath = $local
    } else {
        Write-Host "[ERROR] ueba_windows_daemon.py tidak ditemukan. Jalankan setup_win_agent.ps1 atau beri -DaemonScriptPath." -ForegroundColor Red
        exit 1
    }
}

if ([string]::IsNullOrWhiteSpace($HealthScriptPath)) {
    $deployedHealth = "C:\UEBA-Lab\Scripts\win_health_server.py"
    if (Test-Path $deployedHealth) {
        $HealthScriptPath = $deployedHealth
    }
}

$logDir = "C:\ProgramData\UEBA-Sim\logs"
if (-not (Test-Path $logDir)) {
    New-Item -Path $logDir -ItemType Directory -Force | Out-Null
}

$workDir = Split-Path -Parent $DaemonScriptPath
$argLine = "`"$DaemonScriptPath`" --daemon"

$action    = New-ScheduledTaskAction -Execute $PythonExe -Argument $argLine -WorkingDirectory $workDir
$trigger   = New-ScheduledTaskTrigger -AtStartup
$principalObj = New-ScheduledTaskPrincipal -UserId "NT AUTHORITY\SYSTEM" -LogonType ServiceAccount -RunLevel Highest
$settings  = New-ScheduledTaskSettingsSet `
    -AllowStartIfOnBatteries `
    -DontStopIfGoingOnBatteries `
    -StartWhenAvailable `
    -RestartCount 3 `
    -RestartInterval (New-TimeSpan -Minutes 2) `
    -ExecutionTimeLimit (New-TimeSpan -Days 0)

Register-ScheduledTask `
    -TaskName $TaskName `
    -Action $action `
    -Trigger $trigger `
    -Principal $principalObj `
    -Settings $settings `
    -Description "UEBA Windows v3.0 Stochastic Normal Activity Daemon (24/7 VPS Mode)" `
    -Force | Out-Null

Write-Host "[OK] Scheduled Task '$TaskName' terdaftar (AtStartup as SYSTEM)." -ForegroundColor Green
Write-Host "     Command: $PythonExe $argLine" -ForegroundColor Gray

$healthTaskRegistered = $false
if ((-not $SkipHealthTask) -and (-not [string]::IsNullOrWhiteSpace($HealthScriptPath)) -and (Test-Path $HealthScriptPath)) {
    $hWorkDir = Split-Path -Parent $HealthScriptPath
    $hArgLine = "`"$HealthScriptPath`""
    $hAction  = New-ScheduledTaskAction -Execute $PythonExe -Argument $hArgLine -WorkingDirectory $hWorkDir
    Register-ScheduledTask `
        -TaskName $HealthTaskName `
        -Action $hAction `
        -Trigger (New-ScheduledTaskTrigger -AtStartup) `
        -Principal $principalObj `
        -Settings $settings `
        -Description "UEBA Windows v3.0 Local Health Endpoint 127.0.0.1:8085" `
        -Force | Out-Null
    $healthTaskRegistered = $true
    Write-Host "[OK] Scheduled Task '$HealthTaskName' terdaftar (AtStartup 127.0.0.1:8085)." -ForegroundColor Green
}

if ($StartNow) {
    if ($healthTaskRegistered) {
        # Hentikan proses win_health_server.py ad-hoc (mis. dari -StartHealthServerNow) agar port 8085 resmi dipegang task
        $adHocProcs = Get-CimInstance -ClassName Win32_Process -ErrorAction SilentlyContinue | Where-Object {
            $_.CommandLine -and ($_.CommandLine -like "*win_health_server.py*")
        }
        $stoppedAny = $false
        foreach ($p in $adHocProcs) {
            try {
                Stop-Process -Id ([int]$p.ProcessId) -Force -ErrorAction Stop
                $stoppedAny = $true
                Write-Host "[*] Menghentikan win_health_server.py ad-hoc PID $($p.ProcessId) agar port 8085 diserahkan ke Scheduled Task." -ForegroundColor Gray
            } catch { }
        }
        if ($stoppedAny) {
            Start-Sleep -Milliseconds 500
        }
        Stop-ScheduledTask -TaskName $HealthTaskName -ErrorAction SilentlyContinue
        Start-ScheduledTask -TaskName $HealthTaskName -ErrorAction SilentlyContinue
        Write-Host "[OK] Scheduled Task '$HealthTaskName' dijalankan; menunggu inisialisasi port 8085 (2 dtk)..." -ForegroundColor Green
        Start-Sleep -Seconds 2
    }
    Start-ScheduledTask -TaskName $TaskName
    Write-Host "[OK] Scheduled Task '$TaskName' langsung dijalankan." -ForegroundColor Green
}
