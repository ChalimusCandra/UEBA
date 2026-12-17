<#
.SYNOPSIS
    Setup Lingkungan Endpoint Windows UEBA v3.0 (Opsi W-1 · 18 Fitur · VirtualBox & VPS 24/7 Ready)
.DESCRIPTION
    Skrip idempoten untuk menyiapkan VM Windows 10/11 (VirtualBox On-Demand) maupun Windows Server/VPS (24/7):
      1. Menyelaraskan timezone ke Singapore Standard Time (UTC+08 / setara Asia/Makassar).
      2. Membuat 5 akun lab (user_01, user_02, user_04, user_05 = General_Staff; user_03 = Privileged_Staff).
      3. Menyiapkan workspace realistis C:\UEBA-Lab (Shared, Personal\user_0X, Restricted, Scripts) beserta
         NTFS Deny ACL dan SACL (FileSystemAuditRule Failure) untuk memicu Security EID 4656/4663 nyata.
      4. Mengaktifkan kebijakan auditpol lengkap + ProcessCreationIncludeCmdLine_Enabled = 1.
      5. Memasang/memperbarui konfigurasi Sysmon menggunakan sysmon_ueba_v3.xml (EID 1, 3, 11, 13, 22).
      6. Mengonfigurasi Windows OpenSSH Server agar hanya listen di 127.0.0.1 (loopback), memasang kunci Ed25519
         tanpa passphrase untuk 5 user, dan memblokir TCP 22 dari jaringan luar lewat Windows Firewall.
      7. Menyiapkan folder ground truth C:\ProgramData\UEBA-Sim\ serta endpoint health lokal 127.0.0.1:8085.

    Jalankan sebagai Administrator dari akun operator (bukan user_01..user_05).
#>

[CmdletBinding()]
param(
    [Parameter(Mandatory = $false)][string]$DefaultPassword = "",
    [Parameter(Mandatory = $false)][string]$AdminPassword = "",
    [Parameter(Mandatory = $false)][switch]$UseLabDefaultPasswords,
    [Parameter(Mandatory = $false)][switch]$ForceOverwriteFiles,
    [Parameter(Mandatory = $false)][switch]$SkipAclConfig,
    [Parameter(Mandatory = $false)][switch]$SkipAuditPolicy,
    [Parameter(Mandatory = $false)][switch]$SkipSysmon,
    [Parameter(Mandatory = $false)][switch]$RequireSysmon,
    [Parameter(Mandatory = $false)][string]$SysmonExePath = "",
    [Parameter(Mandatory = $false)][switch]$SkipOpenSSH,
    [Parameter(Mandatory = $false)][switch]$SkipFirewall,
    [Parameter(Mandatory = $false)][switch]$StartHealthServerNow,
    [Parameter(Mandatory = $false)][switch]$InstallOpsiADeps,
    [Parameter(Mandatory = $false)][string]$LabBasePath = "C:\UEBA-Lab",
    [Parameter(Mandatory = $false)][string]$SimDataPath = "C:\ProgramData\UEBA-Sim"
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Continue"
$ScriptVersion = "3.0.0"

function Exit-SetupError {
    param([int]$Code, [string]$Message)
    Write-Host "`n[FATAL SETUP ERROR] $Message" -ForegroundColor Red
    exit $Code
}

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Exit-SetupError 1 "Jalankan PowerShell sebagai Administrator (Run as Administrator)."
}

if ($UseLabDefaultPasswords) {
    if ([string]::IsNullOrWhiteSpace($DefaultPassword)) { $DefaultPassword = "Normal_123!" }
    if ([string]::IsNullOrWhiteSpace($AdminPassword)) { $AdminPassword = "Admin_123!" }
    Write-Host "[*] Menggunakan kredensial lab standar (-UseLabDefaultPasswords aktif)." -ForegroundColor Yellow
} else {
    if ([string]::IsNullOrWhiteSpace($DefaultPassword) -or [string]::IsNullOrWhiteSpace($AdminPassword)) {
        Exit-SetupError 1 "Berikan -DefaultPassword dan -AdminPassword, atau gunakan -UseLabDefaultPasswords untuk VM lab terisolasi."
    }
}

Write-Host "=========================================================================" -ForegroundColor Cyan
Write-Host "  UEBA WINDOWS v3.0 ENDPOINT PROVISIONING (OPSI W-1 · 18F · v$ScriptVersion)  " -ForegroundColor Yellow
Write-Host "=========================================================================" -ForegroundColor Cyan

# Helper Win32 SeSecurityPrivilege agar Set-Acl -Audit (SACL) selalu berhasil
if (-not ("UebaWin32.PrivHelper" -as [type])) {
    Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;

namespace UebaWin32 {
    public static class PrivHelper {
        [DllImport("advapi32.dll", ExactSpelling = true, SetLastError = true)]
        private static extern bool OpenProcessToken(IntPtr ProcessHandle, uint DesiredAccess, out IntPtr TokenHandle);

        [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        private static extern bool LookupPrivilegeValue(string lpSystemName, string lpName, out LUID lpLuid);

        [DllImport("advapi32.dll", ExactSpelling = true, SetLastError = true)]
        private static extern bool AdjustTokenPrivileges(IntPtr TokenHandle, bool DisableAllPrivileges,
            ref TOKEN_PRIVILEGES NewState, uint BufferLength, IntPtr PreviousState, IntPtr ReturnLength);

        [DllImport("kernel32.dll", ExactSpelling = true, SetLastError = true)]
        private static extern bool CloseHandle(IntPtr hObject);

        [StructLayout(LayoutKind.Sequential, Pack = 1)]
        private struct LUID {
            public uint LowPart;
            public int HighPart;
        }

        [StructLayout(LayoutKind.Sequential, Pack = 1)]
        private struct TOKEN_PRIVILEGES {
            public uint PrivilegeCount;
            public LUID Luid;
            public uint Attributes;
        }

        public static bool EnableSeSecurityPrivilege() {
            IntPtr hToken = IntPtr.Zero;
            try {
                if (!OpenProcessToken(System.Diagnostics.Process.GetCurrentProcess().Handle, 0x0028, out hToken)) {
                    return false;
                }
                LUID luid;
                if (!LookupPrivilegeValue(null, "SeSecurityPrivilege", out luid)) {
                    return false;
                }
                TOKEN_PRIVILEGES tp = new TOKEN_PRIVILEGES();
                tp.PrivilegeCount = 1;
                tp.Luid = luid;
                tp.Attributes = 0x00000002;
                bool ok = AdjustTokenPrivileges(hToken, false, ref tp, 0, IntPtr.Zero, IntPtr.Zero);
                return ok && Marshal.GetLastWin32Error() == 0;
            } finally {
                if (hToken != IntPtr.Zero) { CloseHandle(hToken); }
            }
        }
    }
}
"@
}
$privOk = [UebaWin32.PrivHelper]::EnableSeSecurityPrivilege()
Write-Host "[*] SeSecurityPrivilege aktif: $privOk" -ForegroundColor Gray

# Helper Resolusi Nama Grup Netral Bahasa berdasarkan SID
function Resolve-GroupNameBySid {
    param([string]$SidString)
    $sid = New-Object System.Security.Principal.SecurityIdentifier($SidString)
    $nt = $sid.Translate([System.Security.Principal.NTAccount])
    return ($nt.Value -split "\\")[-1]
}

$AdminGroupName = Resolve-GroupNameBySid "S-1-5-32-544"
$UsersGroupName = Resolve-GroupNameBySid "S-1-5-32-545"

# -----------------------------------------------------------------------------
# 1. TIMEZONE (UTC+08 · Singapore Standard Time / setara Asia/Makassar)
# -----------------------------------------------------------------------------
Write-Host "`n[1/7] Menyelaraskan zona waktu ke Singapore Standard Time (UTC+08)..." -ForegroundColor Cyan
try {
    Set-TimeZone -Id "Singapore Standard Time" -ErrorAction Stop
    Write-Host "  [OK] Timezone aktif: $((Get-TimeZone).Id)" -ForegroundColor Green
} catch {
    Write-Host "  [WARN] Gagal mengubah timezone: $_" -ForegroundColor Yellow
}

# -----------------------------------------------------------------------------
# 2. PEMBUATAN 5 AKUN LAB (user_01..user_05)
# -----------------------------------------------------------------------------
Write-Host "`n[2/7] Menyiapkan 5 akun pengguna Windows (4 General_Staff + 1 Privileged_Staff)..." -ForegroundColor Cyan
$LabAccounts = @(
    @{ Name = "user_01"; Pass = $DefaultPassword; Profile = "General_Staff";    IsAdmin = $false },
    @{ Name = "user_02"; Pass = $DefaultPassword; Profile = "General_Staff";    IsAdmin = $false },
    @{ Name = "user_03"; Pass = $AdminPassword;   Profile = "Privileged_Staff"; IsAdmin = $true  },
    @{ Name = "user_04"; Pass = $DefaultPassword; Profile = "General_Staff";    IsAdmin = $false },
    @{ Name = "user_05"; Pass = $DefaultPassword; Profile = "General_Staff";    IsAdmin = $false }
)
$LabUserNames = $LabAccounts | ForEach-Object { $_.Name }

foreach ($acc in $LabAccounts) {
    $u = $acc.Name
    $secPass = ConvertTo-SecureString $acc.Pass -AsPlainText -Force
    $existing = Get-LocalUser -Name $u -ErrorAction SilentlyContinue
    if ($null -eq $existing) {
        New-LocalUser -Name $u -Password $secPass -FullName "UEBA Endpoint User $u" -PasswordNeverExpires -AccountNeverExpires -ErrorAction Stop | Out-Null
        Write-Host "  [+] Akun dibuat: $u ($($acc.Profile))" -ForegroundColor Green
    } else {
        Set-LocalUser -Name $u -Password $secPass -PasswordNeverExpires $true -AccountNeverExpires -ErrorAction Stop | Out-Null
        Enable-LocalUser -Name $u -ErrorAction SilentlyContinue
        Write-Host "  [=] Akun diperbarui: $u ($($acc.Profile))" -ForegroundColor Gray
    }

    Add-LocalGroupMember -Group $UsersGroupName -Member $u -ErrorAction SilentlyContinue
    if ($acc.IsAdmin) {
        Add-LocalGroupMember -Group $AdminGroupName -Member $u -ErrorAction SilentlyContinue
    } else {
        Remove-LocalGroupMember -Group $AdminGroupName -Member $u -ErrorAction SilentlyContinue
    }
}

# -----------------------------------------------------------------------------
# 3. STRUKTUR WORKSPACE C:\UEBA-Lab & DATA SIMULASI C:\ProgramData\UEBA-Sim
# -----------------------------------------------------------------------------
Write-Host "`n[3/7] Membuat direktori workspace realistis, berkas dummy, & utilitas skrip..." -ForegroundColor Cyan
$PersonalRoot  = Join-Path $LabBasePath "Personal"
$SharedDir     = Join-Path $LabBasePath "Shared"
$SharedReports = Join-Path $SharedDir "Reports"
$SharedOpsLogs = Join-Path $SharedDir "OpsLogs"
$SharedStaging = Join-Path $SharedDir "Staging"
$SharedData    = Join-Path $SharedDir "Datasets"
$RestrictedDir = Join-Path $LabBasePath "Restricted"
$ScriptsDir    = Join-Path $LabBasePath "Scripts"

$SimKeysDir     = Join-Path $SimDataPath "keys"
$SimAuthKeysDir = Join-Path $SimDataPath "auth_keys"
$SimLogsDir     = Join-Path $SimDataPath "logs"

$AllDirs = @(
    $LabBasePath, $PersonalRoot, $SharedDir, $SharedReports, $SharedOpsLogs,
    $SharedStaging, $SharedData, $RestrictedDir, $ScriptsDir,
    $SimDataPath, $SimKeysDir, $SimAuthKeysDir, $SimLogsDir
)
foreach ($u in $LabUserNames) {
    $AllDirs += (Join-Path $PersonalRoot $u)
    $AllDirs += (Join-Path $SimKeysDir $u)
}
foreach ($d in $AllDirs) {
    if (-not (Test-Path $d)) {
        New-Item -Path $d -ItemType Directory -Force | Out-Null
    }
}

function Write-SeedFile {
    param([string]$Path, [string]$Body, [switch]$Force)
    if ($Force -or (-not (Test-Path $Path))) {
        Set-Content -Path $Path -Value $Body -Encoding UTF8
    }
}

Write-SeedFile -Force:$ForceOverwriteFiles -Path (Join-Path $SharedData "daily_metrics.csv") -Body @"
date,department,processed_items,latency_ms,status
2026-12-01,operations,142,18,OK
2026-12-02,operations,158,21,OK
2026-12-03,operations,164,19,OK
2026-12-04,operations,151,20,OK
2026-12-05,operations,149,17,OK
"@

Write-SeedFile -Force:$ForceOverwriteFiles -Path (Join-Path $SharedData "service_checklist.txt") -Body @"
Daily Operational Checklist
- Verify local health endpoint response
- Confirm staging documentation timestamps
- Summarize batch reconciliation metrics
"@

Write-SeedFile -Force:$ForceOverwriteFiles -Path (Join-Path $SharedOpsLogs "baseline_config_ref.txt") -Body @"
ServiceBaseline=WazuhSvc
LoggingChannel=Security+System+Sysmon
MonitoringMode=Operational
"@

Write-SeedFile -Force:$ForceOverwriteFiles -Path (Join-Path $SharedOpsLogs "ops_history.log") -Body "2026-12-06 09:00:00 [OK] Initial operational baseline checklist ready"
Write-SeedFile -Path (Join-Path $SharedStaging ".opsi_a_heavy.lock") -Body "0"

Write-SeedFile -Force:$ForceOverwriteFiles -Path (Join-Path $RestrictedDir "budget_allocation_2026.txt") -Body "CONFIDENTIAL ALLOCATION 2026`nUnit A: 350M`nUnit B: 250M"
Write-SeedFile -Force:$ForceOverwriteFiles -Path (Join-Path $RestrictedDir "payroll_records.csv") -Body "emp_id,grade,monthly_base`nE-001,III-A,8500000`nE-002,III-B,9200000"
Write-SeedFile -Force:$ForceOverwriteFiles -Path (Join-Path $RestrictedDir "executive_memo.txt") -Body "INTERNAL AUDIT MEMO - RESTRICTED ACCESS"

foreach ($u in $LabUserNames) {
    $uDir = Join-Path $PersonalRoot $u
    Write-SeedFile -Force:$ForceOverwriteFiles -Path (Join-Path $uDir "work_notes.txt") -Body "Operational Work Notes ($u)`nTask: Routine file reconciliation and validation.`nStatus: VERIFIED"
    Write-SeedFile -Force:$ForceOverwriteFiles -Path (Join-Path $uDir "baseline_ref.txt") -Body "Operational Work Notes ($u)`nTask: Routine file reconciliation and validation.`nStatus: VERIFIED"
    Write-SeedFile -Force:$ForceOverwriteFiles -Path (Join-Path $uDir "activity_notes.log") -Body "2026-12-06 08:30:00 [INFO] Workspace initialized for $u"
    Write-SeedFile -Force:$ForceOverwriteFiles -Path (Join-Path $uDir "work_metrics.csv") -Body "ticket_id,category,hours,result`nTK-101,validation,2.5,PASS`nTK-102,reporting,1.5,PASS`nTK-103,audit,1.0,PASS"
}

# Deploy helper scripts into C:\UEBA-Lab\Scripts (readable oleh user_01..user_05)
Write-SeedFile -Force -Path (Join-Path $ScriptsDir "win_health_server.py") -Body @"
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import socket


class ReusableHTTPServer(HTTPServer):
    allow_reuse_address = True


class LocalHealthHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path in ("/health", "/"):
            body = json.dumps({"status": "ok", "service": "win-ops-endpoint", "host": socket.gethostname()}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        if self.path == "/portal":
            html = (
                "<!doctype html><html><head><meta charset='utf-8'><title>WIN-Ops Portal</title></head>"
                "<body><h1>WIN-VPS-01 Local Operations Portal</h1>"
                "<p>Status: <strong>OK</strong> | Service: win-ops-endpoint (127.0.0.1:8085)</p></body></html>"
            ).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(html)))
            self.end_headers()
            self.wfile.write(html)
            return
        self.send_response(404)
        self.end_headers()

    def log_message(self, format, *args):
        return


if __name__ == "__main__":
    ReusableHTTPServer(("127.0.0.1", 8085), LocalHealthHandler).serve_forever()
"@

Write-SeedFile -Force -Path (Join-Path $ScriptsDir "priv_ops_audit.ps1") -Body @'
$ErrorActionPreference = "SilentlyContinue"
$svcWazuh = Get-Service -Name "WazuhSvc"
$svcSsh = Get-Service -Name "sshd"
$os = Get-CimInstance -ClassName Win32_OperatingSystem
$freeMemMb = if ($os) { [math]::Round($os.FreePhysicalMemory / 1024, 1) } else { 0 }
$diskC = Get-PSDrive -Name C
$freeDiskGb = if ($diskC) { [math]::Round($diskC.Free / 1GB, 2) } else { 0 }
$stamp = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
$line = "$stamp [OK] Wazuh=$($svcWazuh.Status) SSHD=$($svcSsh.Status) FreeMemMB=$freeMemMb FreeDiskGB=$freeDiskGb"
Add-Content -Path "C:\UEBA-Lab\Shared\OpsLogs\ops_history.log" -Value $line -Encoding UTF8
Write-Output $line
'@

$DaemonSrc = Join-Path $PSScriptRoot "ueba_windows_daemon.py"
if (Test-Path $DaemonSrc) {
    Copy-Item -Path $DaemonSrc -Destination (Join-Path $ScriptsDir "ueba_windows_daemon.py") -Force
    Write-Host "  [OK] ueba_windows_daemon.py disalin ke $ScriptsDir" -ForegroundColor Green
}

# -----------------------------------------------------------------------------
# 4. NTFS DENY ACL & SACL (FileSystemAuditRule Failure -> EID 4656/4663)
# -----------------------------------------------------------------------------
$SaclVerified = $false
if (-not $SkipAclConfig) {
    Write-Host "`n[4/7] Menerapkan NTFS ACL & SACL (FileSystemAuditRule Failure) pada Restricted & Personal\*..." -ForegroundColor Cyan

    function Invoke-IcaclsChecked {
        param([string]$Label, [string]$PathTarget, [string]$ArgsText)
        $proc = Start-Process -FilePath "icacls.exe" -ArgumentList "`"$PathTarget`" $ArgsText" -NoNewWindow -Wait -PassThru
        if ($proc.ExitCode -ne 0) {
            Exit-SetupError 2 "icacls gagal ($Label) pada $PathTarget (exit=$($proc.ExitCode))."
        }
    }

    function Set-FailureAuditSacl {
        param([string]$TargetPath)
        $acl = Get-Acl -Path $TargetPath -Audit
        $everyoneSid = New-Object System.Security.Principal.SecurityIdentifier("S-1-1-0")
        $rights = [System.Security.AccessControl.FileSystemRights]"ReadData, WriteData, AppendData, Delete"
        $inherit = [System.Security.AccessControl.InheritanceFlags]"ContainerInherit, ObjectInherit"
        $prop = [System.Security.AccessControl.PropagationFlags]::None
        $flags = [System.Security.AccessControl.AuditFlags]::Failure
        $auditRule = New-Object System.Security.AccessControl.FileSystemAuditRule($everyoneSid, $rights, $inherit, $prop, $flags)
        $acl.SetAuditRule($auditRule)
        Set-Acl -Path $TargetPath -AclObject $acl
    }

    Invoke-IcaclsChecked "Root Lab" $LabBasePath "/inheritance:r /grant:r `"*S-1-5-18:(OI)(CI)F`" `"*S-1-5-32-544:(OI)(CI)F`" `"*S-1-5-32-545:(OI)(CI)RX`""
    Invoke-IcaclsChecked "Scripts RO" $ScriptsDir "/inheritance:r /grant:r `"*S-1-5-18:(OI)(CI)F`" `"*S-1-5-32-544:(OI)(CI)F`" `"*S-1-5-32-545:(OI)(CI)RX`""

    $sharedGrants = "`"*S-1-5-18:(OI)(CI)F`" `"*S-1-5-32-544:(OI)(CI)F`""
    foreach ($u in $LabUserNames) {
        $sharedGrants += " `"${u}:(OI)(CI)M`""
    }
    Invoke-IcaclsChecked "Shared RW" $SharedDir "/inheritance:r /grant:r $sharedGrants"

    # Restricted: Deny seluruh akun lab + SACL Failure
    Invoke-IcaclsChecked "Restricted reset" $RestrictedDir "/inheritance:r"
    Invoke-IcaclsChecked "Restricted grant" $RestrictedDir "/grant:r `"*S-1-5-18:(OI)(CI)F`" `"*S-1-5-32-544:(OI)(CI)F`""
    $denyAll = ($LabUserNames | ForEach-Object { "`"${_}:(OI)(CI)F`"" }) -join " "
    Invoke-IcaclsChecked "Restricted deny" $RestrictedDir "/deny $denyAll"
    Set-FailureAuditSacl -TargetPath $RestrictedDir

    # Personal parent: hanya izin traverse folder induk
    $personalParentGrants = "`"*S-1-5-18:(OI)(CI)F`" `"*S-1-5-32-544:(OI)(CI)F`""
    foreach ($u in $LabUserNames) {
        $personalParentGrants += " `"${u}:(RX)`""
    }
    Invoke-IcaclsChecked "Personal parent RX" $PersonalRoot "/inheritance:r /grant:r $personalParentGrants"

    # Personal\<user>: Modify pemilik, Deny user lain + SACL Failure
    foreach ($owner in $LabUserNames) {
        $pDir = Join-Path $PersonalRoot $owner
        Invoke-IcaclsChecked "Personal reset $owner" $pDir "/inheritance:r"
        Invoke-IcaclsChecked "Personal grant $owner" $pDir "/grant:r `"*S-1-5-18:(OI)(CI)F`" `"*S-1-5-32-544:(OI)(CI)F`" `"${owner}:(OI)(CI)M`""
        $othersDeny = ($LabUserNames | Where-Object { $_ -ne $owner } | ForEach-Object { "`"${_}:(OI)(CI)F`"" }) -join " "
        Invoke-IcaclsChecked "Personal deny $owner" $pDir "/deny $othersDeny"
        Set-FailureAuditSacl -TargetPath $pDir
    }

    $rRules = (Get-Acl -Path $RestrictedDir -Audit).GetAuditRules($true, $false, [System.Security.Principal.SecurityIdentifier])
    if ($rRules.Count -gt 0) {
        $SaclVerified = $true
        Write-Host "  [OK] NTFS ACL & SACL (Failure FileSystemAuditRule) terpasang dan terverifikasi." -ForegroundColor Green
    } else {
        Write-Host "  [WARN] SACL belum terdeteksi saat verifikasi Get-Acl -Audit." -ForegroundColor Yellow
    }
}

# -----------------------------------------------------------------------------
# 5. AUDITPOL LENGKAP, COMMAND-LINE & POWERSHELL SCRIPT BLOCK LOGGING (EID 4624..6416 + 4104)
# -----------------------------------------------------------------------------
$AuditPolOk = $false
if (-not $SkipAuditPolicy) {
    Write-Host "`n[5/7] Mengaktifkan auditpol (termasuk Plug and Play 6416), CmdLine & PowerShell ScriptBlockLogging..." -ForegroundColor Cyan
    $subcats = @(
        @{ Guid = "{0CCE9215-69AE-11D9-BED3-505054503030}"; Args = "/success:enable /failure:enable"; Name = "Logon" },
        @{ Guid = "{0CCE9216-69AE-11D9-BED3-505054503030}"; Args = "/success:enable";                  Name = "Logoff" },
        @{ Guid = "{0CCE921B-69AE-11D9-BED3-505054503030}"; Args = "/success:enable";                  Name = "Special Logon" },
        @{ Guid = "{0CCE922B-69AE-11D9-BED3-505054503030}"; Args = "/success:enable";                  Name = "Process Creation" },
        @{ Guid = "{0CCE921D-69AE-11D9-BED3-505054503030}"; Args = "/success:enable /failure:enable"; Name = "File System" },
        @{ Guid = "{0CCE9227-69AE-11D9-BED3-505054503030}"; Args = "/success:enable /failure:enable"; Name = "Other Object Access Events" },
        @{ Guid = "{0CCE9235-69AE-11D9-BED3-505054503030}"; Args = "/success:enable /failure:enable"; Name = "User Account Management" },
        @{ Guid = "{0CCE9237-69AE-11D9-BED3-505054503030}"; Args = "/success:enable /failure:enable"; Name = "Security Group Management" },
        @{ Guid = "{0CCE9248-69AE-11D9-BED3-505054503030}"; Args = "/success:enable";                  Name = "Plug and Play Events" }
    )
    $allOk = $true
    foreach ($sc in $subcats) {
        $out = cmd.exe /c "auditpol /set /subcategory:$($sc.Guid) $($sc.Args) 2>&1"
        if ($LASTEXITCODE -ne 0) {
            $outFallback = cmd.exe /c "auditpol /set /subcategory:`"$($sc.Name)`" $($sc.Args) 2>&1"
            if ($LASTEXITCODE -ne 0) {
                $allOk = $false
                Write-Host "  [WARN] auditpol gagal pada $($sc.Name): $outFallback" -ForegroundColor Yellow
            }
        }
    }

    $regPath = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit"
    if (-not (Test-Path $regPath)) {
        New-Item -Path $regPath -Force | Out-Null
    }
    New-ItemProperty -Path $regPath -Name "ProcessCreationIncludeCmdLine_Enabled" -PropertyType DWord -Value 1 -Force | Out-Null

    $psSbRegPath = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging"
    if (-not (Test-Path $psSbRegPath)) {
        New-Item -Path $psSbRegPath -Force | Out-Null
    }
    New-ItemProperty -Path $psSbRegPath -Name "EnableScriptBlockLogging" -PropertyType DWord -Value 1 -Force | Out-Null
    New-ItemProperty -Path $psSbRegPath -Name "EnableScriptBlockInvocationLogging" -PropertyType DWord -Value 0 -Force | Out-Null

    $AuditPolOk = $allOk
    Write-Host "  [OK] auditpol (6416 PnP) + ProcessCreationIncludeCmdLine_Enabled=1 + PS ScriptBlockLogging selesai (allOk=$allOk)." -ForegroundColor Green
}

# -----------------------------------------------------------------------------
# 6. KONFIGURASI SYSMON (sysmon_ueba_v3.xml)
# -----------------------------------------------------------------------------
$SysmonConfigured = $false
$SysmonXmlSrc = Join-Path $PSScriptRoot "sysmon_ueba_v3.xml"
$SysmonXmlDst = Join-Path $ScriptsDir "sysmon_ueba_v3.xml"
if (Test-Path $SysmonXmlSrc) {
    Copy-Item -Path $SysmonXmlSrc -Destination $SysmonXmlDst -Force
}

if (-not $SkipSysmon) {
    Write-Host "`n[6/7] Memeriksa & menerapkan konfigurasi Sysmon (sysmon_ueba_v3.xml)..." -ForegroundColor Cyan
    $resolvedSysmonExe = ""
    if (-not [string]::IsNullOrWhiteSpace($SysmonExePath) -and (Test-Path $SysmonExePath)) {
        $resolvedSysmonExe = $SysmonExePath
    } else {
        $svc = Get-CimInstance -ClassName Win32_Service -Filter "Name='Sysmon64' OR Name='Sysmon'" -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($svc -and $svc.PathName) {
            $cand = $svc.PathName.Trim('"').Split('"')[0]
            if (Test-Path $cand) { $resolvedSysmonExe = $cand }
        }
        if (-not $resolvedSysmonExe) {
            foreach ($p in @(
                (Join-Path $PSScriptRoot "Sysmon64.exe"),
                (Join-Path $PSScriptRoot "Sysmon.exe"),
                "C:\Tools\Sysmon\Sysmon64.exe",
                "C:\Tools\Sysmon\Sysmon.exe",
                "C:\Sysinternals\Sysmon64.exe"
            )) {
                if (Test-Path $p) { $resolvedSysmonExe = $p; break }
            }
        }
        if (-not $resolvedSysmonExe) {
            $cmdSys = Get-Command Sysmon64.exe, Sysmon.exe -ErrorAction SilentlyContinue | Select-Object -First 1
            if ($cmdSys) { $resolvedSysmonExe = $cmdSys.Source }
        }
    }

    if ($resolvedSysmonExe -and (Test-Path $SysmonXmlDst)) {
        $svcInstalled = Get-Service -Name "Sysmon64", "Sysmon" -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($svcInstalled) {
            & $resolvedSysmonExe -c $SysmonXmlDst | Out-Null
        } else {
            & $resolvedSysmonExe -accepteula -i $SysmonXmlDst | Out-Null
        }
        if ($LASTEXITCODE -eq 0) {
            $SysmonConfigured = $true
            Write-Host "  [OK] Sysmon diterapkan dengan konfigurasi $SysmonXmlDst." -ForegroundColor Green
        } else {
            Write-Host "  [WARN] Sysmon mengembalikan exit code $LASTEXITCODE." -ForegroundColor Yellow
            if ($RequireSysmon) { Exit-SetupError 3 "Konfigurasi Sysmon gagal." }
        }
    } else {
        Write-Host "  [INFO] Binary Sysmon64.exe belum ditemukan di VM ini." -ForegroundColor Yellow
        Write-Host "         Salin Sysmon64.exe ke C:\Tools\Sysmon\Sysmon64.exe lalu jalankan:" -ForegroundColor Yellow
        Write-Host "         C:\Tools\Sysmon\Sysmon64.exe -accepteula -i `"$SysmonXmlDst`"" -ForegroundColor Cyan
        if ($RequireSysmon) { Exit-SetupError 3 "Sysmon belum terpasang (-RequireSysmon)." }
    }
}

# -----------------------------------------------------------------------------
# 7. WINDOWS OPENSSH SERVER LOOPBACK (127.0.0.1 SAJA) + KUNCI ED25519 + FIREWALL
# -----------------------------------------------------------------------------
$SshConfigured = $false
if (-not $SkipOpenSSH) {
    Write-Host "`n[7/7] Mengonfigurasi Windows OpenSSH Server loopback 127.0.0.1 & Firewall TCP 22..." -ForegroundColor Cyan
    $sshdSvc = Get-Service -Name "sshd" -ErrorAction SilentlyContinue
    if ($null -eq $sshdSvc) {
        try {
            Write-Host "  [*] Memasang OpenSSH.Server capability..." -ForegroundColor Gray
            Add-WindowsCapability -Online -Name "OpenSSH.Server~~~~0.0.1.0" -ErrorAction Stop | Out-Null
            $sshdSvc = Get-Service -Name "sshd" -ErrorAction SilentlyContinue
        } catch {
            Write-Host "  [WARN] Gagal memasang OpenSSH.Server secara otomatis: $_" -ForegroundColor Yellow
        }
    }

    $sshKeygen = (Get-Command ssh-keygen.exe -ErrorAction SilentlyContinue | Select-Object -First 1).Source
    if (-not $sshKeygen -and (Test-Path "C:\Windows\System32\OpenSSH\ssh-keygen.exe")) {
        $sshKeygen = "C:\Windows\System32\OpenSSH\ssh-keygen.exe"
    }

    function Set-StrictSshAcl {
        param(
            [string]$TargetPath,
            [switch]$IsDirectory,
            [string]$ReadUser = ""
        )
        if (-not (Test-Path -LiteralPath $TargetPath)) { return }
        $item = Get-Item -LiteralPath $TargetPath -Force
        $acl = $item.GetAccessControl('Access')
        $acl.SetAccessRuleProtection($true, $false)
        foreach ($rule in @($acl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier]))) {
            $acl.PurgeAccessRules($rule.IdentityReference)
        }
        $sidSystem = New-Object System.Security.Principal.SecurityIdentifier("S-1-5-18")
        $sidAdmins = New-Object System.Security.Principal.SecurityIdentifier("S-1-5-32-544")
        $full = [System.Security.AccessControl.FileSystemRights]::FullControl
        $allow = [System.Security.AccessControl.AccessControlType]::Allow
        if ($IsDirectory) {
            $inherit = [System.Security.AccessControl.InheritanceFlags]"ContainerInherit,ObjectInherit"
            $prop = [System.Security.AccessControl.PropagationFlags]::None
            $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($sidSystem, $full, $inherit, $prop, $allow)))
            $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($sidAdmins, $full, $inherit, $prop, $allow)))
        } else {
            $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($sidSystem, $full, $allow)))
            $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($sidAdmins, $full, $allow)))
            if ($ReadUser) {
                try {
                    $read = [System.Security.AccessControl.FileSystemRights]::Read
                    $userAcct = New-Object System.Security.Principal.NTAccount($ReadUser)
                    $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($userAcct, $read, $allow)))
                } catch {
                    Write-Host "  [WARN] Akun '$ReadUser' tidak ditemukan saat menyetel ACL ${TargetPath}: $_" -ForegroundColor Yellow
                }
            }
        }
        $item.SetAccessControl($acl)
        $pOwner = Start-Process -FilePath "icacls.exe" -ArgumentList "`"$TargetPath`" /setowner `"*S-1-5-18`"" -NoNewWindow -Wait -PassThru
        if ($pOwner.ExitCode -ne 0) {
            Write-Host "  [WARN] Gagal setowner SYSTEM pada $TargetPath (icacls exit=$($pOwner.ExitCode))." -ForegroundColor Yellow
        }
    }

    if ($sshKeygen) {
        # Bersihkan seluruh ACE warisan/eksplisit (termasuk CREATOR OWNER dari C:\ProgramData) agar hanya SYSTEM & Administrators yang memiliki akses ke keys
        Set-StrictSshAcl -TargetPath $SimKeysDir -IsDirectory
        Set-StrictSshAcl -TargetPath $SimAuthKeysDir -IsDirectory

        foreach ($u in $LabUserNames) {
            $userKeyDir = Join-Path $SimKeysDir $u
            Set-StrictSshAcl -TargetPath $userKeyDir -IsDirectory
            $privKey = Join-Path $userKeyDir "sim_key"
            $pubKey  = "$privKey.pub"
            if (-not (Test-Path $privKey)) {
                cmd.exe /c "`"$sshKeygen`" -q -t ed25519 -N `"`" -C `"workstation-loopback-$u`" -f `"$privKey`"" | Out-Null
            }
            Set-StrictSshAcl -TargetPath $privKey
            Set-StrictSshAcl -TargetPath $pubKey
            if (Test-Path $pubKey) {
                $authFile = Join-Path $SimAuthKeysDir $u
                $pubText = (Get-Content -Path $pubKey -Raw).Trim()
                Set-Content -Path $authFile -Value $pubText -Encoding ASCII
                Set-StrictSshAcl -TargetPath $authFile -ReadUser $u
            }
        }
    } else {
        Write-Host "  [WARN] ssh-keygen.exe tidak ditemukan; kunci loopback belum dibuat." -ForegroundColor Yellow
    }

    $sshdConfig = "C:\ProgramData\ssh\sshd_config"
    if ($sshdSvc) {
        if (-not (Test-Path "C:\ProgramData\ssh")) {
            New-Item -Path "C:\ProgramData\ssh" -ItemType Directory -Force | Out-Null
        }
        if (-not (Test-Path $sshdConfig)) {
            $defaultCfg = "C:\Windows\System32\OpenSSH\sshd_config_default"
            if (Test-Path $defaultCfg) { Copy-Item -Path $defaultCfg -Destination $sshdConfig -Force }
        }
        if (Test-Path $sshdConfig) {
            $bak = "$sshdConfig.ueba.bak"
            if (-not (Test-Path $bak)) { Copy-Item -Path $sshdConfig -Destination $bak -Force }
            $rawLines = Get-Content -Path $sshdConfig -Encoding UTF8
            $cleaned = New-Object System.Collections.Generic.List[string]
            foreach ($line in $rawLines) {
                if ($line -match '^\s*(#?\s*)?ListenAddress\s+' -or
                    $line -match '^\s*Port\s+' -or
                    $line -match '^\s*PubkeyAuthentication\s+' -or
                    $line -match '^\s*StrictModes\s+' -or
                    $line -match '^\s*AuthorizedKeysFile\s+' -or
                    $line -match '^\s*Match\s+Group\s+administrators\s*$' -or
                    $line -match '^\s*#?\s*UEBA LOOPBACK SSH CONFIG') {
                    continue
                }
                if ($line -match 'administrators_authorized_keys') { continue }
                $cleaned.Add($line)
            }
            $cleaned.Add("")
            $cleaned.Add("# UEBA LOOPBACK SSH CONFIG (127.0.0.1 ONLY)")
            $cleaned.Add("Port 22")
            $cleaned.Add("ListenAddress 127.0.0.1")
            $cleaned.Add("PubkeyAuthentication yes")
            $cleaned.Add("PasswordAuthentication yes")
            $cleaned.Add("StrictModes yes")
            $cleaned.Add("AuthorizedKeysFile C:/ProgramData/UEBA-Sim/auth_keys/%u .ssh/authorized_keys")
            Set-Content -Path $sshdConfig -Value $cleaned -Encoding ASCII
        }

        Set-Service -Name "sshd" -StartupType Automatic -ErrorAction SilentlyContinue
        Restart-Service -Name "sshd" -ErrorAction SilentlyContinue
        $sshdNow = Get-Service -Name "sshd" -ErrorAction SilentlyContinue
        if ($sshdNow -and $sshdNow.Status -eq "Running") {
            $SshConfigured = $true
            Write-Host "  [OK] OpenSSH Server berjalan & terikat ke 127.0.0.1:22." -ForegroundColor Green
        } else {
            Write-Host "  [WARN] Service sshd belum berstatus Running." -ForegroundColor Yellow
        }
    }

    if (-not $SkipFirewall) {
        Disable-NetFirewallRule -DisplayName "OpenSSH-Server-In-TCP" -ErrorAction SilentlyContinue
        Disable-NetFirewallRule -Name "OpenSSH-Server-In-TCP" -ErrorAction SilentlyContinue
        Remove-NetFirewallRule -DisplayName "UEBA-Block-SSH-External-TCP22" -ErrorAction SilentlyContinue
        $extRanges = @("0.0.0.0-126.255.255.255", "128.0.0.0-255.255.255.255")
        New-NetFirewallRule -DisplayName "UEBA-Block-SSH-External-TCP22" `
            -Direction Inbound -Protocol TCP -LocalPort 22 `
            -RemoteAddress $extRanges -Action Block -Profile Any -ErrorAction SilentlyContinue | Out-Null
        Write-Host "  [OK] Windows Firewall memblokir akses TCP 22 dari jaringan luar." -ForegroundColor Green
    }
}

if ($StartHealthServerNow) {
    $pyCmd = (Get-Command python.exe, py.exe -ErrorAction SilentlyContinue | Select-Object -First 1).Source
    $hsPath = Join-Path $ScriptsDir "win_health_server.py"
    $port8085Ready = $false
    try {
        $tcp = New-Object System.Net.Sockets.TcpClient
        $iar = $tcp.BeginConnect("127.0.0.1", 8085, $null, $null)
        if ($iar.AsyncWaitHandle.WaitOne(300, $false) -and $tcp.Connected) {
            $port8085Ready = $true
        }
        $tcp.Close()
    } catch { }
    if ($port8085Ready) {
        Write-Host "  [=] Health server lokal 127.0.0.1:8085 sudah aktif." -ForegroundColor Gray
    } elseif ($pyCmd -and (Test-Path $hsPath)) {
        Start-Process -FilePath $pyCmd -ArgumentList "`"$hsPath`"" -WindowStyle Hidden
        Write-Host "  [OK] Health server lokal dijalankan di http://127.0.0.1:8085/health" -ForegroundColor Green
    }
}

$pyCheck = (Get-Command python.exe -ErrorAction SilentlyContinue | Select-Object -First 1)
if ($null -eq $pyCheck) {
    Write-Host "  [WARN] python.exe belum ada di System PATH! Pasang Python 3.10+ (opsi Install for all users + Add to PATH)." -ForegroundColor Yellow
} elseif ($pyCheck.Source -match '\\Users\\.*\\AppData\\') {
    Write-Host "  [WARN] Python terpasang di AppData user ($($pyCheck.Source))." -ForegroundColor Yellow
    Write-Host "         Untuk eksekusi OpenSSH loopback user_01..user_05, disarankan instal Python 'for all users' ke C:\Program Files\Python3xx\." -ForegroundColor Yellow
} elseif ($InstallOpsiADeps) {
    Write-Host "`n[*] Memasang pustaka Python Opsi A opsional (openpyxl, python-docx)..." -ForegroundColor Cyan
    & $pyCheck.Source -m pip install --quiet --disable-pip-version-check openpyxl python-docx
    if ($LASTEXITCODE -eq 0) {
        Write-Host "  [OK] openpyxl & python-docx berhasil dipasang." -ForegroundColor Green
    } else {
        Write-Host "  [WARN] pip install openpyxl python-docx gagal (fallback OOXML bawaan Python tetap aktif)." -ForegroundColor Yellow
    }
}

$OpsiABrowser = ""
foreach ($cand in @(
    "C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
    "C:\Program Files\Microsoft\Edge\Application\msedge.exe",
    "C:\Program Files\Google\Chrome\Application\chrome.exe",
    "C:\Program Files (x86)\Google\Chrome\Application\chrome.exe"
)) {
    if (Test-Path $cand) { $OpsiABrowser = $cand; break }
}
$OpsiASoffice = ""
foreach ($cand in @(
    "C:\Program Files\LibreOffice\program\soffice.com",
    "C:\Program Files (x86)\LibreOffice\program\soffice.com",
    "C:\Program Files\LibreOffice\program\soffice.exe",
    "C:\Program Files (x86)\LibreOffice\program\soffice.exe"
)) {
    if (Test-Path $cand) { $OpsiASoffice = $cand; break }
}
if (-not $OpsiASoffice) {
    $cmdSoffice = Get-Command soffice.com, soffice.exe -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($cmdSoffice) { $OpsiASoffice = $cmdSoffice.Source }
}

$OpsiAOpenpyxl = $false
$OpsiADocx = $false
if ($pyCheck) {
    & $pyCheck.Source -c "import openpyxl" 2>$null
    if ($LASTEXITCODE -eq 0) { $OpsiAOpenpyxl = $true }
    & $pyCheck.Source -c "import docx" 2>$null
    if ($LASTEXITCODE -eq 0) { $OpsiADocx = $true }
}

$manifest = [ordered]@{
    setup_version                     = $ScriptVersion
    timestamp_utc                     = (Get-Date).ToUniversalTime().ToString("o")
    timezone                          = (Get-TimeZone).Id
    lab_base_path                     = $LabBasePath
    sim_data_path                     = $SimDataPath
    accounts                          = $LabUserNames
    sacl_file_system_audit_configured = $SaclVerified
    auditpol_configured               = $AuditPolOk
    sysmon_configured                 = $SysmonConfigured
    ssh_loopback_configured           = $SshConfigured
    opsi_a                            = [ordered]@{
        browser_headless    = $OpsiABrowser
        libreoffice_soffice = $OpsiASoffice
        openpyxl_installed  = $OpsiAOpenpyxl
        python_docx_installed = $OpsiADocx
    }
}
$manifestPath = Join-Path $SimDataPath "setup_manifest.json"
$manifest | ConvertTo-Json -Depth 4 | Set-Content -Path $manifestPath -Encoding UTF8

Write-Host "`n=========================================================================" -ForegroundColor Cyan
Write-Host "  PROVISIONING SELESAI — Manifest: $manifestPath" -ForegroundColor Green
Write-Host "  - SACL (4656/4663 Failure) : $SaclVerified" -ForegroundColor Gray
Write-Host "  - AuditPol + CmdLine + 4104: $AuditPolOk" -ForegroundColor Gray
Write-Host "  - Sysmon v3.0 (1,3,11,13,15,22): $SysmonConfigured" -ForegroundColor Gray
Write-Host "  - SSH Loopback 127.0.0.1   : $SshConfigured" -ForegroundColor Gray
Write-Host "  - Opsi A Browser Headless  : $(if ($OpsiABrowser) { $OpsiABrowser } else { 'Belum ditemukan (skip aman)' })" -ForegroundColor Gray
Write-Host "  - Opsi A LibreOffice (PDF) : $(if ($OpsiASoffice) { $OpsiASoffice } else { 'Belum ditemukan (opsional: pasang LibreOffice)' })" -ForegroundColor Gray
Write-Host "  - Opsi A openpyxl / docx   : $OpsiAOpenpyxl / $OpsiADocx (fallback OOXML siap)" -ForegroundColor Gray
Write-Host "=========================================================================" -ForegroundColor Cyan
