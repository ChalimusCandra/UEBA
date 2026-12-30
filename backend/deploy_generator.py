"""
TAHAP 2 (v3.0): Guided Bootstrap Deployment Generator Berbasis One-Time Enrollment Token (OTT).
- Menerbitkan token sekali pakai berumur pendek (default TTL 15 menit) sehingga X-API-Key master
  tidak pernah tertulis di .bash_history atau log auditd endpoint target.
- Menghasilkan skrip install_linux_agent.sh (dengan swap 2 GB, timezone, auditd auid>=1000,
  Wazuh Agent resmi, & remote_commands=0) serta install_windows_agent.ps1.
"""

import os
import re
import secrets
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, Literal, Optional, Tuple
from dotenv import load_dotenv

SYSTEM_ROOT = Path(__file__).resolve().parents[1]

SAFE_NAME_RE = re.compile(r"^[A-Za-z0-9._-]{2,64}$")
SAFE_HOST_RE = re.compile(r"^[A-Za-z0-9.:_-]{3,128}$")
SAFE_TZ_RE = re.compile(r"^[A-Za-z0-9/_+-]{2,64}$")
SAFE_AGENT_KEY_RE = re.compile(r"^[A-Za-z0-9+/=]{16,512}$")
SAFE_SVC_KEY_RE = re.compile(r"^[A-Za-z0-9_-]{12,128}$")
SAFE_URL_RE = re.compile(r"^https?://[A-Za-z0-9._:/-]+$")

HEARTBEAT_KEY_PLACEHOLDER = "<AUTO_PROVISIONED_ON_OTT_HOST_METRICS_ONLY>"

OFFICIAL_WAZUH_PACKAGES = {
    "linux_deb": "https://packages.wazuh.com/4.x/apt/pool/main/w/wazuh-agent/",
    "linux_rpm": "https://packages.wazuh.com/4.x/yum/",
    "windows_msi": "https://packages.wazuh.com/4.x/windows/wazuh-agent-4.9.2-1.msi",
    "sysmon_zip": "https://download.sysinternals.com/files/Sysmon.zip",
    "docs_url": "https://documentation.wazuh.com/current/installation-guide/wazuh-agent/index.html",
}


def sanitize_param(value: str, pattern: re.Pattern, field_name: str) -> str:
    clean = str(value or "").strip()
    if not pattern.match(clean):
        raise ValueError(f"Parameter '{field_name}' mengandung karakter tidak valid: {clean!r}")
    return clean


def get_deploy_defaults() -> Dict[str, str]:
    load_dotenv(SYSTEM_ROOT / ".env", override=False)
    manager_ts_ip = os.getenv("WAZUH_MANAGER_TAILSCALE_IP", "100.64.0.10").strip()
    manager_pub_host = os.getenv("WAZUH_MANAGER_PUBLIC_HOST", "").strip()
    if manager_pub_host.startswith("YOUR_"):
        manager_pub_host = ""
    authd_pass = os.getenv("WAZUH_AUTHD_PASS", "").strip()
    if authd_pass.startswith("YOUR_"):
        authd_pass = ""
    public_api = os.getenv("PUBLIC_API_BASE_URL", "http://127.0.0.1:8000").strip().rstrip("/")
    return {
        "manager_ip": manager_ts_ip or "100.64.0.10",
        "manager_tailscale_ip": manager_ts_ip or "100.64.0.10",
        "manager_public_host": manager_pub_host,
        "authd_pass": authd_pass,
        "public_api_base": public_api or "http://127.0.0.1:8000",
    }


def resolve_manager_host(
    network_mode: str = "tailscale",
    manager_ip_override: Optional[str] = None,
) -> Tuple[str, str]:
    """
    Menentukan alamat Wazuh Manager secara fleksibel:
    - Jika manager_ip_override diisi eksplisit, gunakan override tersebut.
    - network_mode='tailscale' -> WAZUH_MANAGER_TAILSCALE_IP (untuk server internal / Azure).
    - network_mode='public'    -> WAZUH_MANAGER_PUBLIC_HOST (untuk perangkat eksternal / uji dosen tanpa Tailscale).
    """
    defaults = get_deploy_defaults()
    mode_clean = "public" if str(network_mode or "").strip().lower() == "public" else "tailscale"
    override_clean = str(manager_ip_override or "").strip()
    if override_clean:
        return sanitize_param(override_clean, SAFE_HOST_RE, "manager_ip"), mode_clean

    if mode_clean == "public":
        pub_host = defaults["manager_public_host"]
        if not pub_host:
            raise ValueError(
                "WAZUH_MANAGER_PUBLIC_HOST belum dikonfigurasi pada berkas .env untuk jalur koneksi publik."
            )
        return sanitize_param(pub_host, SAFE_HOST_RE, "manager_ip"), "public"

    return sanitize_param(defaults["manager_tailscale_ip"], SAFE_HOST_RE, "manager_ip"), "tailscale"


def render_linux_bootstrap_script(
    agent_name: str,
    manager_ip: str,
    group_name: str = "linux-group",
    timezone_name: str = "Asia/Makassar",
    authd_pass: str = "",
    agent_key: str = "",
    include_heartbeat: bool = False,
    heartbeat_script_url: str = "",
    heartbeat_api_base: str = "",
    heartbeat_api_key: str = "",
) -> str:
    safe_agent = sanitize_param(agent_name, SAFE_NAME_RE, "agent_name")
    safe_mgr = sanitize_param(manager_ip, SAFE_HOST_RE, "manager_ip")
    safe_grp = sanitize_param(group_name, SAFE_NAME_RE, "group_name")
    safe_tz = sanitize_param(timezone_name, SAFE_TZ_RE, "timezone")
    safe_key = sanitize_param(agent_key, SAFE_AGENT_KEY_RE, "agent_key") if agent_key else ""
    use_hb = bool(include_heartbeat)
    total_steps = 6 + (1 if use_hb else 0)

    hb_block = ""
    if use_hb:
        defaults = get_deploy_defaults()
        raw_api_base = re.sub(r"/api/v1/?$", "", str(heartbeat_api_base or defaults["public_api_base"]).strip().rstrip("/"))
        safe_hb_api_base = sanitize_param(raw_api_base, SAFE_URL_RE, "heartbeat_api_base")
        raw_hb_url = str(heartbeat_script_url or f"{safe_hb_api_base}/api/v1/agents/heartbeat-script/linux").strip()
        safe_hb_url = sanitize_param(raw_hb_url, SAFE_URL_RE, "heartbeat_script_url")
        safe_hb_key = (
            sanitize_param(heartbeat_api_key, SAFE_SVC_KEY_RE, "heartbeat_api_key")
            if heartbeat_api_key
            else HEARTBEAT_KEY_PLACEHOLDER
        )
        hb_block = f"""
echo "[7/{total_steps}] Memasang monitoring resource VM (CPU, RAM, Swap, Disk) via cron root 60s..."
if curl -fsSL "{safe_hb_url}" -o /usr/local/bin/ueba_host_heartbeat.sh; then
  sed -i 's/\\r$//' /usr/local/bin/ueba_host_heartbeat.sh
  chmod 755 /usr/local/bin/ueba_host_heartbeat.sh
  cat <<'HB_ENV_EOF' > /etc/ueba-heartbeat.env
UEBA_API_BASE="{safe_hb_api_base}"
UEBA_METRICS_API_KEY="{safe_hb_key}"
UEBA_HOST_NAME="{safe_agent}"
UEBA_HOST_ROLE="endpoint"
UEBA_AGENT_ID="{safe_agent}"
HB_ENV_EOF
  chmod 600 /etc/ueba-heartbeat.env
  (crontab -l 2>/dev/null | grep -vF "/usr/local/bin/ueba_host_heartbeat.sh" || true; echo "* * * * * /usr/local/bin/ueba_host_heartbeat.sh") | crontab -
  if /usr/local/bin/ueba_host_heartbeat.sh --test; then
    echo "  [OK] Heartbeat resource VM aktif (cron root 60s, bebas noise auditd)."
  else
    echo "  [WARN] Uji kirim heartbeat perdana gagal (pastikan endpoint mencapai {safe_hb_api_base}). Agent Wazuh tetap aktif."
  fi
else
  echo "  [WARN] Gagal mengunduh skrip heartbeat dari {safe_hb_url}. Agent Wazuh tetap aktif."
fi
"""

    if safe_key:
        enrollment_header = "Pre-Registered Per-Agent Key (Port 1514 Only — Port 1515 Tetap Tertutup)"
        safe_pass_line = "# Enrollment memakai Per-Agent Unique Key (tidak memerlukan port 1515/authd)"
        key_import_block = f"""echo "[5b/{total_steps}] Mengimpor Per-Agent Unique Key (tanpa port 1515)..."
systemctl stop wazuh-agent >/dev/null 2>&1 || true
truncate -s 0 /var/ossec/etc/client.keys 2>/dev/null || true
printf 'y\\n' | /var/ossec/bin/manage_agents -i "{safe_key}"
"""
    else:
        enrollment_header = "Auto-Enrollment (Port 1515/authd)"
        safe_pass_line = (
            f'export WAZUH_REGISTRATION_PASSWORD="{authd_pass}"'
            if authd_pass
            else "# Opsional: isi WAZUH_REGISTRATION_PASSWORD jika authd.pass aktif di Wazuh Manager"
        )
        key_import_block = ""

    hb_header = "Enabled (cron root 60s · host_metrics_only)" if use_hb else "Disabled"
    return f"""#!/usr/bin/env bash
# ==============================================================================
# UEBA Sentinel v3.0 — Guided Bootstrap Installer (Linux CLI Agent)
# Agent Name  : {safe_agent}
# Manager IP  : {safe_mgr}
# OS Group    : {safe_grp}
# Timezone    : {safe_tz}
# Enrollment  : {enrollment_header}
# Heartbeat   : {hb_header}
# Security    : remote_commands=0 (RCE Disabled per Scope Lock v3.0)
# ==============================================================================
set -euo pipefail

if [[ "${{EUID}}" -ne 0 ]]; then
  echo "[ERROR] Jalankan skrip ini dengan sudo atau root."
  exit 1
fi

echo "[1/{total_steps}] Memeriksa RAM & menyiapkan Swapfile 2 GB bila RAM <= 1.5 GB..."
TOTAL_RAM_MB=$(awk '/MemTotal/ {{printf "%d", $2/1024}}' /proc/meminfo)
if [[ "${{TOTAL_RAM_MB}}" -le 1536 ]] && ! swapon --show | grep -q "/swapfile"; then
  fallocate -l 2G /swapfile || dd if=/dev/zero of=/swapfile bs=1M count=2048
  chmod 600 /swapfile
  mkswap /swapfile
  swapon /swapfile
  grep -q "^/swapfile " /etc/fstab || echo "/swapfile none swap sw 0 0" >> /etc/fstab
  sysctl -w vm.swappiness=20 >/dev/null || true
fi

echo "[2/{total_steps}] Menyelaraskan zona waktu ke {safe_tz}..."
if command -v timedatectl >/dev/null 2>&1; then
  timedatectl set-timezone "{safe_tz}" || true
fi

echo "[3/{total_steps}] Memasang auditd, rsyslog, & dependensi resmi Wazuh..."
if command -v apt-get >/dev/null 2>&1; then
  apt-get update -y
  DEBIAN_FRONTEND=noninteractive apt-get install -y auditd audispd-plugins rsyslog curl gnupg apt-transport-https
elif command -v dnf >/dev/null 2>&1 || command -v yum >/dev/null 2>&1; then
  PKG_MGR=$(command -v dnf || command -v yum)
  "${{PKG_MGR}}" install -y audit rsyslog curl
fi

echo "[4/{total_steps}] Menerapkan aturan auditd bebas noise (/etc/audit/rules.d/ueba.rules)..."
mkdir -p /etc/audit/rules.d
rm -f /etc/audit/rules.d/99-ueba-linux.rules
cat <<'AUDIT_EOF' > /etc/audit/rules.d/ueba.rules
-D
-b 8192
-f 1

# 1. Eksekusi perintah sesi user manusia nyata (auid>=1000, bebas noise daemon root)
-a always,exit -F arch=b64 -S execve,execveat -F auid>=1000 -F auid!=4294967295 -k ueba_exec
-a always,exit -F arch=b32 -S execve,execveat -F auid>=1000 -F auid!=4294967295 -k ueba_exec

# 2. Akses berkas kredensial sensitif oleh sesi user (bebas noise daemon OS)
-a always,exit -F path=/etc/shadow -F perm=rwa -F auid>=1000 -F auid!=4294967295 -k ueba_sensitive
-a always,exit -F path=/etc/gshadow -F perm=rwa -F auid>=1000 -F auid!=4294967295 -k ueba_sensitive
-a always,exit -F path=/etc/sudoers -F perm=rwa -F auid>=1000 -F auid!=4294967295 -k ueba_sensitive
-a always,exit -F dir=/etc/sudoers.d -F perm=rwa -F auid>=1000 -F auid!=4294967295 -k ueba_sensitive

# 3. Persistence & modifikasi akun/SSH
-a always,exit -F path=/etc/crontab -F perm=wa -F auid>=1000 -F auid!=4294967295 -k ueba_persist
-a always,exit -F dir=/etc/cron.d -F perm=wa -F auid>=1000 -F auid!=4294967295 -k ueba_persist
-a always,exit -F dir=/var/spool/cron -F perm=wa -F auid>=1000 -F auid!=4294967295 -k ueba_persist
-a always,exit -F dir=/etc/systemd/system -F perm=wa -F auid>=1000 -F auid!=4294967295 -k ueba_persist
-a always,exit -F path=/etc/passwd -F perm=wa -F auid>=1000 -F auid!=4294967295 -k ueba_persist
-a always,exit -F path=/etc/group -F perm=wa -F auid>=1000 -F auid!=4294967295 -k ueba_persist
-a always,exit -F path=/etc/ssh/sshd_config -F perm=wa -F auid>=1000 -F auid!=4294967295 -k ueba_persist

# 4. Eksekusi langsung dari direktori sementara (HANYA perm=x agar bebas noise write/read)
-a always,exit -F dir=/tmp -F perm=x -F auid>=1000 -F auid!=4294967295 -k ueba_temp_exec
-a always,exit -F dir=/var/tmp -F perm=x -F auid>=1000 -F auid!=4294967295 -k ueba_temp_exec
-a always,exit -F dir=/dev/shm -F perm=x -F auid>=1000 -F auid!=4294967295 -k ueba_temp_exec
AUDIT_EOF

# 5. Pemantauan dinamis authorized_keys untuk seluruh akun manusia (UID>=1000, bebas hardcode)
if [[ -f /root/.ssh/authorized_keys ]]; then
  echo "-a always,exit -F path=/root/.ssh/authorized_keys -F perm=wa -F auid>=1000 -F auid!=4294967295 -k ueba_persist" >> /etc/audit/rules.d/ueba.rules
fi
while IFS=: read -r _u _ _uid _ _ _home _; do
  if [[ "$_uid" =~ ^[0-9]+$ ]] && (( _uid >= 1000 && _uid != 65534 )) && [[ -n "$_home" && -f "${{_home}}/.ssh/authorized_keys" ]]; then
    echo "-a always,exit -F path=${{_home}}/.ssh/authorized_keys -F perm=wa -F auid>=1000 -F auid!=4294967295 -k ueba_persist" >> /etc/audit/rules.d/ueba.rules
  fi
done < /etc/passwd

augenrules --load || service auditd restart || true
systemctl enable --now auditd rsyslog || true

echo "[5/{total_steps}] Memasang paket resmi Wazuh Agent 4.x -> {safe_mgr}..."
export WAZUH_MANAGER="{safe_mgr}"
export WAZUH_AGENT_NAME="{safe_agent}"
export WAZUH_AGENT_GROUP="{safe_grp}"
{safe_pass_line}

if command -v apt-get >/dev/null 2>&1; then
  curl -fsSL https://packages.wazuh.com/key/GPG-KEY-WAZUH | gpg --dearmor --yes -o /usr/share/keyrings/wazuh.gpg
  chmod 644 /usr/share/keyrings/wazuh.gpg
  echo "deb [signed-by=/usr/share/keyrings/wazuh.gpg] https://packages.wazuh.com/4.x/apt/ stable main" > /etc/apt/sources.list.d/wazuh.list
  apt-get update -y
  DEBIAN_FRONTEND=noninteractive apt-get install -y wazuh-agent
elif command -v rpm >/dev/null 2>&1; then
  rpm --import https://packages.wazuh.com/key/GPG-KEY-WAZUH
  cat <<'REPO_EOF' > /etc/yum.repos.d/wazuh.repo
[wazuh]
gpgcheck=1
gpgkey=https://packages.wazuh.com/key/GPG-KEY-WAZUH
enabled=1
name=EL-$releasever - Wazuh
baseurl=https://packages.wazuh.com/4.x/yum/
protect=1
REPO_EOF
  PKG_MGR=$(command -v dnf || command -v yum)
  "${{PKG_MGR}}" install -y wazuh-agent
fi

# Pastikan alamat manager di ossec.conf selalu sinkron meski agent pernah terpasang sebelumnya
if [[ -f /var/ossec/etc/ossec.conf ]]; then
  sed -i "s|<address>.*</address>|<address>{safe_mgr}</address>|" /var/ossec/etc/ossec.conf
fi

{key_import_block}echo "[6/{total_steps}] Mengunci remote_commands=0 (No RCE) & mengaktifkan layanan wazuh-agent..."
cat <<'OPT_EOF' > /var/ossec/etc/local_internal_options.conf
logcollector.remote_commands=0
wazuh_command.remote_commands=0
OPT_EOF

systemctl daemon-reload
systemctl enable wazuh-agent
systemctl restart wazuh-agent
{hb_block}echo "[OK] Agent '{safe_agent}' aktif dan terdaftar ke Wazuh Manager {safe_mgr} (grup: {safe_grp})."
"""


def render_linux_uninstall_command(include_heartbeat: bool = False) -> str:
    """Perintah Clean Uninstall untuk mencopot bersih wazuh-agent, aturan auditd, dan opsional heartbeat UEBA di Linux."""
    hb_rm = ""
    if include_heartbeat:
        hb_rm = (
            "(sudo crontab -l 2>/dev/null | grep -vF '/usr/local/bin/ueba_host_heartbeat.sh' || true) | sudo crontab -; "
            "sudo rm -f /usr/local/bin/ueba_host_heartbeat.sh /etc/ueba-heartbeat.env; "
        )
    return (
        "sudo systemctl disable --now wazuh-agent || true; "
        "if command -v apt-get >/dev/null 2>&1; then sudo apt-get purge -y wazuh-agent; "
        "elif command -v dnf >/dev/null 2>&1; then sudo dnf remove -y wazuh-agent; "
        "elif command -v yum >/dev/null 2>&1; then sudo yum remove -y wazuh-agent; fi; "
        "sudo rm -f /etc/audit/rules.d/ueba.rules /etc/audit/rules.d/99-ueba-linux.rules; "
        "sudo augenrules --load || true; "
        f"{hb_rm}"
        "echo '[OK] Clean Uninstall selesai.'"
    )


def render_windows_uninstall_command(include_sysmon: bool = False, include_heartbeat: bool = False) -> str:
    """Perintah Clean Uninstall PowerShell (Run as Administrator) untuk mencopot bersih agent Windows."""
    sysmon_block = ""
    if include_sysmon:
        sysmon_block = (
            'foreach ($sm in @("C:\\Windows\\Sysmon64.exe", "C:\\Windows\\Sysmon.exe")) { '
            'if (Test-Path $sm) { Start-Process -FilePath $sm -ArgumentList @("-u", "force") -NoNewWindow -Wait -ErrorAction SilentlyContinue } }; '
        )
    hb_block = ""
    if include_heartbeat:
        hb_block = (
            '$hbTask = Get-ScheduledTask -TaskName "UEBAWinHostHeartbeat" -ErrorAction SilentlyContinue; '
            'if ($hbTask) { Stop-ScheduledTask -TaskName "UEBAWinHostHeartbeat" -ErrorAction SilentlyContinue; '
            'Unregister-ScheduledTask -TaskName "UEBAWinHostHeartbeat" -Confirm:$false -ErrorAction SilentlyContinue }; '
            'Remove-Item -Path "C:\\ProgramData\\UEBA-Heartbeat" -Recurse -Force -ErrorAction SilentlyContinue; '
        )
    return (
        "Stop-Service -Name WazuhSvc -Force -ErrorAction SilentlyContinue; "
        '$apps = Get-ItemProperty "HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*", '
        '"HKLM:\\SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*" -ErrorAction SilentlyContinue '
        '| Where-Object { $_.DisplayName -eq "Wazuh Agent" }; '
        'foreach ($a in $apps) { if ($a.PSChildName -match "^\\{[0-9A-Fa-f-]+\\}$") '
        '{ Start-Process msiexec.exe -ArgumentList ("/x " + $a.PSChildName + " /qn") -Wait -NoNewWindow } }; '
        f"{sysmon_block}"
        f"{hb_block}"
        'cmd.exe /c "auditpol /set /subcategory:{0CCE922B-69AE-11D9-BED3-505054503030} /success:disable" | Out-Null; '
        'cmd.exe /c "auditpol /set /subcategory:{0CCE9248-69AE-11D9-BED3-505054503030} /success:disable" | Out-Null; '
        'New-ItemProperty -Path "HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System\\Audit" '
        '-Name "ProcessCreationIncludeCmdLine_Enabled" -PropertyType DWord -Value 0 -Force -ErrorAction SilentlyContinue | Out-Null; '
        'New-ItemProperty -Path "HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\PowerShell\\ScriptBlockLogging" '
        '-Name "EnableScriptBlockLogging" -PropertyType DWord -Value 0 -Force -ErrorAction SilentlyContinue | Out-Null; '
        'Write-Host "[OK] Clean Uninstall selesai."'
    )


def render_windows_bootstrap_script(
    agent_name: str,
    manager_ip: str,
    group_name: str = "windows-group",
    authd_pass: str = "",
    agent_key: str = "",
    include_sysmon: bool = False,
    sysmon_config_url: str = "",
    include_heartbeat: bool = False,
    heartbeat_script_url: str = "",
    heartbeat_api_base: str = "",
    heartbeat_api_key: str = "",
) -> str:
    safe_agent = sanitize_param(agent_name, SAFE_NAME_RE, "agent_name")
    safe_mgr = sanitize_param(manager_ip, SAFE_HOST_RE, "manager_ip")
    safe_grp = sanitize_param(group_name, SAFE_NAME_RE, "group_name")
    safe_key = sanitize_param(agent_key, SAFE_AGENT_KEY_RE, "agent_key") if agent_key else ""
    msi_url = OFFICIAL_WAZUH_PACKAGES["windows_msi"]
    sysmon_zip_url = OFFICIAL_WAZUH_PACKAGES["sysmon_zip"]

    use_sysmon = bool(include_sysmon)
    use_hb = bool(include_heartbeat)
    safe_sysmon_cfg_url = ""
    if use_sysmon:
        raw_cfg_url = str(sysmon_config_url or "").strip()
        if not raw_cfg_url:
            raw_cfg_url = f"{get_deploy_defaults()['public_api_base']}/api/v1/agents/sysmon-config"
        safe_sysmon_cfg_url = sanitize_param(raw_cfg_url, SAFE_URL_RE, "sysmon_config_url")

    sensor_mode_label = (
        "Full Sensor (Native auditpol + CmdLine + PS 4104 + Auto-Sysmon Microsoft)"
        if use_sysmon
        else "Native Windows Only (auditpol + 4688 CmdLine + PS 4104 · Tanpa Sysmon)"
    )
    hb_header = "Enabled (Scheduled Task SYSTEM 60s · host_metrics_only)" if use_hb else "Disabled"

    total_steps = 4 + (1 if safe_key else 0) + (1 if use_sysmon else 0) + (1 if use_hb else 0)
    step_num = 3

    if safe_key:
        enrollment_header = "Pre-Registered Per-Agent Key (Port 1514 Only — Port 1515 Tetap Tertutup)"
        pass_arg = ""
        key_import_block = f"""
Write-Host "[{step_num}/{total_steps}] Mengimpor Per-Agent Unique Key (tanpa port 1515)..."
$keysFile = "C:\\Program Files (x86)\\ossec-agent\\client.keys"
if (Test-Path $keysFile) {{ Remove-Item -Path $keysFile -Force -ErrorAction SilentlyContinue }}
$env:OSSEC_ACTION_CONFIRMED = "y"
try {{
    $keyProc = Start-Process -FilePath "C:\\Program Files (x86)\\ossec-agent\\manage_agents.exe" -ArgumentList @("-i", "{safe_key}") -NoNewWindow -Wait -PassThru
    if ($keyProc.ExitCode -ne 0) {{
        throw "manage_agents.exe gagal mengimpor key (ExitCode $($keyProc.ExitCode))"
    }}
}} finally {{
    Remove-Item Env:\\OSSEC_ACTION_CONFIRMED -ErrorAction SilentlyContinue
}}
"""
        step_num += 1
    else:
        enrollment_header = "Auto-Enrollment (Port 1515/authd)"
        pass_arg = f' WAZUH_REGISTRATION_PASSWORD="{authd_pass}"' if authd_pass else ""
        key_import_block = ""

    sensor_native_block = f"""
Write-Host "[{step_num}/{total_steps}] Mengaktifkan sensor native Windows (auditpol GUID, 4688 CmdLine, PS 4104)..."
$uebaSubcats = @(
    @{{ Guid = "{{0CCE9215-69AE-11D9-BED3-505054503030}}"; Args = "/success:enable /failure:enable"; Name = "Logon" }},
    @{{ Guid = "{{0CCE9216-69AE-11D9-BED3-505054503030}}"; Args = "/success:enable";                  Name = "Logoff" }},
    @{{ Guid = "{{0CCE921B-69AE-11D9-BED3-505054503030}}"; Args = "/success:enable";                  Name = "Special Logon" }},
    @{{ Guid = "{{0CCE922B-69AE-11D9-BED3-505054503030}}"; Args = "/success:enable";                  Name = "Process Creation" }},
    @{{ Guid = "{{0CCE9227-69AE-11D9-BED3-505054503030}}"; Args = "/success:enable /failure:enable"; Name = "Other Object Access Events" }},
    @{{ Guid = "{{0CCE9235-69AE-11D9-BED3-505054503030}}"; Args = "/success:enable /failure:enable"; Name = "User Account Management" }},
    @{{ Guid = "{{0CCE9237-69AE-11D9-BED3-505054503030}}"; Args = "/success:enable /failure:enable"; Name = "Security Group Management" }},
    @{{ Guid = "{{0CCE9248-69AE-11D9-BED3-505054503030}}"; Args = "/success:enable";                  Name = "Plug and Play Events" }}
)
foreach ($sc in $uebaSubcats) {{
    $out = cmd.exe /c "auditpol /set /subcategory:$($sc.Guid) $($sc.Args) 2>&1"
    if ($LASTEXITCODE -ne 0) {{
        $outFb = cmd.exe /c "auditpol /set /subcategory:`"$($sc.Name)`" $($sc.Args) 2>&1"
        if ($LASTEXITCODE -ne 0) {{
            Write-Warning "auditpol gagal pada $($sc.Name): $outFb"
        }}
    }}
}}
try {{
    $auditReg = "HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System\\Audit"
    if (-not (Test-Path $auditReg)) {{ New-Item -Path $auditReg -Force | Out-Null }}
    New-ItemProperty -Path $auditReg -Name "ProcessCreationIncludeCmdLine_Enabled" -PropertyType DWord -Value 1 -Force | Out-Null

    $psSbReg = "HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\PowerShell\\ScriptBlockLogging"
    if (-not (Test-Path $psSbReg)) {{ New-Item -Path $psSbReg -Force | Out-Null }}
    New-ItemProperty -Path $psSbReg -Name "EnableScriptBlockLogging" -PropertyType DWord -Value 1 -Force | Out-Null
    New-ItemProperty -Path $psSbReg -Name "EnableScriptBlockInvocationLogging" -PropertyType DWord -Value 0 -Force | Out-Null
    Write-Host "  [OK] Sensor native Windows (4688+CmdLine, 4104, 6416) aktif."
}} catch {{
    Write-Warning "Sebagian pengaturan Registry audit gagal diterapkan: $_"
}}
"""
    step_num += 1

    sysmon_block = ""
    if use_sysmon:
        sysmon_block = f"""
Write-Host "[{step_num}/{total_steps}] Memasang/memperbarui Sysmon resmi Microsoft + sysmon_ueba_v3.xml..."
$smTmp = Join-Path $env:TEMP "ueba-sysmon-setup"
try {{
    if (Test-Path $smTmp) {{ Remove-Item -Path $smTmp -Recurse -Force -ErrorAction SilentlyContinue }}
    New-Item -Path $smTmp -ItemType Directory -Force | Out-Null
    $smZip = Join-Path $smTmp "Sysmon.zip"
    $smXml = Join-Path $smTmp "sysmon_ueba_v3.xml"

    Invoke-WebRequest -Uri "{sysmon_zip_url}" -OutFile $smZip -UseBasicParsing
    Expand-Archive -Path $smZip -DestinationPath $smTmp -Force

    $smBinName = if ([Environment]::Is64BitOperatingSystem) {{ "Sysmon64.exe" }} else {{ "Sysmon.exe" }}
    $smExe = Join-Path $smTmp $smBinName
    if (-not (Test-Path $smExe)) {{ throw "Biner $smBinName tidak ditemukan di dalam Sysmon.zip." }}

    $smSig = Get-AuthenticodeSignature -FilePath $smExe
    if ($smSig.Status -ne "Valid" -or -not ($smSig.SignerCertificate.Subject -match "Microsoft Corporation")) {{
        throw "Verifikasi tanda tangan digital Microsoft Sysmon gagal (Status=$($smSig.Status)). Instalasi Sysmon dibatalkan."
    }}

    Invoke-WebRequest -Uri "{safe_sysmon_cfg_url}" -OutFile $smXml -UseBasicParsing
    $null = [xml](Get-Content -Path $smXml -Raw)

    $existingSm = Get-Service -Name "Sysmon64", "Sysmon" -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($existingSm) {{
        Write-Host "  [*] Sysmon sudah terpasang ($($existingSm.Name)); memperbarui konfigurasi..."
        $smProc = Start-Process -FilePath $smExe -ArgumentList @("-accepteula", "-c", $smXml) -NoNewWindow -Wait -PassThru
    }} else {{
        $smEvtxOrphan = "C:\\Windows\\System32\\winevt\\Logs\\Microsoft-Windows-Sysmon%4Operational.evtx"
        if (Test-Path $smEvtxOrphan) {{
            Write-Host "  [*] Membersihkan sisa file log Sysmon yatim sebelum instalasi baru..."
            Remove-Item -Path $smEvtxOrphan -Force -ErrorAction SilentlyContinue
        }}
        $smProc = Start-Process -FilePath $smExe -ArgumentList @("-accepteula", "-i", $smXml) -NoNewWindow -Wait -PassThru
        if ($smProc.ExitCode -ne 0) {{
            Write-Host "  [*] Percobaan pertama Sysmon gagal (ExitCode $($smProc.ExitCode)); mencoba ulang 1x..."
            Start-Sleep -Seconds 2
            if (Test-Path $smEvtxOrphan) {{
                Remove-Item -Path $smEvtxOrphan -Force -ErrorAction SilentlyContinue
            }}
            $smProc = Start-Process -FilePath $smExe -ArgumentList @("-accepteula", "-i", $smXml) -NoNewWindow -Wait -PassThru
        }}
    }}
    if ($smProc.ExitCode -ne 0) {{
        throw "$smBinName keluar dengan ExitCode $($smProc.ExitCode)."
    }}
    Write-Host "  [OK] Sysmon terverifikasi Microsoft & aktif dengan sysmon_ueba_v3.xml."
    try {{
        foreach ($dohKey in @("HKLM:\\SOFTWARE\\Policies\\Microsoft\\Edge", "HKLM:\\SOFTWARE\\Policies\\Google\\Chrome")) {{
            if (-not (Test-Path $dohKey)) {{ New-Item -Path $dohKey -Force | Out-Null }}
            New-ItemProperty -Path $dohKey -Name "DnsOverHttpsMode" -Value "off" -PropertyType String -Force | Out-Null
        }}
        Write-Host "  [OK] Policy Secure DNS (DoH) dinonaktifkan untuk Edge/Chrome agar DNS melewati OS (Sysmon EID 22)."
    }} catch {{
        Write-Warning "Penonaktifan policy DoH Edge/Chrome dilewati: $_"
    }}
}} catch {{
    Write-Warning "Auto-Sysmon dilewati karena kendala: $_. Sensor native Windows (4688+4104+6416) tetap aktif. Jika muncul exit 4201 pada Windows 11 Build 26200+, restart perangkat lalu ulangi atau aktifkan fitur native 'Dism /Online /Enable-Feature /FeatureName:Sysmon'."
}} finally {{
    if (Test-Path $smTmp) {{ Remove-Item -Path $smTmp -Recurse -Force -ErrorAction SilentlyContinue }}
}}
"""
        step_num += 1

    step_hb_block = ""
    if use_hb:
        defaults = get_deploy_defaults()
        raw_api_base = re.sub(r"/api/v1/?$", "", str(heartbeat_api_base or defaults["public_api_base"]).strip().rstrip("/"))
        safe_hb_api_base = sanitize_param(raw_api_base, SAFE_URL_RE, "heartbeat_api_base")
        raw_hb_url = str(heartbeat_script_url or f"{safe_hb_api_base}/api/v1/agents/heartbeat-script/windows").strip()
        safe_hb_url = sanitize_param(raw_hb_url, SAFE_URL_RE, "heartbeat_script_url")
        safe_hb_key = (
            sanitize_param(heartbeat_api_key, SAFE_SVC_KEY_RE, "heartbeat_api_key")
            if heartbeat_api_key
            else HEARTBEAT_KEY_PLACEHOLDER
        )
        step_hb_block = f"""
Write-Host "[{step_num}/{total_steps}] Memasang monitoring resource VM (CPU, RAM, Pagefile/Swap, Disk C:) persisten 60s..."
try {{
    $hbDir = "C:\\ProgramData\\UEBA-Heartbeat"
    $hbScript = Join-Path $hbDir "ueba_host_heartbeat.ps1"
    $hbEnv = Join-Path $hbDir "heartbeat.env"
    if (-not (Test-Path -LiteralPath $hbDir)) {{ New-Item -ItemType Directory -Path $hbDir -Force | Out-Null }}
    & icacls.exe $hbDir /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F" /Q | Out-Null

    Invoke-WebRequest -Uri "{safe_hb_url}" -OutFile $hbScript -UseBasicParsing
    $hbEnvLines = @(
        "# Konfigurasi Layer-2 Heartbeat Windows UEBA Sentinel (ACL terbatas SYSTEM/Admin)",
        'UEBA_API_BASE="{safe_hb_api_base}"',
        'UEBA_METRICS_API_KEY="{safe_hb_key}"',
        'UEBA_HOST_NAME="{safe_agent}"',
        'UEBA_HOST_ROLE="endpoint"',
        'UEBA_AGENT_ID="{safe_agent}"',
        'UEBA_DISK_DRIVE="C:"',
        'UEBA_TLS_INSECURE="false"'
    )
    $hbUtf8 = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllLines($hbEnv, $hbEnvLines, $hbUtf8)
    & icacls.exe $hbEnv /inheritance:r /grant:r "*S-1-5-18:F" "*S-1-5-32-544:F" /Q | Out-Null
    & icacls.exe $hbScript /inheritance:r /grant:r "*S-1-5-18:F" "*S-1-5-32-544:F" /Q | Out-Null

    $hbTaskName = "UEBAWinHostHeartbeat"
    $oldHbTask = Get-ScheduledTask -TaskName $hbTaskName -ErrorAction SilentlyContinue
    if ($oldHbTask) {{
        Stop-ScheduledTask -TaskName $hbTaskName -ErrorAction SilentlyContinue
        Start-Sleep -Seconds 1
    }}
    $hbArgs = "-NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy Bypass -File `"$hbScript`" -ConfigPath `"$hbEnv`" -LoopSeconds 60"
    $hbAction = New-ScheduledTaskAction -Execute "powershell.exe" -Argument $hbArgs -WorkingDirectory $hbDir
    $hbTrigger = New-ScheduledTaskTrigger -AtStartup
    $hbPrincipal = New-ScheduledTaskPrincipal -UserId "NT AUTHORITY\\SYSTEM" -LogonType ServiceAccount -RunLevel Highest
    $hbSettings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable -ExecutionTimeLimit ([TimeSpan]::Zero) -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1) -MultipleInstances IgnoreNew
    Register-ScheduledTask -TaskName $hbTaskName -Action $hbAction -Trigger $hbTrigger -Principal $hbPrincipal -Settings $hbSettings -Force | Out-Null
    try {{
        & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $hbScript -ConfigPath $hbEnv -VerboseStatus
    }} catch {{
        Write-Warning "Uji kirim heartbeat perdana gagal: $_"
    }}
    Start-ScheduledTask -TaskName $hbTaskName
    Write-Host "  [OK] Scheduled Task '$hbTaskName' aktif (SYSTEM persisten 60s, bebas spam Sysmon 4688)."
}} catch {{
    Write-Warning "Auto-Heartbeat resource VM dilewati karena kendala: $_. Agent Wazuh tetap aktif."
}}
"""
        step_num += 1

    step_last = f"[{total_steps}/{total_steps}]"

    return f"""# ==============================================================================
# UEBA Sentinel v3.0 — Guided Bootstrap Installer (Windows Agent PowerShell)
# Agent Name  : {safe_agent}
# Manager IP  : {safe_mgr}
# OS Group    : {safe_grp}
# Enrollment  : {enrollment_header}
# Sensor Mode : {sensor_mode_label}
# Heartbeat   : {hb_header}
# Security    : remote_commands=0 (RCE Disabled per Scope Lock v3.0)
# ==============================================================================
$ErrorActionPreference = "Stop"

$isAdmin = ([Security.Principal.WindowsPrincipal] [Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {{
    Write-Error "Jalankan PowerShell sebagai Administrator."
    exit 1
}}

[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
$msiPath = "$env:TEMP\\wazuh-agent-v3.msi"
Write-Host "[1/{total_steps}] Mengunduh installer resmi Wazuh Agent MSI..."
Invoke-WebRequest -Uri "{msi_url}" -OutFile $msiPath

Write-Host "[2/{total_steps}] Memasang Wazuh Agent ({safe_agent}) -> Manager {safe_mgr} (Grup: {safe_grp})..."
$msiArgs = '/i "' + $msiPath + '" /q WAZUH_MANAGER="{safe_mgr}" WAZUH_AGENT_NAME="{safe_agent}" WAZUH_AGENT_GROUP="{safe_grp}"{pass_arg}'
Start-Process msiexec.exe -ArgumentList $msiArgs -Wait -NoNewWindow

Stop-Service -Name WazuhSvc -ErrorAction SilentlyContinue
$ossecConf = "C:\\Program Files (x86)\\ossec-agent\\ossec.conf"
if (Test-Path $ossecConf) {{
    $rawConf = Get-Content -Path $ossecConf -Raw
    if ($rawConf -notmatch ("<address>\\s*" + [regex]::Escape("{safe_mgr}") + "\\s*</address>")) {{
        $updatedConf = [regex]::Replace($rawConf, "(?s)(<server>.*?<address>).*?(</address>)", '${{1}}' + "{safe_mgr}" + '${{2}}', 1)
        [System.IO.File]::WriteAllText($ossecConf, $updatedConf, (New-Object System.Text.UTF8Encoding($false)))
    }}
}}
{key_import_block}{sensor_native_block}{sysmon_block}{step_hb_block}
Write-Host "{step_last} Menonaktifkan remote_commands=0 & memulai layanan WazuhSvc..."
$optPath = "C:\\Program Files (x86)\\ossec-agent\\local_internal_options.conf"
@"
logcollector.remote_commands=0
wazuh_command.remote_commands=0
"@ | Set-Content -Path $optPath -Encoding ASCII

Start-Service -Name WazuhSvc
Write-Host "[OK] Windows Agent '{safe_agent}' aktif ({sensor_mode_label})."
"""


class OneTimeDeployTokenStore:
    """Thread-safe in-memory store untuk One-Time Enrollment Token (OTT) ber-TTL singkat."""

    def __init__(self):
        self._lock = threading.RLock()
        self._tokens: Dict[str, Dict[str, Any]] = {}

    def _cleanup_expired(self) -> None:
        now = time.time()
        expired = [tok for tok, meta in self._tokens.items() if now > meta["expires_at_ts"] + 300]
        for tok in expired:
            self._tokens.pop(tok, None)

    def issue_token(
        self,
        agent_name: str,
        os_type: Literal["linux", "windows"],
        manager_ip: Optional[str] = None,
        network_mode: Literal["tailscale", "public"] = "tailscale",
        group_name: Optional[str] = None,
        timezone_name: str = "Asia/Makassar",
        ttl_minutes: int = 15,
        public_api_base: Optional[str] = None,
        include_sysmon: bool = False,
        include_heartbeat: bool = False,
    ) -> Dict[str, Any]:
        defaults = get_deploy_defaults()
        os_clean = "linux" if str(os_type).strip().lower() == "linux" else "windows"
        safe_agent = sanitize_param(agent_name, SAFE_NAME_RE, "agent_name")
        safe_mgr, resolved_mode = resolve_manager_host(network_mode=network_mode, manager_ip_override=manager_ip)
        safe_grp = sanitize_param(
            group_name or ("linux-group" if os_clean == "linux" else "windows-group"),
            SAFE_NAME_RE,
            "group_name",
        )
        safe_tz = sanitize_param(timezone_name, SAFE_TZ_RE, "timezone")
        ttl_clamped = max(1, min(60, int(ttl_minutes)))

        token = f"ott-{secrets.token_urlsafe(24)}"
        now_ts = time.time()
        exp_ts = now_ts + (ttl_clamped * 60)
        exp_iso = datetime.fromtimestamp(exp_ts, tz=timezone.utc).isoformat()
        api_base = re.sub(r"/api/v1/?$", "", (public_api_base or defaults["public_api_base"]).rstrip("/"))
        bootstrap_url = f"{api_base}/api/v1/agents/bootstrap/{token}"
        use_sysmon = bool(include_sysmon) if os_clean == "windows" else False
        use_hb = bool(include_heartbeat)
        sysmon_config_url = f"{api_base}/api/v1/agents/sysmon-config" if os_clean == "windows" else ""
        heartbeat_script_url = f"{api_base}/api/v1/agents/heartbeat-script/{os_clean}" if use_hb else ""

        record = {
            "token": token,
            "agent_name": safe_agent,
            "os_type": os_clean,
            "manager_ip": safe_mgr,
            "network_mode": resolved_mode,
            "group_name": safe_grp,
            "timezone": safe_tz,
            "include_sysmon": use_sysmon,
            "sysmon_config_url": sysmon_config_url,
            "include_heartbeat": use_hb,
            "heartbeat_api_base": api_base,
            "heartbeat_script_url": heartbeat_script_url,
            "created_at_ts": now_ts,
            "expires_at_ts": exp_ts,
            "expires_at_utc": exp_iso,
            "ttl_minutes": ttl_clamped,
            "consumed": False,
            "consumed_at_utc": None,
        }

        with self._lock:
            self._cleanup_expired()
            self._tokens[token] = record

        script_preview = self._render_script(record, include_secret=False)
        if os_clean == "linux":
            cli_primary = f'curl -sSL "{bootstrap_url}" | sudo bash'
            cli_alt = f'wget -qO- "{bootstrap_url}" | sudo bash'
            filename = f"install_{safe_agent.lower()}_linux.sh"
            sensor_mode = "linux_auditd"
            uninstall_command = render_linux_uninstall_command(include_heartbeat=use_hb)
        else:
            cli_primary = f'irm "{bootstrap_url}" | iex'
            cli_alt = f'Invoke-WebRequest -Uri "{bootstrap_url}" -OutFile install_windows_agent.ps1; .\\install_windows_agent.ps1'
            filename = f"install_{safe_agent.lower()}_windows.ps1"
            sensor_mode = "windows_full_sysmon" if use_sysmon else "windows_native"
            uninstall_command = render_windows_uninstall_command(include_sysmon=use_sysmon, include_heartbeat=use_hb)

        return {
            "token": token,
            "agent_name": safe_agent,
            "os_type": os_clean,
            "manager_ip": safe_mgr,
            "network_mode": resolved_mode,
            "group_name": safe_grp,
            "timezone": safe_tz,
            "include_sysmon": use_sysmon,
            "include_heartbeat": use_hb,
            "sensor_mode": sensor_mode,
            "sysmon_config_url": sysmon_config_url or None,
            "heartbeat_script_url": heartbeat_script_url or None,
            "ttl_minutes": ttl_clamped,
            "expires_at_utc": exp_iso,
            "single_use": True,
            "bootstrap_url": bootstrap_url,
            "filename": filename,
            "cli_command": cli_primary,
            "cli_command_alt": cli_alt,
            "uninstall_command": uninstall_command,
            "official_packages": OFFICIAL_WAZUH_PACKAGES,
            "script_preview": script_preview,
        }

    def _render_script(
        self,
        record: Dict[str, Any],
        include_secret: bool = True,
        agent_key: str = "",
        heartbeat_api_key: str = "",
    ) -> str:
        authd_pass = get_deploy_defaults()["authd_pass"] if (include_secret and not agent_key) else ""
        resolved_key = agent_key if include_secret else ""
        resolved_hb_key = heartbeat_api_key if include_secret else ""
        use_hb = bool(record.get("include_heartbeat", False))
        hb_url = str(record.get("heartbeat_script_url") or "")
        hb_base = str(record.get("heartbeat_api_base") or "")
        if record["os_type"] == "linux":
            return render_linux_bootstrap_script(
                agent_name=record["agent_name"],
                manager_ip=record["manager_ip"],
                group_name=record["group_name"],
                timezone_name=record["timezone"],
                authd_pass=authd_pass,
                agent_key=resolved_key,
                include_heartbeat=use_hb,
                heartbeat_script_url=hb_url,
                heartbeat_api_base=hb_base,
                heartbeat_api_key=resolved_hb_key,
            )
        return render_windows_bootstrap_script(
            agent_name=record["agent_name"],
            manager_ip=record["manager_ip"],
            group_name=record["group_name"],
            authd_pass=authd_pass,
            agent_key=resolved_key,
            include_sysmon=bool(record.get("include_sysmon", False)),
            sysmon_config_url=str(record.get("sysmon_config_url") or ""),
            include_heartbeat=use_hb,
            heartbeat_script_url=hb_url,
            heartbeat_api_base=hb_base,
            heartbeat_api_key=resolved_hb_key,
        )

    def consume_token(
        self,
        token: str,
        preview_only: bool = False,
        key_provisioner: Optional[Callable[[str, str], Dict[str, Any]]] = None,
        heartbeat_key_provisioner: Optional[Callable[[str], Dict[str, Any]]] = None,
    ) -> Tuple[str, str, Dict[str, Any]]:
        """Memvalidasi & mengonsumsi OTT sekali pakai, lalu mengembalikan (script_text, filename, metadata)."""
        with self._lock:
            self._cleanup_expired()
            rec = self._tokens.get(token)
            if not rec:
                raise KeyError("Token bootstrap tidak ditemukan atau sudah kedaluwarsa.")
            if time.time() > rec["expires_at_ts"]:
                raise PermissionError("Token bootstrap (OTT) telah kedaluwarsa. Buat token baru dari Dashboard.")
            if rec["consumed"] and not preview_only:
                raise PermissionError("Token bootstrap (OTT) bersifat sekali pakai dan sudah digunakan.")

            if not preview_only:
                rec["consumed"] = True
                rec["consumed_at_utc"] = datetime.now(timezone.utc).isoformat()
            rec_snapshot = dict(rec)

        provisioned_key = ""
        provision_info: Dict[str, Any] = {}
        if not preview_only and callable(key_provisioner):
            try:
                provision_info = key_provisioner(rec_snapshot["agent_name"], rec_snapshot["group_name"]) or {}
                if provision_info.get("provisioned") and provision_info.get("agent_key"):
                    provisioned_key = str(provision_info["agent_key"]).strip()
            except Exception:
                provisioned_key = ""

        provisioned_hb_key = ""
        hb_key_id = None
        if not preview_only and bool(rec_snapshot.get("include_heartbeat")) and callable(heartbeat_key_provisioner):
            try:
                hb_res = heartbeat_key_provisioner(rec_snapshot["agent_name"]) or {}
                raw_hb = str(hb_res.get("plaintext_key") or "").strip()
                if raw_hb:
                    provisioned_hb_key = raw_hb
                    hb_key_id = (hb_res.get("record") or {}).get("key_id")
            except Exception:
                provisioned_hb_key = ""

        script = self._render_script(
            rec_snapshot,
            include_secret=not preview_only,
            agent_key=provisioned_key,
            heartbeat_api_key=provisioned_hb_key,
        )
        rec_snapshot["enrollment_mode"] = "pre_registered_key" if provisioned_key else "authd_1515"
        rec_snapshot["heartbeat_key_provisioned"] = bool(provisioned_hb_key)
        if hb_key_id:
            rec_snapshot["heartbeat_key_id"] = hb_key_id
        if provision_info:
            rec_snapshot["wazuh_agent_id"] = provision_info.get("agent_id")
        ext = "sh" if rec_snapshot["os_type"] == "linux" else "ps1"
        fname = f"install_{rec_snapshot['agent_name'].lower()}_{rec_snapshot['os_type']}.{ext}"
        return script, fname, rec_snapshot


deploy_token_store = OneTimeDeployTokenStore()
