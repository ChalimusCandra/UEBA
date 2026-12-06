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

OFFICIAL_WAZUH_PACKAGES = {
    "linux_deb": "https://packages.wazuh.com/4.x/apt/pool/main/w/wazuh-agent/",
    "linux_rpm": "https://packages.wazuh.com/4.x/yum/",
    "windows_msi": "https://packages.wazuh.com/4.x/windows/wazuh-agent-4.9.2-1.msi",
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
) -> str:
    safe_agent = sanitize_param(agent_name, SAFE_NAME_RE, "agent_name")
    safe_mgr = sanitize_param(manager_ip, SAFE_HOST_RE, "manager_ip")
    safe_grp = sanitize_param(group_name, SAFE_NAME_RE, "group_name")
    safe_tz = sanitize_param(timezone_name, SAFE_TZ_RE, "timezone")
    safe_key = sanitize_param(agent_key, SAFE_AGENT_KEY_RE, "agent_key") if agent_key else ""

    if safe_key:
        enrollment_header = "Pre-Registered Per-Agent Key (Port 1514 Only — Port 1515 Tetap Tertutup)"
        safe_pass_line = "# Enrollment memakai Per-Agent Unique Key (tidak memerlukan port 1515/authd)"
        key_import_block = f"""echo "[5b/6] Mengimpor Per-Agent Unique Key (tanpa port 1515)..."
systemctl stop wazuh-agent >/dev/null 2>&1 || true
truncate -s 0 /var/ossec/etc/client.keys 2>/dev/null || true
yes | /var/ossec/bin/manage_agents -i "{safe_key}"
"""
    else:
        enrollment_header = "Auto-Enrollment (Port 1515/authd)"
        safe_pass_line = (
            f'export WAZUH_REGISTRATION_PASSWORD="{authd_pass}"'
            if authd_pass
            else "# Opsional: isi WAZUH_REGISTRATION_PASSWORD jika authd.pass aktif di Wazuh Manager"
        )
        key_import_block = ""

    return f"""#!/usr/bin/env bash
# ==============================================================================
# UEBA Sentinel v3.0 — Guided Bootstrap Installer (Linux CLI Agent)
# Agent Name  : {safe_agent}
# Manager IP  : {safe_mgr}
# OS Group    : {safe_grp}
# Timezone    : {safe_tz}
# Enrollment  : {enrollment_header}
# Security    : remote_commands=0 (RCE Disabled per Scope Lock v3.0)
# ==============================================================================
set -euo pipefail

if [[ "${{EUID}}" -ne 0 ]]; then
  echo "[ERROR] Jalankan skrip ini dengan sudo atau root."
  exit 1
fi

echo "[1/6] Memeriksa RAM & menyiapkan Swapfile 2 GB bila RAM <= 1.5 GB..."
TOTAL_RAM_MB=$(awk '/MemTotal/ {{printf "%d", $2/1024}}' /proc/meminfo)
if [[ "${{TOTAL_RAM_MB}}" -le 1536 ]] && ! swapon --show | grep -q "/swapfile"; then
  fallocate -l 2G /swapfile || dd if=/dev/zero of=/swapfile bs=1M count=2048
  chmod 600 /swapfile
  mkswap /swapfile
  swapon /swapfile
  grep -q "^/swapfile " /etc/fstab || echo "/swapfile none swap sw 0 0" >> /etc/fstab
  sysctl -w vm.swappiness=20 >/dev/null || true
fi

echo "[2/6] Menyelaraskan zona waktu ke {safe_tz}..."
if command -v timedatectl >/dev/null 2>&1; then
  timedatectl set-timezone "{safe_tz}" || true
fi

echo "[3/6] Memasang auditd, openssh-server, & dependensi resmi Wazuh..."
if command -v apt-get >/dev/null 2>&1; then
  apt-get update -y
  DEBIAN_FRONTEND=noninteractive apt-get install -y auditd audispd-plugins curl gnupg apt-transport-https
elif command -v dnf >/dev/null 2>&1 || command -v yum >/dev/null 2>&1; then
  PKG_MGR=$(command -v dnf || command -v yum)
  "${{PKG_MGR}}" install -y audit curl
fi

echo "[4/6] Menerapkan aturan auditd terfilter UID manusia (auid>=1000) & file watch..."
mkdir -p /etc/audit/rules.d
cat <<'AUDIT_EOF' > /etc/audit/rules.d/99-ueba-linux.rules
-D
-b 8192
-a always,exit -F arch=b64 -S execve -F auid>=1000 -F auid!=4294967295 -k ueba_exec
-a always,exit -F arch=b32 -S execve -F auid>=1000 -F auid!=4294967295 -k ueba_exec
-w /etc/shadow -p rwxa -k ueba_sensitive_file
-w /etc/gshadow -p rwxa -k ueba_sensitive_file
-w /etc/sudoers -p rwxa -k ueba_sensitive_file
-w /etc/sudoers.d/ -p rwxa -k ueba_sensitive_file
-w /etc/crontab -p wa -k ueba_cron_persist
-w /etc/cron.d/ -p wa -k ueba_cron_persist
-w /var/spool/cron/crontabs/ -p wa -k ueba_cron_persist
AUDIT_EOF
augenrules --load || service auditd restart || true
systemctl enable --now auditd || true

echo "[5/6] Memasang paket resmi Wazuh Agent 4.x -> {safe_mgr}..."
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

{key_import_block}echo "[6/6] Mengunci remote_commands=0 (No RCE) & mengaktifkan layanan wazuh-agent..."
cat <<'OPT_EOF' > /var/ossec/etc/local_internal_options.conf
logcollector.remote_commands=0
wazuh_command.remote_commands=0
OPT_EOF

systemctl daemon-reload
systemctl enable wazuh-agent
systemctl restart wazuh-agent
echo "[OK] Agent '{safe_agent}' aktif dan terdaftar ke Wazuh Manager {safe_mgr} (grup: {safe_grp})."
"""


def render_windows_bootstrap_script(
    agent_name: str,
    manager_ip: str,
    group_name: str = "windows-group",
    authd_pass: str = "",
    agent_key: str = "",
) -> str:
    safe_agent = sanitize_param(agent_name, SAFE_NAME_RE, "agent_name")
    safe_mgr = sanitize_param(manager_ip, SAFE_HOST_RE, "manager_ip")
    safe_grp = sanitize_param(group_name, SAFE_NAME_RE, "group_name")
    safe_key = sanitize_param(agent_key, SAFE_AGENT_KEY_RE, "agent_key") if agent_key else ""
    msi_url = OFFICIAL_WAZUH_PACKAGES["windows_msi"]

    if safe_key:
        enrollment_header = "Pre-Registered Per-Agent Key (Port 1514 Only — Port 1515 Tetap Tertutup)"
        pass_arg = ""
        key_import_block = f"""
Write-Host "[3/4] Mengimpor Per-Agent Unique Key (tanpa port 1515)..."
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
        total_steps = 4
        step_last = "[4/4]"
    else:
        enrollment_header = "Auto-Enrollment (Port 1515/authd)"
        pass_arg = f' WAZUH_REGISTRATION_PASSWORD="{authd_pass}"' if authd_pass else ""
        key_import_block = ""
        total_steps = 3
        step_last = "[3/3]"

    return f"""# ==============================================================================
# UEBA Sentinel v3.0 — Guided Bootstrap Installer (Windows Agent PowerShell)
# Agent Name  : {safe_agent}
# Manager IP  : {safe_mgr}
# OS Group    : {safe_grp}
# Enrollment  : {enrollment_header}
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
{key_import_block}
Write-Host "{step_last} Menonaktifkan remote_commands=0 & memulai layanan WazuhSvc..."
$optPath = "C:\\Program Files (x86)\\ossec-agent\\local_internal_options.conf"
@"
logcollector.remote_commands=0
wazuh_command.remote_commands=0
"@ | Set-Content -Path $optPath -Encoding ASCII

Start-Service -Name WazuhSvc
Write-Host "[OK] Windows Agent '{safe_agent}' berhasil dipasang dan aktif."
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
        api_base = (public_api_base or defaults["public_api_base"]).rstrip("/")
        bootstrap_url = f"{api_base}/api/v1/agents/bootstrap/{token}"

        record = {
            "token": token,
            "agent_name": safe_agent,
            "os_type": os_clean,
            "manager_ip": safe_mgr,
            "network_mode": resolved_mode,
            "group_name": safe_grp,
            "timezone": safe_tz,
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
        else:
            cli_primary = f'irm "{bootstrap_url}" | iex'
            cli_alt = f'Invoke-WebRequest -Uri "{bootstrap_url}" -OutFile install_windows_agent.ps1; .\\install_windows_agent.ps1'
            filename = f"install_{safe_agent.lower()}_windows.ps1"

        return {
            "token": token,
            "agent_name": safe_agent,
            "os_type": os_clean,
            "manager_ip": safe_mgr,
            "network_mode": resolved_mode,
            "group_name": safe_grp,
            "timezone": safe_tz,
            "ttl_minutes": ttl_clamped,
            "expires_at_utc": exp_iso,
            "single_use": True,
            "bootstrap_url": bootstrap_url,
            "filename": filename,
            "cli_command": cli_primary,
            "cli_command_alt": cli_alt,
            "official_packages": OFFICIAL_WAZUH_PACKAGES,
            "script_preview": script_preview,
        }

    def _render_script(
        self,
        record: Dict[str, Any],
        include_secret: bool = True,
        agent_key: str = "",
    ) -> str:
        authd_pass = get_deploy_defaults()["authd_pass"] if (include_secret and not agent_key) else ""
        resolved_key = agent_key if include_secret else ""
        if record["os_type"] == "linux":
            return render_linux_bootstrap_script(
                agent_name=record["agent_name"],
                manager_ip=record["manager_ip"],
                group_name=record["group_name"],
                timezone_name=record["timezone"],
                authd_pass=authd_pass,
                agent_key=resolved_key,
            )
        return render_windows_bootstrap_script(
            agent_name=record["agent_name"],
            manager_ip=record["manager_ip"],
            group_name=record["group_name"],
            authd_pass=authd_pass,
            agent_key=resolved_key,
        )

    def consume_token(
        self,
        token: str,
        preview_only: bool = False,
        key_provisioner: Optional[Callable[[str, str], Dict[str, Any]]] = None,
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

        script = self._render_script(
            rec_snapshot,
            include_secret=not preview_only,
            agent_key=provisioned_key,
        )
        rec_snapshot["enrollment_mode"] = "pre_registered_key" if provisioned_key else "authd_1515"
        if provision_info:
            rec_snapshot["wazuh_agent_id"] = provision_info.get("agent_id")
        ext = "sh" if rec_snapshot["os_type"] == "linux" else "ps1"
        fname = f"install_{rec_snapshot['agent_name'].lower()}_{rec_snapshot['os_type']}.{ext}"
        return script, fname, rec_snapshot


deploy_token_store = OneTimeDeployTokenStore()
