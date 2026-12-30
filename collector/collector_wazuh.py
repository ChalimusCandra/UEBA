"""
Unified Cross-OS Incremental Collector (Opsi W-1: Simetris 18F Linux <-> 18F Windows v3.0)
=========================================================================================
Mengumpulkan log telemetri Wazuh Manager (`/var/ossec/logs/archives/archives.json`) secara
READ-ONLY dan incremental (berbasis inode + byte-offset untuk ketahanan logrotate) melalui
SSH Tailscale (`100.124.135.118`) atau berkas lokal (`--local-file`), lalu mengagregasinya
ke window 1 jam (`Asia/Makassar`) dan mengirimkannya ke endpoint FastAPI:
    POST /api/v1/detect/evaluate

Karakteristik utama:
- Mendukung Linux v3.0 (tepat 18 fitur) & Windows v3.0 (tepat 18 fitur) secara simetris.
- Zero disturbance ke endpoint `LIN-AZURE-01` maupun regresi Windows v2.5 16F.
- Pelacakan profil dinamis entitas (`known_commands`, `known_processes`, `known_source_ips`)
  serta pemetaan UID <-> username Linux (`pam_unix(sshd:session)`) di `collector_state.json`.
- Deduplikasi Sysmon EID 1 vs Security EID 4688, filter noise daemon/SYSTEM, dan penyensoran
  kredensial dari `config/ueba_rules.json`.
"""

from __future__ import annotations

import argparse
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import shlex
import signal
import subprocess
import sys
import time
from typing import Any, Dict, List, Optional, Set, Tuple
import urllib.error
import urllib.request
from zoneinfo import ZoneInfo

SYSTEM_ROOT = Path(__file__).resolve().parents[1]
COLLECTOR_DIR = Path(__file__).resolve().parent
DEFAULT_STATE_PATH = COLLECTOR_DIR / "collector_state.json"
DEFAULT_RULES_PATH = SYSTEM_ROOT / "config" / "ueba_rules.json"
DEFAULT_ENV_PATH = SYSTEM_ROOT / ".env"

LOCAL_TZ = ZoneInfo("Asia/Makassar")
DEFAULT_VPS_HOST = "100.124.135.118"
DEFAULT_VPS_USER = "ubuntu"
DEFAULT_REMOTE_ARCHIVE = "/var/ossec/logs/archives/archives.json"
DEFAULT_API_URL = "http://127.0.0.1:8000"
UNAUTHENTICATED_USER = "__unauthenticated_ssh__"
UNAUTHENTICATED_WIN_USER = "__unauthenticated_win__"

# Fallback akun simulasi standar Windows UEBA v3.0 (selaras DEFAULT_LINUX_UID_MAP)
DEFAULT_WINDOWS_LAB_USERS: Set[str] = {
    "user_01",
    "user_02",
    "user_03",
    "user_04",
    "user_05",
}

# Fallback UID akun simulasi standar LIN-AZURE-01 bila log session-open sudah terotasi
DEFAULT_LINUX_UID_MAP: Dict[str, str] = {
    "1001": "lin_user01",
    "1002": "lin_user02",
    "1003": "lin_user03",
}

LINUX_SYSTEM_NOISE_USERS = {
    "",
    "root",
    "unset",
    "nobody",
    "daemon",
    "sys",
    "sync",
    "www-data",
    "syslog",
    "_apt",
    "messagebus",
    "sshd",
    "wazuh",
    "systemd-network",
    "systemd-resolve",
    "systemd-timesync",
    "polkitd",
    "chrony",
}

WINDOWS_SYSTEM_NOISE_USERS = {
    "",
    "-",
    "system",
    "nt authority\\system",
    "local service",
    "network service",
    "anonymous logon",
    "dwm-1",
    "dwm-2",
    "dwm-3",
    "umfd-0",
    "umfd-1",
    "umfd-2",
    "trustedinstaller",
    "sshd",
}

WINDOWS_BROWSERS = {
    "msedge.exe",
    "chrome.exe",
    "firefox.exe",
    "iexplore.exe",
    "opera.exe",
    "brave.exe",
    "svchost.exe",
    "wazuh-agent.exe",
    "ossec-agent.exe",
}

WINDOWS_RECON_ADMIN_PROCS = {
    "cmd.exe",
    "powershell.exe",
    "pwsh.exe",
    "whoami.exe",
    "net.exe",
    "net1.exe",
    "systeminfo.exe",
    "quser.exe",
    "qwinsta.exe",
    "nltest.exe",
    "reg.exe",
    "sc.exe",
    "schtasks.exe",
    "wmic.exe",
    "netstat.exe",
    "arp.exe",
    "certutil.exe",
    "mshta.exe",
    "bitsadmin.exe",
    "rundll32.exe",
    "regsvr32.exe",
}

WINDOWS_LOLBINS = {
    "certutil.exe",
    "mshta.exe",
    "bitsadmin.exe",
    "rundll32.exe",
    "regsvr32.exe",
    "installutil.exe",
    "wmic.exe",
}

WINDOWS_ARCHIVE_PROCS = {"tar.exe", "7z.exe", "7za.exe", "rar.exe", "winrar.exe", "zip.exe"}

WINDOWS_RISKY_NET_PROCS = {
    "powershell.exe",
    "pwsh.exe",
    "cmd.exe",
    "curl.exe",
    "wget.exe",
    "certutil.exe",
    "bitsadmin.exe",
    "mshta.exe",
    "wscript.exe",
    "cscript.exe",
    "rundll32.exe",
    "regsvr32.exe",
    "python.exe",
    "python3.exe",
    "scp.exe",
    "ssh.exe",
    "sftp.exe",
    "ftp.exe",
}

LINUX_RECON_CMDS = {
    "whoami",
    "getent",
    "nmap",
    "ss",
    "netstat",
    "arp",
    "lastlog",
    "finger",
    "uname",
}

LINUX_SENSITIVE_PATHS = (
    "/etc/shadow",
    "/etc/gshadow",
    "/etc/sudoers",
    "/etc/sudoers.d",
)

LINUX_PERSIST_PATHS = (
    "/etc/crontab",
    "/etc/cron.",
    "/var/spool/cron",
    "/etc/systemd/system",
    "/etc/passwd",
    "/etc/group",
    "/etc/ssh/sshd_config",
    "authorized_keys",
)

LINUX_TEMP_EXEC_PREFIXES = ("/tmp/", "/var/tmp/", "/dev/shm/")

LINUX_IGNORE_TARGET_PREFIXES = (
    "/bin/",
    "/sbin/",
    "/usr/bin/",
    "/usr/sbin/",
    "/usr/lib/",
    "/usr/libexec/",
    "/usr/share/",
    "/usr/include/",
    "/usr/local/lib/",
    "/lib/",
    "/lib64/",
    "/proc/",
    "/sys/",
    "/run/",
    "/var/run/",
    "/snap/",
    "/dev/null",
    "/dev/urandom",
    "/dev/zero",
    "/dev/pts",
    "/dev/tty",
    "/etc/ld.so",
    "/etc/localtime",
    "/etc/timezone",
    "/etc/nsswitch",
    "/etc/hosts",
    "/etc/resolv.conf",
    "/etc/host.conf",
    "/etc/gai.conf",
    "/etc/profile",
    "/etc/bash",
    "/etc/inputrc",
    "/etc/terminfo",
    "/etc/locale",
    "/etc/ssl/",
    "/etc/ca-certificates",
    "/etc/alternatives/",
    "/etc/update-motd.d",
    "/etc/motd",
    "/etc/issue",
    "/etc/os-release",
    "/etc/lsb-release",
    "/etc/legal",
    "/etc/default/",
    "/etc/pam",
    "/etc/security/",
    "/etc/login.defs",
    "/etc/gitconfig",
    "/etc/python",
    "/etc/apt/",
    "/etc/dpkg/",
    "/etc/gnupg/",
    "/var/cache/",
    "/var/lib/apt/",
    "/var/lib/dpkg/",
    "/var/lib/command-not-found",
    "/var/lib/update-notifier/",
    "/var/log/apt/",
    "/var/log/lastlog",
    "/tmp/ssh-",
)

# Direktori biner helper internal OS/systemd/APT/dpkg yang tidak dihitung sebagai aktivitas interaktif user
LINUX_SYSTEM_HELPER_EXE_PREFIXES = (
    "/usr/lib/systemd/",
    "/lib/systemd/",
    "/usr/lib/apt/",
    "/usr/libexec/apt/",
    "/usr/lib/dpkg/",
    "/usr/libexec/dpkg/",
    "/usr/lib/gnupg/",
    "/usr/lib/update-notifier/",
    "/usr/lib/command-not-found",
    "/usr/lib/ubuntu-advantage/",
    "/usr/lib/ubuntu-release-upgrader/",
    "/usr/lib/openssh/",
)

# Biner sistem / PAM / systemd / login-init / APT internal yang tidak dianggap perintah interaktif user
LINUX_PLUMBING_BINARIES = {
    "sleep",
    "dirname",
    "basename",
    "true",
    "locale",
    "tput",
    "sshd",
    "sshd-session",
    "systemd",
    "systemd-executor",
    "(systemd)",
    "(sd-pam)",
    "sd-pam",
    "unix_chkpwd",
    "pam_timestamp_check",
    "systemd-user-runtime-dir",
    "systemd-cgroups-agent",
    "dbus-daemon",
    "dbus-launch",
    "gpg-agent",
    "gpgv",
    "dpkg-query",
    "dpkg-architecture",
    "dpkg-divert",
    "apt-key",
    "apt-helper",
    "appstreamcli",
    "cnf-update-db",
    "update-command-not-found",
    "deb-systemd-helper",
    "needrestart",
    "gdbus",
    "run-parts",
    "motd-news",
    "landscape-sysinfo",
    "lsb_release",
    "dircolors",
    "lesspipe",
    "locale-check",
    "mesg",
    "tty",
    "clear_console",
    "groups",
    "apt-config",
    "update-notifier",
    "pk-debconf-helper",
    "snap",
    "cut",
    "tr",
    "awk",
}

# Biner OS auth/PAM yang sah membaca /etc/shadow atau /etc/sudoers secara internal
LINUX_AUTH_PAM_BINARIES = {
    "sshd",
    "sshd-session",
    "unix_chkpwd",
    "sudo",
    "su",
    "passwd",
    "chfn",
    "chsh",
    "login",
    "(sd-pam)",
    "sd-pam",
    "(systemd)",
    "systemd",
    "systemd-executor",
    "polkit-agent-helper-1",
    "cron",
    "crond",
}

WINDOWS_IGNORE_TARGET_SUBSTRS = (
    "\\windows\\system32\\",
    "\\windows\\winsxs\\",
    "\\windows\\fonts\\",
    "\\program files\\ossec-agent\\",
    "\\program files (x86)\\ossec-agent\\",
    "\\program files\\openssh\\",
    "\\programdata\\ssh\\",
    "\\program files\\windowsapps\\",
    "\\appdata\\local\\packages\\",
    "\\program files\\tailscale\\",
    "\\program files\\oracle\\virtualbox guest additions\\",
)

WINDOWS_PLUMBING_PROCS = {
    "conhost.exe",
    "sshd.exe",
    "sshd-session.exe",
    "sftp-server.exe",
    "werfault.exe",
    "dllhost.exe",
    "backgroundtaskhost.exe",
    "runtimebroker.exe",
    "smartscreen.exe",
    "ossec-agent.exe",
    "wazuh-agent.exe",
    "msmpeng.exe",
    "nissrv.exe",
    "tailscale-ipn.exe",
    "tailscaled.exe",
    "onedrive.exe",
    "onedrive.sync.service.exe",
    "onedrive.standaloneupdater.exe",
    "storedesktopextension.exe",
    "searchhost.exe",
    "searchapp.exe",
    "widgets.exe",
    "widgetservice.exe",
    "vboxservice.exe",
    "vboxtray.exe",
    "microsoftedgeupdate.exe",
    "applicationframehost.exe",
    "systemsettings.exe",
    "startmenuexperiencehost.exe",
    "shellhost.exe",
    "ctfmon.exe",
    "sihost.exe",
    "taskhostw.exe",
    "tiworker.exe",
    "trustedinstaller.exe",
    "compattelrunner.exe",
    "mousocoreworker.exe",
    "identity_helper.exe",
    "bravecrashhandler.exe",
    "bravecrashhandler64.exe",
    "pingsender.exe",
    "gpu_encoder_helper.exe",
    "braveupdate.exe",
    "braveupdatecore.exe",
    "default-browser-agent.exe",
    "liveupdatechecker.exe",
    "opera_autoupdate.exe",
    "jsrtmon2.exe",
    "nvshim.exe",
    "oawrapper.exe",
    "nvtmrep.exe",
    "platform_experience_helper.exe",
    "platform_experiences_helper.exe",
}

WINDOWS_LINEAGE_RISKY_PARENTS = {
    "winword.exe",
    "excel.exe",
    "powerpnt.exe",
    "outlook.exe",
    "msaccess.exe",
    "acrobat.exe",
    "acrord32.exe",
    "msedge.exe",
    "chrome.exe",
    "firefox.exe",
}

WINDOWS_LINEAGE_RISKY_CHILDREN = {
    "cmd.exe",
    "powershell.exe",
    "pwsh.exe",
    "wscript.exe",
    "cscript.exe",
    "mshta.exe",
    "rundll32.exe",
    "regsvr32.exe",
    "certutil.exe",
    "bitsadmin.exe",
    "curl.exe",
}

WINDOWS_6416_VIRTUAL_NOISE_TOKENS = (
    "vbox",
    "vmware",
    "virtualbox",
    "qemu",
    "red hat",
    "root\\",
    "swd\\",
    "acpi\\",
    "pci\\",
    "htree\\",
)

WINDOWS_6416_USB_INDICATORS = (
    "usbstor",
    "diskdrive",
    "wpd",
    "removable",
)

WINDOWS_6416_NON_STORAGE_TOKENS = (
    "hid\\",
    "hidclass",
    "mouse",
    "keyboard",
    "input device",
    "audio",
    "headset",
    "microphone",
    "webcam",
    "camera",
    "bluetooth",
    "bth\\",
    "printer",
)

WINDOWS_4648_SYSTEM_PROCS = {
    "winlogon.exe",
    "svchost.exe",
    "taskhostw.exe",
    "lsass.exe",
    "consent.exe",
}

WINDOWS_13_BENIGN_UPDATERS = {
    "onedrivesetup.exe",
    "microsoftedgeupdate.exe",
    "teams.exe",
    "zoom.exe",
    "spotify.exe",
    "update.exe",
}

WINDOWS_4104_BUILTIN_MODULE_PREFIXES = (
    "c:\\windows\\system32\\windowspowershell\\",
    "c:\\program files\\windowspowershell\\modules\\",
    "c:\\program files\\powershell\\",
)

_WIN_SSHD_VIRTUAL_USER_RE = re.compile(r"^sshd(?:_\d+)?$")
_WIN_SYSTEM_DYN_USER_RE = re.compile(r"^(?:dwm|umfd)-\d+$")
_WIN_EID15_HOST_RE = re.compile(r"^\s*(HostUrl|ReferrerUrl)\s*=\s*(.+)$", re.IGNORECASE | re.MULTILINE)
_WIN_PATH_USER_RE = re.compile(r"(?i)^[A-Z]:\\Users\\([^\\]+)\\")
_WIN_CMD_RISKY_ARGS_RE = re.compile(
    r"(?:\b(?:whoami|net\s+(?:user|localgroup|group|use|share|view)|nltest|systeminfo|quser|qwinsta|netstat|arp|reg\s+(?:add|query|save|export)|sc\s+(?:create|config)|schtasks|wmic|certutil|bitsadmin|mshta|powershell|pwsh|rundll32|regsvr32|vssadmin|bcdedit|wevtutil|cipher|curl|wget|tar)\b|\\(?:restricted|temp|users\\public)\\)",
    re.IGNORECASE,
)
_WIN_ARCHIVE_CREATE_RE = re.compile(r"(?:^|\s)(?:-[a-z]*c[a-z]*f?\b|--create\b|a\s+)", re.IGNORECASE)
_PS_4104_ATTACK_RE = re.compile(
    r"(?:FromBase64String|Invoke-Expression|\bIEX\b|DownloadString|DownloadFile|Net\.WebClient|AmsiUtils|Add-MpPreference|Set-MpPreference|-EncodedCommand\b|Start-BitsTransfer)",
    re.IGNORECASE,
)

_LOOPBACK_IPS = {"127.0.0.1", "::1", "::ffff:127.0.0.1", "localhost", "-", ""}
_TS_FRAC_RE = re.compile(r"(\.\d{6})\d+")
_TS_TZ_COLON_RE = re.compile(r"([+-]\d{2})(\d{2})$")
_HEX_RE = re.compile(r"^[0-9a-fA-F]+$")
_URL_HOST_RE = re.compile(r"https?://([^\s/:\"'<>]+)", re.IGNORECASE)
_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_POSIX_ABS_PATH_RE = re.compile(r"(?:^|\s)(/[A-Za-z0-9._/\-~]+)")

_SSH_ACCEPTED_RE = re.compile(
    r"Accepted\s+(?P<method>\S+)\s+for\s+(?P<user>\S+)\s+from\s+(?P<ip>\S+)",
    re.IGNORECASE,
)
_SSH_FAILED_RE = re.compile(
    r"Failed\s+\S+\s+for\s+(?:(?P<invalid>invalid\s+user)\s+)?(?P<user>\S+)\s+from\s+(?P<ip>\S+)",
    re.IGNORECASE,
)
_SSH_INVALID_USER_RE = re.compile(
    r"Invalid\s+user\s+(?P<user>\S+)\s+from\s+(?P<ip>\S+)",
    re.IGNORECASE,
)
_PAM_OPEN_UID_RE = re.compile(
    r"pam_unix\([^)]+:session\):\s+session\s+opened\s+for\s+user\s+(?P<user>[A-Za-z0-9_.\-]+)\(uid=(?P<uid>\d+)\)",
    re.IGNORECASE,
)
_PAM_OPEN_BY_UID_RE = re.compile(
    r"pam_unix\([^)]+:session\):\s+session\s+opened\s+for\s+user\s+\S+.*?\bby\s+(?P<user>[A-Za-z0-9_.\-]+)\(uid=(?P<uid>\d+)\)",
    re.IGNORECASE,
)
_SUDO_CMD_RE = re.compile(
    r"sudo(?:\[\d+\])?:\s*(?P<actor>[A-Za-z0-9_.\-]+)\s*:.*COMMAND=(?P<cmd>.+)$"
)
_SUDO_FAIL_RE = re.compile(
    r"sudo(?:\[\d+\])?:\s*(?P<actor>[A-Za-z0-9_.\-]+)\s*:.*(?:NOT in sudoers|command not allowed|incorrect password)",
    re.IGNORECASE,
)
_PAM_SUDO_AUTH_FAIL_RE = re.compile(
    r"pam_unix\(sudo:auth\):.*?\buser=(?P<actor>[A-Za-z0-9_.\-]+)",
    re.IGNORECASE,
)
_AUDIT_AUID_RE = re.compile(r'\bauid=(\d+)|AUID="([^"]+)"')
_AUDIT_KEY_RE = re.compile(r'\bkey="([^"]+)"')
_AUDIT_PID_RE = re.compile(r"\bpid=(\d+)")
_AUDIT_PPID_RE = re.compile(r"\bppid=(\d+)")
_AUDIT_PROCTITLE_RE = re.compile(r"\bproctitle=([0-9a-fA-F]+)")
_AUDIT_CWD_RE = re.compile(r'\bcwd="([^"]+)"')
_HOME_USER_RE = re.compile(r"^/home/([A-Za-z0-9_.\-]{2,32})(?:/|$)")
_SAFE_LINUX_USER_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.\-]{0,31}$")
_ENCODED_CMD_RE = re.compile(
    r"(?:^|\s)-(?:e|en|enc|enco|encodedcommand)\s+[A-Za-z0-9+/=]{12,}",
    re.IGNORECASE,
)
_OBFUSCATED_LINUX_RE = re.compile(
    r"(?:base64\s+(?:-d|--decode).*?\|\s*(?:ba)?sh|\bcurl\b[^|]*\|\s*(?:ba)?sh|\bwget\b[^|]*\|\s*(?:ba)?sh|\beval\s+\$\(|python[23]?\s+-c\s+.*base64)",
    re.IGNORECASE,
)


def load_env_file(env_path: Path = DEFAULT_ENV_PATH) -> Dict[str, str]:
    """Membaca pasangan KEY=VALUE dari `.env` tanpa ketergantungan eksternal wajib."""
    values: Dict[str, str] = {}
    if not env_path.exists():
        return values
    for raw_line in env_path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, val = line.split("=", 1)
        values[key.strip()] = val.strip().strip('"').strip("'")
    return values


def load_rules_config(rules_path: Path = DEFAULT_RULES_PATH) -> Tuple[Tuple[float, float], List[Tuple[re.Pattern, str]]]:
    """Memuat `business_hours_range` dan `credential_scrubber.patterns` dari `config/ueba_rules.json`."""
    biz_range = (8.0, 17.5)
    scrubbers: List[Tuple[re.Pattern, str]] = []
    if not rules_path.exists():
        return biz_range, scrubbers
    try:
        data = json.loads(rules_path.read_text(encoding="utf-8"))
        pol = data.get("operational_policies", {})
        raw_rng = pol.get("business_hours_range")
        if isinstance(raw_rng, list) and len(raw_rng) == 2:
            biz_range = (float(raw_rng[0]), float(raw_rng[1]))
        scrubber_cfg = data.get("credential_scrubber", {})
        if scrubber_cfg.get("enabled", True):
            for item in scrubber_cfg.get("patterns", []):
                pat = item.get("regex")
                repl = item.get("replacement", "[REDACTED]")
                if pat:
                    scrubbers.append((re.compile(pat), repl))
    except Exception:
        pass
    return biz_range, scrubbers


def load_entity_roles_config(rules_path: Path = DEFAULT_RULES_PATH) -> Dict[str, Any]:
    """Memuat metadata peran entitas dan host fallback lab dari `config/ueba_rules.json`."""
    defaults: Dict[str, Any] = {
        "privileged_profiles": {
            "linux": {"root", "sysadmin", "ubuntu", "lin_user02"},
            "windows": {"administrator", "admin", "user_03"},
        },
        "user_profile_overrides": {},
        "lab_uid_fallback_hosts": {"LIN-AZURE-01"},
        "lab_win_user_fallback_hosts": {"WIN-VPS-01", "WIN-NEW-02", "WIN-NEW-03"},
    }
    if not rules_path.exists():
        return defaults
    try:
        data = json.loads(rules_path.read_text(encoding="utf-8"))
        raw = data.get("entity_roles", {})
        if not isinstance(raw, dict):
            return defaults
        priv = raw.get("privileged_profiles", {})
        if isinstance(priv, dict):
            if isinstance(priv.get("linux"), list):
                defaults["privileged_profiles"]["linux"] = {str(u).strip().lower() for u in priv["linux"] if str(u).strip()}
            if isinstance(priv.get("windows"), list):
                defaults["privileged_profiles"]["windows"] = {str(u).strip().lower() for u in priv["windows"] if str(u).strip()}
        if isinstance(raw.get("user_profile_overrides"), dict):
            defaults["user_profile_overrides"] = {
                str(k).strip().lower(): str(v).strip()
                for k, v in raw["user_profile_overrides"].items()
                if str(k).strip() and str(v).strip()
            }
        if isinstance(raw.get("lab_uid_fallback_hosts"), list):
            defaults["lab_uid_fallback_hosts"] = {
                str(h).strip() for h in raw["lab_uid_fallback_hosts"] if str(h).strip()
            }
        if isinstance(raw.get("lab_win_user_fallback_hosts"), list):
            defaults["lab_win_user_fallback_hosts"] = {
                str(h).strip() for h in raw["lab_win_user_fallback_hosts"] if str(h).strip()
            }
    except Exception:
        pass
    return defaults


def scrub_text(text: str, scrubbers: List[Tuple[re.Pattern, str]]) -> Tuple[str, bool]:
    """Menyensor token/kata sandi pada baris perintah dengan pola terkonfigurasi."""
    if not text:
        return "", False
    cleaned = text.replace("\x00", " ").strip()
    changed = False
    for regex, repl in scrubbers:
        new_val, count = regex.subn(repl, cleaned)
        if count > 0:
            cleaned = new_val
            changed = True
    if len(cleaned) > 500:
        cleaned = cleaned[:497] + "..."
    return cleaned, changed


def parse_timestamp_local(rec: Dict[str, Any]) -> Optional[datetime]:
    """Mem-parsing timestamp ISO Wazuh (`timestamp` / `win.system.systemTime`) ke zona Asia/Makassar."""
    candidates: List[str] = []
    if rec.get("timestamp"):
        candidates.append(str(rec["timestamp"]))
    win_sys = (rec.get("data") or {}).get("win", {}).get("system", {})
    if win_sys.get("systemTime"):
        candidates.append(str(win_sys["systemTime"]))

    for raw in candidates:
        s = raw.strip()
        if not s:
            continue
        if s.endswith("Z"):
            s = s[:-1] + "+00:00"
        s = _TS_FRAC_RE.sub(r"\1", s)
        s = _TS_TZ_COLON_RE.sub(r"\1:\2", s)
        try:
            dt = datetime.fromisoformat(s)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=ZoneInfo("UTC"))
            return dt.astimezone(LOCAL_TZ)
        except ValueError:
            continue
    return None


def is_off_hours(dt_local: datetime, biz_range: Tuple[float, float]) -> Tuple[int, int, float]:
    """Mengembalikan `(is_off_hours, is_weekend, hour_float)` dalam waktu lokal endpoint."""
    hour_frac = dt_local.hour + dt_local.minute / 60.0 + dt_local.second / 3600.0
    is_wk = 1 if dt_local.weekday() >= 5 else 0
    biz_start, biz_end = biz_range
    off_flag = 1 if (is_wk == 1 or hour_frac < biz_start or hour_frac >= biz_end) else 0
    return off_flag, is_wk, hour_frac


def decode_hex_proctitle(raw_hex: str) -> str:
    """Mengubah `proctitle` heksadesimal milik Linux auditd menjadi teks terbaca."""
    cleaned = raw_hex.strip()
    if len(cleaned) >= 4 and len(cleaned) % 2 == 0 and _HEX_RE.match(cleaned):
        try:
            return bytes.fromhex(cleaned).replace(b"\x00", b" ").decode("utf-8", errors="replace").strip()
        except Exception:
            return cleaned
    return cleaned


def normalize_win_user(raw_user: Any) -> str:
    """Menormalkan nama pengguna Windows (`DOMAIN\\User` -> `user`) atau mengembalikan string kosong untuk noise."""
    val = str(raw_user or "").strip()
    if not val:
        return ""
    lowered = val.lower()
    if lowered in WINDOWS_SYSTEM_NOISE_USERS or lowered.endswith("$"):
        return ""
    if "\\" in lowered:
        domain = lowered.split("\\", 1)[0].strip()
        if domain in {"nt authority", "nt service", "window manager", "font driver host", "virtual users"}:
            return ""
        lowered = lowered.rsplit("\\", 1)[-1]
    lowered = lowered.lstrip("\\").strip()
    if (
        not lowered
        or lowered in WINDOWS_SYSTEM_NOISE_USERS
        or lowered.endswith("$")
        or _WIN_SSHD_VIRTUAL_USER_RE.match(lowered)
        or _WIN_SYSTEM_DYN_USER_RE.match(lowered)
    ):
        return ""
    return lowered


def normalize_linux_user(raw_user: Any) -> str:
    """Menormalkan username Linux; mengabaikan akun daemon OS dan penanda unset."""
    val = str(raw_user or "").strip().lower()
    if (
        not val
        or val in LINUX_SYSTEM_NOISE_USERS
        or val in {"-1", "(unset)", "(unknown)", "unknown", "(null)", "none", "4294967295"}
        or val.startswith("systemd-")
    ):
        return ""
    return val


_SAFE_SESSION_WORKER_SUSPICIOUS_TOKENS = (
    "-enc",
    "-encodedcommand",
    "frombase64string",
    "whoami",
    "net user",
    "net localgroup",
    "certutil",
    "bitsadmin",
    "mshta",
    "schtasks",
    "reg add",
    "curl",
    "invoke-webrequest",
    "\\temp\\",
    "\\users\\public\\",
)


def _normalize_win_pid(raw_pid: Any) -> str:
    """Menormalkan PID Windows (desimal atau hex `0x...`) ke string desimal."""
    val = str(raw_pid or "").strip().lower()
    if not val:
        return ""
    if val.startswith("0x"):
        try:
            return str(int(val, 16))
        except ValueError:
            return val
    return val


_SAFE_IDE_SHELL_INTEGRATION_PATH_RE = re.compile(
    r"(?i)\\resources\\app\\out\\vs\\workbench\\contrib\\terminal\\common\\scripts\\shellintegration\.ps1$"
)

_IDE_4104_HARD_MARKERS = (
    "downloadstring", "downloadfile", "frombase64string", "-encodedcommand",
    "net.webclient", "http://", "https://", "amsiutils",
    "add-mppreference", "set-mppreference", "start-bitstransfer",
)


def _is_win_4104_noise(sb_text: str, sb_path: str) -> bool:
    """Menyaring noise internal PowerShell 4104 (modul OS & shellIntegration.ps1 IDE resmi) sebelum menyentuh bucket atau metrik."""
    txt = str(sb_text or "").strip()
    if not txt:
        return True
    low = txt.lower()
    path_low = str(sb_path or "").strip().lower()
    if "__psscriptpolicytest_" in low or "priv_ops_audit.ps1" in low or "priv_ops_audit.ps1" in path_low:
        return True
    if path_low.startswith(WINDOWS_4104_BUILTIN_MODULE_PREFIXES):
        return True
    # Application-agnostic: skrip integrasi terminal resmi VS Code / Antigravity / Cursor / Windsurf / VSCodium
    if (
        path_low
        and ".." not in path_low
        and _SAFE_IDE_SHELL_INTEGRATION_PATH_RE.search(path_low)
        and not any(tok in low for tok in _IDE_4104_HARD_MARKERS)
    ):
        return True
    if not _PS_4104_ATTACK_RE.search(txt):
        return True
    if low in {"prompt", "function prompt"} or (low.startswith("function prompt") and len(low) < 250):
        return True
    if low.startswith("set-strictmode") and "\n" not in low and len(low) < 120:
        return True
    return False


def _is_real_win_6416_usb(ev: Dict[str, Any]) -> bool:
    """Mengembalikan True hanya untuk perangkat USB storage/portable nyata (menyaring hardware virtual & HID mouse/keyboard)."""
    dev_id = str(ev.get("deviceId") or "").strip()
    dev_desc = str(ev.get("deviceDescription") or "").strip()
    dev_class = str(ev.get("className") or "").strip()
    if not (dev_id or dev_desc):
        return False
    combined_low = f"{dev_id} {dev_desc} {dev_class}".lower()
    if any(tok in combined_low for tok in WINDOWS_6416_VIRTUAL_NOISE_TOKENS):
        return False
    if any(tok in combined_low for tok in WINDOWS_6416_NON_STORAGE_TOKENS):
        return False
    return any(ind in combined_low for ind in WINDOWS_6416_USB_INDICATORS) or dev_class.lower() in {"diskdrive", "wpd"}


def _is_benign_browser_4625_self_probe(ev: Dict[str, Any]) -> bool:
    """
    Menyaring noise self-logon probe internal browser headless Session 0 (`msedge.exe`/`chrome.exe`)
    pada `LogonType=2` tanpa IP jaringan dengan `SubjectUserName == TargetUserName`.
    """
    proc_path = str(ev.get("processName") or ev.get("ProcessName") or "").strip().lower()
    if ".." in proc_path or not proc_path.startswith(("c:\\program files\\", "c:\\program files (x86)\\")):
        return False
    proc_bin = Path(proc_path.replace("\\", "/")).name.lower()
    if proc_bin not in {"msedge.exe", "chrome.exe"}:
        return False

    logon_type = str(ev.get("logonType") or ev.get("LogonType") or "").strip()
    if logon_type != "2":
        return False

    ip_addr = str(ev.get("ipAddress") or ev.get("IpAddress") or "").strip()
    if ip_addr not in {"", "-", "::1", "127.0.0.1"}:
        return False

    subj_user = normalize_win_user(ev.get("subjectUserName") or ev.get("SubjectUserName"))
    tgt_user = normalize_win_user(ev.get("targetUserName") or ev.get("TargetUserName"))
    return bool(subj_user and subj_user == tgt_user)


def _is_safe_win_session_worker(proc_name: str, cmd_line: str) -> bool:
    """Mengenali proses session harness OpenSSH sah (`cmd.exe`/`python.exe` menjalankan `ueba_windows_daemon.py --session-worker`)."""
    is_valid_bin = (
        not proc_name
        or proc_name in {"cmd.exe", "python.exe", "python3.exe", "py.exe"}
        or (proc_name.startswith("python") and proc_name.endswith(".exe"))
    )
    if not is_valid_bin:
        return False
    low = str(cmd_line or "").lower()
    if "ueba_windows_daemon.py" not in low or "--session-worker" not in low:
        return False
    return not any(tok in low for tok in _SAFE_SESSION_WORKER_SUSPICIOUS_TOKENS)


def _is_safe_win_priv_audit_script(proc_name: str, cmd_line: str) -> bool:
    """Mengenali eksekusi skrip audit rutin priv_ops_audit.ps1 agar wrapper Wazuh 92032/92052 tidak memicu MITRE FP."""
    if proc_name not in {"powershell.exe", "pwsh.exe"}:
        return False
    low = str(cmd_line or "").lower()
    if "c:\\ueba-lab\\scripts\\priv_ops_audit.ps1" not in low:
        return False
    return not any(tok in low for tok in _SAFE_SESSION_WORKER_SUSPICIOUS_TOKENS)


def _is_benign_win_eid11_noise(proc_name: str, target_val: str) -> bool:
    """Menyaring file sementara internal PowerShell (__PSScriptPolicyTest_ / .tmp) & cache Edge agar tidak memicu 92213 palsu."""
    low = str(target_val or "").strip().lower()
    if not low:
        return False
    if "__psscriptpolicytest_" in low:
        return True
    if proc_name == "powershell.exe" and "\\appdata\\local\\temp\\" in low and low.endswith(".tmp"):
        return True
    if proc_name in WINDOWS_BROWSERS and any(m in low for m in ("\\msedge_chrome_unpacker", "\\appdata\\local\\temp\\scoped_dir", "\\appdata\\local\\temp\\edge_")):
        exec_exts = (".exe", ".dll", ".bat", ".cmd", ".ps1", ".vbs", ".hta", ".msi")
        if not low.endswith(exec_exts):
            return True
    return False


_BROWSER_INTERNAL_HELPER_FLAGS = (
    "--type=utility",
    "--type=crashpad-handler",
    "--type=renderer",
    "--type=gpu-process",
    "--type=zygote",
    "-contentproc",
)

_UNIVERSAL_HELPER_KNOWN_PROCS = frozenset({
    "msedge.exe",
    "chrome.exe",
    "brave.exe",
    "firefox.exe",
    "msedgewebview2.exe",
    "identity_helper.exe",
})

_REG_SHELL_OR_LOLBIN_PARENTS = frozenset({
    "cmd.exe",
    "powershell.exe",
    "pwsh.exe",
    "mshta.exe",
    "wscript.exe",
    "cscript.exe",
    "rundll32.exe",
    "regsvr32.exe",
    "certutil.exe",
    "bitsadmin.exe",
    "wmic.exe",
})

_REG_SAFE_UNINSTALL_VAL_RE = re.compile(
    r"(?i)\breg(?:\.exe)?\s+add\s+\"?hkcu\\software\\microsoft\\windows\\currentversion\\uninstall\\[^\"\\\r\n\s]+(?:\"|\s)\s*(?:.*?\s)?/v\s+\"?(?:displayversion|displayname|publisher|estimatedsize|installdate|nomodify|norepair|helplink|urlinfoabout|versionmajor|versionminor)\"?(?:\s|$)"
)

_REG_DANGEROUS_KEY_RE = re.compile(
    r"(?i)(?:\\currentversion\\run\b|\\currentversion\\runonce\b|\\clsid\\|\\inprocserver32\\|"
    r"\\localserver32\\|\\shell\\open\\command\\|\\image file execution options\\|"
    r"\\currentcontrolset\\services\\|/v\s+\"?(?:uninstallstring|quietuninstallstring|modifypath)\"?\b|"
    r"\\sam\b|\\security\b|\\lsa\b|\\wdigest\b|\\winlogon\b|\\putty\b|\\winscp\b|\\openssh\b|"
    r"\breg(?:\.exe)?\s+(?:save|export|dump)\b|"
    r"/f\s+['\"]?(?:pass|password|passwd|secret|token|apikey|api_key|cred|key))"
)

_REG_SAFE_QUERY_INVENTORY_RE = re.compile(
    r"(?i)^\s*(?:\"[^\"]*reg(?:\.exe)?\"|[^\s\"]*reg(?:\.exe)?)\s+query\s+"
    r"\"?(?:hklm|hkcu|hkcr|hkey_local_machine|hkey_current_user|hkey_classes_root)\\"
    r"(?:software|classes)\\"
)

_REG_QUERY_BLOCKED_KEY_RE = re.compile(
    r"(?i)(?:\\sam\b|\\security\b|\\system\b|\\ntds\b|\\lsa\b|\\wdigest\b|\\winlogon\b|"
    r"\\currentversion\\run(?:once|onceex|services)?\b|\\image file execution options\\|"
    r"\\currentcontrolset\\services\\|\\policies\\|\\putty\b|\\winscp\b|\\openssh\b|"
    r"\\credentials?\b|\\passwords?\b|\\secrets?\b|\\vault\b|\\dpapi\b|\\oneauth\b|"
    r"\\clsid\\|\\inprocserver32\\|\\localserver32\\)"
)

_REG_SAFE_PROTOCOL_EXPORT_RE = re.compile(
    r"(?i)^\s*(?:\"[^\"]*reg(?:\.exe)?\"|[^\s\"]*reg(?:\.exe)?)\s+export\s+"
    r"\"?(?:hkcu|hkey_current_user)\\software\\classes\\[a-z0-9_.\-]+\\shell\\open\\command\"?\s+"
    r"\"?[a-z]:\\users\\[^\"\\]+\\[^\"<>|*?]+\.reg\"?(?:\s+/y)?\s*$"
)

_PS_DEV_WRAPPER_MARKER_RE = re.compile(
    r"(?i)(?:\[System\.Net\.WebRequest\]::DefaultWebProxy\s*=\s*New-Object\s+System\.Net\.WebProxy\(\$env:HTTP_PROXY\)|"
    r"\$OutputEncoding\s*=\s*\[System\.Text\.UTF8Encoding\]::new\(\$false\))"
)

_PS_DEV_CLI_HEAD_RE = re.compile(
    r"(?i)^\s*(?:\"[^\"]*(?:powershell|pwsh)(?:\.exe)?\"|[^\s\"]*(?:powershell|pwsh)(?:\.exe)?)\s+"
    r"(?:-(?:noprofile|noninteractive|nologo)\s+)*-command\s+"
    r"\"?\s*(?:git|python3?|node|npm|npx|pnpm|yarn|pytest|pip3?|cargo|go|dotnet|javac|mvn|gradle|"
    r"get-childitem|select-string|get-content|test-path|resolve-path|write-host|get-item)\b"
)

_PS_DEV_WRAPPER_BLOCK_RE = re.compile(
    r"(?i)(?:\b(?:whoami|nltest|systeminfo|quser|qwinsta|schtasks|vssadmin|bcdedit|wevtutil|"
    r"certutil|bitsadmin|mshta|rundll32|regsvr32|cipher|curl|wget|compress-archive|"
    r"stop-service|disable-localuser|add-mppreference|set-mppreference|new-service|new-localuser|"
    r"secret|apikey|api_key|token|payroll|gaji)\b|"
    r"\bnet1?\s+(?:user|localgroup|group|use|share|view)\b|"
    r"\bsc\s+(?:create|config|delete)\b|"
    r"\breg\s+(?:add|delete|save|import|dump)\b|"
    r"\\restricted\\|-executionpolicy\s+bypass|-w(?:indowstyle)?\s+hidden)"
)

_NOISE_TAILSCALE_V4_NET = ipaddress.ip_network("100.64.0.0/10")
_NOISE_TAILSCALE_V6_NET = ipaddress.ip_network("fd7a:115c:a1e0::/48")
_NOISE_NET_TELEMETRY_EXACT = frozenset({
    "wpad",
    "dns.google.com",
    "dns.google",
    "mozilla.cloudflare-dns.com",
    "incoming.telemetry.mozilla.org",
    "ecs.office.com",
})


def _is_noise_network_target(raw_target: str) -> bool:
    """Menyaring IP multicast, link-local, unspecified, Tailscale, wpad, & host telemetri dari observed_targets."""
    tok = str(raw_target or "").strip().lower().rstrip(".")
    if not tok or tok in _LOOPBACK_IPS or tok in _NOISE_NET_TELEMETRY_EXACT:
        return True
    try:
        ip_obj = ipaddress.ip_address(tok)
        if (
            ip_obj.is_loopback
            or ip_obj.is_link_local
            or ip_obj.is_multicast
            or ip_obj.is_unspecified
            or str(ip_obj) == "10.0.0.0"
        ):
            return True
        if isinstance(ip_obj, ipaddress.IPv4Address) and ip_obj in _NOISE_TAILSCALE_V4_NET:
            return True
        if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj in _NOISE_TAILSCALE_V6_NET:
            return True
        return False
    except ValueError:
        pass
    for sfx in _DNS_NOISE_SUFFIXES:
        bare = sfx.lstrip(".")
        if tok == bare or tok.endswith(sfx):
            return True
    return False

_PS_DANGEROUS_ARGS_RE = re.compile(
    r"(?i)(?:(?:^|\s)-(?:enc|encodedcommand)(?:\s|$)|frombase64string|downloadstring|"
    r"invoke-expression|invoke-webrequest|\biex\s|\biex\(|\|iex|(?<![a-z0-9_\\/.-])(?:iwr|irm)(?![a-z0-9_.-])|"
    r"net\.webclient|https?://|\\temp\\|\\users\\public\\|mimikatz|procdump|credential|password)"
)

_PS_BARE_LAUNCH_RE = re.compile(
    r'^\s*(?:"?(?:[a-z]:\\windows\\system32\\windowspowershell\\v1\.0\\|[a-z]:\\program files\\powershell\\[0-9]+\\)?(?:powershell|pwsh)(?:\.exe)?"?)\s*$',
    re.IGNORECASE,
)

_PS_SHELL_INTEGRATION_RE = re.compile(r"(?i)-noexit\s+-command\b.*shellintegration\.ps1")

_PS_AI_IDE_HIDDEN_PROBE_RE = re.compile(r"(?i)-noprofile\s+-noninteractive\s+-windowstyle\s+hidden\b")

_WHOAMI_USER_ONLY_RE = re.compile(
    r'^\s*(?:"?(?:[a-z]:\\windows\\system32\\)?whoami(?:\.exe)?"?)\s+/user(?:\s+/fo\s+\w+)?(?:\s+/nh)?\s*$',
    re.IGNORECASE,
)

_REG_SAFE_CLASSES_PROTOCOL_RE = re.compile(
    r"(?i)\breg(?:\.exe)?\s+add\s+\"?hkcu\\software\\classes\\[a-z0-9_.\-]+(?:\\defaulticon)?\"?(?:\s|$)"
)

_LOLBIN_ORIGINAL_FILENAMES = frozenset({
    "powershell.exe",
    "pwsh.exe",
    "certutil.exe",
    "mshta.exe",
    "bitsadmin.exe",
    "rundll32.exe",
    "regsvr32.exe",
    "installutil.exe",
    "wmic.exe",
    "cscript.exe",
    "wscript.exe",
})


def _is_benign_reg_metadata_cmd(cmd_line: str, parent_name: str = "") -> bool:
    """
    Klasifikasi kelas registri universal (Pilar 2):
    - Mengizinkan metadata informasi Uninstall non-eksekusi & registrasi URL protocol non-CLSID
      di HKCU\\Software\\Classes\\<app> dari parent non-shell/non-LOLBin.
    - Menolak mutlak Run/RunOnce/CLSID/InprocServer32/shell\\open\\command/UninstallString/IFEO.
    """
    low = str(cmd_line or "").strip().lower()
    if not low:
        return False
    if parent_name and parent_name.lower() in _REG_SHELL_OR_LOLBIN_PARENTS:
        return False
    # Pengecualian sempit baca-saja: export protocol handler HKCU\<app>\shell\open\command oleh app non-shell (mis. Discord)
    if (
        parent_name
        and ".." not in low
        and _REG_SAFE_PROTOCOL_EXPORT_RE.match(low)
        and not any(tok in low for tok in ("\\sam\\", "\\security\\", "\\run\\", "\\clsid\\", "\\inprocserver32\\"))
    ):
        return True
    if _REG_DANGEROUS_KEY_RE.search(low):
        return False
    if _REG_SAFE_UNINSTALL_VAL_RE.search(low):
        return True
    if _REG_SAFE_CLASSES_PROTOCOL_RE.search(low):
        return True
    if _REG_SAFE_QUERY_INVENTORY_RE.search(low) and not _REG_QUERY_BLOCKED_KEY_RE.search(low):
        return True
    return False


_BROWSER_DNS_PROCS = frozenset({
    "msedge.exe",
    "chrome.exe",
    "brave.exe",
    "firefox.exe",
    "opera.exe",
})

_DNS_SYSTEM_IGNORE_USERS = frozenset({
    "system",
    "nt authority\\system",
    "network service",
    "nt authority\\network service",
    "local service",
    "nt authority\\local service",
    "localservice",
    "networkservice",
})

_DNS_NOISE_SUFFIXES = (
    ".local",
    ".arpa",
    ".internal",
    ".microsoft.com",
    ".windowsupdate.com",
    ".msftconnecttest.com",
    ".googlevideo.com",
    ".ytimg.com",
    ".ggpht.com",
    ".gstatic.com",
    ".googlesyndication.com",
    ".doubleclick.net",
    ".googleapis.com",
    ".googleusercontent.com",
    ".akamaized.net",
    ".cloudfront.net",
    ".cloudflare.net",
    ".fbcdn.net",
    ".twimg.com",
    ".msn.com",
    ".bing.net",
    ".live.com",
    ".office.net",
    ".msedge.net",
    ".trafficmanager.net",
    ".digicert.com",
    ".pki.goog",
    # Tracker, analitik, & cookie-consent pihak ketiga (agar tidak menggeser situs kerja nyata dari Top-5)
    ".clarity.ms",
    ".cookieyes.com",
    ".cdn-cookieyes.com",
    ".onetrust.com",
    ".cookielaw.org",
    ".cookiebot.com",
    ".trustarc.com",
    ".hotjar.com",
    ".google-analytics.com",
    ".googletagmanager.com",
    ".sentry.io",
    ".segment.io",
    ".segment.com",
    ".mixpanel.com",
    ".amplitude.com",
    ".intercom.io",
    ".intercomcdn.com",
    ".hs-scripts.com",
    ".hs-analytics.net",
    ".datadoghq.com",
    ".newrelic.com",
    ".fullstory.com",
    ".optimizely.com",
    ".criteo.com",
    ".taboola.com",
    ".outbrain.com",
    ".adservice.google.com",
    ".gvt2.com",
    ".nelreports.net",
    ".scorecardresearch.com",
    ".azureedge.net",
)

_DNS_NOISE_PREFIX_RE = re.compile(
    r"^(?:accounts|login|auth|sso|oauth|ocsp|crl|telemetry|update|safebrowsing|clients[1-6]|r\d+---|rr[1-9]---)(?:\.|-)",
    re.IGNORECASE,
)

_DNS_VALID_DOMAIN_RE = re.compile(r"^[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?$")

_DNS_KEEP_SUBDOMAINS = frozenset({
    "docs.google.com",
    "drive.google.com",
    "mail.google.com",
    "meet.google.com",
    "calendar.google.com",
    "colab.research.google.com",
    "web.whatsapp.com",
    "teams.microsoft.com",
    "chat.openai.com",
})

_DNS_SECOND_LEVEL_TLDS = frozenset({
    "co.id", "ac.id", "go.id", "or.id", "sch.id", "net.id", "web.id",
    "co.uk", "org.uk", "ac.uk", "gov.uk",
    "com.au", "net.au", "org.au", "edu.au",
    "co.jp", "ne.jp", "or.jp", "com.sg", "com.my",
})


def normalize_and_filter_web_domain(raw_query: str) -> Optional[str]:
    """
    Membersihkan, menyaring noise CDN/iklan/telemetri/auth, dan menormalisasi nama domain
    tingkat DNS OS (Sysmon EID 22) khusus untuk visibilitas Audit/SDM (non-ML, Least Privilege).
    """
    dom = str(raw_query or "").strip().lower().rstrip(".")
    if not dom or "." not in dom or dom == "localhost":
        return None
    if len(dom) > 253 or not _DNS_VALID_DOMAIN_RE.match(dom):
        return None
    if re.match(r"^\d+(?:\.\d+){3}$", dom):
        return None
    if _DNS_NOISE_PREFIX_RE.match(dom):
        return None
    if dom.startswith("www."):
        dom = dom[4:]
    elif dom.startswith("m."):
        dom = dom[2:]
    if not dom or "." not in dom:
        return None
    if _DNS_NOISE_PREFIX_RE.match(dom):
        return None
    if dom in _DNS_KEEP_SUBDOMAINS:
        return dom
    for sfx in _DNS_NOISE_SUFFIXES:
        bare = sfx.lstrip(".")
        if dom == bare or dom.endswith(sfx):
            return None
    parts = dom.split(".")
    if len(parts) <= 2:
        return dom
    if len(parts) >= 3 and ".".join(parts[-2:]) in _DNS_SECOND_LEVEL_TLDS:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


_RUNDLL32_BLOCKED_PARENTS = frozenset({
    "cmd.exe", "powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe", "mshta.exe",
    "winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe",
    "msedge.exe", "chrome.exe", "firefox.exe", "brave.exe",
})

_RUNDLL32_BLOCKLIST_TOKENS = (
    "javascript:", "vbscript:", "mshtml", "http://", "https://", "ftp://",
    "comsvcs.dll", "minidump", "advpack.dll", "ieadvpack.dll", "pcwutl.dll",
    "syssetup.dll", "setupapi.dll", "url.dll", "shdocvw.dll",
    "\\temp\\", "\\appdata\\", "\\users\\public\\", "\\downloads\\", "..",
)

_RUNDLL32_UNC_RE = re.compile(r'(?:^|[\s"\'])\\\\[a-z0-9_.-]+\\', re.IGNORECASE)

_RUNDLL32_SHELL_COM_RE = re.compile(
    r'(?i)^\s*(?:"?(?:c:\\windows\\system32\\)?rundll32(?:\.exe)?"?\s+)?'
    r'"?(?:c:\\windows\\system32\\)?shell32\.dll"?\s*,\s*shcreatelocalserverrundll\b'
    r'.*\s-embedding(?:\s|$)'
)

_RUNDLL32_PROGFILES_DLL_RE = re.compile(
    r'(?i)^\s*(?:"?(?:c:\\windows\\system32\\)?rundll32(?:\.exe)?"?\s+)?'
    r'(?:"(c:\\program files(?: \(x86\))?\\[^"]+\.dll)"|(c:\\program files(?: \(x86\))?\\[^\s",]+\.dll))'
    r'(?:\s|,|$)'
)


def _is_safe_rundll32_cmd(cmd_line: str, parent_name: str = "") -> bool:
    """
    Filter argument-aware rundll32.exe (anti-FP tanpa melonggarkan LOLBin berbahaya):
    - Pola Aman 1: Windows Shell COM (shell32.dll,SHCreateLocalServerRunDll ... -Embedding) dari svchost/explorer.
    - Pola Aman 2: DLL terproteksi di C:\\Program Files\\ atau C:\\Program Files (x86)\\ dari induk non-shell/Office/browser.
    Semua indikator berbahaya (javascript:, comsvcs/MiniDump, UNC, Temp/Public, induk Office/browser/shell) tetap diblokir mutlak.
    """
    raw = str(cmd_line or "").strip()
    if not raw:
        return False
    par_low = str(parent_name or "").strip().lower()
    if par_low in _RUNDLL32_BLOCKED_PARENTS:
        return False
    low = raw.lower()
    if any(tok in low for tok in _RUNDLL32_BLOCKLIST_TOKENS):
        return False
    if _RUNDLL32_UNC_RE.search(raw):
        return False
    if par_low in {"svchost.exe", "explorer.exe"} and _RUNDLL32_SHELL_COM_RE.search(raw):
        return True
    if par_low and _RUNDLL32_PROGFILES_DLL_RE.search(raw):
        return True
    return False


def _is_benign_powershell_launch(cmd_line: str, parent_name: str = "") -> bool:
    """
    Klasifikasi launch PowerShell developer yang jinak (application-agnostic):
    - powershell.exe / pwsh.exe polos (membuka sesi terminal).
    - -noexit -command dot-source shellIntegration.ps1 (VS Code / Antigravity / Cursor / Windsurf).
    - Probe lokal bersih -NoProfile -NonInteractive -WindowStyle Hidden tanpa indikator bahaya.
    Tetap menolak mutlak bila ada induk berisiko atau indikator obfuskasi/network/credential.
    """
    if parent_name and parent_name.lower() in WINDOWS_LINEAGE_RISKY_PARENTS:
        return False
    raw = str(cmd_line or "").strip()
    if not raw or _PS_DANGEROUS_ARGS_RE.search(raw):
        return False
    if _PS_BARE_LAUNCH_RE.match(raw):
        return True
    if _PS_SHELL_INTEGRATION_RE.search(raw):
        return True
    if _PS_AI_IDE_HIDDEN_PROBE_RE.search(raw):
        return True
    # Wrapper developer / AI coding agent bersih (tanpa cradle, obfuskasi, recon akun, maupun persistensi)
    if not _PS_DEV_WRAPPER_BLOCK_RE.search(raw):
        if _PS_DEV_WRAPPER_MARKER_RE.search(raw):
            return True
        if _PS_DEV_CLI_HEAD_RE.search(raw):
            return True
    return False


def _is_browser_internal_helper(proc_name: str, cmd_line: str, parent_name: str = "") -> bool:
    """
    Menyaring subproses internal helper Chromium/Electron/Gecko secara universal
    (parent == child + flag sandbox, plus daftar helper desktop dikenal) agar tidak memenuhi sample_command_lines.
    """
    p_low = str(proc_name or "").strip().lower()
    par_low = str(parent_name or "").strip().lower()
    low = str(cmd_line or "").lower()
    has_sandbox_flag = any(flag in low for flag in _BROWSER_INTERNAL_HELPER_FLAGS)
    # Aturan arsitektural universal: self-spawned Chromium/Electron/Gecko sandbox helper
    if par_low and p_low and par_low == p_low and has_sandbox_flag:
        return True
    if p_low == "firefox.exe" and "--backgroundtask" in low and "defaultagent" in low:
        return True
    if p_low in _UNIVERSAL_HELPER_KNOWN_PROCS and has_sandbox_flag:
        return True
    return False


@dataclass
class WindowBucket:
    """Akumulator telemetri 1 jam untuk 1 entitas `(agent_id, os_type, user_id, window_start)`."""

    agent_id: str
    os_type: str
    user_id: str
    window_start: str
    window_end: str
    profile_baseline: str
    profile_source: str = "auto_default"
    total_events: int = 0
    off_hours_events: int = 0
    is_weekend: int = 0
    hour_sum: float = 0.0
    hour_count: int = 0

    # Linux 18F counters
    ssh_logon_count: int = 0
    sudo_exec_count: int = 0
    failed_auth_count: int = 0
    shell_recon_count: int = 0
    sensitive_file_access_count: int = 0
    archive_transfer_count: int = 0
    unseen_source_ip_count: int = 0
    persistence_or_account_mod_count: int = 0
    exec_from_temp_or_obfuscated_count: int = 0

    # Windows v3.0 18F counters
    logon_count: int = 0
    privileged_logon_count: int = 0
    failed_logon_count: int = 0
    recon_or_admin_cmd_count: int = 0
    object_access_denied_count: int = 0
    archive_or_nonbrowser_net_count: int = 0
    remote_or_explicit_logon_count: int = 0
    encoded_or_lolbin_count: int = 0

    # Shared sets & metadata (disimpan sebagai list di JSON state)
    commands_or_procs: List[str] = field(default_factory=list)
    targets: List[str] = field(default_factory=list)
    source_ips: List[str] = field(default_factory=list)
    ssh_auth_methods: Dict[str, int] = field(default_factory=dict)
    triggered_rules: List[str] = field(default_factory=list)
    sample_commands_priority: List[str] = field(default_factory=list)
    sample_commands_normal: List[str] = field(default_factory=list)
    credentials_redacted: bool = False
    dedup_keys: List[str] = field(default_factory=list)
    auth_sudo_times: List[int] = field(default_factory=list)

    def add_time(self, dt_local: datetime, biz_range: Tuple[float, float]) -> None:
        off_flag, is_wk, hour_frac = is_off_hours(dt_local, biz_range)
        self.total_events += 1
        self.off_hours_events += off_flag
        if is_wk:
            self.is_weekend = 1
        self.hour_sum += hour_frac
        self.hour_count += 1

    def add_unique(self, target_list: List[str], value: str, cap: int = 500) -> None:
        val = value.strip()
        if val and val not in target_list and len(target_list) < cap:
            target_list.append(val)

    def add_command_sample(self, cmd: str, scrubbers: List[Tuple[re.Pattern, str]], priority: bool = False) -> None:
        cleaned, redacted = scrub_text(cmd, scrubbers)
        if redacted:
            self.credentials_redacted = True
        if not cleaned:
            return
        dest = self.sample_commands_priority if priority else self.sample_commands_normal
        if cleaned not in dest and len(dest) < 25:
            dest.append(cleaned)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "agent_id": self.agent_id,
            "os_type": self.os_type,
            "user_id": self.user_id,
            "window_start": self.window_start,
            "window_end": self.window_end,
            "profile_baseline": self.profile_baseline,
            "profile_source": self.profile_source,
            "total_events": self.total_events,
            "off_hours_events": self.off_hours_events,
            "is_weekend": self.is_weekend,
            "hour_sum": self.hour_sum,
            "hour_count": self.hour_count,
            "ssh_logon_count": self.ssh_logon_count,
            "sudo_exec_count": self.sudo_exec_count,
            "failed_auth_count": self.failed_auth_count,
            "shell_recon_count": self.shell_recon_count,
            "sensitive_file_access_count": self.sensitive_file_access_count,
            "archive_transfer_count": self.archive_transfer_count,
            "unseen_source_ip_count": self.unseen_source_ip_count,
            "persistence_or_account_mod_count": self.persistence_or_account_mod_count,
            "exec_from_temp_or_obfuscated_count": self.exec_from_temp_or_obfuscated_count,
            "logon_count": self.logon_count,
            "privileged_logon_count": self.privileged_logon_count,
            "failed_logon_count": self.failed_logon_count,
            "recon_or_admin_cmd_count": self.recon_or_admin_cmd_count,
            "object_access_denied_count": self.object_access_denied_count,
            "archive_or_nonbrowser_net_count": self.archive_or_nonbrowser_net_count,
            "remote_or_explicit_logon_count": self.remote_or_explicit_logon_count,
            "encoded_or_lolbin_count": self.encoded_or_lolbin_count,
            "commands_or_procs": self.commands_or_procs,
            "targets": self.targets,
            "source_ips": self.source_ips,
            "ssh_auth_methods": self.ssh_auth_methods,
            "triggered_rules": self.triggered_rules,
            "sample_commands_priority": self.sample_commands_priority,
            "sample_commands_normal": self.sample_commands_normal,
            "credentials_redacted": self.credentials_redacted,
            "dedup_keys": self.dedup_keys[-400:],
            "auth_sudo_times": self.auth_sudo_times[-200:],
        }

    @classmethod
    def from_dict(cls, raw: Dict[str, Any]) -> "WindowBucket":
        obj = cls(
            agent_id=raw["agent_id"],
            os_type=raw["os_type"],
            user_id=raw["user_id"],
            window_start=raw["window_start"],
            window_end=raw["window_end"],
            profile_baseline=raw["profile_baseline"],
        )
        for key, val in raw.items():
            if hasattr(obj, key) and key not in {"agent_id", "os_type", "user_id", "window_start", "window_end", "profile_baseline"}:
                setattr(obj, key, val)
        return obj


def resolve_entity_profile(
    os_type: str,
    user_id: str,
    agent_id: Optional[str] = None,
    entity_roles: Optional[Dict[str, Any]] = None,
) -> Tuple[str, str]:
    """Menentukan `(profile_baseline, source)` dari metadata terkonfigurasi dengan fallback aman standar."""
    roles = entity_roles or load_entity_roles_config()
    os_key = "linux" if str(os_type or "windows").strip().lower() == "linux" else "windows"
    uid = user_id.strip().lower()
    aid = str(agent_id or "").strip().lower()
    valid_profiles = (
        {"Linux_Standard_User", "Linux_Sudoer_Admin"}
        if os_key == "linux"
        else {"General_Staff", "Privileged_Staff"}
    )
    overrides = roles.get("user_profile_overrides") or {}
    for key in (f"{aid}::{uid}" if aid else "", uid):
        if key and key in overrides and overrides[key] in valid_profiles:
            return overrides[key], "config_rule"

    priv_map = roles.get("privileged_profiles") or {}
    priv_users = set(priv_map.get(os_key) or ())
    if uid in priv_users:
        return ("Linux_Sudoer_Admin" if os_key == "linux" else "Privileged_Staff"), "config_rule"

    return ("Linux_Standard_User" if os_key == "linux" else "General_Staff"), "auto_default"


def default_profile_baseline(
    os_type: str,
    user_id: str,
    agent_id: Optional[str] = None,
    entity_roles: Optional[Dict[str, Any]] = None,
) -> str:
    """Menentukan profil baseline bawaan sesuai peran akun."""
    prof, _ = resolve_entity_profile(os_type, user_id, agent_id=agent_id, entity_roles=entity_roles)
    return prof


def is_routine_linux_target(path_val: str, user_id: str) -> bool:
    """Menyaring path rutin milik user (`$HOME/workspace`, library/biner OS, loopback) agar `unique_targets` bebas noise."""
    p = path_val.strip()
    if not p or p == "(null)" or p in _LOOPBACK_IPS:
        return True
    if p.startswith(LINUX_IGNORE_TARGET_PREFIXES):
        return True
    if user_id and user_id != UNAUTHENTICATED_USER:
        routine_home_prefixes = (
            f"/home/{user_id}/workspace",
            f"/home/{user_id}/ops",
            f"/home/{user_id}/backups",
            f"/home/{user_id}/releases",
            f"/home/{user_id}/qa_logs",
            f"/home/{user_id}/.ssh/known_hosts",
            f"/home/{user_id}/.ssh/sim_key",
            f"/home/{user_id}/.gitconfig",
            f"/home/{user_id}/.bash",
            f"/home/{user_id}/.hushlogin",
            f"/home/{user_id}/.cache",
        )
        if p.startswith(routine_home_prefixes) or p == f"/home/{user_id}":
            return True
    return False


def is_linux_archive_or_exfil(cmd_base: str, full_cmd: str) -> bool:
    """Deteksi transfer arsip/eksfiltrasi berbasis konteks argumen (menghindari FP `curl -sI` & `rsync` lokal)."""
    cmd_lower = full_cmd.lower()
    if cmd_base in {"scp", "sftp", "zip", "7z", "7za"}:
        return True
    if cmd_base == "tar":
        return bool(re.search(r"(?:^|\s)-[A-Za-z]*[cru]|--create", cmd_lower) or "/tmp/" in cmd_lower or "/dev/shm/" in cmd_lower)
    if cmd_base == "rsync":
        return "-e ssh" in cmd_lower or "@" in cmd_lower or "::" in cmd_lower
    if cmd_base in {"curl", "wget"}:
        exfil_tokens = ("-x post", "--request post", " -f ", "file=@", "-d @", "--data-binary", "--upload-file", "| sh", "| bash", "-o /tmp/", "-o /dev/shm/")
        return any(tok in cmd_lower for tok in exfil_tokens)
    return False


def is_linux_recon(cmd_base: str, full_cmd: str) -> bool:
    """Deteksi pengintaian shell/jaringan (tidak memicu FP untuk `df -h`, `free -m`, `top`, `id -u`, atau MOTD `uname -r/-m/-o`)."""
    cmd_lower = full_cmd.lower().strip()
    if cmd_base == "uname":
        # Abaikan flag MOTD tunggal (-r/-m/-o/-s/-v/-p/-i/-n); pertahankan `uname -a` / `--all` / uname polos
        if cmd_lower in {"uname -r", "uname -m", "uname -o", "uname -s", "uname -v", "uname -p", "uname -i", "uname -n"}:
            return False
        return True
    if cmd_base in LINUX_RECON_CMDS:
        return True
    if cmd_base == "id":
        tokens = cmd_lower.split()
        # Abaikan `id -u`, `id -g`, `id -un` bawaan /etc/profile; deteksi `id` polos atau `id -a` (termasuk path penuh /usr/bin/id)
        return len(tokens) == 1 or "-a" in tokens
    if cmd_base == "sudo" and "-l" in cmd_lower.split():
        return True
    if "/etc/passwd" in cmd_lower or ("find " in cmd_lower and "-perm" in cmd_lower):
        return True
    return False


class CrossOSCollector:
    """Mesin parser, agregator window 1 jam, dan pengirim payload ke FastAPI UEBA."""

    def __init__(
        self,
        state_path: Path = DEFAULT_STATE_PATH,
        api_url: str = DEFAULT_API_URL,
        api_key: str = "",
        vps_host: str = DEFAULT_VPS_HOST,
        vps_user: str = DEFAULT_VPS_USER,
        ssh_key: Optional[str] = None,
        remote_path: str = DEFAULT_REMOTE_ARCHIVE,
        include_manager: bool = False,
        exclude_users: Optional[Set[str]] = None,
        rules_path: Path = DEFAULT_RULES_PATH,
    ) -> None:
        self.state_path = Path(state_path)
        self.api_url = api_url.rstrip("/")
        self.api_key = api_key
        self.vps_host = vps_host
        self.vps_user = vps_user
        self.ssh_key = ssh_key
        self.remote_path = remote_path
        self.include_manager = include_manager
        self.exclude_users = {u.lower() for u in (exclude_users or set())}

        self.biz_range, self.scrubbers = load_rules_config(rules_path=rules_path)
        self.entity_roles = load_entity_roles_config(rules_path=rules_path)
        self.lab_uid_fallback_hosts: Set[str] = set(
            self.entity_roles.get("lab_uid_fallback_hosts") or {"LIN-AZURE-01"}
        )
        self.lab_win_user_fallback_hosts: Set[str] = set(
            self.entity_roles.get("lab_win_user_fallback_hosts") or {"WIN-VPS-01", "WIN-NEW-02", "WIN-NEW-03"}
        )
        self.state = self._load_state()
        self.open_buckets: Dict[str, WindowBucket] = {
            k: WindowBucket.from_dict(v)
            for k, v in self.state.get("open_buckets", {}).items()
        }
        self._last_policy_sync_ts: float = 0.0
        self._policy_sync_interval_sec: float = 600.0
        self._policy_etag: str = str(self.state.get("policy_etag") or "")
        # Melacak PID sementara (TTL 120s) untuk proses induk paket/MOTD internal agar cucu helpernya tidak membanjiri telemetri
        self._noise_parent_pids: Dict[Tuple[str, str], float] = {}
        # Melacak PID proses Windows & akun aktif terakhir untuk atribusi EID 4104 / 6416
        self._win_pid_user_map: Dict[Tuple[str, str], Tuple[str, float]] = {}
        self._last_win_user_by_agent: Dict[str, Tuple[str, float]] = {}
        # Rolling cache lineage (TTL 60 menit, maks 2000 entri) untuk anti-boundary-split pohon proses
        self._lineage_cache: Dict[str, Tuple[str, str, float]] = {}
        # Cache hash payload open bucket terakhir yang berhasil di-POST (hindari UPSERT ulang saat idle)
        self._last_posted_hashes: Dict[str, str] = {}

    def _record_lineage(
        self,
        agent_id: str,
        proc_name: str,
        parent_name: str,
        event_ts: float,
        *,
        pid: str = "",
        ppid: str = "",
        proc_guid: str = "",
        parent_guid: str = "",
    ) -> str:
        """Simpan pemetaan proses->induk di rolling cache (TTL 3600s, cap 2000) & pulihkan nama induk bila kosong."""
        resolved_parent = str(parent_name or "").strip().lower()
        clean_proc = str(proc_name or "").strip().lower()
        if not resolved_parent:
            if parent_guid:
                hit = self._lineage_cache.get(f"g:{agent_id}:{parent_guid.lower()}")
                if hit and abs(event_ts - hit[2]) <= 3600.0:
                    resolved_parent = hit[0]
            if not resolved_parent and ppid and ppid not in {"0", "1"}:
                hit = self._lineage_cache.get(f"p:{agent_id}:{ppid}")
                if hit and abs(event_ts - hit[2]) <= 3600.0:
                    resolved_parent = hit[0]
        if len(self._lineage_cache) >= 2000:
            cutoff = event_ts - 3600.0
            stale = [k for k, v in self._lineage_cache.items() if v[2] < cutoff]
            for k in stale[:500]:
                self._lineage_cache.pop(k, None)
            while len(self._lineage_cache) >= 2000:
                self._lineage_cache.pop(next(iter(self._lineage_cache)), None)
        if clean_proc:
            if proc_guid:
                self._lineage_cache[f"g:{agent_id}:{proc_guid.lower()}"] = (clean_proc, resolved_parent, event_ts)
            if pid and pid not in {"0", "1"}:
                self._lineage_cache[f"p:{agent_id}:{pid}"] = (clean_proc, resolved_parent, event_ts)
        return resolved_parent

    def _build_lineage_path(
        self,
        agent_id: str,
        proc_name: str,
        parent_name: str,
        event_ts: float,
        *,
        ppid: str = "",
        parent_guid: str = "",
        max_depth: int = 5,
    ) -> str:
        """Rekonstruksi jalur rantai proses `root -> ... -> parent -> proc` dari rolling cache (maks 5 hop)."""
        chain = [str(proc_name or "").strip()] if proc_name else []
        cur_parent = str(parent_name or "").strip()
        cur_guid = str(parent_guid or "").strip().lower()
        cur_pid = str(ppid or "").strip()
        seen = {c.lower() for c in chain}
        for _ in range(max_depth - 1):
            node = cur_parent
            next_info = None
            if cur_guid:
                info = self._lineage_cache.get(f"g:{agent_id}:{cur_guid}")
                if info and abs(event_ts - info[2]) <= 3600.0:
                    node = node or info[0]
                    next_info = info
            if next_info is None and cur_pid and cur_pid not in {"0", "1"}:
                info = self._lineage_cache.get(f"p:{agent_id}:{cur_pid}")
                if info and abs(event_ts - info[2]) <= 3600.0:
                    node = node or info[0]
                    next_info = info
            if not node or node.lower() in seen:
                break
            chain.append(node)
            seen.add(node.lower())
            if next_info and next_info[1] and next_info[1].lower() not in seen:
                cur_parent = next_info[1]
                cur_guid = ""
                cur_pid = ""
            else:
                break
        chain.reverse()
        return " -> ".join(c for c in chain if c)

    def _record_attr_candidate(
        self,
        bucket: WindowBucket,
        *,
        ts_str: str,
        event_ts: float,
        process: str,
        parent: str,
        pid: str = "",
        ppid: str = "",
        parent_guid: str = "",
        cmd: str = "",
        triggered_features: Optional[List[str]] = None,
        risk_level: str = "ROUTINE",
    ) -> None:
        """Catat kandidat atribusi perintah berbatas memori (maks 30/bucket); pisahkan ROUTINE ke counter."""
        meta = self._get_bucket_meta(bucket)
        feats = [str(f) for f in (triggered_features or []) if str(f).strip()]
        rlvl = str(risk_level or "ROUTINE").upper()
        if not feats and rlvl == "ROUTINE":
            meta["routine_commands_omitted_count"] = int(meta.get("routine_commands_omitted_count", 0)) + 1
            return
        scrubbed_cmd, was_redacted = scrub_text(str(cmd or ""), self.scrubbers)
        if was_redacted:
            bucket.credentials_redacted = True
        chain_path = self._build_lineage_path(
            bucket.agent_id,
            process,
            parent,
            event_ts,
            ppid=ppid,
            parent_guid=parent_guid,
            max_depth=5,
        )
        cands: List[Dict[str, Any]] = meta.setdefault("attr_candidates", [])
        cands.append({
            "ts": str(ts_str or ""),
            "process": str(process or ""),
            "parent": str(parent or ""),
            "pid": str(pid or ""),
            "ppid": str(ppid or ""),
            "cmd": scrubbed_cmd[:220],
            "risk_level": rlvl,
            "triggered_features": list(dict.fromkeys(feats)),
            "chain_path": chain_path,
        })
        if len(cands) > 30:
            order = {"DANGEROUS": 0, "AMBIGUOUS": 1, "NOVEL": 2, "ROUTINE": 3}
            cands.sort(key=lambda x: (order.get(str(x.get("risk_level") or "ROUTINE"), 9), -len(x.get("triggered_features") or []), str(x.get("ts") or "")))
            del cands[30:]

    def _track_noise_parent_pid(self, agent_id: str, pid: str, event_ts: float, ttl_sec: float = 120.0) -> None:
        if not pid or pid == "0":
            return
        stale = [k for k, exp in self._noise_parent_pids.items() if event_ts > exp or (exp - event_ts) > 300.0]
        for k in stale:
            self._noise_parent_pids.pop(k, None)
        if len(self._noise_parent_pids) >= 2048:
            oldest = next(iter(self._noise_parent_pids))
            self._noise_parent_pids.pop(oldest, None)
        self._noise_parent_pids[(agent_id, pid)] = event_ts + ttl_sec

    def _is_noise_descendant_pid(self, agent_id: str, ppid: str, event_ts: float) -> bool:
        if not ppid or ppid == "0" or ppid == "1":
            return False
        key = (agent_id, ppid)
        exp = self._noise_parent_pids.get(key)
        if exp is None:
            return False
        if event_ts > exp or (exp - event_ts) > 300.0:
            self._noise_parent_pids.pop(key, None)
            return False
        return True

    def _default_state(self) -> Dict[str, Any]:
        return {
            "cursor": {"source": "", "inode": None, "byte_offset": 0},
            "uid_maps": {},
            "known_linux_users": {},
            "win_sid_maps": {},
            "known_win_users": {},
            "entity_profiles": {},
            "open_buckets": {},
            "open_bucket_meta": {},
            "closed_windows": [],
            "policy_etag": "",
            "last_run_utc": None,
        }

    def _load_state(self) -> Dict[str, Any]:
        if self.state_path.exists():
            try:
                loaded = json.loads(self.state_path.read_text(encoding="utf-8"))
                base = self._default_state()
                base.update(loaded)
                return base
            except Exception:
                pass
        return self._default_state()

    def save_state(self) -> None:
        self.state["open_buckets"] = {k: v.to_dict() for k, v in self.open_buckets.items()}
        self.state["closed_windows"] = self.state.get("closed_windows", [])[-5000:]
        self.state["last_run_utc"] = datetime.now(ZoneInfo("UTC")).isoformat()
        self.state_path.parent.mkdir(parents=True, exist_ok=True)
        tmp_path = self.state_path.with_suffix(".tmp")
        tmp_path.write_text(json.dumps(self.state, indent=2), encoding="utf-8")
        os.replace(tmp_path, self.state_path)

    def _get_entity_profile(self, entity_key: str, os_type: str) -> Dict[str, Any]:
        profiles = self.state.setdefault("entity_profiles", {})
        if entity_key not in profiles:
            prof_entry: Dict[str, Any] = {
                "os_type": os_type,
                "known_commands": [],
                "known_processes": [],
                "known_source_ips": ["127.0.0.1", "::1"],
                "observed_known_commands": [],
                "observed_known_processes": [],
                "observed_known_source_ips": ["127.0.0.1", "::1"],
                "observed_known_parent_child_pairs": [],
                "server_learned_commands": [],
                "server_learned_processes": [],
                "server_learned_source_ips": [],
                "server_learned_parent_child_pairs": [],
                "windows_processed": 0,
            }
            if os_type == "windows":
                prof_entry["known_parent_child_pairs"] = []
            profiles[entity_key] = prof_entry
        else:
            p = profiles[entity_key]
            # Auto-migrasi state lama -> pemisahan tegas observed_known_* vs server_learned_*
            if "observed_known_commands" not in p:
                p["observed_known_commands"] = list(p.get("known_commands", []))
            if "observed_known_processes" not in p:
                p["observed_known_processes"] = list(p.get("known_processes", []))
            if "observed_known_source_ips" not in p:
                p["observed_known_source_ips"] = list(p.get("known_source_ips", ["127.0.0.1", "::1"]))
            if "observed_known_parent_child_pairs" not in p:
                p["observed_known_parent_child_pairs"] = list(p.get("known_parent_child_pairs", []))
            p.setdefault("server_learned_commands", [])
            p.setdefault("server_learned_processes", [])
            p.setdefault("server_learned_source_ips", [])
            p.setdefault("server_learned_parent_child_pairs", [])
            if os_type == "windows":
                p.setdefault("known_parent_child_pairs", list(p["observed_known_parent_child_pairs"]))
        return profiles[entity_key]

    @staticmethod
    def _effective_known_set(prof: Dict[str, Any], kind: str) -> Set[str]:
        """Menggabungkan kamus lokal (observed_known_*) dan kamus server (server_learned_*) di memori saja."""
        obs_key = f"observed_known_{kind}"
        leg_key = f"known_{kind}"
        srv_key = f"server_learned_{kind}"
        return set(prof.get(obs_key, [])) | set(prof.get(leg_key, [])) | set(prof.get(srv_key, []))

    def sync_learned_profiles(self, force: bool = False) -> Dict[str, Any]:
        """
        Sinkronisasi berkala 1x panggilan bulk /api/v1/policies/entity-profiles/bulk (ETag/304).
        Mengganti utuh (replace) server_learned_* agar 1-Click Rollback langsung bersih tanpa sisa.
        """
        now_ts = time.time()
        if not force and self._last_policy_sync_ts > 0 and (now_ts - self._last_policy_sync_ts) < self._policy_sync_interval_sec:
            return {"status": "cached_interval", "etag": self._policy_etag}

        headers: Dict[str, str] = {}
        if self.api_key:
            headers["X-API-Key"] = self.api_key
        if self._policy_etag and not force:
            headers["If-None-Match"] = f'"{self._policy_etag}"'
        elif self._policy_etag and force:
            headers["If-None-Match"] = f'"{self._policy_etag}"'

        req = urllib.request.Request(
            f"{self.api_url}/api/v1/policies/entity-profiles/bulk",
            headers=headers,
            method="GET",
        )
        self._last_policy_sync_ts = now_ts
        try:
            with urllib.request.urlopen(req, timeout=15) as resp:
                raw_body = resp.read().decode("utf-8")
                data = json.loads(raw_body)
                new_etag = str(resp.headers.get("ETag") or data.get("etag") or "").strip().strip('"')
        except urllib.error.HTTPError as e:
            if e.code == 304:
                return {"status": "not_modified", "etag": self._policy_etag}
            return {"status": "error", "code": e.code}
        except Exception as exc:
            return {"status": "error", "error": str(exc)}

        server_map = data.get("profiles") or {}
        by_entity_key: Dict[str, Dict[str, Any]] = {}
        for item in server_map.values():
            if not isinstance(item, dict):
                continue
            aid = str(item.get("agent_id") or "").strip()
            uid = str(item.get("user_id") or "").strip().lower()
            os_t = "linux" if str(item.get("os_type") or "windows").strip().lower() == "linux" else "windows"
            if aid and uid:
                ekey = f"{aid}::{os_t}::{uid}"
                by_entity_key[ekey] = item
                self._get_entity_profile(ekey, os_t)

        for ekey, prof in self.state.setdefault("entity_profiles", {}).items():
            srv = by_entity_key.get(ekey)
            if srv:
                prof["server_learned_processes"] = [str(x).lower() for x in srv.get("learned_processes", []) if str(x).strip()]
                prof["server_learned_commands"] = [str(x) for x in srv.get("learned_commands", []) if str(x).strip()]
                prof["server_learned_source_ips"] = [str(x).lower() for x in srv.get("learned_source_ips", []) if str(x).strip()]
                prof["server_learned_parent_child_pairs"] = [str(x).lower() for x in srv.get("learned_parent_child_pairs", []) if str(x).strip()]
            else:
                # Replace utuh ke list kosong bila aturan di-rollback / kedaluwarsa / tidak ada lagi di bulk
                prof["server_learned_processes"] = []
                prof["server_learned_commands"] = []
                prof["server_learned_source_ips"] = []
                prof["server_learned_parent_child_pairs"] = []

        if new_etag:
            self._policy_etag = new_etag
            self.state["policy_etag"] = new_etag
        return {"status": "synced", "etag": new_etag, "profiles_synced": len(by_entity_key)}

    @staticmethod
    def _bucket_meta_key(bucket: WindowBucket) -> str:
        return f"{bucket.agent_id}::{bucket.os_type}::{bucket.user_id}::{bucket.window_start}"

    def _get_bucket_meta(self, bucket: WindowBucket) -> Dict[str, Any]:
        meta_store = self.state.setdefault("open_bucket_meta", {})
        mkey = self._bucket_meta_key(bucket)
        if mkey not in meta_store:
            meta_store[mkey] = {
                "parent_child_pairs": [],
                "usb_devices": [],
                "usb_device_connected": False,
                "hard_evasion_lolbin_count": 0,
                "ambiguous_temp_exec_count": 0,
                "observed_original_filenames": [],
                "observed_file_hashes": [],
                "observed_companies": [],
                "observed_products": [],
            }
        return meta_store[mkey]

    def _track_known_linux_user(self, agent_id: str, username: str) -> None:
        clean_user = normalize_linux_user(username)
        if not clean_user or clean_user == UNAUTHENTICATED_USER or re.match(r"^uid_\d+$", clean_user):
            return
        known = self.state.setdefault("known_linux_users", {}).setdefault(agent_id, [])
        if clean_user not in known and len(known) < 500:
            known.append(clean_user)

    def _resolve_linux_auid(self, agent_id: str, raw_auid: str) -> str:
        val = str(raw_auid or "").strip()
        if not val:
            return ""
        if val.lower() in {"-1", "(unset)", "unset", "(unknown)", "unknown", "(null)", "none", "4294967295"}:
            return ""
        if not val.isdigit():
            clean_named = normalize_linux_user(val)
            if clean_named:
                self._track_known_linux_user(agent_id, clean_named)
            return clean_named
        uid_num = int(val)
        if uid_num == 4294967295 or uid_num < 1000:
            return ""
        is_lab_host = agent_id in self.lab_uid_fallback_hosts
        default_map = dict(DEFAULT_LINUX_UID_MAP) if is_lab_host else {}
        uid_map = self.state.setdefault("uid_maps", {}).setdefault(agent_id, default_map)
        if val in uid_map:
            return normalize_linux_user(uid_map[val])
        if is_lab_host and val in DEFAULT_LINUX_UID_MAP:
            uid_map[val] = DEFAULT_LINUX_UID_MAP[val]
            return DEFAULT_LINUX_UID_MAP[val]
        return f"uid_{val}"

    def _record_linux_uid_mapping(self, agent_id: str, uid_str: str, username: str) -> None:
        clean_user = normalize_linux_user(username)
        if clean_user and uid_str.isdigit() and int(uid_str) >= 1000:
            default_map = dict(DEFAULT_LINUX_UID_MAP) if agent_id in self.lab_uid_fallback_hosts else {}
            uid_map = self.state.setdefault("uid_maps", {}).setdefault(agent_id, default_map)
            uid_map[uid_str] = clean_user
            self._track_known_linux_user(agent_id, clean_user)

    def _get_bucket(self, agent_id: str, os_type: str, user_id: str, dt_local: datetime) -> WindowBucket:
        hour_start = dt_local.replace(minute=0, second=0, microsecond=0)
        hour_end = hour_start + timedelta(hours=1)
        win_start = hour_start.isoformat()
        win_end = hour_end.isoformat()
        bkey = f"{agent_id}::{os_type}::{user_id}::{win_start}"
        if bkey not in self.open_buckets:
            prof_name, prof_src = resolve_entity_profile(
                os_type, user_id, agent_id=agent_id, entity_roles=self.entity_roles
            )
            self.open_buckets[bkey] = WindowBucket(
                agent_id=agent_id,
                os_type=os_type,
                user_id=user_id,
                window_start=win_start,
                window_end=win_end,
                profile_baseline=prof_name,
                profile_source=prof_src,
            )
        return self.open_buckets[bkey]

    def _detect_record_os(self, rec: Dict[str, Any]) -> str:
        data = rec.get("data") or {}
        if isinstance(data.get("win"), dict):
            return "windows"
        loc = str(rec.get("location") or "").lower()
        dec = str((rec.get("decoder") or {}).get("name") or "").lower()
        if "eventchannel" in loc or "winevtlog" in loc or dec.startswith("windows"):
            return "windows"
        if isinstance(data.get("audit"), dict) or dec in {"auditd", "sshd", "sudo", "pam", "unix_chkpwd", "su"}:
            return "linux"
        if any(p in loc for p in ("/var/log/audit/", "/var/log/auth.log", "/var/log/secure")):
            return "linux"
        return "other"

    def _process_linux_record(self, rec: Dict[str, Any], agent_id: str, dt_local: datetime) -> None:
        data = rec.get("data") or {}
        rule = rec.get("rule") or {}
        rule_id = str(rule.get("id") or "").strip()
        full_log = str(rec.get("full_log") or "")
        dec_name = str((rec.get("decoder") or {}).get("name") or "").lower()
        audit = data.get("audit")

        if isinstance(audit, dict) or dec_name == "auditd" or "/audit/audit.log" in str(rec.get("location") or ""):
            audit = audit if isinstance(audit, dict) else {}
            raw_auid = str(audit.get("auid") or "")
            if not raw_auid:
                m = _AUDIT_AUID_RE.search(full_log)
                if m:
                    raw_auid = m.group(1) or m.group(2) or ""
            raw_auid_s = str(raw_auid or "").strip()

            audit_key = str(audit.get("key") or "")
            if not audit_key:
                mk = _AUDIT_KEY_RE.search(full_log)
                if mk:
                    audit_key = mk.group(1)

            exe = str(audit.get("exe") or "").strip().strip('"').strip("'")
            execve = audit.get("execve")
            args: List[str] = []
            if isinstance(execve, dict):
                arg_keys = [k for k in execve.keys() if re.match(r"^a\d+$", str(k))]
                arg_keys.sort(key=lambda x: int(x[1:]))
                args = [str(execve[k]) for k in arg_keys]
            elif isinstance(execve, list):
                args = [str(x) for x in execve]
            cmd_line = " ".join(args).strip() or str(audit.get("command") or "").strip().strip('"')
            if not cmd_line:
                mp = _AUDIT_PROCTITLE_RE.search(full_log)
                if mp:
                    cmd_line = decode_hex_proctitle(mp.group(1))
            if not cmd_line:
                cmd_line = exe

            cmd_base = Path(exe or (args[0] if args else cmd_line.split(" ", 1)[0])).name.lower().strip('":\' ')
            cmd_lower = cmd_line.lower()

            # Auto-learn mapping auid -> username Linux secara generik (agar UID 1000 pada host baru
            # seperti LIN-ANDRA tidak tertelan --exclude-users uid_1000 sebelum login SSH ulang).
            if raw_auid_s.isdigit() and 1000 <= int(raw_auid_s) < 4294967295:
                existing_umap = self.state.get("uid_maps", {}).get(agent_id, {})
                if cmd_base == "unix_chkpwd":
                    chk_parts = args if len(args) >= 2 else cmd_line.split()
                    if len(chk_parts) >= 2 and raw_auid_s not in existing_umap and not (
                        agent_id in self.lab_uid_fallback_hosts and raw_auid_s in DEFAULT_LINUX_UID_MAP
                    ):
                        cand_chk_u = str(chk_parts[1]).strip().strip('"\'').lower()
                        if (
                            cand_chk_u
                            and cand_chk_u not in LINUX_SYSTEM_NOISE_USERS
                            and _SAFE_LINUX_USER_RE.match(cand_chk_u)
                        ):
                            self._record_linux_uid_mapping(agent_id, raw_auid_s, cand_chk_u)
                elif raw_auid_s not in existing_umap and not (
                    agent_id in self.lab_uid_fallback_hosts and raw_auid_s in DEFAULT_LINUX_UID_MAP
                ):
                    cwd_raw = str(audit.get("cwd") or "").strip().strip('"')
                    if not cwd_raw:
                        mcwd = _AUDIT_CWD_RE.search(full_log)
                        if mcwd:
                            cwd_raw = mcwd.group(1).strip()
                    mhome = _HOME_USER_RE.match(cwd_raw) if cwd_raw else None
                    if mhome:
                        home_u = mhome.group(1).strip().lower()
                        if (
                            home_u
                            and home_u not in LINUX_SYSTEM_NOISE_USERS
                            and _SAFE_LINUX_USER_RE.match(home_u)
                        ):
                            self._record_linux_uid_mapping(agent_id, raw_auid_s, home_u)

            user_id = self._resolve_linux_auid(agent_id, raw_auid_s)
            if not user_id or user_id in self.exclude_users:
                return
            pid = str(audit.get("pid") or "").strip()
            if not pid:
                mpid = _AUDIT_PID_RE.search(full_log)
                if mpid:
                    pid = mpid.group(1)
            ppid = str(audit.get("ppid") or "").strip()
            if not ppid:
                mppid = _AUDIT_PPID_RE.search(full_log)
                if mppid:
                    ppid = mppid.group(1)
            event_ts = dt_local.timestamp()

            # Abaikan proses inisialisasi sesi OS/PAM/systemd/MOTD/APT (kecuali bila berjalan dari /tmp atau /dev/shm)
            is_temp_path = exe.startswith(LINUX_TEMP_EXEC_PREFIXES) or (
                "/etc/update-motd.d" not in cmd_lower
                and any(
                    f" {p}" in f" {cmd_lower}" and cmd_base in {"bash", "sh", "dash", "zsh", "python", "python3", "perl"}
                    for p in LINUX_TEMP_EXEC_PREFIXES
                )
            )
            has_security_signal = (
                is_temp_path
                or audit_key not in {"", "ueba_exec"}
                or _OBFUSCATED_LINUX_RE.search(cmd_line) is not None
                or any(sp in cmd_lower for sp in LINUX_SENSITIVE_PATHS)
                or any(pp in cmd_lower for pp in LINUX_PERSIST_PATHS)
            )
            is_systemd_helper = exe.startswith(LINUX_SYSTEM_HELPER_EXE_PREFIXES) or (
                cmd_base == "systemctl" and "--user" in cmd_lower.split()
            )
            is_motd_helper = (
                "/etc/update-motd.d" in cmd_lower
                or cmd_lower.strip() == "grep -c ^processor /proc/cpuinfo"
                or (
                    cmd_base == "uname"
                    and cmd_lower.strip() in {"uname -r", "uname -m", "uname -o", "uname -s", "uname -v", "uname -p", "uname -i", "uname -n"}
                )
            )
            if not has_security_signal and self._is_noise_descendant_pid(agent_id, ppid, event_ts):
                self._track_noise_parent_pid(agent_id, pid, event_ts)
                return
            if not is_temp_path and (
                is_systemd_helper
                or is_motd_helper
                or cmd_base in LINUX_PLUMBING_BINARIES
                or cmd_base.startswith(("sshd", "systemd", "(systemd", "(sd-pam"))
            ):
                if is_motd_helper and not has_security_signal:
                    self._track_noise_parent_pid(agent_id, pid, event_ts)
                return
            if not has_security_signal and cmd_base in {"apt-get", "apt"} and any(
                tok in cmd_lower.split() for tok in ("update", "upgrade")
            ):
                self._track_noise_parent_pid(agent_id, pid, event_ts)

            # Abaikan event watch OS internal (mis. sudo/sshd/systemd membaca /etc/shadow atau /etc/sudoers)
            if audit_key == "ueba_sensitive" and cmd_base in LINUX_AUTH_PAM_BINARIES:
                return

            bucket = self._get_bucket(agent_id, "linux", user_id, dt_local)

            # Deduplikasi audit.id agar 1 syscall auditd tidak terhitung ganda
            audit_id = str(audit.get("id") or "").strip()
            if audit_id:
                aid_key = f"aud:{audit_id}:{audit_key}"
                if aid_key in bucket.dedup_keys:
                    return
                bucket.dedup_keys.append(aid_key)

            bucket.add_time(dt_local, self.biz_range)
            if cmd_base:
                bucket.add_unique(bucket.commands_or_procs, cmd_base)
            if rule_id:
                bucket.add_unique(bucket.triggered_rules, rule_id)
            if audit_key:
                bucket.add_unique(bucket.triggered_rules, audit_key)

            # Kumpulkan target path di luar folder kerja rutin user (abaikan path binary exe sendiri)
            raw_targets: List[str] = []
            for path_holder in (audit.get("file"), audit.get("directory")):
                if isinstance(path_holder, dict) and path_holder.get("name"):
                    candidate = str(path_holder["name"])
                    if candidate != exe:
                        raw_targets.append(candidate)
            for m_path in _POSIX_ABS_PATH_RE.findall(cmd_line):
                if m_path != exe:
                    raw_targets.append(m_path)
            for m_url in _URL_HOST_RE.findall(cmd_line):
                raw_targets.append(m_url)
            for t in raw_targets:
                if not is_routine_linux_target(t, user_id):
                    bucket.add_unique(bucket.targets, t)

            is_priority = False
            lin_feats_hit: List[str] = []
            lin_risk = "ROUTINE"

            # Deteksi akses sensitif HANYA untuk utilitas pembaca/arsip user (bukan auth/PAM/sudo internal)
            if cmd_base not in LINUX_AUTH_PAM_BINARIES and (
                audit_key == "ueba_sensitive"
                or any(sp in cmd_lower for sp in LINUX_SENSITIVE_PATHS)
                or (
                    ".ssh/id_" in cmd_lower
                    and cmd_base in {"cat", "cp", "scp", "tar", "grep", "less", "more", "head", "tail", "python3"}
                )
            ):
                bucket.sensitive_file_access_count += 1
                lin_feats_hit.append("sensitive_file_access_count")
                lin_risk = "DANGEROUS"
                is_priority = True

            # Deteksi persistensi & modifikasi akun
            is_persist_cmd = cmd_base in {"crontab", "usermod", "useradd", "userdel", "visudo"} or (
                cmd_base == "chmod" and ("+s" in cmd_lower or "u+s" in cmd_lower or "4755" in cmd_lower)
            )
            if audit_key == "ueba_persist" or is_persist_cmd or any(pp in cmd_lower for pp in LINUX_PERSIST_PATHS):
                bucket.persistence_or_account_mod_count += 1
                lin_feats_hit.append("persistence_or_account_mod_count")
                lin_risk = "DANGEROUS"
                is_priority = True

            # Deteksi eksekusi dari temp (/tmp, /var/tmp, /dev/shm) atau obfuscation
            is_temp_exec = exe.startswith(LINUX_TEMP_EXEC_PREFIXES) or any(
                f" {p}" in f" {cmd_lower}" and cmd_base in {"bash", "sh", "dash", "zsh", "python", "python3", "perl"}
                for p in LINUX_TEMP_EXEC_PREFIXES
            )
            if audit_key == "ueba_temp_exec" or is_temp_exec or _OBFUSCATED_LINUX_RE.search(cmd_line):
                bucket.exec_from_temp_or_obfuscated_count += 1
                lin_feats_hit.append("exec_from_temp_or_obfuscated_count")
                if lin_risk != "DANGEROUS":
                    lin_risk = "DANGEROUS" if _OBFUSCATED_LINUX_RE.search(cmd_line) else "AMBIGUOUS"
                is_priority = True

            if is_linux_recon(cmd_base, cmd_line):
                bucket.shell_recon_count += 1
                lin_feats_hit.append("shell_recon_count")
                if lin_risk == "ROUTINE":
                    lin_risk = "AMBIGUOUS"
                is_priority = True

            if is_linux_archive_or_exfil(cmd_base, cmd_line):
                bucket.archive_transfer_count += 1
                lin_feats_hit.append("archive_transfer_count")
                if lin_risk == "ROUTINE":
                    lin_risk = "AMBIGUOUS"
                if bucket.profile_baseline != "Linux_Sudoer_Admin":
                    is_priority = True

            # Fallback sudo hanya untuk event execve (bukan watch file /etc/sudoers) dengan dedup 2 detik
            if cmd_base == "sudo" and audit_key in {"", "ueba_exec"}:
                ts_sec = int(dt_local.timestamp())
                sudo_dedup = f"sudo:{ts_sec // 2}:{cmd_lower[:60]}"
                if (
                    sudo_dedup not in bucket.dedup_keys
                    and not any(abs(ts_sec - prev_ts) <= 3 for prev_ts in bucket.auth_sudo_times)
                ):
                    bucket.dedup_keys.append(sudo_dedup)
                    bucket.sudo_exec_count += 1
                    lin_feats_hit.append("sudo_exec_count")

            resolved_lin_parent = self._record_lineage(
                agent_id, cmd_base, "", event_ts, pid=pid, ppid=ppid,
            )
            self._record_attr_candidate(
                bucket,
                ts_str=dt_local.strftime("%H:%M:%S"),
                event_ts=event_ts,
                process=cmd_base,
                parent=resolved_lin_parent,
                pid=pid,
                ppid=ppid,
                cmd=cmd_line,
                triggered_features=lin_feats_hit,
                risk_level=lin_risk,
            )
            bucket.add_command_sample(cmd_line, self.scrubbers, priority=is_priority)
            return

        # --- Parser auth.log / secure (sshd, sudo, PAM) ---
        pam_m = _PAM_OPEN_UID_RE.search(full_log)
        if pam_m:
            self._record_linux_uid_mapping(agent_id, pam_m.group("uid"), pam_m.group("user"))
        pam_by_m = _PAM_OPEN_BY_UID_RE.search(full_log)
        if pam_by_m:
            self._record_linux_uid_mapping(agent_id, pam_by_m.group("uid"), pam_by_m.group("user"))

        acc_m = _SSH_ACCEPTED_RE.search(full_log)
        if acc_m:
            user_id = normalize_linux_user(acc_m.group("user"))
            if not user_id or user_id in self.exclude_users:
                return
            self._track_known_linux_user(agent_id, user_id)
            src_ip = str(data.get("srcip") or acc_m.group("ip") or "").strip()
            method = acc_m.group("method").lower()
            bucket = self._get_bucket(agent_id, "linux", user_id, dt_local)
            bucket.add_time(dt_local, self.biz_range)
            bucket.ssh_logon_count += 1
            bucket.ssh_auth_methods[method] = bucket.ssh_auth_methods.get(method, 0) + 1
            if rule_id:
                bucket.add_unique(bucket.triggered_rules, rule_id)
            self._track_linux_ip(bucket, agent_id, user_id, src_ip)
            bucket.add_command_sample(f"sshd Accepted {method} from {src_ip}", self.scrubbers, priority=(method == "password"))
            return

        fail_m = _SSH_FAILED_RE.search(full_log) or _SSH_INVALID_USER_RE.search(full_log)
        if fail_m:
            is_invalid_prefix = bool(fail_m.groupdict().get("invalid")) or "invalid user" in full_log.lower()
            raw_user = str(fail_m.group("user") or "").strip().lower()
            src_ip = str(data.get("srcip") or fail_m.group("ip") or "").strip()
            uid_map = self.state.get("uid_maps", {}).get(agent_id, {})
            known_accounts = set(uid_map.values()) | set(self.state.get("known_linux_users", {}).get(agent_id, []))
            if agent_id in self.lab_uid_fallback_hosts:
                known_accounts |= set(DEFAULT_LINUX_UID_MAP.values())
            if is_invalid_prefix or raw_user not in known_accounts:
                user_id = UNAUTHENTICATED_USER
            else:
                user_id = raw_user
            if user_id in self.exclude_users:
                return
            bucket = self._get_bucket(agent_id, "linux", user_id, dt_local)
            bucket.add_time(dt_local, self.biz_range)
            bucket.failed_auth_count += 1
            if rule_id:
                bucket.add_unique(bucket.triggered_rules, rule_id)
            self._track_linux_ip(bucket, agent_id, user_id, src_ip)
            bucket.add_command_sample(f"sshd Failed auth ({raw_user}) from {src_ip}", self.scrubbers, priority=True)
            return

        if dec_name == "sudo" or "sudo:" in full_log or "pam_unix(sudo:auth)" in full_log:
            fail_sudo_m = _SUDO_FAIL_RE.search(full_log) or _PAM_SUDO_AUTH_FAIL_RE.search(full_log)
            if fail_sudo_m:
                actor = normalize_linux_user(fail_sudo_m.group("actor"))
                if not actor or actor in self.exclude_users:
                    return
                bucket = self._get_bucket(agent_id, "linux", actor, dt_local)
                bucket.add_time(dt_local, self.biz_range)
                bucket.failed_auth_count += 1
                if rule_id:
                    bucket.add_unique(bucket.triggered_rules, rule_id)
                bucket.add_command_sample(full_log, self.scrubbers, priority=True)
                return

            ok_sudo_m = _SUDO_CMD_RE.search(full_log)
            if ok_sudo_m:
                actor = normalize_linux_user(ok_sudo_m.group("actor"))
                if not actor or actor in self.exclude_users:
                    return
                self._track_known_linux_user(agent_id, actor)
                cmd_part = ok_sudo_m.group("cmd").strip()
                bucket = self._get_bucket(agent_id, "linux", actor, dt_local)
                if rule_id:
                    bucket.add_unique(bucket.triggered_rules, rule_id)
                ts_sec = int(dt_local.timestamp())
                sudo_auth_dedup = f"sudo_auth:{ts_sec // 2}:{cmd_part.lower()[:60]}"
                if sudo_auth_dedup in bucket.dedup_keys:
                    return
                bucket.dedup_keys.append(sudo_auth_dedup)
                bucket.add_time(dt_local, self.biz_range)
                bucket.sudo_exec_count += 1
                bucket.auth_sudo_times.append(ts_sec)
                cmd_base = Path(cmd_part.split(" ", 1)[0]).name.lower()
                if cmd_base:
                    bucket.add_unique(bucket.commands_or_procs, cmd_base)
                bucket.add_command_sample(f"sudo {cmd_part}", self.scrubbers, priority=(bucket.profile_baseline != "Linux_Sudoer_Admin"))

    def _track_linux_ip(self, bucket: WindowBucket, agent_id: str, user_id: str, src_ip: str) -> None:
        if not src_ip or src_ip in _LOOPBACK_IPS:
            if src_ip:
                bucket.add_unique(bucket.source_ips, src_ip)
            return
        bucket.add_unique(bucket.source_ips, src_ip)
        bucket.add_unique(bucket.targets, src_ip)
        prof = self._get_entity_profile(f"{agent_id}::linux::{user_id}", "linux")
        known_ips = self._effective_known_set(prof, "source_ips")
        if src_ip not in known_ips:
            bucket.unseen_source_ip_count += 1

    def _track_win_pid(self, agent_id: str, pid_raw: Any, user_id: str, event_ts: float) -> None:
        pid = _normalize_win_pid(pid_raw)
        if not pid or pid == "0" or not user_id:
            return
        if len(self._win_pid_user_map) >= 4096:
            stale = [k for k, (_, ts) in self._win_pid_user_map.items() if (event_ts - ts) > 21600.0]
            for k in stale:
                self._win_pid_user_map.pop(k, None)
            if len(self._win_pid_user_map) >= 4096:
                self._win_pid_user_map.pop(next(iter(self._win_pid_user_map)), None)
        self._win_pid_user_map[(agent_id, pid)] = (user_id, event_ts)

    def _resolve_windows_user(
        self,
        agent_id: str,
        eid: str,
        sys_meta: Dict[str, Any],
        ev: Dict[str, Any],
        dt_local: datetime,
    ) -> str:
        if eid in {"4624", "4625", "4672"}:
            raw_u = ev.get("targetUserName") or ev.get("subjectUserName")
            raw_sid = str(ev.get("targetUserSid") or ev.get("subjectUserSid") or "").strip().upper()
        elif eid == "4648":
            raw_u = ev.get("subjectUserName") or ev.get("targetUserName")
            raw_sid = str(ev.get("subjectUserSid") or "").strip().upper()
        else:
            raw_u = ev.get("subjectUserName") or ev.get("user") or ev.get("targetUserName")
            raw_sid = str(ev.get("subjectUserSid") or sys_meta.get("securityUserID") or "").strip().upper()

        user_id = normalize_win_user(raw_u)
        ts = dt_local.timestamp()

        if eid == "4625":
            if not user_id or user_id in self.exclude_users:
                return ""
            sub_status = str(ev.get("subStatus") or "").strip().lower()
            sid_users = {
                normalize_win_user(u)
                for u in self.state.get("win_sid_maps", {}).get(agent_id, {}).values()
            }
            known_from_state = {
                normalize_win_user(u)
                for u in self.state.get("known_win_users", {}).get(agent_id, [])
            }
            lab_win_set = DEFAULT_WINDOWS_LAB_USERS if agent_id in self.lab_win_user_fallback_hosts else set()
            known_win_accounts = (lab_win_set | sid_users | known_from_state) - {""}
            if sub_status == "0xc0000064" or user_id not in known_win_accounts:
                if UNAUTHENTICATED_WIN_USER in self.exclude_users:
                    return ""
                return UNAUTHENTICATED_WIN_USER
            return user_id

        if user_id and user_id not in self.exclude_users:
            if raw_sid.startswith("S-1-5-21-"):
                self.state.setdefault("win_sid_maps", {}).setdefault(agent_id, {})[raw_sid] = user_id
            if eid in {"4624", "4672", "4688", "1"}:
                known_win = self.state.setdefault("known_win_users", {}).setdefault(agent_id, [])
                if user_id not in known_win and len(known_win) < 500:
                    known_win.append(user_id)
            self._track_win_pid(
                agent_id,
                ev.get("processId") or ev.get("newProcessId") or sys_meta.get("executionProcessID") or sys_meta.get("processID"),
                user_id,
                ts,
            )
            self._last_win_user_by_agent[agent_id] = (user_id, ts)
            return user_id

        if eid == "4104":
            sid = str(sys_meta.get("securityUserID") or ev.get("userSid") or ev.get("subjectUserSid") or "").strip().upper()
            sid_map = self.state.get("win_sid_maps", {}).get(agent_id, {})
            if sid and sid in sid_map:
                cand = normalize_win_user(sid_map[sid])
                if cand and cand not in self.exclude_users:
                    return cand
            pid = _normalize_win_pid(sys_meta.get("executionProcessID") or sys_meta.get("processID") or ev.get("processId"))
            if pid and (agent_id, pid) in self._win_pid_user_map:
                cand, p_ts = self._win_pid_user_map[(agent_id, pid)]
                if (ts - p_ts) <= 21600.0 and cand not in self.exclude_users:
                    return cand
            m_path = _WIN_PATH_USER_RE.search(str(ev.get("path") or "").strip())
            if m_path:
                cand = normalize_win_user(m_path.group(1))
                if cand and cand not in self.exclude_users:
                    return cand

        if eid in {"4104", "6416"}:
            win_hour = dt_local.replace(minute=0, second=0, microsecond=0).isoformat()
            for bucket in reversed(list(self.open_buckets.values())):
                if bucket.agent_id == agent_id and bucket.os_type == "windows" and bucket.window_start == win_hour:
                    if (
                        bucket.user_id
                        and bucket.user_id not in self.exclude_users
                        and bucket.user_id not in {UNAUTHENTICATED_USER, UNAUTHENTICATED_WIN_USER}
                    ):
                        return bucket.user_id
            last_entry = self._last_win_user_by_agent.get(agent_id)
            if last_entry and abs(ts - last_entry[1]) <= 21600.0 and last_entry[0] not in self.exclude_users:
                return last_entry[0]

        return ""

    def _process_windows_record(self, rec: Dict[str, Any], agent_id: str, dt_local: datetime) -> None:
        win = (rec.get("data") or {}).get("win") or {}
        sys_meta = win.get("system") or {}
        ev = win.get("eventdata") or {}
        eid = str(sys_meta.get("eventID") or "").strip()
        channel = str(sys_meta.get("channel") or "").lower()
        rule_id = str((rec.get("rule") or {}).get("id") or "").strip()
        if not eid:
            return

        # Abaikan logon service/system otomatis & self-logon probe internal browser headless Session 0
        logon_type = str(ev.get("logonType") or ev.get("LogonType") or "").strip()
        if eid == "4624" and logon_type in {"0", "5"}:
            return
        if eid == "4625" and _is_benign_browser_4625_self_probe(ev):
            return

        # Saring noise PowerShell EID 4104 & hardware virtual EID 6416 lebih awal sebelum resolusi akun
        if eid == "4104":
            sb_text = str(ev.get("scriptBlockText") or "")
            sb_path = str(ev.get("path") or "")
            if _is_win_4104_noise(sb_text, sb_path):
                return
        if eid == "6416" and not _is_real_win_6416_usb(ev):
            return

        user_id = self._resolve_windows_user(agent_id, eid, sys_meta, ev, dt_local)
        if not user_id or user_id in self.exclude_users:
            return

        # Deduplikasi Sysmon EID 1 vs Security EID 4688 (proses sama dalam window <=2 detik)
        image_raw = str(ev.get("newProcessName") or ev.get("image") or ev.get("Image") or "").strip()
        proc_name = Path(image_raw.replace("\\", "/")).name.lower() if image_raw else ""
        cmd_line = str(ev.get("commandLine") or image_raw or "").strip()
        # Isolasi penuh EID 22 browser (non-ML): hanya ekstraksi domain utama DNS OS ke metadata forensik,
        # TIDAK BOLEH menaikkan total_events, off_hours_events, unique_processes, atau archive_or_nonbrowser_net_count.
        if eid == "22" and proc_name in _BROWSER_DNS_PROCS:
            uid_low_22 = str(user_id or "").strip().lower()
            if uid_low_22 and uid_low_22 not in _DNS_SYSTEM_IGNORE_USERS and uid_low_22 != UNAUTHENTICATED_WIN_USER:
                qname_raw = str(ev.get("queryName") or ev.get("QueryName") or "").strip()
                clean_dom = normalize_and_filter_web_domain(qname_raw)
                if clean_dom:
                    bucket_22 = self._get_bucket(agent_id, "windows", user_id, dt_local)
                    meta_22 = self._get_bucket_meta(bucket_22)
                    dom_counts = meta_22.setdefault("web_domain_counts", {})
                    if clean_dom in dom_counts or len(dom_counts) < 200:
                        dom_counts[clean_dom] = int(dom_counts.get(clean_dom, 0)) + 1
                    br_map = meta_22.setdefault("web_domains_by_browser", {})
                    br_counts = br_map.setdefault(proc_name, {})
                    if clean_dom in br_counts or len(br_counts) < 100:
                        br_counts[clean_dom] = int(br_counts.get(clean_dom, 0)) + 1
            return

        if eid == "4648":
            caller_4648 = Path(str(ev.get("processName") or image_raw or "").replace("\\", "/")).name.lower()
            raw_srv_4648 = str(ev.get("targetServerName") or "").strip()
            target_4648 = raw_srv_4648 or str(ev.get("targetUserName") or "").strip()
            srv_low = target_4648.lower()
            srv_short = srv_low.split(".")[0] if srv_low else ""
            agent_low = str(agent_id or "").lower()
            if caller_4648 in WINDOWS_4648_SYSTEM_PROCS:
                return
            if "targetServerName" in ev and (
                raw_srv_4648.lower() in _LOOPBACK_IPS
                or raw_srv_4648.lower() == agent_low
                or raw_srv_4648.split(".")[0].lower() == agent_low
            ):
                return
            if srv_low in _LOOPBACK_IPS or srv_low == agent_low or (srv_short and srv_short == agent_low):
                return
        if eid == "13":
            target_obj_13 = str(ev.get("targetObject") or "").strip().lower()
            if "\\currentversion\\runnotification\\" in target_obj_13 or target_obj_13.endswith("\\currentversion\\runnotification"):
                return
            img_low_13 = image_raw.lower()
            if (
                "\\software\\microsoft\\windows\\currentversion\\run\\microsoftedgeautolaunch_" in target_obj_13
                and img_low_13 in {
                    "c:\\program files (x86)\\microsoft\\edge\\application\\msedge.exe",
                    "c:\\program files\\microsoft\\edge\\application\\msedge.exe",
                }
            ):
                return
            is_in_progfiles_13 = img_low_13.startswith(("c:\\program files\\", "c:\\program files (x86)\\"))
            is_risky_path_13 = any(t in img_low_13 for t in ("\\temp\\", "\\users\\public\\", "\\appdata\\"))
            if is_in_progfiles_13 and not is_risky_path_13 and proc_name in WINDOWS_13_BENIGN_UPDATERS:
                return
        if eid == "4698":
            task_name_4698 = str(ev.get("taskName") or ev.get("TaskName") or "").strip().lower()
            if task_name_4698 == "\\platformexperienceshelper_onunlock":
                return
        is_temp_win_early = any(t in image_raw.lower() for t in ("\\temp\\", "\\users\\public\\", "\\appdata\\local\\temp\\"))
        if eid in {"4688", "1", "3", "11", "22"} and proc_name in WINDOWS_PLUMBING_PROCS and not is_temp_win_early:
            return
        if eid in {"4656", "4663"}:
            kw_lower = str(sys_meta.get("keywords") or "").lower()
            if ("audit success" in kw_lower or "0x80200000" in kw_lower) and "failure" not in kw_lower:
                return
        if eid == "11":
            target_early = str(ev.get("targetFilename") or "").strip()
            if _is_benign_win_eid11_noise(proc_name, target_early):
                return
        if eid == "15":
            target_15_early = re.sub(r":Zone\.Identifier$", "", str(ev.get("targetFilename") or ""), flags=re.IGNORECASE).strip()
            if not target_15_early or target_15_early.lower().endswith((".tmp", ".crdownload", ".part")):
                return

        if eid in {"4688", "1"} and _is_safe_win_session_worker(proc_name, cmd_line) and not is_temp_win_early:
            return
        is_safe_priv_audit = eid in {"4688", "1"} and _is_safe_win_priv_audit_script(proc_name, cmd_line)
        suppress_wrapper_rule = is_safe_priv_audit and rule_id in {"92032", "92052"}

        bucket = self._get_bucket(agent_id, "windows", user_id, dt_local)
        if eid in {"4688", "1"} and proc_name:
            win_pid_norm = _normalize_win_pid(ev.get("processId") or ev.get("newProcessId") or "")
            norm_cmd = re.sub(r"\s+", " ", cmd_line.strip().lower())[:200]
            ev_ts_dedup = dt_local.timestamp()
            meta_dedup = self._get_bucket_meta(bucket)
            e1_pids = meta_dedup.setdefault("eid1_seen_pids", {})
            e1_cmds = meta_dedup.setdefault("eid1_seen_cmds", {})
            e4688_pids = meta_dedup.setdefault("eid4688_seen_pids", {})
            e4688_cmds = meta_dedup.setdefault("eid4688_seen_cmds", {})
            pid_key = f"{win_pid_norm}|{proc_name}" if (win_pid_norm and win_pid_norm.isdigit()) else ""
            cmd_key = f"{proc_name}|{norm_cmd}" if norm_cmd else ""

            if eid == "4688":
                e1_pid_hit = bool(pid_key and pid_key in e1_pids and abs(ev_ts_dedup - float(e1_pids[pid_key])) <= 15.0)
                e1_cmd_hit = bool(cmd_key and cmd_key in e1_cmds and abs(ev_ts_dedup - float(e1_cmds[cmd_key])) <= 15.0)
                if e1_pid_hit or e1_cmd_hit or bool(meta_dedup.get("has_sysmon_eid1")):
                    return
                if pid_key:
                    e4688_pids[pid_key] = ev_ts_dedup
                    if len(e4688_pids) > 500:
                        e4688_pids.pop(next(iter(e4688_pids)), None)
                if cmd_key:
                    e4688_cmds[cmd_key] = ev_ts_dedup
                    if len(e4688_cmds) > 500:
                        e4688_cmds.pop(next(iter(e4688_cmds)), None)
            else:
                meta_dedup["has_sysmon_eid1"] = True
                prev4688_pid_hit = bool(pid_key and pid_key in e4688_pids and abs(ev_ts_dedup - float(e4688_pids[pid_key])) <= 15.0)
                prev4688_cmd_hit = bool(cmd_key and cmd_key in e4688_cmds and abs(ev_ts_dedup - float(e4688_cmds[cmd_key])) <= 15.0)
                if pid_key:
                    e1_pids[pid_key] = ev_ts_dedup
                    if len(e1_pids) > 500:
                        e1_pids.pop(next(iter(e1_pids)), None)
                if cmd_key:
                    e1_cmds[cmd_key] = ev_ts_dedup
                    if len(e1_cmds) > 500:
                        e1_cmds.pop(next(iter(e1_cmds)), None)
                if prev4688_pid_hit or prev4688_cmd_hit:
                    return

            dedup_id = f"{eid}|{int(ev_ts_dedup) // 2}|{proc_name}|{norm_cmd[:120]}"
            if dedup_id in bucket.dedup_keys:
                if rule_id and not suppress_wrapper_rule:
                    bucket.add_unique(bucket.triggered_rules, rule_id)
                return
            bucket.dedup_keys.append(dedup_id)
        elif eid == "4104":
            compact_4104 = re.sub(r"\s+", " ", str(ev.get("scriptBlockText") or "").strip())[:100].lower()
            dedup_4104 = f"4104|{int(dt_local.timestamp()) // 2}|{compact_4104}"
            if dedup_4104 in bucket.dedup_keys:
                if rule_id:
                    bucket.add_unique(bucket.triggered_rules, rule_id)
                return
            bucket.dedup_keys.append(dedup_4104)

        bucket.add_time(dt_local, self.biz_range)
        if rule_id and not suppress_wrapper_rule:
            bucket.add_unique(bucket.triggered_rules, rule_id)

        if eid == "4624":
            bucket.logon_count += 1
            src_ip = str(ev.get("ipAddress") or "").strip()
            prof = self._get_entity_profile(f"{agent_id}::windows::{user_id}", "windows")
            known_ips = self._effective_known_set(prof, "source_ips")
            if logon_type in {"10", "3"} and src_ip not in _LOOPBACK_IPS:
                bucket.remote_or_explicit_logon_count += 1
                bucket.add_unique(bucket.targets, src_ip)
                bucket.add_unique(bucket.source_ips, src_ip)
            elif src_ip and src_ip not in _LOOPBACK_IPS:
                bucket.add_unique(bucket.source_ips, src_ip)
                if src_ip not in known_ips:
                    bucket.remote_or_explicit_logon_count += 1
            bucket.add_command_sample(f"EID 4624 LogonType={logon_type or '?'} IP={src_ip or '-'}", self.scrubbers, priority=(logon_type == "10"))
            return

        if eid == "4672":
            bucket.privileged_logon_count += 1
            return

        if eid == "4625":
            bucket.failed_logon_count += 1
            src_ip = str(ev.get("ipAddress") or "-").strip()
            if src_ip not in _LOOPBACK_IPS:
                bucket.add_unique(bucket.source_ips, src_ip)
            if user_id == UNAUTHENTICATED_WIN_USER:
                attempted_u = normalize_win_user(ev.get("targetUserName") or ev.get("subjectUserName"))
                bucket.add_command_sample(
                    f"EID 4625 Failed Logon ({attempted_u or 'unknown'}) from {src_ip}",
                    self.scrubbers,
                    priority=True,
                )
            else:
                bucket.add_command_sample(f"EID 4625 Failed Logon from {src_ip}", self.scrubbers, priority=True)
            return

        if eid == "4648":
            bucket.remote_or_explicit_logon_count += 1
            target_srv = str(ev.get("targetServerName") or ev.get("targetUserName") or "").strip()
            if target_srv:
                bucket.add_unique(bucket.targets, target_srv)
            bucket.add_command_sample(f"EID 4648 Explicit Credentials target={target_srv}", self.scrubbers, priority=True)
            return

        if eid in {"4656", "4663"}:
            bucket.object_access_denied_count += 1
            obj = str(ev.get("objectName") or "").strip()
            if obj and not any(ig in obj.lower() for ig in WINDOWS_IGNORE_TARGET_SUBSTRS):
                bucket.add_unique(bucket.targets, obj)
            sample_4663 = f"EID {eid} ObjectAccess {obj}".strip()
            self._record_attr_candidate(
                bucket,
                ts_str=dt_local.strftime("%H:%M:%S"),
                event_ts=dt_local.timestamp(),
                process=proc_name or "object_access",
                parent="",
                cmd=sample_4663,
                triggered_features=["object_access_denied_count"],
                risk_level="DANGEROUS",
            )
            bucket.add_command_sample(sample_4663, self.scrubbers, priority=True)
            return

        if eid in {"4698", "4720", "4732", "7045", "13"}:
            bucket.persistence_or_account_mod_count += 1
            obj = str(ev.get("targetObject") or ev.get("taskName") or ev.get("serviceName") or ev.get("targetUserName") or "").strip()
            if obj:
                bucket.add_unique(bucket.targets, obj)
            sample_pers = f"EID {eid} ({channel or 'win'}) Persistence/AccountMod {obj} {cmd_line}".strip()
            self._record_attr_candidate(
                bucket,
                ts_str=dt_local.strftime("%H:%M:%S"),
                event_ts=dt_local.timestamp(),
                process=proc_name or f"eid_{eid}",
                parent="",
                cmd=sample_pers,
                triggered_features=["persistence_or_account_mod_count"],
                risk_level="DANGEROUS",
            )
            bucket.add_command_sample(sample_pers, self.scrubbers, priority=True)
            return

        if eid in {"4688", "1"}:
            parent_raw = str(ev.get("parentImage") or ev.get("parentProcessName") or "").strip()
            parent_name_raw = Path(parent_raw.replace("\\", "/")).name.lower() if parent_raw else ""
            win_pid = str(ev.get("processId") or ev.get("newProcessId") or "").strip()
            win_ppid = str(ev.get("parentProcessId") or "").strip()
            win_guid = str(ev.get("processGuid") or "").strip()
            win_pguid = str(ev.get("parentProcessGuid") or "").strip()
            win_ts = dt_local.timestamp()
            parent_name = self._record_lineage(
                agent_id,
                proc_name,
                parent_name_raw,
                win_ts,
                pid=win_pid,
                ppid=win_ppid,
                proc_guid=win_guid,
                parent_guid=win_pguid,
            )
            meta = self._get_bucket_meta(bucket)
            if proc_name:
                bucket.add_unique(bucket.commands_or_procs, proc_name)
                if parent_name:
                    pair = f"{parent_name}->{proc_name}"
                    bucket.add_unique(meta["parent_child_pairs"], pair)
            # Ekstraksi metadata aktual Sysmon EID 1 (Opsi A: OriginalFileName anti-masquerading, Hashes=SHA256, Company & Product audit-only)
            orig_fname_raw = str(ev.get("originalFileName") or ev.get("OriginalFileName") or "").strip()
            orig_fname_base = Path(orig_fname_raw.replace("\\", "/")).name.lower() if orig_fname_raw else ""
            if orig_fname_base and orig_fname_base != "-":
                bucket.add_unique(meta.setdefault("observed_original_filenames", []), orig_fname_base)
            hashes_raw = str(ev.get("hashes") or ev.get("Hashes") or "").strip()
            if hashes_raw and hashes_raw != "-":
                sha_m = re.search(r"SHA256=([A-Fa-f0-9]{64})", hashes_raw)
                hash_tok = f"SHA256={sha_m.group(1).upper()}" if sha_m else hashes_raw[:80]
                bucket.add_unique(meta.setdefault("observed_file_hashes", []), hash_tok)
            company_raw = str(ev.get("company") or ev.get("Company") or "").strip()
            if company_raw and company_raw not in {"-", "?"}:
                bucket.add_unique(meta.setdefault("observed_companies", []), company_raw[:80])
            product_raw = str(ev.get("product") or ev.get("Product") or "").strip()
            if product_raw and product_raw not in {"-", "?"}:
                bucket.add_unique(meta.setdefault("observed_products", []), product_raw[:80])
            is_masqueraded_lolbin = bool(
                orig_fname_base
                and orig_fname_base in _LOLBIN_ORIGINAL_FILENAMES
                and orig_fname_base != proc_name
            )
            cmd_lower = cmd_line.lower()
            is_priority = False
            win_feats_hit: List[str] = []
            win_risk = "ROUTINE"
            is_suspicious_lineage = bool(
                parent_name in WINDOWS_LINEAGE_RISKY_PARENTS
                and proc_name in WINDOWS_LINEAGE_RISKY_CHILDREN
            )
            is_safe_rundll32 = bool(
                proc_name == "rundll32.exe"
                and not is_masqueraded_lolbin
                and _is_safe_rundll32_cmd(cmd_line, parent_name=parent_name)
            )
            is_recon_proc = False
            if proc_name == "cmd.exe":
                is_recon_proc = bool(_WIN_CMD_RISKY_ARGS_RE.search(cmd_line))
            elif proc_name == "reg.exe":
                is_recon_proc = not _is_benign_reg_metadata_cmd(cmd_line, parent_name=parent_name)
            elif proc_name in {"powershell.exe", "pwsh.exe"}:
                is_recon_proc = not _is_benign_powershell_launch(cmd_line, parent_name=parent_name)
            elif proc_name == "rundll32.exe":
                is_recon_proc = not is_safe_rundll32
            elif proc_name == "whoami.exe":
                is_recon_proc = not (
                    parent_name not in WINDOWS_LINEAGE_RISKY_PARENTS
                    and bool(_WHOAMI_USER_ONLY_RE.match(cmd_line))
                )
            elif proc_name in WINDOWS_RECON_ADMIN_PROCS:
                is_recon_proc = True
            if is_recon_proc:
                bucket.recon_or_admin_cmd_count += 1
                win_feats_hit.append("recon_or_admin_cmd_count")
                if proc_name in {"schtasks.exe", "at.exe"}:
                    win_feats_hit.append("persistence_or_account_mod_count")
                    win_risk = "DANGEROUS"
                elif win_risk == "ROUTINE":
                    win_risk = "AMBIGUOUS"
                is_priority = True
            is_archive_create = bool(_WIN_ARCHIVE_CREATE_RE.search(cmd_line))
            is_archive_staging = any(
                p in cmd_lower for p in ("\\temp\\", "\\users\\public\\", "\\restricted\\", "staging")
            )
            if "compress-archive" in cmd_lower or (
                proc_name in WINDOWS_ARCHIVE_PROCS and (is_archive_create or is_archive_staging)
            ):
                bucket.archive_or_nonbrowser_net_count += 1
                win_feats_hit.append("archive_or_nonbrowser_net_count")
                if win_risk == "ROUTINE":
                    win_risk = "AMBIGUOUS"
                is_priority = True
            img_low_win = image_raw.lower()
            is_appdata_temp_win = "\\appdata\\local\\temp\\" in img_low_win
            is_users_public_win = "\\users\\public\\" in img_low_win
            is_other_temp_win = ("\\temp\\" in img_low_win) and not is_appdata_temp_win
            is_hard_evasion = bool(
                (proc_name in WINDOWS_LOLBINS and not is_safe_rundll32)
                or is_masqueraded_lolbin
                or (orig_fname_base in _LOLBIN_ORIGINAL_FILENAMES and orig_fname_base not in {"powershell.exe", "pwsh.exe"})
                or _ENCODED_CMD_RE.search(cmd_line)
                or is_suspicious_lineage
                or is_users_public_win
            )
            if is_hard_evasion:
                bucket.encoded_or_lolbin_count += 1
                meta["hard_evasion_lolbin_count"] = int(meta.get("hard_evasion_lolbin_count", 0)) + 1
                win_feats_hit.extend(["encoded_or_lolbin_count", "hard_evasion_lolbin_count"])
                win_risk = "DANGEROUS"
                is_priority = True
            elif is_appdata_temp_win or is_other_temp_win:
                # Pisahkan metadata forensik tanpa mengubah kontrak 18F ML (encoded_or_lolbin_count tetap terisi)
                bucket.encoded_or_lolbin_count += 1
                meta["ambiguous_temp_exec_count"] = int(meta.get("ambiguous_temp_exec_count", 0)) + 1
                win_feats_hit.append("encoded_or_lolbin_count")
                if win_risk != "DANGEROUS":
                    win_risk = "AMBIGUOUS"
                is_priority = True
            for m_ip in _IPV4_RE.findall(cmd_line):
                if m_ip not in _LOOPBACK_IPS:
                    bucket.add_unique(bucket.targets, m_ip)
            if is_suspicious_lineage:
                sample_line = f"Sysmon EID 1 Suspicious Lineage {parent_name} -> {proc_name}: {cmd_line}"
            elif is_masqueraded_lolbin:
                sample_line = f"Sysmon EID 1 Masqueraded LOLBin OriginalFileName={orig_fname_base}: {cmd_line}"
            else:
                sample_line = cmd_line
            if is_suspicious_lineage or is_masqueraded_lolbin or not _is_browser_internal_helper(proc_name, cmd_line, parent_name=parent_name):
                self._record_attr_candidate(
                    bucket,
                    ts_str=dt_local.strftime("%H:%M:%S"),
                    event_ts=win_ts,
                    process=proc_name,
                    parent=parent_name,
                    pid=win_pid,
                    ppid=win_ppid,
                    parent_guid=win_pguid,
                    cmd=sample_line,
                    triggered_features=win_feats_hit,
                    risk_level=win_risk,
                )
                bucket.add_command_sample(sample_line, self.scrubbers, priority=is_priority)
            else:
                meta["routine_commands_omitted_count"] = int(meta.get("routine_commands_omitted_count", 0)) + 1
            return

        if eid == "3":
            img_raw = str(ev.get("image") or "").strip()
            img_proc = Path(img_raw.replace("\\", "/")).name.lower() if img_raw else ""
            dest_ip = str(ev.get("destinationIp") or "").strip()
            is_external_dest = bool(dest_ip) and not _is_noise_network_target(dest_ip)
            if is_external_dest:
                bucket.add_unique(bucket.targets, dest_ip)
            is_temp_net_bin = any(t in img_raw.lower() for t in ("\\temp\\", "\\users\\public\\", "\\appdata\\local\\temp\\"))
            if is_external_dest and img_proc and (img_proc in WINDOWS_RISKY_NET_PROCS or is_temp_net_bin):
                bucket.archive_or_nonbrowser_net_count += 1
                bucket.add_command_sample(f"Sysmon EID 3 Risky Net {img_proc} -> {dest_ip}", self.scrubbers, priority=True)
            return

        if eid == "15":
            raw_target = str(ev.get("targetFilename") or "").strip()
            target_clean = re.sub(r":Zone\.Identifier$", "", raw_target, flags=re.IGNORECASE).strip()
            if target_clean and not any(ig in target_clean.lower() for ig in WINDOWS_IGNORE_TARGET_SUBSTRS):
                bucket.add_unique(bucket.targets, target_clean)
            contents_raw = str(ev.get("contents") or "").replace("\\r\\n", "\n").replace("\\n", "\n")
            host_url = ""
            ref_url = ""
            for key_m, val_m in _WIN_EID15_HOST_RE.findall(contents_raw):
                k_low = key_m.lower()
                v_clean = val_m.strip()
                if k_low == "hosturl" and v_clean:
                    host_url = v_clean
                elif k_low == "referrerurl" and v_clean:
                    ref_url = v_clean
            for u_val in (host_url, ref_url):
                if u_val:
                    hm = _URL_HOST_RE.search(u_val)
                    if hm:
                        host_tok = hm.group(1).lower()
                        if host_tok not in _LOOPBACK_IPS:
                            bucket.add_unique(bucket.targets, host_tok)
            evidence_parts = [f"Sysmon EID 15 MOTW {target_clean}"]
            if host_url:
                evidence_parts.append(f"HostUrl={host_url}")
            if ref_url:
                evidence_parts.append(f"ReferrerUrl={ref_url}")
            bucket.add_command_sample(" | ".join(evidence_parts), self.scrubbers, priority=False)
            return

        if eid == "4104":
            sb_text = str(ev.get("scriptBlockText") or "").strip()
            sb_path = str(ev.get("path") or "").strip()
            compact_sb = re.sub(r"\s+", " ", sb_text)[:240]
            bucket.add_unique(bucket.commands_or_procs, "powershell.exe")
            bucket.encoded_or_lolbin_count += 1
            meta_4104 = self._get_bucket_meta(bucket)
            meta_4104["hard_evasion_lolbin_count"] = int(meta_4104.get("hard_evasion_lolbin_count", 0)) + 1
            for um in _URL_HOST_RE.findall(sb_text):
                host_tok = um.lower()
                if not _is_noise_network_target(host_tok):
                    bucket.add_unique(bucket.targets, host_tok)
            for m_ip in _IPV4_RE.findall(sb_text):
                if not _is_noise_network_target(m_ip):
                    bucket.add_unique(bucket.targets, m_ip)
            if sb_path and not any(ig in sb_path.lower() for ig in WINDOWS_IGNORE_TARGET_SUBSTRS):
                bucket.add_unique(bucket.targets, sb_path)
            path_tag = f" ({sb_path})" if sb_path else ""
            bucket.add_command_sample(
                f"PowerShell EID 4104 ScriptBlock{path_tag}: {compact_sb}",
                self.scrubbers,
                priority=True,
            )
            return

        if eid == "6416":
            dev_id = str(ev.get("deviceId") or "").strip()
            dev_desc = str(ev.get("deviceDescription") or "").strip()
            dev_class = str(ev.get("className") or "").strip()
            target_label = f"{dev_desc} [{dev_id}]" if (dev_desc and dev_id) else (dev_id or dev_desc or dev_class)
            if dev_id:
                bucket.add_unique(bucket.targets, dev_id)
            elif target_label:
                bucket.add_unique(bucket.targets, target_label)
            meta = self._get_bucket_meta(bucket)
            meta["usb_device_connected"] = True
            if target_label:
                bucket.add_unique(meta["usb_devices"], target_label)
            bucket.add_command_sample(
                f"EID 6416 USB_DEVICE_CONNECTED {target_label} class={dev_class or '?'}".strip(),
                self.scrubbers,
                priority=True,
            )
            return

        if eid in {"11", "22"}:
            target_val = str(ev.get("targetFilename") or ev.get("queryName") or "").strip()
            if target_val and not any(ig in target_val.lower() for ig in WINDOWS_IGNORE_TARGET_SUBSTRS):
                bucket.add_unique(bucket.targets, target_val)
            if cmd_line and not _is_browser_internal_helper(proc_name, cmd_line):
                bucket.add_command_sample(cmd_line, self.scrubbers, priority=False)

    def ingest_line(self, raw_line: str) -> bool:
        """Memproses 1 baris JSON Wazuh archive; mengembalikan True bila valid dan diproses."""
        line = raw_line.strip()
        if not line:
            return False
        try:
            rec = json.loads(line)
        except json.JSONDecodeError:
            return False

        agent_obj = rec.get("agent") or {}
        agent_num = str(agent_obj.get("id") or "").strip()
        if not self.include_manager and agent_num == "000":
            return False
        agent_id = str(agent_obj.get("name") or agent_num or "").strip()
        if not agent_id:
            return False

        os_type = self._detect_record_os(rec)
        if os_type not in {"linux", "windows"}:
            return False

        dt_local = parse_timestamp_local(rec)
        if dt_local is None:
            return False

        if os_type == "linux":
            self._process_linux_record(rec, agent_id, dt_local)
        else:
            self._process_windows_record(rec, agent_id, dt_local)
        return True

    def _read_local_incremental(self, local_path: Path, from_beginning: bool = False) -> Tuple[List[str], bool]:
        """Membaca berkas lokal secara incremental dengan pelacakan `inode + byte_offset` + ketahanan logrotate (.1)."""
        st = local_path.stat()
        inode = int(getattr(st, "st_ino", 0))
        size = int(st.st_size)
        cursor = self.state.get("cursor", {})
        source_id = f"local:{local_path.resolve()}"
        same_source = cursor.get("source") == source_id
        prev_inode = cursor.get("inode") if same_source else None
        prev_offset = int(cursor.get("byte_offset") or 0) if same_source else 0

        chunks: List[bytes] = []
        if not from_beginning and same_source and prev_inode is not None:
            if prev_inode != inode:
                rot1_path = Path(f"{local_path}.1")
                if rot1_path.exists():
                    rot1_st = rot1_path.stat()
                    rot1_inode = int(getattr(rot1_st, "st_ino", 0))
                    rot1_size = int(rot1_st.st_size)
                    if rot1_inode == prev_inode and rot1_size > prev_offset:
                        with open(rot1_path, "rb") as rf:
                            rf.seek(prev_offset)
                            chunks.append(rf.read())
                offset = 0
            elif size < prev_offset:
                offset = 0
            else:
                offset = prev_offset
        else:
            offset = 0

        new_offset = offset
        if size > offset:
            with open(local_path, "rb") as f:
                f.seek(offset)
                chunk = f.read()
            last_nl = chunk.rfind(b"\n")
            if last_nl != -1:
                complete = chunk[: last_nl + 1]
                new_offset = offset + len(complete)
                chunks.append(complete)

        self.state["cursor"] = {"source": source_id, "inode": inode, "byte_offset": new_offset}
        if not chunks:
            return [], False
        lines = b"".join(chunks).decode("utf-8", errors="replace").splitlines()
        return lines, True

    def _build_ssh_base_cmd(self) -> List[str]:
        cmd = ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", "-o", "StrictHostKeyChecking=accept-new"]
        if self.ssh_key:
            cmd.extend(["-i", self.ssh_key])
        cmd.append(f"{self.vps_user}@{self.vps_host}")
        return cmd

    def _run_ssh_bytes(self, remote_script: str) -> bytes:
        cmd = self._build_ssh_base_cmd() + [remote_script]
        proc = subprocess.run(cmd, capture_output=True, timeout=60)
        if proc.returncode != 0:
            err = proc.stderr.decode("utf-8", errors="replace").strip()
            raise RuntimeError(f"SSH ke {self.vps_user}@{self.vps_host} gagal (rc={proc.returncode}): {err}")
        return proc.stdout

    def _read_remote_tail_bytes(self, remote_file: str, offset: int) -> bytes:
        quoted = shlex.quote(remote_file)
        if offset <= 0:
            script = f"cat {quoted}"
        else:
            # GNU tail -c +K adalah 1-indexed (mulai membaca pada byte ke offset+1)
            script = f"tail -c +{offset + 1} {quoted}"
        return self._run_ssh_bytes(script)

    def _read_vps_incremental(self, from_beginning: bool = False) -> Tuple[List[str], bool]:
        """Membaca `/var/ossec/logs/archives/archives.json` via SSH read-only + deteksi logrotate."""
        quoted = shlex.quote(self.remote_path)
        rot1 = f"{self.remote_path}.1"
        quoted_rot1 = shlex.quote(rot1)
        meta_cmd = (
            f"stat -Lc '%i %s' {quoted}; "
            f"[ -f {quoted_rot1} ] && stat -Lc 'ROT1 %i %s' {quoted_rot1} || true"
        )
        meta_raw = self._run_ssh_bytes(meta_cmd).decode("utf-8", errors="replace").strip().splitlines()
        if not meta_raw:
            raise RuntimeError("Tidak bisa membaca metadata archives.json di VPS.")

        cur_parts = meta_raw[0].split()
        cur_inode, cur_size = int(cur_parts[0]), int(cur_parts[1])
        rot1_inode, rot1_size = None, 0
        for line in meta_raw[1:]:
            if line.startswith("ROT1 "):
                rp = line.split()
                rot1_inode, rot1_size = int(rp[1]), int(rp[2])

        source_id = f"ssh:{self.vps_user}@{self.vps_host}:{self.remote_path}"
        cursor = self.state.get("cursor", {})
        same_source = cursor.get("source") == source_id
        prev_inode = cursor.get("inode") if same_source else None
        prev_offset = int(cursor.get("byte_offset") or 0) if same_source else 0

        chunks: List[bytes] = []
        if not from_beginning and same_source and prev_inode is not None:
            if prev_inode != cur_inode:
                # Logrotate terjadi! Baca sisa byte pada .1 bila inode cocok sebelum baca file aktif baru
                if rot1_inode == prev_inode and rot1_size > prev_offset:
                    chunks.append(self._read_remote_tail_bytes(rot1, prev_offset))
                offset = 0
            elif cur_size < prev_offset:
                offset = 0
            else:
                offset = prev_offset
        else:
            offset = 0

        new_offset = offset
        if cur_size > offset:
            active_chunk = self._read_remote_tail_bytes(self.remote_path, offset)
            last_nl = active_chunk.rfind(b"\n")
            if last_nl != -1:
                complete_active = active_chunk[: last_nl + 1]
                new_offset = offset + len(complete_active)
                chunks.append(complete_active)

        self.state["cursor"] = {"source": source_id, "inode": cur_inode, "byte_offset": new_offset}
        if not chunks:
            return [], False
        lines = b"".join(chunks).decode("utf-8", errors="replace").splitlines()
        return lines, True

    def build_evaluate_payload(self, bucket: WindowBucket) -> Tuple[Dict[str, Any], List[str]]:
        """Menyusun payload kontrak Opsi W-1 tepat 18 fitur serta daftar token baru."""
        avg_hour = round(min(23.99, bucket.hour_sum / bucket.hour_count), 2) if bucket.hour_count > 0 else 12.0
        entity_key = f"{bucket.agent_id}::{bucket.os_type}::{bucket.user_id}"
        prof = self._get_entity_profile(entity_key, bucket.os_type)

        cmds_combined = (bucket.sample_commands_priority + bucket.sample_commands_normal)[:15]
        auth_ctx: Dict[str, Any] = {}
        if bucket.source_ips:
            auth_ctx["source_ips"] = bucket.source_ips[:15]
        if bucket.ssh_auth_methods:
            auth_ctx["ssh_auth_methods"] = dict(bucket.ssh_auth_methods)
        bucket_meta = self.state.get("open_bucket_meta", {}).get(self._bucket_meta_key(bucket), {})
        if bucket_meta.get("usb_device_connected"):
            auth_ctx["usb_device_connected"] = True
            if bucket_meta.get("usb_devices"):
                auth_ctx["usb_devices"] = list(bucket_meta["usb_devices"])[:10]

        has_prior_history = int(prof.get("windows_processed", 0)) > 0

        if bucket.os_type == "linux":
            known_cmds = self._effective_known_set(prof, "commands")
            novel_cmds = (
                [c for c in bucket.commands_or_procs if c not in known_cmds]
                if has_prior_history
                else list(bucket.commands_or_procs)
            )
            unseen_count = len(novel_cmds) if has_prior_history else 0
            u_cmds = len(bucket.commands_or_procs)
            total_ev = max(1, bucket.total_events)
            cmd_div = round(min(1.0, u_cmds / total_ev), 4)
            admin_ratio = round(min(1.0, (bucket.sudo_exec_count + bucket.shell_recon_count) / total_ev), 4)
            features = {
                "total_events": total_ev,
                "ssh_logon_count": bucket.ssh_logon_count,
                "sudo_exec_count": bucket.sudo_exec_count,
                "failed_auth_count": bucket.failed_auth_count,
                "off_hours_events": bucket.off_hours_events,
                "is_weekend": bucket.is_weekend,
                "avg_hour": avg_hour,
                "unique_commands": u_cmds,
                "command_diversity": cmd_div,
                "unique_targets": len(bucket.targets),
                "shell_recon_count": bucket.shell_recon_count,
                "sensitive_file_access_count": bucket.sensitive_file_access_count,
                "archive_transfer_count": bucket.archive_transfer_count,
                "admin_cmd_ratio": admin_ratio,
                "unseen_source_ip_count": bucket.unseen_source_ip_count,
                "persistence_or_account_mod_count": bucket.persistence_or_account_mod_count,
                "exec_from_temp_or_obfuscated_count": bucket.exec_from_temp_or_obfuscated_count,
                "unseen_command_count": unseen_count,
            }
            new_vocab = [c for c in bucket.commands_or_procs if c not in known_cmds]
        else:
            known_procs = self._effective_known_set(prof, "processes")
            novel_procs = [p for p in bucket.commands_or_procs if p not in known_procs]
            unseen_proc_count = len(novel_procs) if has_prior_history else 0
            u_procs = len(bucket.commands_or_procs)
            total_ev = max(1, bucket.total_events)
            proc_div = round(min(1.0, u_procs / total_ev), 4)
            admin_ratio = round(min(1.0, bucket.recon_or_admin_cmd_count / total_ev), 4)
            features = {
                "total_events": total_ev,
                "logon_count": bucket.logon_count,
                "privileged_logon_count": bucket.privileged_logon_count,
                "failed_logon_count": bucket.failed_logon_count,
                "off_hours_events": bucket.off_hours_events,
                "is_weekend": bucket.is_weekend,
                "avg_hour": avg_hour,
                "unique_processes": u_procs,
                "process_diversity": proc_div,
                "unique_targets": len(bucket.targets),
                "recon_or_admin_cmd_count": bucket.recon_or_admin_cmd_count,
                "object_access_denied_count": bucket.object_access_denied_count,
                "archive_or_nonbrowser_net_count": bucket.archive_or_nonbrowser_net_count,
                "admin_cmd_ratio": admin_ratio,
                "remote_or_explicit_logon_count": bucket.remote_or_explicit_logon_count,
                "persistence_or_account_mod_count": bucket.persistence_or_account_mod_count,
                "encoded_or_lolbin_count": bucket.encoded_or_lolbin_count,
                "unseen_process_count": unseen_proc_count,
            }
            new_vocab = novel_procs

        obs_procs = list(
            dict.fromkeys(
                str(p).strip().replace("\\", "/").split("/")[-1].lower()
                for p in bucket.commands_or_procs
                if str(p).strip()
            )
        )[:50]
        obs_targets = [
            scrub_text(str(t), self.scrubbers)[0]
            for t in bucket.targets[:20]
            if str(t).strip()
        ]
        obs_pairs = [
            str(pair).strip().lower()
            for pair in (bucket_meta.get("parent_child_pairs") or [])[:15]
            if str(pair).strip()
        ]

        obs_orig_fnames = [
            str(x).strip().lower()
            for x in (bucket_meta.get("observed_original_filenames") or [])[:30]
            if str(x).strip()
        ]
        obs_file_hashes = [
            str(x).strip()
            for x in (bucket_meta.get("observed_file_hashes") or [])[:30]
            if str(x).strip()
        ]
        obs_companies = [
            str(x).strip()[:80]
            for x in (bucket_meta.get("observed_companies") or [])[:30]
            if str(x).strip()
        ]
        obs_products = [
            str(x).strip()[:80]
            for x in (bucket_meta.get("observed_products") or [])[:30]
            if str(x).strip()
        ]
        raw_attr = list(bucket_meta.get("attr_candidates") or [])
        omitted_cnt = int(bucket_meta.get("routine_commands_omitted_count", 0))
        tree_map: Dict[str, Dict[str, Any]] = {}
        attr_out: List[Dict[str, Any]] = []
        risk_rank = {"DANGEROUS": 0, "AMBIGUOUS": 1, "NOVEL": 2}
        for c in raw_attr:
            if not isinstance(c, dict):
                continue
            rlvl = str(c.get("risk_level") or "NOVEL").upper()
            if rlvl == "ROUTINE":
                omitted_cnt += 1
                continue
            c_path = scrub_text(str(c.get("chain_path") or ""), self.scrubbers)[0]
            if c_path and "->" in c_path:
                root_tok = c_path.split("->", 1)[0].strip()
                prev = tree_map.get(c_path)
                if prev is None:
                    tree_map[c_path] = {
                        "root": root_tok,
                        "path": c_path,
                        "max_risk": rlvl,
                        "mitre_ids": [],
                    }
                elif risk_rank.get(rlvl, 9) < risk_rank.get(prev["max_risk"], 9):
                    prev["max_risk"] = rlvl
            attr_out.append({
                "ts": str(c.get("ts") or ""),
                "process": str(c.get("process") or ""),
                "parent": str(c.get("parent") or ""),
                "pid": str(c.get("pid") or ""),
                "ppid": str(c.get("ppid") or ""),
                "cmd": scrub_text(str(c.get("cmd") or ""), self.scrubbers)[0][:220],
                "risk_level": rlvl,
                "triggered_features": list(c.get("triggered_features") or []),
                "mitre_ids": [],
                "score_drivers": [],
            })
        attr_out.sort(key=lambda x: (risk_rank.get(x["risk_level"], 9), -len(x["triggered_features"]), x["ts"]))
        raw_trees_sorted = sorted(
            tree_map.values(),
            key=lambda tr: (-len(tr["path"].split("->")), risk_rank.get(tr["max_risk"], 9), tr["path"].lower()),
        )
        deduped_trees: List[Dict[str, Any]] = []
        for tr_cand in raw_trees_sorted:
            c_norm = " -> ".join(n.strip().lower() for n in tr_cand["path"].split("->") if n.strip())
            c_len = len(c_norm.split(" -> ")) if c_norm else 0
            enclosing = None
            for kept_tr in deduped_trees:
                e_norm = " -> ".join(n.strip().lower() for n in kept_tr["path"].split("->") if n.strip())
                e_len = len(e_norm.split(" -> ")) if e_norm else 0
                if (
                    e_len > c_len
                    and (
                        e_norm.startswith(c_norm + " -> ")
                        or e_norm.endswith(" -> " + c_norm)
                        or (" -> " + c_norm + " -> ") in e_norm
                    )
                ):
                    enclosing = kept_tr
                    break
            if enclosing is not None:
                if risk_rank.get(tr_cand["max_risk"], 9) < risk_rank.get(enclosing["max_risk"], 9):
                    enclosing["max_risk"] = tr_cand["max_risk"]
                continue
            deduped_trees.append(tr_cand)
        pruned_trees = sorted(
            deduped_trees,
            key=lambda tr: (risk_rank.get(tr["max_risk"], 9), -len(tr["path"].split("->"))),
        )[:10]

        raw_dom_counts = bucket_meta.get("web_domain_counts") or {}
        top_web_domains = [
            dom for dom, _ in sorted(
                ((str(k).strip().lower(), int(v or 0)) for k, v in raw_dom_counts.items() if str(k).strip()),
                key=lambda kv: (-kv[1], kv[0]),
            )[:8]
        ] if isinstance(raw_dom_counts, dict) else []
        raw_by_br = bucket_meta.get("web_domains_by_browser") or {}
        web_domains_by_browser: Dict[str, List[str]] = {}
        if isinstance(raw_by_br, dict):
            for br_name, br_dc in sorted(raw_by_br.items()):
                if not isinstance(br_dc, dict):
                    continue
                br_top = [
                    dom for dom, _ in sorted(
                        ((str(k).strip().lower(), int(v or 0)) for k, v in br_dc.items() if str(k).strip()),
                        key=lambda kv: (-kv[1], kv[0]),
                    )[:5]
                ]
                if br_top:
                    web_domains_by_browser[str(br_name).strip().lower()] = br_top

        fe_payload: Dict[str, Any] = {
            "sample_command_lines": cmds_combined,
            "triggered_wazuh_rules": sorted(set(bucket.triggered_rules)),
            "credentials_redacted": bucket.credentials_redacted,
            "auth_context": auth_ctx,
            "observed_processes": obs_procs,
            "observed_targets": obs_targets,
            "parent_child_pairs": obs_pairs,
            "observed_original_filenames": obs_orig_fnames,
            "observed_file_hashes": obs_file_hashes,
            "observed_companies": obs_companies,
            "observed_products": obs_products,
            "window_minutes": 60,
            "routine_commands_omitted_count": omitted_cnt,
            "attributed_commands": attr_out[:15],
            "command_chains": {"process_trees": pruned_trees},
            "top_web_domains": top_web_domains,
            "web_domains_by_browser": web_domains_by_browser,
        }
        if bucket.os_type == "windows":
            fe_payload["hard_evasion_lolbin_count"] = int(bucket_meta.get("hard_evasion_lolbin_count", 0))
            fe_payload["ambiguous_temp_exec_count"] = int(bucket_meta.get("ambiguous_temp_exec_count", 0))

        payload = {
            "window_start": bucket.window_start,
            "window_end": bucket.window_end,
            "agent_id": bucket.agent_id,
            "os_type": bucket.os_type,
            "feature_schema": "v3.0_18f",
            "user_id": bucket.user_id,
            "profile_baseline": bucket.profile_baseline,
            "profile_source": getattr(bucket, "profile_source", "auto_default"),
            "host": bucket.agent_id,
            "features": features,
            "forensic_evidence": fe_payload,
            "trigger_alert": True,
        }
        return payload, new_vocab

    def _update_entity_profile_after_finalize(
        self,
        bucket: WindowBucket,
        new_vocab: List[str],
        is_clean: bool,
    ) -> None:
        """Memperbarui kamus baseline historis lokal (observed_known_*) HANYA untuk window yang bersih."""
        if not is_clean:
            return
        entity_key = f"{bucket.agent_id}::{bucket.os_type}::{bucket.user_id}"
        prof = self._get_entity_profile(entity_key, bucket.os_type)
        suffix = "commands" if bucket.os_type == "linux" else "processes"
        vocab_field = f"known_{suffix}"
        obs_field = f"observed_known_{suffix}"
        srv_set = set(prof.get(f"server_learned_{suffix}", []))
        existing_obs = prof.setdefault(obs_field, [])
        existing_legacy = prof.setdefault(vocab_field, [])
        for tok in new_vocab:
            if not tok or tok in srv_set:
                continue
            if tok not in existing_obs:
                existing_obs.append(tok)
            if tok not in existing_legacy:
                existing_legacy.append(tok)

        srv_ips = set(prof.get("server_learned_source_ips", []))
        ips_obs = prof.setdefault("observed_known_source_ips", ["127.0.0.1", "::1"])
        ips_leg = prof.setdefault("known_source_ips", ["127.0.0.1", "::1"])
        for ip in bucket.source_ips:
            if not ip or ip in srv_ips:
                continue
            if ip not in ips_obs:
                ips_obs.append(ip)
            if ip not in ips_leg:
                ips_leg.append(ip)

        if bucket.os_type == "windows":
            srv_pairs = set(prof.get("server_learned_parent_child_pairs", []))
            obs_pairs = prof.setdefault("observed_known_parent_child_pairs", [])
            known_pairs = prof.setdefault("known_parent_child_pairs", [])
            meta = self.state.get("open_bucket_meta", {}).get(self._bucket_meta_key(bucket), {})
            for pair in meta.get("parent_child_pairs", []):
                if not pair or pair in srv_pairs:
                    continue
                if pair not in obs_pairs:
                    obs_pairs.append(pair)
                if pair not in known_pairs:
                    known_pairs.append(pair)
        prof["windows_processed"] = int(prof.get("windows_processed", 0)) + 1

    def _post_payload(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        body = json.dumps(payload).encode("utf-8")
        headers = {"Content-Type": "application/json"}
        if self.api_key:
            headers["X-API-Key"] = self.api_key
        req = urllib.request.Request(
            f"{self.api_url}/api/v1/detect/evaluate",
            data=body,
            headers=headers,
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=20) as resp:
                return json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as e:
            err_body = e.read().decode("utf-8", errors="replace")
            raise RuntimeError(f"HTTP {e.code} dari backend: {err_body}") from e

    def _apply_reset_signal_if_needed(self, local_file: Optional[Path] = None, dry_run: bool = False) -> None:
        """Membaca collector/reset_signal.json dari Web UI Reset agar daemon membuang buffer & melewati log lama."""
        sig_path = self.state_path.parent / "reset_signal.json"
        if not sig_path.exists():
            return
        try:
            sig = json.loads(sig_path.read_text(encoding="utf-8"))
        except Exception:
            return
        reset_id = sig.get("reset_id")
        if not reset_id or reset_id == self.state.get("last_reset_id"):
            return

        scope = str(sig.get("scope") or "").strip().lower()
        target_agent = str(sig.get("agent_id") or "").strip()

        if scope == "full_seed":
            self.open_buckets.clear()
            self._last_posted_hashes.clear()
            self.state["entity_profiles"] = {}
            self.state["win_sid_maps"] = {}
            self.state["known_win_users"] = {}
            self.state["open_bucket_meta"] = {}
            self.state["closed_windows"] = []
        elif scope == "agent_specific" and target_agent:
            for bkey in [k for k, b in self.open_buckets.items() if b.agent_id == target_agent]:
                self.open_buckets.pop(bkey, None)
                self._last_posted_hashes.pop(bkey, None)
            self.state.get("win_sid_maps", {}).pop(target_agent, None)
            self.state.get("known_win_users", {}).pop(target_agent, None)
            profiles = self.state.get("entity_profiles", {})
            for ekey in [k for k in profiles.keys() if k.startswith(f"{target_agent}::")]:
                profiles.pop(ekey, None)
            meta_store = self.state.get("open_bucket_meta", {})
            for mkey in [k for k in meta_store.keys() if k.startswith(f"{target_agent}::")]:
                meta_store.pop(mkey, None)
            self.state["closed_windows"] = [
                w for w in self.state.get("closed_windows", []) if not w.startswith(f"{target_agent}::")
            ]

        if local_file is not None and local_file.exists():
            st = local_file.stat()
            self.state["cursor"] = {
                "source": f"local:{local_file.resolve()}",
                "inode": int(getattr(st, "st_ino", 0)),
                "byte_offset": int(st.st_size),
            }
        elif local_file is None:
            try:
                quoted = shlex.quote(self.remote_path)
                meta_raw = self._run_ssh_bytes(f"stat -Lc '%i %s' {quoted}").decode("utf-8", errors="replace").strip()
                parts = meta_raw.split()
                if len(parts) >= 2:
                    self.state["cursor"] = {
                        "source": f"ssh:{self.vps_user}@{self.vps_host}:{self.remote_path}",
                        "inode": int(parts[0]),
                        "byte_offset": int(parts[1]),
                    }
            except Exception:
                pass

        self.state["last_reset_id"] = reset_id
        print(f"[RESET SIGNAL] Sinkronisasi reset Web UI diterapkan ({reset_id}, scope={scope}, agent={target_agent or 'ALL'}).")
        if not dry_run:
            self.save_state()

    def collect_once(
        self,
        local_file: Optional[Path] = None,
        include_current_hour: bool = False,
        dry_run: bool = False,
        from_beginning: bool = False,
    ) -> Dict[str, Any]:
        """Menjalankan 1 siklus pembacaan incremental, agregasi 1h, & evaluasi backend."""
        self._apply_reset_signal_if_needed(local_file=local_file, dry_run=dry_run)
        state_dirty = False
        if not dry_run:
            sync_res = self.sync_learned_profiles(force=False)
            if isinstance(sync_res, dict) and sync_res.get("status") == "synced":
                self._last_posted_hashes.clear()
                state_dirty = True
        if local_file is not None:
            lines, _ = self._read_local_incremental(local_file, from_beginning=from_beginning)
        else:
            lines, _ = self._read_vps_incremental(from_beginning=from_beginning)
        if lines:
            state_dirty = True

        parsed_events = 0
        for line in lines:
            if self.ingest_line(line):
                parsed_events += 1

        now_local = datetime.now(LOCAL_TZ)
        ready_keys: List[Tuple[str, bool]] = []
        for bkey, bucket in sorted(self.open_buckets.items(), key=lambda kv: kv[1].window_start):
            win_end_dt = datetime.fromisoformat(bucket.window_end)
            is_closed = win_end_dt <= now_local
            if is_closed or include_current_hour:
                ready_keys.append((bkey, is_closed))

        results: List[Dict[str, Any]] = []
        closed_set = set(self.state.get("closed_windows", []))

        try:
            for bkey, is_closed in ready_keys:
                bucket = self.open_buckets[bkey]
                if bkey in closed_set and is_closed:
                    self.open_buckets.pop(bkey, None)
                    self._last_posted_hashes.pop(bkey, None)
                    state_dirty = True
                    continue
                if bucket.total_events <= 0:
                    if is_closed:
                        self.state.get("open_bucket_meta", {}).pop(self._bucket_meta_key(bucket), None)
                        self.open_buckets.pop(bkey, None)
                        self._last_posted_hashes.pop(bkey, None)
                        state_dirty = True
                    continue

                payload, new_vocab = self.build_evaluate_payload(bucket)
                if dry_run:
                    self._update_entity_profile_after_finalize(bucket, new_vocab, is_clean=True)
                    results.append({"mode": "dry_run", "closed": is_closed, "payload": payload})
                    if is_closed:
                        self.state.get("open_bucket_meta", {}).pop(self._bucket_meta_key(bucket), None)
                        self.open_buckets.pop(bkey, None)
                        self._last_posted_hashes.pop(bkey, None)
                    continue

                payload_hash = hashlib.sha256(
                    json.dumps(payload, sort_keys=True, ensure_ascii=False).encode("utf-8")
                ).hexdigest()
                if (not is_closed) and self._last_posted_hashes.get(bkey) == payload_hash:
                    continue

                try:
                    resp = self._post_payload(payload)
                except (urllib.error.URLError, RuntimeError, TimeoutError, OSError) as post_exc:
                    print(
                        f"[WARN] Gagal POST {bucket.agent_id}/{bucket.user_id} ({bucket.window_start}); "
                        f"bucket dipertahankan untuk percobaan ulang: {post_exc}",
                        file=sys.stderr,
                    )
                    results.append({"mode": "retry_pending", "closed": is_closed, "entity": bkey, "error": str(post_exc)})
                    continue

                self._last_posted_hashes[bkey] = payload_hash
                state_dirty = True
                ens = (resp.get("model_predictions") or {}).get("hybrid_ensemble") or {}
                life = resp.get("baseline_lifecycle") or {}
                sev = str(ens.get("severity") or "NORMAL")
                score = float(ens.get("combined_risk_score") or 0.0)
                is_clean = (not bool(life.get("quarantined_this_window", life.get("last_window_quarantined", False)))) and sev in {"NORMAL", "NOTICE"}

                print(
                    f"[POST OK] {bucket.agent_id}/{bucket.user_id} ({bucket.os_type}) | "
                    f"{bucket.window_start} | events={bucket.total_events} | "
                    f"score={score:.2f} {sev}"
                )
                results.append({"mode": "posted", "closed": is_closed, "entity": bkey, "score": score, "severity": sev})

                if is_closed:
                    self._update_entity_profile_after_finalize(bucket, new_vocab, is_clean=is_clean)
                    closed_set.add(bkey)
                    self.state.setdefault("closed_windows", []).append(bkey)
                    self.state.get("open_bucket_meta", {}).pop(self._bucket_meta_key(bucket), None)
                    self.open_buckets.pop(bkey, None)
                    self._last_posted_hashes.pop(bkey, None)
        finally:
            if not dry_run and state_dirty:
                self.save_state()

        return {
            "lines_read": len(lines),
            "events_ingested": parsed_events,
            "open_buckets_remaining": len(self.open_buckets),
            "evaluated": results,
        }


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Unified Cross-OS Incremental Wazuh Collector (18F Linux & Windows v3.0)"
    )
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--once", action="store_true", help="Jalankan 1 siklus incremental lalu berhenti.")
    mode.add_argument("--daemon", action="store_true", help="Jalankan daemon polling berkelanjutan.")

    parser.add_argument("--interval", type=int, default=300, help="Interval polling daemon dalam detik (default: 300).")
    parser.add_argument("--include-current-hour", action="store_true", help="Evaluasi juga window jam berjalan yang belum tutup.")
    parser.add_argument("--local-file", type=str, default=None, help="Baca file archives.json lokal alih-alih SSH VPS.")
    parser.add_argument("--vps-host", type=str, default=os.getenv("COLLECTOR_VPS_HOST", DEFAULT_VPS_HOST), help="IP Tailscale/host VPS Wazuh.")
    parser.add_argument("--vps-user", type=str, default=os.getenv("COLLECTOR_VPS_USER", DEFAULT_VPS_USER), help="Username SSH VPS Wazuh.")
    parser.add_argument("--ssh-key", type=str, default=os.getenv("COLLECTOR_SSH_KEY"), help="Path private key SSH opsional.")
    parser.add_argument("--remote-path", type=str, default=DEFAULT_REMOTE_ARCHIVE, help="Path archives.json pada VPS.")
    parser.add_argument("--state-file", type=str, default=str(DEFAULT_STATE_PATH), help="Path JSON state incremental.")
    parser.add_argument("--api-url", type=str, default=os.getenv("UEBA_API_BASE_URL", DEFAULT_API_URL), help="URL FastAPI Backend.")
    parser.add_argument("--api-key", type=str, default=None, help="Nilai X-API-Key (default membaca UEBA_API_KEY dari .env).")
    parser.add_argument("--from-beginning", action="store_true", help="Paksa baca dari byte 0 (mengabaikan cursor tersimpan).")
    parser.add_argument("--include-manager", action="store_true", help="Sertakan log milik Wazuh Manager agent id 000.")
    parser.add_argument("--exclude-users", type=str, default="", help="Daftar akun yang diabaikan dipisah koma.")
    parser.add_argument("--dry-run", action="store_true", help="Cetak payload JSON 18F tanpa POST & tanpa mengubah state disk.")
    return parser


def main() -> int:
    args = build_arg_parser().parse_args()
    env_vars = load_env_file()
    api_key = args.api_key or os.getenv("UEBA_API_KEY") or env_vars.get("UEBA_API_KEY", "")
    exclude_set = {u.strip() for u in args.exclude_users.split(",") if u.strip()}

    collector = CrossOSCollector(
        state_path=Path(args.state_file),
        api_url=args.api_url,
        api_key=api_key,
        vps_host=args.vps_host,
        vps_user=args.vps_user,
        ssh_key=args.ssh_key,
        remote_path=args.remote_path,
        include_manager=args.include_manager,
        exclude_users=exclude_set,
    )

    local_path = Path(args.local_file) if args.local_file else None
    if local_path is not None and not local_path.exists():
        print(f"[ERROR] Berkas lokal tidak ditemukan: {local_path}", file=sys.stderr)
        return 1

    if not args.daemon:
        summary = collector.collect_once(
            local_file=local_path,
            include_current_hour=args.include_current_hour,
            dry_run=args.dry_run,
            from_beginning=args.from_beginning,
        )
        print(json.dumps(summary, indent=2, ensure_ascii=False))
        return 0

    stop_flag = False

    def _handle_sig(_signum: int, _frame: Any) -> None:
        nonlocal stop_flag
        stop_flag = True

    signal.signal(signal.SIGINT, _handle_sig)
    signal.signal(signal.SIGTERM, _handle_sig)

    print(
        f"[START] CrossOSCollector daemon aktif (interval={args.interval}s, "
        f"vps={args.vps_user}@{args.vps_host}, api={args.api_url})"
    )
    first_pass = True
    while not stop_flag:
        try:
            summary = collector.collect_once(
                local_file=local_path,
                include_current_hour=args.include_current_hour,
                dry_run=args.dry_run,
                from_beginning=(args.from_beginning and first_pass),
            )
            if first_pass or summary["lines_read"] > 0 or summary["evaluated"]:
                print(
                    f"[POLL] lines={summary['lines_read']} events={summary['events_ingested']} "
                    f"evaluated={len(summary['evaluated'])} open_buckets={summary['open_buckets_remaining']}"
                )
        except Exception as exc:
            print(f"[WARN] Gagal siklus collector: {exc}", file=sys.stderr)
        first_pass = False

        for _ in range(max(1, args.interval)):
            if stop_flag:
                break
            time.sleep(1)

    print("[STOP] Collector daemon berhenti dengan bersih.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
