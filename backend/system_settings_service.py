"""
Service Layer TAHAP 6.3:
1. Manajemen Pengaturan Sistem (Operational Policies Hot-Reload & Non-Secret Connectivity .env)
2. Inventaris & Rotasi Kunci API Aman (Zero-Plaintext Policy & SHA-256 Fingerprinting)
3. Monitor Transparansi Resource VM Layer-1 (psutil Backend) & Evaluator Ambang Batas Day-2
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import platform
import shutil
import socket
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse

try:
    import psutil
except ImportError:
    psutil = None

from dotenv import dotenv_values

from backend.auth_service import DEFAULT_LAB_JWT_SECRET, get_jwt_secret
from backend.database import DB_PATH, SYSTEM_ROOT, get_all_preferences
from backend.rules_registry import DEFAULT_RULES_PATH, rules_registry
from backend.security import (
    DEFAULT_LAB_API_KEY,
    DEFAULT_LAB_DEPLOY_KEY,
    get_app_env,
    is_system_reset_allowed,
)

ENV_FILE_PATH = SYSTEM_ROOT / ".env"
_ENV_WRITE_LOCK = threading.Lock()
_RULES_WRITE_LOCK = threading.Lock()

# Parameter .env non-secret yang aman dikonfigurasi dari UI
CONNECTIVITY_ENV_ALLOWLIST = (
    "WAZUH_API_URL",
    "WAZUH_API_USER",
    "WAZUH_VERIFY_SSL",
    "WAZUH_MANAGER_TAILSCALE_IP",
    "WAZUH_MANAGER_PUBLIC_HOST",
    "TELEGRAM_CHAT_ID",
    "PUBLIC_API_BASE_URL",
    "ENABLE_LLM_EXPLAINER",
    "LLM_BASE_URL",
    "LLM_MODEL",
    "LLM_FALLBACK_MODELS",
    "LLM_SITE_URL",
    "LLM_APP_TITLE",
)

# Secret .env yang boleh dirotasi secara write-only
SECRET_ENV_ALLOWLIST = (
    "UEBA_API_KEY",
    "UEBA_DEPLOY_KEY",
    "WAZUH_API_PASS",
    "TELEGRAM_BOT_TOKEN",
    "OPENROUTER_API_KEY",
    "OPENAI_API_KEY",
    "LLM_API_KEY",
    "GEMINI_API_KEY",
    "GROQ_API_KEY",
)

# Parameter kritis yang selalu dikunci di sisi server
LOCKED_ENV_KEYS = frozenset(
    {
        "APP_ENV",
        "ALLOW_SYSTEM_RESET",
        "ALLOW_PUBLIC_SETTINGS_EDIT",
        "UEBA_JWT_SECRET",
        "REQUIRE_AUTH_ON_READ",
        "UEBA_DB_PATH",
        "SYSTEM_ROOT",
    }
)

ENV_KEY_DEFINITIONS = [
    {
        "env_var": "UEBA_API_KEY",
        "label": "UEBA Master API Key",
        "scope": "SOC Admin, Triage & Collector Master",
        "mutable_via_ui": True,
        "default_lab_value": DEFAULT_LAB_API_KEY,
        "show_fingerprint_only": False,
    },
    {
        "env_var": "UEBA_DEPLOY_KEY",
        "label": "Deploy Portal Agent Key",
        "scope": "Deploy Portal & Agent Installer",
        "mutable_via_ui": True,
        "default_lab_value": DEFAULT_LAB_DEPLOY_KEY,
        "show_fingerprint_only": False,
    },
    {
        "env_var": "WAZUH_API_PASS",
        "label": "Wazuh Manager API Password",
        "scope": "Autentikasi JWT Wazuh REST API (:55000)",
        "mutable_via_ui": True,
        "default_lab_value": None,
        "show_fingerprint_only": False,
    },
    {
        "env_var": "TELEGRAM_BOT_TOKEN",
        "label": "Telegram Bot Token",
        "scope": "Pengiriman Notifikasi Insiden SOC",
        "mutable_via_ui": True,
        "default_lab_value": None,
        "show_fingerprint_only": False,
    },
    {
        "env_var": "OPENROUTER_API_KEY",
        "label": "OpenRouter API Key (Multi-Model)",
        "scope": "Read-Only Forensic Investigator via OpenRouter (auto-route openrouter.ai/api/v1)",
        "mutable_via_ui": True,
        "default_lab_value": None,
        "show_fingerprint_only": False,
    },
    {
        "env_var": "OPENAI_API_KEY",
        "label": "OpenAI API Key (Opsional)",
        "scope": "Read-Only Forensic Investigator (Endpoint OpenAI)",
        "mutable_via_ui": True,
        "default_lab_value": None,
        "show_fingerprint_only": False,
    },
    {
        "env_var": "LLM_API_KEY",
        "label": "Custom OpenAI-Compatible API Key (Prioritas Utama)",
        "scope": "Override Key untuk OpenRouter, Groq, Gemini OpenAI-Compat, atau Endpoint Kustom",
        "mutable_via_ui": True,
        "default_lab_value": None,
        "show_fingerprint_only": False,
    },
    {
        "env_var": "GEMINI_API_KEY",
        "label": "Gemini API Key (Opsional)",
        "scope": "Read-Only Forensic Investigator via Google Gemini (generativelanguage.googleapis.com)",
        "mutable_via_ui": True,
        "default_lab_value": None,
        "show_fingerprint_only": False,
    },
    {
        "env_var": "GROQ_API_KEY",
        "label": "Groq API Key (Opsional)",
        "scope": "Read-Only Forensic Investigator via Groq (api.groq.com/openai/v1)",
        "mutable_via_ui": True,
        "default_lab_value": None,
        "show_fingerprint_only": False,
    },
    {
        "env_var": "UEBA_JWT_SECRET",
        "label": "JWT Signing Secret",
        "scope": "Penandatanganan Token Sesi Web SOC (Server-Locked)",
        "mutable_via_ui": False,
        "default_lab_value": DEFAULT_LAB_JWT_SECRET,
        "show_fingerprint_only": True,
    },
]


def is_public_read_only_locked() -> bool:
    """
    Saat APP_ENV=public, perubahan aturan, konektivitas & secret .env dikunci read-only secara default.
    Administrator dapat membuka kunci UI secara eksplisit dengan menambahkan ALLOW_PUBLIC_SETTINGS_EDIT=true di .env server.
    """
    if get_app_env() != "public":
        return False
    allow_edit = os.getenv("ALLOW_PUBLIC_SETTINGS_EDIT", "").strip().lower()
    return allow_edit not in {"1", "true", "yes", "on"}


def mask_secret(value: Optional[str]) -> str:
    """Menyamarkan secret agar TIDAK pernah terkirim dalam bentuk plaintext pada endpoint GET."""
    raw = str(value or "").strip()
    if not raw or raw.startswith("YOUR_"):
        return "Belum dikonfigurasi"
    if len(raw) <= 6:
        return "•••••"
    if len(raw) < 12:
        return f"{raw[:2]}•••••{raw[-2:]}"
    return f"{raw[:5]}•••••{raw[-4:]}"


def sha256_fingerprint(value: Optional[str]) -> str:
    """Menghasilkan fingerprint SHA-256 pendek tanpa menyingkap isi secret."""
    raw = str(value or "").strip()
    if not raw or raw.startswith("YOUR_"):
        return "unconfigured"
    digest = hashlib.sha256(raw.encode("utf-8")).hexdigest()
    return f"sha256:{digest[:12]}"


def _read_effective_env_map(env_path: Path = ENV_FILE_PATH) -> Dict[str, str]:
    file_vals: Dict[str, str] = {}
    if env_path.exists():
        raw_vals = dotenv_values(env_path)
        for k, v in raw_vals.items():
            if k and v is not None:
                file_vals[str(k)] = str(v)

    merged: Dict[str, str] = {}
    all_keys = (
        set(file_vals.keys())
        | set(CONNECTIVITY_ENV_ALLOWLIST)
        | set(SECRET_ENV_ALLOWLIST)
        | set(LOCKED_ENV_KEYS)
    )
    for key in all_keys:
        # Prioritaskan os.environ agar unit test monkeypatch & perubahan in-memory langsung terlihat
        env_v = os.getenv(key)
        if env_v is not None and str(env_v).strip() != "":
            merged[key] = str(env_v).strip()
        elif key in file_vals:
            merged[key] = str(file_vals[key]).strip()
    return merged


def _sanitize_env_value(value: Any) -> str:
    text = str(value if value is not None else "").strip()
    if any(ch in text for ch in ("\r", "\n", "\x00")):
        raise ValueError("Nilai konfigurasi tidak boleh mengandung karakter baris baru atau null byte.")
    return text


def _format_env_line(key: str, value: str) -> str:
    # Bungkus tanda kutip ganda hanya jika mengandung spasi atau '#'
    if any(c in value for c in (" ", "\t", "#")):
        escaped = value.replace('"', '\\"')
        return f'{key}="{escaped}"'
    return f"{key}={value}"


def update_env_vars(
    updates: Dict[str, str],
    allowed_keys: Tuple[str, ...],
    env_path: Path = ENV_FILE_PATH,
) -> List[str]:
    """
    Memperbarui variabel .env yang tervalidasi secara atomik serta menyinkronkan os.environ.
    Menolak keras seluruh kunci dalam LOCKED_ENV_KEYS atau di luar allowed_keys.
    """
    if not isinstance(updates, dict):
        return []

    clean_updates: Dict[str, str] = {}
    for key, val in updates.items():
        if val is None:
            continue
        k = str(key).strip()
        if k in LOCKED_ENV_KEYS:
            raise PermissionError(f"Parameter '{k}' dikunci di sisi server dan tidak dapat diubah via web.")
        if k not in allowed_keys:
            raise ValueError(f"Parameter '{k}' tidak termasuk dalam daftar yang diizinkan.")
        clean_updates[k] = _sanitize_env_value(val)

    if not clean_updates:
        return []

    with _ENV_WRITE_LOCK:
        existing_lines: List[str] = []
        if env_path.exists():
            existing_lines = env_path.read_text(encoding="utf-8").splitlines()

        updated_keys = set()
        new_lines: List[str] = []
        for line in existing_lines:
            stripped = line.strip()
            if not stripped or stripped.startswith("#") or "=" not in stripped:
                new_lines.append(line)
                continue
            lhs, _ = stripped.split("=", 1)
            lhs_clean = lhs.strip()
            if lhs_clean in clean_updates:
                new_lines.append(_format_env_line(lhs_clean, clean_updates[lhs_clean]))
                updated_keys.add(lhs_clean)
            else:
                new_lines.append(line)

        for k, v in clean_updates.items():
            if k not in updated_keys:
                new_lines.append(_format_env_line(k, v))

        env_path.parent.mkdir(parents=True, exist_ok=True)
        payload = "\n".join(new_lines) + "\n"
        tmp_path = env_path.with_name(f"{env_path.name}.tmp")
        tmp_path.write_text(payload, encoding="utf-8")
        os.replace(tmp_path, env_path)

        for k, v in clean_updates.items():
            os.environ[k] = v

    return sorted(clean_updates.keys())


def validate_connectivity_updates(raw: Dict[str, Any]) -> Dict[str, str]:
    validated: Dict[str, str] = {}
    for key in CONNECTIVITY_ENV_ALLOWLIST:
        if key not in raw or raw[key] is None:
            continue
        val = _sanitize_env_value(raw[key])
        if key in {"WAZUH_API_URL", "PUBLIC_API_BASE_URL", "LLM_BASE_URL", "LLM_SITE_URL"} and val:
            parsed = urlparse(val)
            if parsed.scheme not in {"http", "https"} or not parsed.netloc:
                raise ValueError(f"{key} harus berupa URL http:// atau https:// yang valid.")
        elif key in {"WAZUH_VERIFY_SSL", "ENABLE_LLM_EXPLAINER"}:
            lowered = val.lower()
            if lowered not in {"true", "false", "1", "0", "yes", "no"}:
                raise ValueError(f"{key} harus bernilai true atau false.")
            val = "true" if lowered in {"true", "1", "yes"} else "false"
        validated[key] = val
    return validated


def get_connectivity_settings(env_path: Path = ENV_FILE_PATH) -> Dict[str, Any]:
    env_map = _read_effective_env_map(env_path)
    verify_raw = env_map.get("WAZUH_VERIFY_SSL", "false").lower()
    llm_enabled_raw = env_map.get("ENABLE_LLM_EXPLAINER", "true").lower()
    # Provider-aware default dari llm_explainer agar UI menampilkan provider & key yang benar
    from backend.llm_explainer import get_llm_public_status

    llm_status = get_llm_public_status()
    return {
        "WAZUH_API_URL": env_map.get("WAZUH_API_URL", ""),
        "WAZUH_API_USER": env_map.get("WAZUH_API_USER", "wazuh-wui"),
        "WAZUH_VERIFY_SSL": verify_raw in {"1", "true", "yes", "on"},
        "WAZUH_MANAGER_TAILSCALE_IP": env_map.get("WAZUH_MANAGER_TAILSCALE_IP", ""),
        "WAZUH_MANAGER_PUBLIC_HOST": env_map.get("WAZUH_MANAGER_PUBLIC_HOST", ""),
        "TELEGRAM_CHAT_ID": env_map.get("TELEGRAM_CHAT_ID", ""),
        "PUBLIC_API_BASE_URL": env_map.get("PUBLIC_API_BASE_URL", ""),
        "ENABLE_LLM_EXPLAINER": llm_enabled_raw not in {"0", "false", "no", "off"},
        "LLM_BASE_URL": env_map.get("LLM_BASE_URL") or llm_status["base_url"],
        "LLM_MODEL": env_map.get("LLM_MODEL") or llm_status["model"],
        "LLM_FALLBACK_MODELS": env_map.get("LLM_FALLBACK_MODELS", ""),
        "LLM_SITE_URL": env_map.get("LLM_SITE_URL", ""),
        "LLM_APP_TITLE": env_map.get("LLM_APP_TITLE", "UEBA Sentinel v3.0"),
        "LLM_PROVIDER_STATUS": llm_status,
    }


def get_env_key_inventory(env_path: Path = ENV_FILE_PATH) -> List[Dict[str, Any]]:
    """Inventaris secret .env dengan kebijakan Zero-Plaintext (hanya fingerprint & masked preview)."""
    env_map = _read_effective_env_map(env_path)
    items: List[Dict[str, Any]] = []
    for meta in ENV_KEY_DEFINITIONS:
        env_var = meta["env_var"]
        raw_val = env_map.get(env_var, "")
        default_val = meta["default_lab_value"]

        if env_var == "UEBA_JWT_SECRET" and not raw_val:
            effective_for_check = get_jwt_secret() if get_app_env() != "public" else ""
        elif not raw_val and default_val and get_app_env() != "public":
            effective_for_check = default_val
        else:
            effective_for_check = raw_val

        is_configured = bool(effective_for_check and not effective_for_check.startswith("YOUR_"))
        is_default_lab = bool(default_val and is_configured and effective_for_check == default_val)

        if not is_configured:
            status_label = "unconfigured"
            masked = "Belum dikonfigurasi"
            fp = "unconfigured"
        elif meta["show_fingerprint_only"]:
            status_label = "default_lab_warning" if is_default_lab else "active"
            fp = sha256_fingerprint(effective_for_check)
            masked = fp
        else:
            status_label = "default_lab_warning" if is_default_lab else "active"
            masked = mask_secret(effective_for_check)
            fp = sha256_fingerprint(effective_for_check)

        items.append(
            {
                "env_var": env_var,
                "label": meta["label"],
                "scope": meta["scope"],
                "status": status_label,
                "is_configured": is_configured,
                "is_default_lab": is_default_lab,
                "mutable_via_ui": bool(meta["mutable_via_ui"]) and not is_public_read_only_locked(),
                "masked_value": masked,
                "fingerprint": fp,
            }
        )
    return items


def update_operational_policies(
    updates: Dict[str, Any],
    rules_path: Path = DEFAULT_RULES_PATH,
) -> Dict[str, Any]:
    """
    Memvalidasi dan memperbarui operational_policies di config/ueba_rules.json,
    lalu memanggil rules_registry.reload() agar berlaku real-time tanpa restart server.
    """
    with _RULES_WRITE_LOCK:
        raw_text = rules_path.read_text(encoding="utf-8")
        doc = json.loads(raw_text)
        policies = dict(doc.get("operational_policies", {}))

        if "benign_guard_max_score" in updates and updates["benign_guard_max_score"] is not None:
            v = float(updates["benign_guard_max_score"])
            if not (10.0 <= v <= 95.0):
                raise ValueError("benign_guard_max_score harus di antara 10.0 dan 95.0.")
            policies["benign_guard_max_score"] = round(v, 2)

        if "high_impact_z_threshold" in updates and updates["high_impact_z_threshold"] is not None:
            v = float(updates["high_impact_z_threshold"])
            if not (1.0 <= v <= 10.0):
                raise ValueError("high_impact_z_threshold harus di antara 1.0 dan 10.0.")
            policies["high_impact_z_threshold"] = round(v, 2)

        if "low_volume_event_threshold" in updates and updates["low_volume_event_threshold"] is not None:
            v_int = int(updates["low_volume_event_threshold"])
            if not (1 <= v_int <= 500):
                raise ValueError("low_volume_event_threshold harus di antara 1 dan 500.")
            policies["low_volume_event_threshold"] = v_int

        if "failed_count_brute_force_threshold" in updates and updates["failed_count_brute_force_threshold"] is not None:
            v_int = int(updates["failed_count_brute_force_threshold"])
            if not (1 <= v_int <= 100):
                raise ValueError("failed_count_brute_force_threshold harus di antara 1 dan 100.")
            policies["failed_count_brute_force_threshold"] = v_int

        if "max_command_line_length" in updates and updates["max_command_line_length"] is not None:
            v_int = int(updates["max_command_line_length"])
            if not (50 <= v_int <= 10000):
                raise ValueError("max_command_line_length harus di antara 50 dan 10000.")
            policies["max_command_line_length"] = v_int

        if "business_hours_range" in updates and updates["business_hours_range"] is not None:
            rng = updates["business_hours_range"]
            if not isinstance(rng, (list, tuple)) or len(rng) != 2:
                raise ValueError("business_hours_range harus berupa tepat 2 angka [jam_mulai, jam_selesai].")
            start_h = float(rng[0])
            end_h = float(rng[1])
            if not (0.0 <= start_h < end_h <= 24.0):
                raise ValueError("Rentang jam kerja tidak valid (wajib 0.0 <= jam_mulai < jam_selesai <= 24.0).")
            policies["business_hours_range"] = [round(start_h, 2), round(end_h, 2)]

        doc["operational_policies"] = policies
        tmp_rules = rules_path.with_name(f"{rules_path.name}.tmp")
        tmp_rules.write_text(json.dumps(doc, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        os.replace(tmp_rules, rules_path)

        if rules_path.resolve() == DEFAULT_RULES_PATH.resolve():
            rules_registry.reload()

    return policies


def build_settings_overview(
    env_path: Path = ENV_FILE_PATH,
    db_path: Path = DB_PATH,
    audit_logs: Optional[List[Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    rules_meta = rules_registry.get_metadata()
    policies = rules_registry.get_policies()
    return {
        "status": "ok",
        "app_env": get_app_env(),
        "read_only_locked": is_public_read_only_locked(),
        "allow_system_reset": is_system_reset_allowed(),
        "locked_server_fields": sorted(LOCKED_ENV_KEYS),
        "operational_policies": policies,
        "rules_metadata": rules_meta,
        "connectivity": get_connectivity_settings(env_path),
        "ui_preferences": get_all_preferences(db_path),
        "audit_logs": audit_logs if audit_logs is not None else [],
    }


def _read_linux_proc_cpu_percent() -> float:
    stat_path = Path("/proc/stat")
    if not stat_path.exists():
        return 0.0
    try:
        def _sample() -> Tuple[int, int]:
            first_line = stat_path.read_text(encoding="utf-8").splitlines()[0]
            parts = [int(x) for x in first_line.split()[1:10]]
            total = sum(parts)
            idle = parts[3] + (parts[4] if len(parts) > 4 else 0)
            return total, idle

        t1, i1 = _sample()
        time.sleep(0.05)
        t2, i2 = _sample()
        dt = t2 - t1
        if dt <= 0:
            return 0.0
        return round((1.0 - ((i2 - i1) / dt)) * 100.0, 2)
    except Exception:
        return 0.0


def _read_linux_proc_meminfo() -> Dict[str, float]:
    out = {
        "ram_used_mb": 0.0,
        "ram_total_mb": 0.0,
        "ram_percent": 0.0,
        "swap_used_mb": 0.0,
        "swap_total_mb": 0.0,
        "swap_percent": 0.0,
    }
    mem_path = Path("/proc/meminfo")
    if not mem_path.exists():
        return out
    try:
        vals: Dict[str, float] = {}
        for line in mem_path.read_text(encoding="utf-8").splitlines():
            if ":" not in line:
                continue
            k, rest = line.split(":", 1)
            num_tok = rest.strip().split()[0]
            vals[k.strip()] = float(num_tok)
        mt = vals.get("MemTotal", 0.0)
        ma = vals.get("MemAvailable", vals.get("MemFree", 0.0))
        st = vals.get("SwapTotal", 0.0)
        sf = vals.get("SwapFree", 0.0)
        if mt > 0:
            ru = max(0.0, mt - ma)
            out["ram_total_mb"] = round(mt / 1024.0, 1)
            out["ram_used_mb"] = round(ru / 1024.0, 1)
            out["ram_percent"] = round((ru / mt) * 100.0, 1)
        if st > 0:
            su = max(0.0, st - sf)
            out["swap_total_mb"] = round(st / 1024.0, 1)
            out["swap_used_mb"] = round(su / 1024.0, 1)
            out["swap_percent"] = round((su / st) * 100.0, 1)
    except Exception:
        pass
    return out


def _read_file_size_mb(path_str: str) -> Optional[float]:
    try:
        p = Path(path_str)
        if p.exists() and p.is_file():
            return round(p.stat().st_size / (1024 * 1024), 2)
    except OSError:
        return None
    return None


def collect_local_host_metrics(
    app_started_at: float,
    db_path: Path = DB_PATH,
) -> Dict[str, Any]:
    """
    Layer-1 Observability: Metrik host backend FastAPI.
    Menggunakan psutil jika tersedia, dengan fallback murni stdlib + Linux /proc jika psutil belum terpasang.
    """
    disk_target = str(SYSTEM_ROOT.anchor or "/")
    if psutil is not None:
        cpu_pct = round(float(psutil.cpu_percent(interval=0.05)), 2)
        cpu_cores = int(psutil.cpu_count(logical=True) or os.cpu_count() or 1)
        vm = psutil.virtual_memory()
        ram_used_mb = round(vm.used / (1024 * 1024), 1)
        ram_total_mb = round(vm.total / (1024 * 1024), 1)
        ram_pct = round(float(vm.percent), 1)
        try:
            swap = psutil.swap_memory()
            swap_used_mb = round(swap.used / (1024 * 1024), 1)
            swap_total_mb = round(swap.total / (1024 * 1024), 1)
            swap_pct = round(float(swap.percent), 1)
        except Exception:
            swap_used_mb, swap_total_mb, swap_pct = 0.0, 0.0, 0.0
        disk = psutil.disk_usage(disk_target)
        disk_used_gb = round(disk.used / (1024 ** 3), 2)
        disk_total_gb = round(disk.total / (1024 ** 3), 2)
        disk_pct = round(float(disk.percent), 1)
    else:
        cpu_pct = _read_linux_proc_cpu_percent()
        cpu_cores = int(os.cpu_count() or 1)
        mem = _read_linux_proc_meminfo()
        ram_used_mb = mem["ram_used_mb"]
        ram_total_mb = mem["ram_total_mb"]
        ram_pct = mem["ram_percent"]
        swap_used_mb = mem["swap_used_mb"]
        swap_total_mb = mem["swap_total_mb"]
        swap_pct = mem["swap_percent"]
        du = shutil.disk_usage(disk_target)
        disk_used_gb = round(du.used / (1024 ** 3), 2)
        disk_total_gb = round(du.total / (1024 ** 3), 2)
        disk_pct = round((du.used / du.total) * 100.0, 1) if du.total > 0 else 0.0

    db_size_mb = round(db_path.stat().st_size / (1024 * 1024), 2) if db_path.exists() else 0.0
    archives_mb = _read_file_size_mb(os.getenv("WAZUH_ARCHIVES_FILE", "/var/ossec/logs/archives/archives.json"))
    alerts_mb = _read_file_size_mb(os.getenv("WAZUH_ALERTS_FILE", "/var/ossec/logs/alerts/alerts.json"))
    host_role = "wazuh_manager" if (archives_mb is not None or Path("/var/ossec/logs/archives").is_dir()) else "ueba_backend"
    uptime_sec = int(max(0, time.time() - float(app_started_at)))

    load_1m: Optional[float] = None
    if hasattr(os, "getloadavg"):
        try:
            load_1m = round(float(os.getloadavg()[0]), 2)
        except OSError:
            load_1m = None

    return {
        "host_name": socket.gethostname(),
        "host_role": host_role,
        "os_family": platform.system().lower(),
        "platform_release": f"{platform.system()} {platform.release()}",
        "python_version": platform.python_version(),
        "cpu_percent": cpu_pct,
        "cpu_cores": cpu_cores,
        "ram_used_mb": ram_used_mb,
        "ram_total_mb": ram_total_mb,
        "ram_percent": ram_pct,
        "swap_used_mb": swap_used_mb,
        "swap_total_mb": swap_total_mb,
        "swap_percent": swap_pct,
        "disk_used_gb": disk_used_gb,
        "disk_total_gb": disk_total_gb,
        "disk_percent": disk_pct,
        "archives_size_mb": archives_mb,
        "alerts_size_mb": alerts_mb,
        "db_size_mb": db_size_mb,
        "uptime_sec": uptime_sec,
        "load_avg_1m": load_1m,
        "collected_at": datetime.now(timezone.utc).replace(microsecond=0).isoformat(),
    }


def summarize_process_inventory(
    normalized_procs: List[Dict[str, Any]],
    ram_total_mb: Optional[float],
    limit: int = 35,
    sort_by: str = "resident",
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]], float]:
    """Mengelompokkan dan mengurutkan daftar proses endpoint/VPS menurut pemakaian RAM atau CPU."""
    app_buckets: Dict[str, Dict[str, Any]] = {}
    tracked_ram_mb = 0.0

    for row in normalized_procs:
        resident_mb = float(row.get("resident_mb") or 0.0)
        vm_size_mb = float(row.get("vm_size_mb") or 0.0)
        cpu_ticks = int(row.get("cpu_ticks") or 0)
        cpu_pct = row.get("cpu_percent")
        tracked_ram_mb += resident_mb
        proc_name = str(row.get("name") or f"pid_{row.get('pid', '?')}").strip()
        cmd = str(row.get("cmd") or "").strip()
        user = str(row.get("user") or "").strip()

        app_key = proc_name.lower()
        grp = app_buckets.get(app_key)
        if grp is None:
            grp = {
                "name": proc_name,
                "instances": 0,
                "total_resident_mb": 0.0,
                "total_vm_size_mb": 0.0,
                "total_cpu_ticks": 0,
                "total_cpu_percent": 0.0 if cpu_pct is not None else None,
                "users": [],
                "sample_cmd": cmd[:240],
            }
            app_buckets[app_key] = grp
        grp["instances"] += 1
        grp["total_resident_mb"] = round(grp["total_resident_mb"] + resident_mb, 1)
        grp["total_vm_size_mb"] = round(grp["total_vm_size_mb"] + vm_size_mb, 1)
        grp["total_cpu_ticks"] += cpu_ticks
        if cpu_pct is not None:
            grp["total_cpu_percent"] = round(float(grp["total_cpu_percent"] or 0.0) + float(cpu_pct), 1)
        if user and user not in grp["users"]:
            grp["users"].append(user)
        if not grp["sample_cmd"] and cmd:
            grp["sample_cmd"] = cmd[:240]

    def _proc_sort_key(r: Dict[str, Any]) -> Tuple[Any, ...]:
        if sort_by == "cpu_time":
            return (float(r.get("cpu_percent") or 0.0), int(r.get("cpu_ticks") or 0), float(r.get("resident_mb") or 0.0))
        if sort_by == "vm_size":
            return (float(r.get("vm_size_mb") or 0.0), float(r.get("resident_mb") or 0.0))
        return (float(r.get("resident_mb") or 0.0), float(r.get("cpu_percent") or 0.0), int(r.get("cpu_ticks") or 0))

    def _app_sort_key(g: Dict[str, Any]) -> Tuple[Any, ...]:
        if sort_by == "cpu_time":
            return (float(g.get("total_cpu_percent") or 0.0), int(g.get("total_cpu_ticks") or 0), float(g.get("total_resident_mb") or 0.0))
        if sort_by == "vm_size":
            return (float(g.get("total_vm_size_mb") or 0.0), float(g.get("total_resident_mb") or 0.0))
        return (float(g.get("total_resident_mb") or 0.0), float(g.get("total_cpu_percent") or 0.0), int(g.get("total_cpu_ticks") or 0))

    sorted_procs = sorted(normalized_procs, key=_proc_sort_key, reverse=True)[:limit]
    top_apps: List[Dict[str, Any]] = []
    for grp in sorted(app_buckets.values(), key=_app_sort_key, reverse=True)[:limit]:
        tot_res = grp["total_resident_mb"]
        grp["total_ram_percent_host"] = (
            round(min(100.0, (tot_res / ram_total_mb) * 100.0), 2)
            if ram_total_mb and ram_total_mb > 0
            else None
        )
        top_apps.append(grp)

    return sorted_procs, top_apps, round(tracked_ram_mb, 1)


def _resolve_posix_uid_name(uid_str: str) -> str:
    clean = str(uid_str or "").strip()
    if not clean:
        return ""
    try:
        import pwd  # type: ignore
        return str(pwd.getpwuid(int(clean)).pw_name)
    except Exception:
        return f"uid_{clean}"


def _decode_proc_hex_ip(hex_ip: str) -> str:
    raw = str(hex_ip or "").strip()
    try:
        if len(raw) == 8:
            b = bytes.fromhex(raw)
            return f"{b[3]}.{b[2]}.{b[1]}.{b[0]}"
        if len(raw) == 32:
            b = bytes.fromhex(raw)
            reordered = b"".join(b[i : i + 4][::-1] for i in range(0, 32, 4))
            return str(ipaddress.IPv6Address(reordered))
    except Exception:
        pass
    return raw or "*"


def _read_linux_stat_total_jiffies(stat_path: Path) -> Optional[int]:
    try:
        first_line = stat_path.read_text(encoding="utf-8", errors="replace").splitlines()[0]
        parts = first_line.split()[1:10]
        return sum(int(x) for x in parts)
    except Exception:
        return None


def _parse_linux_pid_stat(stat_path: Path) -> Optional[Tuple[str, str, str, int, int]]:
    try:
        raw = stat_path.read_text(encoding="utf-8", errors="replace").strip()
        lpar = raw.find("(")
        rpar = raw.rfind(")")
        if lpar == -1 or rpar == -1 or rpar <= lpar:
            return None
        comm = raw[lpar + 1 : rpar].strip()
        rest = raw[rpar + 1 :].split()
        if len(rest) < 13:
            return None
        state = rest[0]
        ppid = rest[1]
        utime = int(rest[11])
        stime = int(rest[12])
        return comm, state, ppid, utime, stime
    except Exception:
        return None


def _collect_linux_proc_processes(
    proc_root: Path = Path("/proc"),
    ram_total_mb: Optional[float] = None,
    cpu_cores: int = 1,
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    """Fallback stdlib murni membaca daftar proses & port LISTEN dari Linux /proc."""
    if not proc_root.is_dir():
        return [], []

    pid_dirs = [p for p in proc_root.iterdir() if p.is_dir() and p.name.isdigit()]
    t1_total = _read_linux_stat_total_jiffies(proc_root / "stat")
    prev_ticks: Dict[str, int] = {}
    if t1_total is not None:
        for pdir in pid_dirs:
            parsed = _parse_linux_pid_stat(pdir / "stat")
            if parsed:
                prev_ticks[pdir.name] = parsed[3] + parsed[4]
        if proc_root == Path("/proc"):
            time.sleep(0.12)
    t2_total = _read_linux_stat_total_jiffies(proc_root / "stat")
    dt_total = (t2_total - t1_total) if (t1_total is not None and t2_total is not None and t2_total > t1_total) else 0

    normalized_procs: List[Dict[str, Any]] = []
    inode_owner: Dict[str, Tuple[str, str]] = {}

    for pdir in pid_dirs:
        pid_str = pdir.name
        parsed = _parse_linux_pid_stat(pdir / "stat")
        if not parsed:
            continue
        comm, state, ppid, utime, stime = parsed
        cur_ticks = utime + stime
        cpu_pct: Optional[float] = None
        if dt_total > 0 and pid_str in prev_ticks:
            dproc = max(0, cur_ticks - prev_ticks[pid_str])
            cpu_pct = round(min(100.0 * max(1, cpu_cores), (dproc / dt_total) * 100.0 * max(1, cpu_cores)), 1)

        rss_kb = 0.0
        vm_kb = 0.0
        user_name = ""
        try:
            for line in (pdir / "status").read_text(encoding="utf-8", errors="replace").splitlines():
                if line.startswith("VmRSS:"):
                    rss_kb = float(line.split(":", 1)[1].strip().split()[0])
                elif line.startswith("VmSize:"):
                    vm_kb = float(line.split(":", 1)[1].strip().split()[0])
                elif line.startswith("Uid:"):
                    uid_tok = line.split(":", 1)[1].strip().split()[0]
                    user_name = _resolve_posix_uid_name(uid_tok)
        except Exception:
            pass

        cmd_str = ""
        try:
            raw_cmd = (pdir / "cmdline").read_bytes()
            if raw_cmd:
                cmd_str = raw_cmd.replace(b"\x00", b" ").decode("utf-8", errors="replace").strip()
        except Exception:
            pass

        rss_mb = round(rss_kb / 1024.0, 1)
        vms_mb = round(vm_kb / 1024.0, 1)
        ram_pct_host = round(min(100.0, (rss_mb / ram_total_mb) * 100.0), 2) if ram_total_mb and ram_total_mb > 0 else None

        normalized_procs.append(
            {
                "pid": pid_str,
                "ppid": ppid,
                "name": comm or f"pid_{pid_str}",
                "user": user_name,
                "state": state,
                "resident_mb": rss_mb,
                "vm_size_mb": vms_mb,
                "ram_percent_host": ram_pct_host,
                "utime": utime,
                "stime": stime,
                "cpu_ticks": cur_ticks,
                "cpu_percent": cpu_pct,
                "cmd": (cmd_str or f"[{comm}]")[:300],
            }
        )

        fd_dir = pdir / "fd"
        try:
            if fd_dir.is_dir():
                for fd_entry in fd_dir.iterdir():
                    try:
                        link_target = os.readlink(fd_entry)
                        if link_target.startswith("socket:[") and link_target.endswith("]"):
                            inode_owner[link_target[8:-1]] = (pid_str, comm)
                    except OSError:
                        continue
        except OSError:
            pass

    ports_list: List[Dict[str, Any]] = []
    seen_ports = set()
    net_specs = (
        ("TCP", proc_root / "net" / "tcp", {"0A"}, "LISTENING"),
        ("TCP", proc_root / "net" / "tcp6", {"0A"}, "LISTENING"),
        ("UDP", proc_root / "net" / "udp", {"07"}, "LISTEN"),
        ("UDP", proc_root / "net" / "udp6", {"07"}, "LISTEN"),
    )
    for proto, net_path, target_states, label_state in net_specs:
        if not net_path.is_file():
            continue
        try:
            lines = net_path.read_text(encoding="utf-8", errors="replace").splitlines()[1:]
        except OSError:
            continue
        for line in lines:
            cols = line.split()
            if len(cols) < 10:
                continue
            local_addr = cols[1]
            st_hex = cols[3].upper()
            if st_hex not in target_states or ":" not in local_addr:
                continue
            ip_hex, port_hex = local_addr.rsplit(":", 1)
            try:
                port_val = int(port_hex, 16)
            except ValueError:
                continue
            if port_val <= 0:
                continue
            ip_val = _decode_proc_hex_ip(ip_hex)
            uid_str = cols[7]
            inode_str = cols[9]
            pid_found, proc_found = inode_owner.get(inode_str, ("", ""))
            proc_display = proc_found or _resolve_posix_uid_name(uid_str)
            pkey = (proto, ip_val, port_val, pid_found)
            if pkey in seen_ports:
                continue
            seen_ports.add(pkey)
            ports_list.append(
                {
                    "protocol": proto,
                    "local_ip": ip_val,
                    "local_port": port_val,
                    "state": label_state,
                    "process": proc_display or "-",
                    "pid": pid_found,
                }
            )
    ports_list.sort(key=lambda x: (x["local_port"], x["protocol"]))
    return normalized_procs, ports_list


def collect_local_host_processes(
    limit: int = 40,
    sort_by: str = "resident",
) -> Dict[str, Any]:
    """Mengambil proses & port aktif VPS manager/backend via psutil atau fallback Linux /proc."""
    host_name = socket.gethostname()
    os_family = platform.system().lower()
    ram_total_mb: Optional[float] = None
    ram_used_mb: Optional[float] = None
    ram_pct: Optional[float] = None
    cpu_cores = int(os.cpu_count() or 1)
    normalized_procs: List[Dict[str, Any]] = []
    ports_list: List[Dict[str, Any]] = []
    source_mode = "psutil_local"
    unit_mode = "psutil"

    if psutil is not None:
        vm = psutil.virtual_memory()
        ram_total_mb = round(vm.total / (1024 * 1024), 1)
        ram_used_mb = round(vm.used / (1024 * 1024), 1)
        ram_pct = round(float(vm.percent), 1)
        cpu_cores = int(psutil.cpu_count(logical=True) or cpu_cores)

        procs_pass1 = []
        for p in psutil.process_iter(["pid"]):
            try:
                p.cpu_percent(None)
                procs_pass1.append(p)
            except Exception:
                continue
        time.sleep(0.12)

        for p in procs_pass1:
            try:
                with p.oneshot():
                    info = p.as_dict(attrs=["pid", "ppid", "name", "username", "status", "memory_info", "cpu_times", "cmdline"])
                    cpu_pct = round(float(p.cpu_percent(None)), 1)
            except Exception:
                continue

            mem_info = info.get("memory_info")
            rss_mb = round(float(getattr(mem_info, "rss", 0) or 0) / (1024 * 1024), 1)
            vms_mb = round(float(getattr(mem_info, "vms", 0) or 0) / (1024 * 1024), 1)
            ctimes = info.get("cpu_times")
            utime_ticks = int(round(float(getattr(ctimes, "user", 0) or 0) * 100))
            stime_ticks = int(round(float(getattr(ctimes, "system", 0) or 0) * 100))
            cmdline = info.get("cmdline") or []
            cmd_str = " ".join(str(part) for part in cmdline).strip() if isinstance(cmdline, list) else str(cmdline or "")
            proc_name = str(info.get("name") or "").strip() or f"pid_{info.get('pid', '?')}"
            ram_pct_host = round(min(100.0, (rss_mb / ram_total_mb) * 100.0), 2) if ram_total_mb and ram_total_mb > 0 else None
            normalized_procs.append(
                {
                    "pid": str(info.get("pid") or ""),
                    "ppid": str(info.get("ppid") or ""),
                    "name": proc_name,
                    "user": str(info.get("username") or "").strip(),
                    "state": str(info.get("status") or "").strip(),
                    "resident_mb": rss_mb,
                    "vm_size_mb": vms_mb,
                    "ram_percent_host": ram_pct_host,
                    "utime": utime_ticks,
                    "stime": stime_ticks,
                    "cpu_ticks": utime_ticks + stime_ticks,
                    "cpu_percent": cpu_pct,
                    "cmd": (cmd_str or proc_name)[:300],
                }
            )

        pid_names = {row["pid"]: row["name"] for row in normalized_procs}
        try:
            seen_ports = set()
            for conn in psutil.net_connections(kind="inet"):
                laddr = getattr(conn, "laddr", None)
                if not laddr:
                    continue
                ip_val = str(getattr(laddr, "ip", "") or "*")
                port_val = int(getattr(laddr, "port", 0) or 0)
                st_val = str(getattr(conn, "status", "") or "").upper()
                if st_val != "LISTEN":
                    continue
                proto = "TCP" if conn.type == socket.SOCK_STREAM else "UDP"
                pid_str = str(conn.pid or "")
                key = (proto, ip_val, port_val, pid_str)
                if key in seen_ports:
                    continue
                seen_ports.add(key)
                ports_list.append(
                    {
                        "protocol": proto,
                        "local_ip": ip_val,
                        "local_port": port_val,
                        "state": "LISTENING",
                        "process": pid_names.get(pid_str, "-"),
                        "pid": pid_str,
                    }
                )
            ports_list.sort(key=lambda x: x["local_port"])
        except Exception:
            ports_list = []
    else:
        source_mode = "procfs_local"
        unit_mode = "procfs"
        mem = _read_linux_proc_meminfo()
        if mem.get("ram_total_mb", 0.0) > 0:
            ram_total_mb = mem["ram_total_mb"]
            ram_used_mb = mem["ram_used_mb"]
            ram_pct = mem["ram_percent"]
        normalized_procs, ports_list = _collect_linux_proc_processes(
            proc_root=Path("/proc"),
            ram_total_mb=ram_total_mb,
            cpu_cores=cpu_cores,
        )

    sorted_procs, top_apps, tracked_ram_mb = summarize_process_inventory(
        normalized_procs,
        ram_total_mb=ram_total_mb,
        limit=limit,
        sort_by=sort_by,
    )
    return {
        "configured": True,
        "connected": True,
        "source": source_mode,
        "wazuh_numeric_id": "local",
        "agent": {
            "wazuh_numeric_id": "local",
            "agent_name": host_name,
            "ip_address": "VPS Lokal (Backend + Wazuh Manager)",
            "wazuh_status": "active",
            "is_online": True,
            "os_family": os_family,
            "cpu_cores": cpu_cores,
            "ram_total_mb": ram_total_mb,
            "ram_used_mb": ram_used_mb,
            "ram_percent": ram_pct,
        },
        "sort_by": sort_by,
        "total_processes": len(normalized_procs),
        "tracked_processes_ram_mb": tracked_ram_mb,
        "resident_unit_detected": unit_mode,
        "scan_time": datetime.now(timezone.utc).replace(microsecond=0).isoformat(),
        "top_applications": top_apps,
        "processes": sorted_procs,
        "ports": ports_list[:50],
        "detail": f"Menampilkan {len(sorted_procs)} dari {len(normalized_procs)} proses aktif VPS {host_name} ({unit_mode}).",
    }


def _parse_iso_age_seconds(iso_text: Optional[str]) -> Optional[int]:
    if not iso_text:
        return None
    try:
        dt = datetime.fromisoformat(str(iso_text).replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return max(0, int((datetime.now(timezone.utc) - dt).total_seconds()))
    except Exception:
        return None


def evaluate_resource_alerts(
    local_backend: Dict[str, Any],
    heartbeats: List[Dict[str, Any]],
) -> List[Dict[str, Any]]:
    """Menilai kondisi kesehatan kapasitas VM untuk peringatan Day-2 Observability."""
    alerts: List[Dict[str, Any]] = []

    def _check_node(node: Dict[str, Any], host_label: str, check_staleness: bool = False) -> None:
        ram_pct = node.get("ram_percent")
        if isinstance(ram_pct, (int, float)) and ram_pct >= 85.0:
            alerts.append(
                {
                    "level": "CRITICAL" if ram_pct >= 93.0 else "WARNING",
                    "host_name": host_label,
                    "metric": "ram_percent",
                    "value": ram_pct,
                    "threshold": 85.0,
                    "message": f"Pemakaian RAM pada {host_label} mencapai {ram_pct:.1f}% (>= 85%).",
                }
            )
        swap_pct = node.get("swap_percent")
        if isinstance(swap_pct, (int, float)) and swap_pct >= 60.0:
            alerts.append(
                {
                    "level": "WARNING",
                    "host_name": host_label,
                    "metric": "swap_percent",
                    "value": swap_pct,
                    "threshold": 60.0,
                    "message": f"Penggunaan Swap pada {host_label} mencapai {swap_pct:.1f}% (>= 60%).",
                }
            )
        disk_pct = node.get("disk_percent")
        if isinstance(disk_pct, (int, float)) and disk_pct >= 85.0:
            alerts.append(
                {
                    "level": "CRITICAL" if disk_pct >= 92.0 else "WARNING",
                    "host_name": host_label,
                    "metric": "disk_percent",
                    "value": disk_pct,
                    "threshold": 85.0,
                    "message": f"Kapasitas Disk pada {host_label} mencapai {disk_pct:.1f}% (>= 85%).",
                }
            )
        arch_mb = node.get("archives_size_mb")
        if isinstance(arch_mb, (int, float)) and arch_mb >= 2048.0:
            alerts.append(
                {
                    "level": "WARNING",
                    "host_name": host_label,
                    "metric": "archives_size_mb",
                    "value": arch_mb,
                    "threshold": 2048.0,
                    "message": f"File log Wazuh archives.json pada {host_label} berukuran {arch_mb:.1f} MB (>= 2048 MB).",
                }
            )
        if check_staleness:
            age_s = _parse_iso_age_seconds(node.get("reported_at"))
            if age_s is not None and age_s > 180:
                alerts.append(
                    {
                        "level": "WARNING",
                        "host_name": host_label,
                        "metric": "heartbeat_stale_sec",
                        "value": age_s,
                        "threshold": 180,
                        "message": f"Heartbeat host {host_label} terakhir masuk {age_s} detik lalu (> 180 detik).",
                    }
                )

    if local_backend:
        _check_node(local_backend, f"{local_backend.get('host_name', 'UEBA Backend')} (Backend)", check_staleness=False)

    for hb in heartbeats:
        hb["age_seconds"] = _parse_iso_age_seconds(hb.get("reported_at"))
        is_sys_5m = str(hb.get("reported_by") or "") == "syscollector_5m"
        hb["is_stale"] = False if is_sys_5m else bool(hb["age_seconds"] is not None and hb["age_seconds"] > 180)
        _check_node(hb, str(hb.get("host_name", "unknown")), check_staleness=(not is_sys_5m))

    return alerts
