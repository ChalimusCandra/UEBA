"""
TAHAP 1 (v3.0): Wazuh Server REST API Connector (Port 55000) dengan Manajemen Token JWT Otomatis
dan Graceful Offline Fallback ke inventaris SQLite saat VM Wazuh Manager dimatikan.
"""

import os
import threading
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
import requests
import urllib3
from dotenv import load_dotenv

from backend.database import DB_PATH, prune_stale_live_agents, upsert_agent

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

SYSTEM_ROOT = Path(__file__).resolve().parents[1]


class WazuhAPIConnector:
    """Konektor HTTPS JWT untuk Wazuh Server REST API (:55000) dengan fallback offline aman."""

    def __init__(self, timeout: float = 8.0):
        self.timeout = timeout
        self._lock = threading.RLock()
        self._jwt_token: Optional[str] = None
        self._jwt_expiry: float = 0.0
        self._jwt_config_key: Optional[Tuple[str, str]] = None

    def _get_config(self) -> Tuple[str, str, str, bool]:
        load_dotenv(SYSTEM_ROOT / ".env", override=True)
        url = os.getenv("WAZUH_API_URL", "https://127.0.0.1:55000").strip().rstrip("/")
        user = os.getenv("WAZUH_API_USER", "wazuh-wui").strip()
        password = os.getenv("WAZUH_API_PASS", "").strip()
        verify_ssl = os.getenv("WAZUH_VERIFY_SSL", "false").strip().lower() in {"1", "true", "yes"}
        if password.startswith("YOUR_"):
            password = ""
        return url, user, password, verify_ssl

    def is_configured(self) -> bool:
        url, user, password, _ = self._get_config()
        return bool(url and user and password)

    def _obtain_jwt(self, force_refresh: bool = False) -> str:
        with self._lock:
            now = time.time()
            url, user, password, verify_ssl = self._get_config()
            cfg_key = (url, user)
            if not force_refresh and self._jwt_token and self._jwt_config_key == cfg_key and now < self._jwt_expiry:
                return self._jwt_token

            if not password:
                raise RuntimeError("WAZUH_API_PASS belum dikonfigurasi pada berkas .env.")

            resp = requests.post(
                f"{url}/security/user/authenticate",
                params={"raw": "true"},
                auth=(user, password),
                verify=verify_ssl,
                timeout=self.timeout,
            )
            resp.raise_for_status()
            token = resp.text.strip()
            if not token:
                raise RuntimeError("Wazuh API mengembalikan token JWT kosong.")

            self._jwt_token = token
            self._jwt_config_key = cfg_key
            # Default Wazuh JWT TTL = 900s; refresh otomatis 60s sebelum kedaluwarsa
            self._jwt_expiry = now + 840.0
            return token

    def _request_json(self, method: str, endpoint: str, params: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        url, _, _, verify_ssl = self._get_config()
        token = self._obtain_jwt(force_refresh=False)
        headers = {"Authorization": f"Bearer {token}"}
        resp = requests.request(
            method,
            f"{url}{endpoint}",
            headers=headers,
            params=params,
            verify=verify_ssl,
            timeout=self.timeout,
        )
        if resp.status_code == 401:
            token = self._obtain_jwt(force_refresh=True)
            headers = {"Authorization": f"Bearer {token}"}
            resp = requests.request(
                method,
                f"{url}{endpoint}",
                headers=headers,
                params=params,
                verify=verify_ssl,
                timeout=self.timeout,
            )
        resp.raise_for_status()
        return resp.json()

    @staticmethod
    def _normalize_os(raw_os: Dict[str, Any], groups: Optional[List[str]] = None) -> str:
        platform = str(raw_os.get("platform") or raw_os.get("name") or raw_os.get("uname") or "").lower()
        if "darwin" in platform or "macos" in platform or "mac os" in platform:
            return "macos"
        if "win" in platform:
            return "windows"
        if platform:
            return "linux"
        grp_joined = " ".join(str(g).lower() for g in (groups or []))
        if "darwin" in grp_joined or "mac" in grp_joined:
            return "macos"
        if "win" in grp_joined:
            return "windows"
        return "linux"

    def fetch_and_sync_agents(self, db_path: Path = DB_PATH) -> Dict[str, Any]:
        """Menarik daftar agent live dari Wazuh API (:55000) dan menyinkronkannya ke tabel SQLite agents."""
        url, _, _, _ = self._get_config()
        if not self.is_configured():
            return {
                "wazuh_connected": False,
                "source": "sqlite_fallback",
                "wazuh_api_url": url,
                "synced_count": 0,
                "synced_agents": [],
                "detail": "WAZUH_API_PASS belum dikonfigurasi; menggunakan inventaris SQLite lokal.",
            }

        try:
            payload = self._request_json("GET", "/agents", params={"limit": 500})
            items: List[Dict[str, Any]] = payload.get("data", {}).get("affected_items", [])
            synced_names: List[str] = []
            online_count = 0
            offline_count = 0
            for ag in items:
                # Lewati entri Wazuh Manager sendiri (id == '000')
                if str(ag.get("id", "")) == "000":
                    continue
                name = str(ag.get("name") or ag.get("id")).strip()
                groups = ag.get("group") or []
                os_t = self._normalize_os(ag.get("os") or {}, groups=groups if isinstance(groups, list) else [])
                default_grp = "macos-group" if os_t == "macos" else ("linux-group" if os_t == "linux" else "windows-group")
                grp_name = str(groups[0]) if isinstance(groups, list) and groups else default_grp
                ip_addr = str(ag.get("ip") or ag.get("registerIP") or "127.0.0.1")
                status = str(ag.get("status") or "disconnected").lower()
                keepalive = ag.get("lastKeepAlive")

                if status == "active":
                    online_count += 1
                else:
                    offline_count += 1

                upsert_agent(
                    agent_id=name,
                    agent_name=name,
                    os_type=os_t,
                    ip_address=ip_addr,
                    group_name=grp_name,
                    wazuh_status=status,
                    last_keepalive=str(keepalive) if keepalive else None,
                    agent_source="wazuh_live",
                    db_path=db_path,
                )
                synced_names.append(name)

            prune_stale_live_agents(synced_names, db_path=db_path)

            synced = len(synced_names)
            if synced > 0:
                detail_msg = (
                    f"Sinkronisasi real-time Wazuh API ({url}) · "
                    f"{synced} agent nyata ({online_count} ON, {offline_count} OFF)."
                )
            else:
                detail_msg = (
                    f"Terhubung ke Wazuh API ({url}), namun belum ada agent endpoint nyata "
                    "yang terdaftar di Wazuh Manager."
                )

            return {
                "wazuh_connected": True,
                "source": "wazuh_rest_api",
                "wazuh_api_url": url,
                "synced_count": synced,
                "online_count": online_count,
                "offline_count": offline_count,
                "synced_agents": synced_names,
                "detail": detail_msg,
            }
        except Exception as exc:
            err_msg = str(exc).strip().replace("\n", " ")[:140]
            return {
                "wazuh_connected": False,
                "source": "sqlite_fallback",
                "wazuh_api_url": url,
                "synced_count": 0,
                "synced_agents": [],
                "detail": f"Gagal menghubungi Wazuh API ({url}): {exc.__class__.__name__} ({err_msg}). Fallback ke SQLite.",
            }


wazuh_connector = WazuhAPIConnector()
