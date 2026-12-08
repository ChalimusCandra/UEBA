"""
TAHAP 1 (v3.0): Wazuh Server REST API Connector (Port 55000) dengan Manajemen Token JWT Otomatis
dan Graceful Offline Fallback ke inventaris SQLite saat VM Wazuh Manager dimatikan.
"""

import os
import re
import threading
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
import requests
import urllib3
from dotenv import load_dotenv

from backend.database import DB_PATH, prune_stale_live_agents, resolve_live_agent_status, upsert_agent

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

    def _request_json(
        self,
        method: str,
        endpoint: str,
        params: Optional[Dict[str, Any]] = None,
        json_body: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        url, _, _, verify_ssl = self._get_config()
        resp = None
        for force_refresh in (False, True):
            token = self._obtain_jwt(force_refresh=force_refresh)
            headers = {"Authorization": f"Bearer {token}"}
            resp = requests.request(
                method,
                f"{url}{endpoint}",
                headers=headers,
                params=params,
                json=json_body,
                verify=verify_ssl,
                timeout=self.timeout,
            )
            if resp.status_code != 401:
                break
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
                raw_status = str(ag.get("status") or "disconnected").lower()
                keepalive = ag.get("lastKeepAlive")
                keepalive_str = str(keepalive) if keepalive else None
                status, is_on, _ = resolve_live_agent_status(raw_status, keepalive_str)

                if is_on:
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
                    last_keepalive=keepalive_str,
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

    def test_connection(self) -> Dict[str, Any]:
        """Menguji autentikasi JWT langsung ke Wazuh Server REST API (:55000) secara real-time."""
        url, user, _, _ = self._get_config()
        if not self.is_configured():
            return {
                "connected": False,
                "wazuh_api_url": url,
                "wazuh_api_user": user,
                "latency_ms": None,
                "manager_version": None,
                "running_daemons": 0,
                "detail": "WAZUH_API_PASS belum dikonfigurasi di .env.",
            }

        t0 = time.perf_counter()
        try:
            self._obtain_jwt(force_refresh=True)
            status_payload = self._request_json("GET", "/manager/status")
            status_items = status_payload.get("data", {}).get("affected_items", [])
            daemons = status_items[0] if status_items and isinstance(status_items[0], dict) else {}
            running_cnt = sum(1 for v in daemons.values() if str(v).lower() == "running")

            manager_version = None
            try:
                info_payload = self._request_json("GET", "/manager/info")
                info_items = info_payload.get("data", {}).get("affected_items", [])
                if info_items and isinstance(info_items[0], dict):
                    manager_version = info_items[0].get("version")
            except Exception:
                manager_version = None

            elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 1)
            return {
                "connected": True,
                "wazuh_api_url": url,
                "wazuh_api_user": user,
                "latency_ms": elapsed_ms,
                "manager_version": manager_version,
                "running_daemons": running_cnt,
                "daemons": daemons,
                "detail": f"Terhubung ke Wazuh Manager {manager_version or ''} ({elapsed_ms} ms, {running_cnt} daemon aktif).".strip(),
            }
        except Exception as exc:
            elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 1)
            err_msg = str(exc).strip().replace("\n", " ")[:160]
            return {
                "connected": False,
                "wazuh_api_url": url,
                "wazuh_api_user": user,
                "latency_ms": elapsed_ms,
                "manager_version": None,
                "running_daemons": 0,
                "detail": f"Gagal terhubung ke {url}: {exc.__class__.__name__} ({err_msg})",
            }

    def fetch_observability_snapshot(self, max_agents: int = 25) -> Dict[str, Any]:
        """
        Layer-1 Observability (Zero Extra Agent Installation):
        Mengambil status daemon Wazuh Manager + spesifikasi hardware/OS Syscollector
        per agent langsung dari Wazuh REST API (:55000).
        """
        url, _, _, _ = self._get_config()
        if not self.is_configured():
            return {
                "configured": False,
                "connected": False,
                "wazuh_api_url": url,
                "manager": {},
                "syscollector_agents": [],
                "detail": "WAZUH_API_PASS belum dikonfigurasi; data Layer-1 Wazuh tidak tersedia.",
            }

        try:
            status_payload = self._request_json("GET", "/manager/status")
            status_items = status_payload.get("data", {}).get("affected_items", [])
            daemons = status_items[0] if status_items and isinstance(status_items[0], dict) else {}

            info: Dict[str, Any] = {}
            try:
                info_payload = self._request_json("GET", "/manager/info")
                info_items = info_payload.get("data", {}).get("affected_items", [])
                if info_items and isinstance(info_items[0], dict):
                    info = info_items[0]
            except Exception:
                info = {}

            agents_payload = self._request_json("GET", "/agents", params={"limit": 500})
            raw_agents = agents_payload.get("data", {}).get("affected_items", [])
            syscollector_agents: List[Dict[str, Any]] = []

            for ag in raw_agents:
                num_id = str(ag.get("id", "")).strip()
                if not num_id or num_id == "000":
                    continue
                if len(syscollector_agents) >= max_agents:
                    break

                ag_name = str(ag.get("name") or num_id).strip()
                ag_keepalive = ag.get("lastKeepAlive")
                ag_status, ag_online, _ = resolve_live_agent_status(
                    ag.get("status"),
                    str(ag_keepalive) if ag_keepalive else None,
                )
                ag_ip = str(ag.get("ip") or ag.get("registerIP") or "127.0.0.1")
                groups = ag.get("group") or []
                os_family = self._normalize_os(ag.get("os") or {}, groups=groups if isinstance(groups, list) else [])

                hw: Dict[str, Any] = {}
                sys_os: Dict[str, Any] = {}
                try:
                    hw_res = self._request_json("GET", f"/syscollector/{num_id}/hardware")
                    hw_items = hw_res.get("data", {}).get("affected_items", [])
                    if hw_items and isinstance(hw_items[0], dict):
                        hw = hw_items[0]
                except Exception:
                    hw = {}

                try:
                    os_res = self._request_json("GET", f"/syscollector/{num_id}/os")
                    os_items = os_res.get("data", {}).get("affected_items", [])
                    if os_items and isinstance(os_items[0], dict):
                        sys_os = os_items[0]
                except Exception:
                    sys_os = {}

                cpu_obj = hw.get("cpu") if isinstance(hw.get("cpu"), dict) else {}
                ram_obj = hw.get("ram") if isinstance(hw.get("ram"), dict) else {}
                ram_total_kb = ram_obj.get("total")
                ram_free_kb = ram_obj.get("free")
                ram_usage_pct = ram_obj.get("usage")
                ram_total_mb = round(float(ram_total_kb) / 1024.0, 1) if isinstance(ram_total_kb, (int, float)) else None
                ram_free_mb = round(float(ram_free_kb) / 1024.0, 1) if isinstance(ram_free_kb, (int, float)) else None
                ram_used_mb = (
                    round(ram_total_mb - ram_free_mb, 1)
                    if ram_total_mb is not None and ram_free_mb is not None
                    else None
                )
                if ram_usage_pct is None and ram_total_mb and ram_used_mb is not None and ram_total_mb > 0:
                    ram_usage_pct = round((ram_used_mb / ram_total_mb) * 100.0, 1)

                os_raw = ag.get("os") if isinstance(ag.get("os"), dict) else {}
                os_label = " ".join(
                    p
                    for p in [
                        str(sys_os.get("os", {}).get("name") if isinstance(sys_os.get("os"), dict) else os_raw.get("name") or "").strip(),
                        str(sys_os.get("os", {}).get("version") if isinstance(sys_os.get("os"), dict) else os_raw.get("version") or "").strip(),
                    ]
                    if p
                ).strip() or os_family.upper()

                syscollector_agents.append(
                    {
                        "wazuh_numeric_id": num_id,
                        "agent_name": ag_name,
                        "ip_address": ag_ip,
                        "wazuh_status": ag_status,
                        "is_online": ag_online,
                        "os_family": os_family,
                        "os_label": os_label,
                        "architecture": sys_os.get("architecture") or os_raw.get("arch"),
                        "cpu_name": cpu_obj.get("name"),
                        "cpu_cores": cpu_obj.get("cores"),
                        "cpu_mhz": cpu_obj.get("mhz"),
                        "ram_total_mb": ram_total_mb,
                        "ram_free_mb": ram_free_mb,
                        "ram_used_mb": ram_used_mb,
                        "ram_percent": float(ram_usage_pct) if isinstance(ram_usage_pct, (int, float)) else None,
                        "board_serial": hw.get("board_serial"),
                        "syscollector_scan_time": (hw.get("scan") or {}).get("time") if isinstance(hw.get("scan"), dict) else None,
                        "syscollector_available": bool(hw or sys_os),
                    }
                )

            return {
                "configured": True,
                "connected": True,
                "wazuh_api_url": url,
                "manager": {
                    "version": info.get("version"),
                    "type": info.get("type"),
                    "max_agents": info.get("max_agents"),
                    "daemons": daemons,
                    "running_daemons": sum(1 for v in daemons.values() if str(v).lower() == "running"),
                    "total_daemons": len(daemons),
                },
                "syscollector_agents": syscollector_agents,
                "detail": f"Observability Wazuh API aktif ({len(syscollector_agents)} endpoint Syscollector).",
            }
        except Exception as exc:
            err_msg = str(exc).strip().replace("\n", " ")[:150]
            return {
                "configured": True,
                "connected": False,
                "wazuh_api_url": url,
                "manager": {},
                "syscollector_agents": [],
                "detail": f"Gagal mengambil metrik Wazuh API ({url}): {exc.__class__.__name__} ({err_msg})",
            }

    def provision_agent_key(self, agent_name: str, group_name: Optional[str] = None) -> Dict[str, Any]:
        """
        Mendaftarkan agent (atau mengambil ID yang sudah ada) via Wazuh REST API (:55000),
        memasukkannya ke grup OS, dan mengembalikan Per-Agent Unique Key (Base64) sehingga
        endpoint baru bisa langsung terhubung via port 1514 tanpa membuka port 1515/authd.
        """
        clean_name = str(agent_name or "").strip()
        clean_group = str(group_name or "").strip()
        if not clean_name:
            return {"provisioned": False, "agent_id": None, "agent_key": "", "reason": "empty_agent_name"}
        if not self.is_configured():
            return {"provisioned": False, "agent_id": None, "agent_key": "", "reason": "wazuh_api_not_configured"}

        try:
            agents_payload = self._request_json("GET", "/agents", params={"limit": 500})
            items: List[Dict[str, Any]] = agents_payload.get("data", {}).get("affected_items", []) or []
            existing = next(
                (
                    ag
                    for ag in items
                    if str(ag.get("id", "")).strip() != "000"
                    and str(ag.get("name", "")).strip() == clean_name
                ),
                None,
            )

            agent_id = ""
            agent_key = ""
            reused = False
            existing_groups: List[str] = []

            if existing is not None:
                agent_id = str(existing.get("id") or "").strip()
                reused = True
                raw_groups = existing.get("group") or []
                if isinstance(raw_groups, list):
                    existing_groups = [str(g).strip() for g in raw_groups]
            else:
                created = self._request_json("POST", "/agents", json_body={"name": clean_name})
                cdata = created.get("data") or {}
                if isinstance(cdata, dict):
                    agent_id = str(cdata.get("id") or "").strip()
                    agent_key = str(cdata.get("key") or "").strip()

            if agent_id and not agent_key:
                key_payload = self._request_json("GET", f"/agents/{agent_id}/key")
                kdata = key_payload.get("data") or {}
                kitems = kdata.get("affected_items") if isinstance(kdata, dict) else None
                if isinstance(kitems, list) and kitems and isinstance(kitems[0], dict):
                    agent_key = str(kitems[0].get("key") or "").strip()
                elif isinstance(kdata, dict):
                    agent_key = str(kdata.get("key") or "").strip()

            if not agent_id or not re.fullmatch(r"[A-Za-z0-9+/=]{16,512}", agent_key):
                return {
                    "provisioned": False,
                    "agent_id": agent_id or None,
                    "agent_key": "",
                    "reason": "invalid_or_empty_agent_key",
                }

            group_assigned = False
            if clean_group:
                if clean_group in existing_groups:
                    group_assigned = True
                else:
                    try:
                        self._request_json("PUT", f"/agents/{agent_id}/group/{clean_group}")
                        group_assigned = True
                    except Exception:
                        try:
                            self._request_json("POST", "/groups", json_body={"group_id": clean_group})
                            self._request_json("PUT", f"/agents/{agent_id}/group/{clean_group}")
                            group_assigned = True
                        except Exception:
                            group_assigned = False

            return {
                "provisioned": True,
                "agent_id": agent_id,
                "agent_key": agent_key,
                "reused_existing": reused,
                "group_assigned": group_assigned,
            }
        except Exception as exc:
            err_msg = str(exc).strip().replace("\n", " ")[:160]
            return {
                "provisioned": False,
                "agent_id": None,
                "agent_key": "",
                "reason": f"{exc.__class__.__name__}: {err_msg}",
            }

    def delete_agent(self, agent_name: str) -> Dict[str, Any]:
        """
        Mencabut pendaftaran agent pada Wazuh Manager REST API (:55000).
        Tidak pernah menghapus node Manager '000'. Membedakan antara Manager offline vs penolakan API eksplisit.
        """
        clean_name = str(agent_name or "").strip()
        if not clean_name or clean_name == "000":
            return {
                "wazuh_connected": False,
                "deleted_from_wazuh": False,
                "error": True,
                "detail": "ID agent tidak valid untuk dihapus di Wazuh Manager.",
            }

        url, _, _, _ = self._get_config()
        if not self.is_configured():
            return {
                "wazuh_connected": False,
                "deleted_from_wazuh": False,
                "offline_fallback": True,
                "detail": "Wazuh API belum dikonfigurasi; penghapusan hanya dilakukan pada SQLite lokal.",
            }

        try:
            agents_payload = self._request_json("GET", "/agents", params={"limit": 500})
        except Exception as exc:
            err_msg = str(exc).strip().replace("\n", " ")[:150]
            return {
                "wazuh_connected": False,
                "deleted_from_wazuh": False,
                "offline_fallback": True,
                "detail": f"Wazuh Manager ({url}) sedang tidak terjangkau ({exc.__class__.__name__}: {err_msg}); hanya catatan SQLite lokal yang dihapus.",
            }

        items: List[Dict[str, Any]] = agents_payload.get("data", {}).get("affected_items", [])
        target = next(
            (
                ag
                for ag in items
                if str(ag.get("id") or "") != "000"
                and (
                    str(ag.get("name") or "").strip().lower() == clean_name.lower()
                    or str(ag.get("id") or "").strip() == clean_name
                )
            ),
            None,
        )
        if target is None:
            return {
                "wazuh_connected": True,
                "deleted_from_wazuh": False,
                "not_found_in_wazuh": True,
                "detail": f"Agent '{clean_name}' sudah tidak ada di Wazuh Manager; membersihkan SQLite lokal.",
            }

        num_id = str(target.get("id") or "").strip()
        try:
            del_res = self._request_json(
                "DELETE",
                "/agents",
                params={"agents_list": num_id, "status": "all", "older_than": "0s"},
            )
            data_obj = del_res.get("data") or {}
            affected = int(data_obj.get("total_affected_items") or 0)
            failed = data_obj.get("failed_items") or []
            if affected >= 1 or not failed:
                return {
                    "wazuh_connected": True,
                    "deleted_from_wazuh": True,
                    "wazuh_numeric_id": num_id,
                    "detail": f"Agent ID {num_id} ({clean_name}) berhasil dihapus dari Wazuh Manager.",
                }
            return {
                "wazuh_connected": True,
                "deleted_from_wazuh": False,
                "error": True,
                "detail": f"Wazuh Manager menolak penghapusan agent ID {num_id}: {str(failed)[:160]}",
            }
        except Exception as exc:
            err_msg = str(exc).strip().replace("\n", " ")[:160]
            return {
                "wazuh_connected": True,
                "deleted_from_wazuh": False,
                "error": True,
                "detail": f"Gagal menghapus agent ID {num_id} di Wazuh Manager: {exc.__class__.__name__} ({err_msg})",
            }


wazuh_connector = WazuhAPIConnector()
