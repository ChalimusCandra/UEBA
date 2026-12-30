"""
Unit & Integration Test: Auto-Heartbeat Resource VM di Web Deployer / OTT Bundle.
Memverifikasi:
1. Endpoint publik GET /api/v1/agents/heartbeat-script/{linux|windows} (LF-only Linux, no-store, zero secret).
2. Linux OTT dengan include_heartbeat=True: preview memakai placeholder, konsumsi OTT menerbitkan key unik
   host_metrics_only, audit log tanpa plaintext key, replay OTT -> 410, key diterima di host-metrics (200)
   & ditolak di detect/evaluate (403).
3. Windows OTT dengan include_heartbeat=True: ACL ketat SYSTEM/Admin, UTF-8 tanpa BOM, Scheduled Task
   persisten -LoopSeconds 60 (bebas noise Sysmon 4688), dan uninstall membersihkan task + direktori.
4. Konsumsi ulang OTT untuk agent_name yang sama mencabut key lama (tidak menumpuk).
5. delete_agent_safely() mencabut key hb-auto:<agent_name> sehingga tidak lagi sah (401).
6. include_heartbeat=False tidak memasang heartbeat dan tidak menerbitkan key.
7. GET /api/v1/agents/deploy-script?include_heartbeat=true mengembalikan preview placeholder tanpa membakar key.
"""

from __future__ import annotations

import os
import re
import sys
import tempfile
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient

ROOT_DIR = Path(__file__).resolve().parents[1]
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from backend import database as db_mod
from backend import main as main_mod
from backend.auth_service import jwt_manager
from backend.deploy_generator import (
    HEARTBEAT_KEY_PLACEHOLDER,
    OneTimeDeployTokenStore,
    render_linux_uninstall_command,
    render_windows_uninstall_command,
)

SVC_KEY_RE = re.compile(r'UEBA_METRICS_API_KEY="(ueba_svc_[A-Za-z0-9_-]+)"')


def _make_deploy_headers() -> dict[str, str]:
    tok_info = jwt_manager.create_access_token(
        username="deployer_test",
        role="deploy_operator",
        display_name="Deployer Test",
    )
    return {"Authorization": f"Bearer {tok_info['access_token']}"}


def _metrics_payload(host_name: str) -> dict:
    return {
        "host_name": host_name,
        "host_role": "endpoint",
        "agent_id": host_name,
        "cpu_percent": 12.5,
        "cpu_cores": 4,
        "ram_used_mb": 1024.0,
        "ram_total_mb": 4096.0,
        "ram_percent": 25.0,
        "swap_used_mb": 0.0,
        "swap_total_mb": 2048.0,
        "swap_percent": 0.0,
        "disk_used_gb": 15.0,
        "disk_total_gb": 100.0,
        "disk_percent": 15.0,
        "uptime_seconds": 3600,
    }


def _evaluate_payload(agent_id: str) -> dict:
    return {
        "host": agent_id,
        "agent_id": agent_id,
        "os_type": "linux",
        "user": "sim_lin_u01",
        "timestamp": "2026-12-30T10:00:00+08:00",
        "features": {
            "total_events": 10,
            "ssh_logon_count": 1,
            "sudo_exec_count": 0,
            "failed_auth_count": 0,
            "off_hours_events": 0,
            "is_weekend": 0,
            "avg_hour": 10.5,
            "unique_commands": 4,
            "command_diversity": 0.4,
            "unique_targets": 2,
            "shell_recon_count": 0,
            "sensitive_file_access_count": 0,
            "temp_exec_count": 0,
            "persistence_or_mod_count": 0,
            "network_transfer_count": 0,
            "archive_or_script_count": 0,
            "privilege_ratio": 0.0,
            "suspicious_exec_ratio": 0.0,
        },
    }


def test_heartbeat_script_endpoints() -> None:
    client = TestClient(main_mod.app)

    r_lin = client.get("/api/v1/agents/heartbeat-script/linux")
    assert r_lin.status_code == 200, r_lin.text
    assert "no-store" in r_lin.headers.get("cache-control", "")
    assert "\r" not in r_lin.text, "Skrip Linux wajib LF-only agar bebas error 'bash\\r'"
    assert "ueba_svc_" not in r_lin.text
    assert "/api/v1/system/host-metrics" in r_lin.text

    r_win = client.get("/api/v1/agents/heartbeat-script/windows")
    assert r_win.status_code == 200, r_win.text
    assert "no-store" in r_win.headers.get("cache-control", "")
    assert "ueba_svc_" not in r_win.text
    assert "-LoopSeconds" in r_win.text or "LoopSeconds" in r_win.text

    r_bad = client.get("/api/v1/agents/heartbeat-script/macos")
    assert r_bad.status_code == 422


def test_ott_heartbeat_end_to_end_and_lifecycle() -> None:
    with tempfile.TemporaryDirectory() as td:
        tmp_db = Path(td) / "test_ueba_hb.db"
        db_mod.init_db(tmp_db)
        store = OneTimeDeployTokenStore()
        headers = _make_deploy_headers()
        master_key = os.getenv("UEBA_API_KEY", "ueba-soc-2026-secret")

        with (
            patch.object(main_mod, "DB_PATH", tmp_db),
            patch.object(db_mod, "DB_PATH", tmp_db),
            patch.object(main_mod, "deploy_token_store", store),
            patch.object(main_mod.wazuh_connector, "provision_agent_key", return_value=None),
            patch.dict(os.environ, {"MANAGER_TAILSCALE_IP": "100.64.0.10", "MANAGER_PUBLIC_HOST": "203.0.113.10"}),
        ):
            client = TestClient(main_mod.app)

            # 1. Linux OTT dengan include_heartbeat=True (role deploy_operator)
            resp_lin = client.post(
                "/api/v1/agents/deploy-token",
                headers=headers,
                json={
                    "agent_name": "LIN-HB-TEST",
                    "os_type": "linux",
                    "network_mode": "tailscale",
                    "include_heartbeat": True,
                    "public_api_base": "https://manager.example.ts.net/api/v1",
                },
            )
            assert resp_lin.status_code == 200, resp_lin.text
            data_lin = resp_lin.json()
            assert data_lin["include_heartbeat"] is True
            assert HEARTBEAT_KEY_PLACEHOLDER in data_lin["script_preview"]
            assert "ueba_svc_" not in data_lin["script_preview"]
            assert master_key not in data_lin["script_preview"]
            assert "/etc/ueba-heartbeat.env" in data_lin["uninstall_command"]
            assert "/usr/local/bin/ueba_host_heartbeat.sh" in data_lin["uninstall_command"]
            assert "crontab" in data_lin["uninstall_command"]

            # Belum boleh ada key sebelum OTT dikonsumsi
            assert db_mod.list_service_api_keys(db_path=tmp_db) == []

            # Konsumsi OTT pertama -> auto-provision key host_metrics_only
            boot_lin = client.get(f"/api/v1/agents/bootstrap/{data_lin['token']}")
            assert boot_lin.status_code == 200, boot_lin.text
            assert boot_lin.headers.get("x-ueba-heartbeat-enabled") == "1"
            assert boot_lin.headers.get("x-ueba-heartbeat-key-provisioned") == "1"
            script_lin = boot_lin.text
            assert HEARTBEAT_KEY_PLACEHOLDER not in script_lin
            assert 'UEBA_HOST_NAME="LIN-HB-TEST"' in script_lin
            assert 'UEBA_API_BASE="https://manager.example.ts.net"' in script_lin
            assert "chmod 600 /etc/ueba-heartbeat.env" in script_lin
            assert "chmod 755 /usr/local/bin/ueba_host_heartbeat.sh" in script_lin
            assert "sed -i 's/\\r$//' /usr/local/bin/ueba_host_heartbeat.sh" in script_lin
            assert "--test" in script_lin
            m_lin = SVC_KEY_RE.search(script_lin)
            assert m_lin, "Key ueba_svc_ wajib tertanam pada hasil konsumsi OTT Linux"
            key_lin_1 = m_lin.group(1)
            assert key_lin_1 != master_key

            # Replay OTT wajib ditolak 410
            replay = client.get(f"/api/v1/agents/bootstrap/{data_lin['token']}")
            assert replay.status_code == 410

            # Audit log tercatat tanpa plaintext key
            logs = db_mod.fetch_audit_logs(limit=20, db_path=tmp_db)
            hb_logs = [lg for lg in logs if lg.get("action") == "AUTO_PROVISION_HEARTBEAT_KEY"]
            assert hb_logs, "Audit log AUTO_PROVISION_HEARTBEAT_KEY wajib tercatat"
            assert key_lin_1 not in str(hb_logs[0])

            # Key hanya boleh akses host-metrics (200), wajib ditolak detect/evaluate (403)
            r_hb_ok = client.post(
                "/api/v1/system/host-metrics",
                headers={"X-API-Key": key_lin_1},
                json=_metrics_payload("LIN-HB-TEST"),
            )
            assert r_hb_ok.status_code == 200, r_hb_ok.text

            r_det_deny = client.post(
                "/api/v1/detect/evaluate",
                headers={"X-API-Key": key_lin_1},
                json=_evaluate_payload("LIN-HB-TEST"),
            )
            assert r_det_deny.status_code == 403, r_det_deny.text

            # 2. Windows OTT dengan include_heartbeat=True
            resp_win = client.post(
                "/api/v1/agents/deploy-token",
                headers=headers,
                json={
                    "agent_name": "WIN-HB-TEST",
                    "os_type": "windows",
                    "network_mode": "tailscale",
                    "include_sysmon": False,
                    "include_heartbeat": True,
                    "public_api_base": "https://manager.example.ts.net",
                },
            )
            assert resp_win.status_code == 200, resp_win.text
            data_win = resp_win.json()
            assert HEARTBEAT_KEY_PLACEHOLDER in data_win["script_preview"]
            assert "ueba_svc_" not in data_win["script_preview"]
            assert "UEBAWinHostHeartbeat" in data_win["uninstall_command"]
            assert "C:\\ProgramData\\UEBA-Heartbeat" in data_win["uninstall_command"]

            boot_win = client.get(f"/api/v1/agents/bootstrap/{data_win['token']}")
            assert boot_win.status_code == 200, boot_win.text
            script_win = boot_win.text
            assert HEARTBEAT_KEY_PLACEHOLDER not in script_win
            assert 'UEBA_HOST_NAME="WIN-HB-TEST"' in script_win
            assert "*S-1-5-18" in script_win and "*S-1-5-32-544" in script_win
            assert "UTF8Encoding($false)" in script_win
            assert "UEBAWinHostHeartbeat" in script_win
            assert "-LoopSeconds 60" in script_win
            assert "NT AUTHORITY\\SYSTEM" in script_win
            assert "-AtStartup" in script_win
            assert "-VerboseStatus" in script_win
            m_win = SVC_KEY_RE.search(script_win)
            assert m_win, "Key ueba_svc_ wajib tertanam pada hasil konsumsi OTT Windows"
            key_win = m_win.group(1)

            r_win_hb = client.post(
                "/api/v1/system/host-metrics",
                headers={"X-API-Key": key_win},
                json=_metrics_payload("WIN-HB-TEST"),
            )
            assert r_win_hb.status_code == 200, r_win_hb.text

            # 3. Re-issue & consume OTT untuk agent_name yang sama mencabut key lama
            resp_lin2 = client.post(
                "/api/v1/agents/deploy-token",
                headers=headers,
                json={
                    "agent_name": "LIN-HB-TEST",
                    "os_type": "linux",
                    "network_mode": "tailscale",
                    "include_heartbeat": True,
                    "public_api_base": "https://manager.example.ts.net",
                },
            )
            assert resp_lin2.status_code == 200, resp_lin2.text
            boot_lin2 = client.get(f"/api/v1/agents/bootstrap/{resp_lin2.json()['token']}")
            assert boot_lin2.status_code == 200, boot_lin2.text
            key_lin_2 = SVC_KEY_RE.search(boot_lin2.text).group(1)
            assert key_lin_2 != key_lin_1

            active_lin_keys = [
                k for k in db_mod.list_service_api_keys(db_path=tmp_db)
                if k["name"].lower() == "hb-auto:lin-hb-test" and k["is_active"]
            ]
            assert len(active_lin_keys) == 1, f"Key aktif seharusnya tepat 1, ditemukan {len(active_lin_keys)}"

            assert client.post(
                "/api/v1/system/host-metrics",
                headers={"X-API-Key": key_lin_1},
                json=_metrics_payload("LIN-HB-TEST"),
            ).status_code == 401
            assert client.post(
                "/api/v1/system/host-metrics",
                headers={"X-API-Key": key_lin_2},
                json=_metrics_payload("LIN-HB-TEST"),
            ).status_code == 200

            # 4. delete_agent_safely() mencabut key auto-heartbeat
            deleted = db_mod.delete_agent_safely("LIN-HB-TEST", force_active=True, purge_history=True, db_path=tmp_db)
            assert deleted["revoked_heartbeat_keys"] == 1, deleted
            assert client.post(
                "/api/v1/system/host-metrics",
                headers={"X-API-Key": key_lin_2},
                json=_metrics_payload("LIN-HB-TEST"),
            ).status_code == 401

            # 5. include_heartbeat=False tidak memasang heartbeat & tidak membuat key
            keys_before_off = len(db_mod.list_service_api_keys(db_path=tmp_db))
            resp_off = client.post(
                "/api/v1/agents/deploy-token",
                headers=headers,
                json={
                    "agent_name": "LIN-NO-HB",
                    "os_type": "linux",
                    "network_mode": "public",
                    "include_heartbeat": False,
                },
            )
            assert resp_off.status_code == 200, resp_off.text
            data_off = resp_off.json()
            assert data_off["include_heartbeat"] is False
            assert "ueba_host_heartbeat" not in data_off["script_preview"]
            boot_off = client.get(f"/api/v1/agents/bootstrap/{data_off['token']}")
            assert boot_off.status_code == 200
            assert boot_off.headers.get("x-ueba-heartbeat-enabled") == "0"
            assert boot_off.headers.get("x-ueba-heartbeat-key-provisioned") == "0"
            assert "ueba_svc_" not in boot_off.text
            assert "ueba_host_heartbeat" not in boot_off.text
            assert len(db_mod.list_service_api_keys(db_path=tmp_db)) == keys_before_off

            # 6. deploy-script preview endpoint dengan include_heartbeat=true
            r_prev = client.get(
                "/api/v1/agents/deploy-script",
                headers=headers,
                params={"os_type": "linux", "agent_name": "LIN-PREV-01", "include_heartbeat": "true"},
            )
            assert r_prev.status_code == 200, r_prev.text
            prev_json = r_prev.json()
            assert prev_json["include_heartbeat"] is True
            assert HEARTBEAT_KEY_PLACEHOLDER in prev_json["script"]
            assert "ueba_svc_" not in prev_json["script"]

            # 7. Helper uninstall default tidak mencantumkan perintah heartbeat
            assert "ueba_host_heartbeat" not in render_linux_uninstall_command(include_heartbeat=False)
            assert "UEBAWinHostHeartbeat" not in render_windows_uninstall_command(include_heartbeat=False)


if __name__ == "__main__":
    test_heartbeat_script_endpoints()
    test_ott_heartbeat_end_to_end_and_lifecycle()
    print("[PASS] Seluruh pengujian Auto-Heartbeat Web Deployer lulus 100%.")
