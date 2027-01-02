"""
TAHAP 1 (v3.0): Backend REST API FastAPI Multi-Agent & OS-Aware Dual-Pipeline
- Kontrak Polymorphic Windows (16F) & Linux (14F) + Ingestion/Profiling Mode
- SQLite 5 Tabel dengan Composite PK (agent_id, user_id) & Scoped Reset
- Kerangka Cold-Start Baseline Lifecycle Engine & Context-Aware Sanitization Gate
- Wazuh Server REST API Connector (:55000) dengan Graceful Offline Fallback
- Dynamic Rules Registry & Hot-Reload (config/ueba_rules.json) + Credential Scrubber

Jalankan dari folder ueba-wazuh-system/:
    uvicorn backend.main:app --host 0.0.0.0 --port 8000
"""

import asyncio
import csv
import hmac
import html as html_lib
import io
import json
import os
import re
import sys
import threading
import time
import uuid
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Literal, Optional, Tuple
import pandas as pd
from dotenv import load_dotenv
from fastapi import BackgroundTasks, Body, Depends, FastAPI, HTTPException, Query, Request, Security
from fastapi.middleware.cors import CORSMiddleware
from fastapi.middleware.gzip import GZipMiddleware
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse, RedirectResponse, Response, StreamingResponse
from fastapi.security import HTTPAuthorizationCredentials
from fastapi.staticfiles import StaticFiles

SYSTEM_ROOT = Path(__file__).resolve().parents[1]
if str(SYSTEM_ROOT) not in sys.path:
    sys.path.insert(0, str(SYSTEM_ROOT))

from backend.activity_report_service import (
    build_activity_audit_report,
    render_activity_report_csv,
    render_activity_report_html,
)
from backend.approve_learn_service import (
    execute_approve_and_learn,
    get_active_allowlist_rules_for_eval,
    get_agent_timezone,
    get_bulk_entity_learned_profiles,
    increment_allowlist_rule_hit,
    list_allowlist_rules,
    rollback_allowlist_rule,
    toggle_allowlist_rule,
)
from backend.auth_service import (
    DEPLOY_PORTAL_ROLES,
    SOC_ACCESS_ROLES,
    is_read_auth_required,
    jwt_manager,
    verify_password,
)
from backend.baseline_lifecycle import (
    evaluate_sanitization_gate,
    get_entity_baseline_state,
    reprofile_entity_baseline,
    update_baseline_lifecycle,
)
from backend.database import (
    BASELINE_CSV,
    DB_PATH,
    create_service_api_key,
    delete_agent_safely,
    delete_agent_user_safely,
    ensure_seeded,
    fetch_agent_baseline_progress,
    fetch_agents,
    fetch_audit_logs,
    fetch_auth_user,
    fetch_evaluation_kpi_breakdown,
    fetch_existing_eval_ai_meta,
    fetch_host_metrics_history,
    fetch_latest_host_metrics,
    fetch_recent_alerts,
    fetch_timeline,
    fetch_triage_summary,
    fetch_user_history,
    fetch_users_profiles,
    get_agent_deletion_preview,
    get_agent_user_deletion_preview,
    get_latest_alert_for_evaluation,
    get_user_profile_baseline,
    insert_alert_record,
    insert_audit_log,
    list_service_api_keys,
    provision_agent_heartbeat_key,
    refresh_existing_alert_snapshot,
    reset_to_baseline,
    revoke_service_api_key,
    rotate_service_api_key,
    save_evaluation_ai_sync_meta,
    save_evaluation_record,
    save_host_metrics_snapshot,
    touch_auth_user_login,
    triage_alert_record,
    triage_evaluation_record,
    update_alert_ai_explanation,
    update_alert_preview,
    upsert_agent,
    upsert_preferences,
)
from backend.dataset_export_service import (
    ExportFilterSpec,
    ExportTokenError,
    RAW_DOWNLOAD_LOCK,
    build_export_filenames,
    compute_export_manifest,
    create_spooled_zip_export,
    list_raw_backup_files,
    ml_ott_store,
    resolve_safe_backup_file,
    stream_and_close_spooled_file,
    stream_csv_export,
)
from backend.deploy_generator import (
    OFFICIAL_WAZUH_PACKAGES,
    deploy_token_store,
    get_deploy_defaults,
    render_linux_bootstrap_script,
    render_windows_bootstrap_script,
    resolve_manager_host,
)
from backend.inference_engine import (
    UEBAInferenceEngine,
    apply_scoped_allowlist_post_eval,
    apply_two_hop_attribution,
    build_context_flags,
)
from backend.llm_explainer import (
    clear_llm_cache,
    fetch_available_llm_models,
    get_llm_config,
    investigate_and_explain_alert,
    test_llm_connection,
)
from backend.mitre_mapper import map_forensic_to_mitre
from backend.playbook_recommender import build_response_playbook
from backend.rules_registry import rules_registry
from backend.schemas import (
    AgentDeleteRequest,
    AgentRegisterRequest,
    AgentUserDeleteRequest,
    ApproveAndLearnRequest,
    ColabPullTokenRequest,
    ConnectivitySettingsUpdateRequest,
    LlmTestRequest,
    DeployTokenRequest,
    EvaluateRequest,
    EvaluateResponse,
    ForensicEvidence,
    HostMetricsPayload,
    LoginRequest,
    OperationalPoliciesUpdateRequest,
    RawBackupTicketRequest,
    RotateEnvSecretsRequest,
    ServiceApiKeyCreateRequest,
    SystemResetRequest,
    TelegramTestRequest,
    TriageUpdateRequest,
    UiPreferencesUpdateRequest,
    WindowsV3FeaturesInput,
)
from backend.security import (
    api_key_header,
    bearer_scheme,
    get_app_env,
    get_current_soc_actor,
    get_expected_api_key,
    is_system_reset_allowed,
    verify_api_key,
    verify_deploy_key,
    verify_jwt_session,
    verify_metrics_ingest,
    verify_soc_read,
    verify_super_admin,
    verify_telemetry_ingest,
)
from backend.system_settings_service import (
    CONNECTIVITY_ENV_ALLOWLIST,
    ENV_FILE_PATH,
    SECRET_ENV_ALLOWLIST,
    build_settings_overview,
    collect_local_host_metrics,
    collect_local_host_processes,
    evaluate_resource_alerts,
    get_env_key_inventory,
    is_public_read_only_locked,
    update_env_vars,
    update_operational_policies,
    validate_connectivity_updates,
)
from backend.telegram_service import (
    TelegramTwoWayBot,
    dispatch_alert_background,
    format_critical_alert_message,
    get_telegram_credentials,
    send_telegram_message,
)
from backend.wazuh_connector import wazuh_connector

load_dotenv(SYSTEM_ROOT / ".env", override=False)

APP_STARTED_AT = time.time()
engine = UEBAInferenceEngine()
telegram_bot = TelegramTwoWayBot(api_base_url="http://127.0.0.1:8000")
_local_metrics_stop = threading.Event()


def _record_local_host_snapshot(metrics: Optional[Dict[str, Any]] = None) -> None:
    try:
        m = metrics or collect_local_host_metrics(APP_STARTED_AT, db_path=DB_PATH)
        save_host_metrics_snapshot(
            {
                "host_name": m.get("host_name") or "ueba-backend",
                "host_role": m.get("host_role") or "ueba_backend",
                "os_family": m.get("os_family") or "linux",
                "cpu_percent": m.get("cpu_percent"),
                "cpu_cores": m.get("cpu_cores"),
                "ram_used_mb": m.get("ram_used_mb"),
                "ram_total_mb": m.get("ram_total_mb"),
                "ram_percent": m.get("ram_percent"),
                "swap_used_mb": m.get("swap_used_mb"),
                "swap_total_mb": m.get("swap_total_mb"),
                "swap_percent": m.get("swap_percent"),
                "disk_used_gb": m.get("disk_used_gb"),
                "disk_total_gb": m.get("disk_total_gb"),
                "disk_percent": m.get("disk_percent"),
                "archives_size_mb": m.get("archives_size_mb"),
                "alerts_size_mb": m.get("alerts_size_mb"),
                "db_size_mb": m.get("db_size_mb"),
                "uptime_sec": m.get("uptime_sec"),
                "load_avg_1m": m.get("load_avg_1m"),
                "reported_by": "local_sampler_60s",
            },
            db_path=DB_PATH,
        )
    except Exception:
        pass


def _record_syscollector_endpoint_snapshots(obs: Optional[Dict[str, Any]] = None) -> int:
    """Merekam snapshot RAM % endpoint (Linux & Windows) dari Wazuh Syscollector tiap ~5 menit untuk grafik tren."""
    saved_count = 0
    try:
        snapshot = obs if isinstance(obs, dict) else wazuh_connector.fetch_observability_snapshot(max_agents=25)
        if not snapshot.get("connected"):
            return 0
        agents = snapshot.get("syscollector_agents") or []
        if not agents:
            return 0

        existing_map = {
            str(h.get("host_name") or "").strip().lower(): h
            for h in fetch_latest_host_metrics(db_path=DB_PATH)
        }
        now_utc = datetime.now(timezone.utc)

        for ag in agents:
            if not isinstance(ag, dict) or not ag.get("is_online"):
                continue
            ram_pct = ag.get("ram_percent")
            if ram_pct is None:
                continue
            name = str(ag.get("agent_name") or "").strip()
            if not name:
                continue

            prev = existing_map.get(name.lower())
            if prev:
                prev_src = str(prev.get("reported_by") or "")
                prev_age: Optional[float] = None
                if prev.get("reported_at"):
                    try:
                        pdt = datetime.fromisoformat(str(prev["reported_at"]).replace("Z", "+00:00"))
                        if pdt.tzinfo is None:
                            pdt = pdt.replace(tzinfo=timezone.utc)
                        prev_age = (now_utc - pdt).total_seconds()
                    except Exception:
                        prev_age = None
                # Jangan timpa endpoint yang sudah mengirim Layer-2 heartbeat 60s penuh (CPU/RAM/Disk)
                if prev_src != "syscollector_5m" and prev_age is not None and prev_age <= 180.0:
                    continue
                if prev_src == "syscollector_5m" and prev_age is not None and prev_age < 240.0:
                    continue

            save_host_metrics_snapshot(
                {
                    "host_name": name,
                    "host_role": "endpoint",
                    "agent_id": str(ag.get("wazuh_numeric_id") or "") or None,
                    "os_family": str(ag.get("os_family") or "linux"),
                    "cpu_cores": ag.get("cpu_cores"),
                    "ram_used_mb": ag.get("ram_used_mb"),
                    "ram_total_mb": ag.get("ram_total_mb"),
                    "ram_percent": float(ram_pct),
                    "extra": {
                        "source": "syscollector_5m",
                        "syscollector_scan_time": ag.get("syscollector_scan_time"),
                    },
                    "reported_by": "syscollector_5m",
                },
                db_path=DB_PATH,
            )
            saved_count += 1
    except Exception:
        pass
    return saved_count


def _local_metrics_sampler_loop() -> None:
    last_syscollector_ts = 0.0
    while not _local_metrics_stop.is_set():
        _record_local_host_snapshot()
        now_mono = time.monotonic()
        if last_syscollector_ts == 0.0 or (now_mono - last_syscollector_ts) >= 300.0:
            _record_syscollector_endpoint_snapshots()
            last_syscollector_ts = now_mono
        if _local_metrics_stop.wait(60.0):
            break


@asynccontextmanager
async def lifespan(app: FastAPI):
    rules_registry.load()
    engine.load()
    ensure_seeded(engine, db_path=DB_PATH)
    telegram_bot.start()
    _local_metrics_stop.clear()
    metrics_thread = threading.Thread(
        target=_local_metrics_sampler_loop,
        name="ueba-local-metrics-sampler",
        daemon=True,
    )
    metrics_thread.start()
    yield
    _local_metrics_stop.set()
    telegram_bot.stop()


app = FastAPI(
    title="UEBA Sentinel Multi-Agent REST API (Wazuh SIEM v3.0)",
    description="Backend layanan UEBA lintas OS (Windows & Linux) dengan OS-Aware Dual-Pipeline, Cold-Start Baseline Engine, dan Wazuh REST API Connector.",
    version="3.0.0-stage1",
    lifespan=lifespan,
)

raw_cors = os.getenv("CORS_ALLOWED_ORIGINS", "*").strip()
cors_origins = ["*"] if raw_cors == "*" else [o.strip() for o in raw_cors.split(",") if o.strip()]

class _SelectiveGZipMiddleware:
    """Aktifkan gzip untuk respons JSON API (termasuk /telemetry/timeline) tanpa menyentuh stream ZIP/.gz."""

    _SKIP_PREFIXES = ("/api/v1/system/raw-backups/", "/api/v1/datasets/")

    def __init__(self, asgi_app, minimum_size: int = 1024):
        self._raw_app = asgi_app
        self._gzip_app = GZipMiddleware(asgi_app, minimum_size=minimum_size)

    async def __call__(self, scope, receive, send):
        if scope.get("type") == "http":
            path = str(scope.get("path") or "")
            if any(path.startswith(p) for p in self._SKIP_PREFIXES):
                await self._raw_app(scope, receive, send)
                return
            await self._gzip_app(scope, receive, send)
            return
        await self._raw_app(scope, receive, send)


# Pasang gzip di dalam CORSMiddleware (urutan LIFO Starlette) agar header CORS tetap utuh.
app.add_middleware(_SelectiveGZipMiddleware, minimum_size=1024)

app.add_middleware(
    CORSMiddleware,
    allow_origins=cors_origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
    expose_headers=["Content-Disposition"],
)


@app.get("/deploy", include_in_schema=False)
def deploy_portal_redirect():
    return RedirectResponse(url="/deploy/")


@app.get("/api/v1/health")
def health_check():
    if not engine.loaded:
        engine.load()
    token, chat_id = get_telegram_credentials()
    llm_cfg = get_llm_config()
    return {
        "status": "healthy",
        "version": "v3.0-wave1",
        "app_env": get_app_env(),
        "models": {
            "windows_isolation_forest": "loaded" if engine.if_model is not None else "missing",
            "windows_xgboost": "loaded" if engine.xgb_model is not None else "missing",
            "windows_frozen_params": "loaded" if bool(engine.frozen_params) else "missing",
            "linux_pipeline": "cold_start_profiling_mode",
        },
        "database": {
            "engine": "sqlite",
            "schema": "multi_agent_10_tables_composite_pk",
            "path": str(DB_PATH.name),
            "ready": DB_PATH.exists(),
        },
        "thresholds": {
            "notice_p90": 65.0,
            "warning_p95": 78.5,
            "critical_p99": 91.2,
            "xgb_warn": 50.0,
            "xgb_crit": 80.0,
        },
        "rules_registry": rules_registry.get_metadata(),
        "wazuh_api_configured": wazuh_connector.is_configured(),
        "telegram_configured": bool(token and chat_id),
        "llm_explainer": {
            "enabled": llm_cfg["enabled"],
            "model": llm_cfg["model"],
            "api_key_configured": bool(llm_cfg["api_key"]),
        },
        "api_key_auth_enabled": True,
        "auth": {
            "jwt_rbac_enabled": True,
            "roles": ["super_admin", "soc_analyst", "deploy_operator"],
            "require_auth_on_read": is_read_auth_required(),
        },
    }


# =============================================================================
# SELF-HOSTED JWT + RBAC AUTHENTICATION ENDPOINTS (TANPA KARTU KREDIT)
# =============================================================================

@app.post("/api/v1/auth/login")
def auth_login(payload: LoginRequest, request: Request):
    """
    Autentikasi pengguna ke SOC Dashboard (portal='soc') atau Deploy Portal (portal='deploy').
    Mengembalikan Signed HS256 JWT ber-TTL 8 jam beserta metadata peran RBAC.
    """
    uname = payload.username.strip().lower()
    client_ip = request.client.host if (request is not None and request.client) else "local"
    bucket = f"{client_ip}:{uname}"

    allowed, retry_after = jwt_manager.check_rate_limit(bucket)
    if not allowed:
        raise HTTPException(
            status_code=429,
            detail=f"Terlalu banyak percobaan login gagal. Coba lagi dalam {retry_after} detik.",
            headers={"Retry-After": str(retry_after)},
        )

    user_row = fetch_auth_user(uname, db_path=DB_PATH)
    if not user_row or not int(user_row.get("is_active", 1)) or not verify_password(payload.password, user_row["password_hash"]):
        jwt_manager.record_login_failure(bucket)
        raise HTTPException(
            status_code=401,
            detail="Username atau kata sandi salah.",
        )

    role = str(user_row["role"])
    if payload.portal == "soc" and role not in SOC_ACCESS_ROLES:
        raise HTTPException(
            status_code=403,
            detail="Akses ditolak: akun deploy_operator hanya diperbolehkan login ke Portal Deployment.",
        )
    if payload.portal == "deploy" and role not in DEPLOY_PORTAL_ROLES:
        raise HTTPException(
            status_code=403,
            detail="Akses ditolak: peran akun tidak memiliki izin Portal Deployment.",
        )

    jwt_manager.clear_login_failures(bucket)
    touch_auth_user_login(uname, db_path=DB_PATH)
    try:
        token_bundle = jwt_manager.create_access_token(
            username=uname,
            role=role,
            display_name=str(user_row["display_name"]),
        )
    except RuntimeError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc

    return {
        "status": "success",
        "portal": payload.portal,
        **token_bundle,
    }


@app.get("/api/v1/auth/me")
def auth_me(session: Dict[str, Any] = Depends(verify_jwt_session)):
    """Memverifikasi token JWT aktif dan mengembalikan identitas sesi saat ini."""
    return {
        "status": "success",
        "user": {
            "username": session.get("sub"),
            "role": session.get("role"),
            "display_name": session.get("name"),
        },
        "exp": session.get("exp"),
    }


@app.post("/api/v1/auth/logout")
def auth_logout(bearer: Optional[HTTPAuthorizationCredentials] = Security(bearer_scheme)):
    """Mencabut (revoke) JTI token JWT aktif agar sesi segera tidak berlaku."""
    revoked = False
    if isinstance(bearer, HTTPAuthorizationCredentials) and bearer.credentials:
        revoked = jwt_manager.revoke_token(bearer.credentials)
    return {
        "status": "success",
        "revoked": revoked,
        "message": "Sesi login telah diakhiri.",
    }


@app.get("/api/v1/system/rules", dependencies=[Depends(verify_soc_read)])
def get_system_rules():
    """Mengambil konfigurasi aktif ueba_rules.json beserta metadata integritas SHA-256."""
    return {
        "status": "success",
        "metadata": rules_registry.get_metadata(),
        "rules": rules_registry.get_snapshot(),
    }


@app.post("/api/v1/system/reload-rules", dependencies=[Depends(verify_super_admin)])
def reload_system_rules():
    """Hot-reload berkas config/ueba_rules.json ke memori tanpa me-restart server FastAPI."""
    try:
        meta = rules_registry.reload()
        eval_path = engine.artifacts_dir / "evaluation_metrics.json"
        if eval_path.exists():
            with open(eval_path, "r", encoding="utf-8") as f:
                engine.evaluation_metrics = json.load(f)
    except (ValueError, json.JSONDecodeError) as exc:
        raise HTTPException(status_code=422, detail=f"Validasi ueba_rules.json gagal: {exc}") from exc
    except FileNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    return {
        "status": "success",
        "message": "Aturan dinamis ueba_rules.json berhasil dimuat ulang tanpa restart.",
        "metadata": meta,
    }


# =============================================================================
# MULTI-AGENT FLEET & DRILL-DOWN ENDPOINTS (TAHAP 1)
# =============================================================================

@app.get("/api/v1/agents", dependencies=[Depends(verify_soc_read)])
def list_agents(
    sync_wazuh: bool = Query(default=True, description="Sinkronkan status live dari Wazuh API :55000"),
    include_simulated: bool = Query(default=False, description="Sertakan anchor simulator lokal (default False: hanya agent nyata)"),
):
    """Tingkat 1: Multi-Agent Fleet Overview (hanya agent nyata dari Wazuh Manager)."""
    sync_info = None
    if sync_wazuh:
        sync_info = wazuh_connector.fetch_and_sync_agents(db_path=DB_PATH)
    agents = fetch_agents(include_simulated=include_simulated, db_path=DB_PATH)
    return {
        "status": "success",
        "total_agents": len(agents),
        "online_agents": sum(1 for a in agents if a.get("is_online")),
        "offline_agents": sum(1 for a in agents if not a.get("is_online")),
        "wazuh_sync": sync_info or {
            "wazuh_connected": False,
            "source": "sqlite_inventory",
            "wazuh_api_configured": wazuh_connector.is_configured(),
        },
        "agents": agents,
    }


@app.post("/api/v1/agents/register", dependencies=[Depends(verify_api_key)])
def register_agent(payload: AgentRegisterRequest):
    """Mendaftarkan atau memperbarui metadata agent (OS, IP Tailscale, grup OS, timezone)."""
    agent = upsert_agent(
        agent_id=payload.agent_id,
        agent_name=payload.agent_name,
        os_type=payload.os_type,
        ip_address=payload.ip_address,
        group_name=payload.group_name,
        timezone_name=payload.timezone,
        wazuh_status=payload.wazuh_status,
        baseline_status=payload.baseline_status,
        db_path=DB_PATH,
    )
    return {
        "status": "success",
        "message": f"Agent '{agent['agent_id']}' ({agent['os_type']}) berhasil didaftarkan/diperbarui.",
        "agent": agent,
    }


@app.get("/api/v1/agents/{agent_id}/users", dependencies=[Depends(verify_soc_read)])
def get_agent_users(agent_id: str):
    """Tingkat 2: Agent User Matrix — daftar akun di dalam agent terpilih beserta progres baseline."""
    agents = {a["agent_id"]: a for a in fetch_agents(include_simulated=True, db_path=DB_PATH)}
    if agent_id not in agents:
        raise HTTPException(status_code=404, detail=f"Agent '{agent_id}' tidak ditemukan.")
    users = fetch_users_profiles(agent_id=agent_id, db_path=DB_PATH)
    return {
        "status": "success",
        "agent": agents[agent_id],
        "total_users": len(users),
        "users": users,
    }


@app.get("/api/v1/agents/{agent_id}/baseline-progress", dependencies=[Depends(verify_soc_read)])
def get_agent_baseline_progress(
    agent_id: str,
    user_id: Optional[str] = Query(default=None),
):
    """Mengambil progres siklus hidup baseline harian (agent_baseline_snapshots) dan penghitung karantina."""
    progress = fetch_agent_baseline_progress(agent_id=agent_id, user_id=user_id, db_path=DB_PATH)
    if progress is None:
        raise HTTPException(status_code=404, detail=f"Agent '{agent_id}' tidak ditemukan.")
    return {
        "status": "success",
        **progress,
    }


@app.get("/api/v1/agents/{agent_id}/delete-preview", dependencies=[Depends(verify_super_admin)])
def preview_agent_deletion(agent_id: str):
    """Pratinjau dampak penghapusan agent sebelum eksekusi konfirmasi aman."""
    preview = get_agent_deletion_preview(agent_id, db_path=DB_PATH)
    if preview is None:
        raise HTTPException(status_code=404, detail=f"Agent '{agent_id}' tidak ditemukan.")
    return {
        "status": "ok",
        "read_only_locked": is_public_read_only_locked(),
        **preview,
    }


@app.post("/api/v1/agents/{agent_id}/delete")
def remove_agent_safely(
    agent_id: str,
    payload: AgentDeleteRequest,
    raw_actor: str = Depends(verify_super_admin),
):
    """
    Decommission / hapus agent secara aman (terproteksi RBAC, read-only lock, konfirmasi ketik ulang nama,
    proteksi status ON, proteksi riwayat forensik, sinkronisasi DELETE Wazuh API, serta pencatatan audit log).
    """
    if is_public_read_only_locked():
        raise HTTPException(
            status_code=403,
            detail="Forbidden (Read-Only Locked): Penghapusan agent via web dinonaktifkan saat APP_ENV=public.",
        )
    clean_id = str(agent_id or "").strip()
    if payload.confirm_agent_id.strip() != clean_id:
        raise HTTPException(
            status_code=422,
            detail="Verifikasi nama agent tidak cocok. Ketik ulang ID agent secara persis untuk melanjutkan.",
        )

    preview = get_agent_deletion_preview(clean_id, db_path=DB_PATH)
    if preview is None:
        raise HTTPException(status_code=404, detail=f"Agent '{clean_id}' tidak ditemukan.")
    if preview["is_protected"]:
        raise HTTPException(
            status_code=403,
            detail=f"Agent '{clean_id}' adalah entitas terproteksi sistem dan tidak diizinkan untuk dihapus.",
        )
    if preview["is_online"] and not payload.force_active:
        raise HTTPException(
            status_code=409,
            detail=f"Agent '{clean_id}' masih menyala (ON). Matikan layanan wazuh-agent di VM dulu atau centang konfirmasi hapus paksa.",
        )
    if preview["has_forensic_history"] and not payload.purge_history:
        raise HTTPException(
            status_code=409,
            detail=(
                f"Agent '{clean_id}' memiliki {preview['evaluations_count']} evaluasi dan "
                f"{preview['alerts_count']} alert forensik. Centang konfirmasi penghapusan riwayat permanen."
            ),
        )

    wazuh_res: Dict[str, Any] = {
        "wazuh_connected": False,
        "deleted_from_wazuh": False,
        "detail": "Penghapusan pada Wazuh Manager tidak diminta.",
    }
    if payload.remove_from_wazuh and preview["agent_source"] == "wazuh_live":
        wazuh_res = wazuh_connector.delete_agent(clean_id)
        if wazuh_res.get("error"):
            raise HTTPException(status_code=502, detail=wazuh_res["detail"])

    try:
        deleted = delete_agent_safely(
            clean_id,
            force_active=payload.force_active,
            purge_history=payload.purge_history,
            db_path=DB_PATH,
        )
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except (ValueError, RuntimeError) as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc

    actor = _actor_label(raw_actor)
    insert_audit_log(
        actor=actor,
        action="DELETE_AGENT",
        target=clean_id,
        summary=(
            f"Menghapus agent '{clean_id}' "
            f"(wazuh_removed={bool(wazuh_res.get('deleted_from_wazuh'))}, "
            f"evals={deleted['deleted_evaluations']}, alerts={deleted['deleted_alerts']})."
        ),
        details={
            "deleted": deleted,
            "wazuh_sync": wazuh_res,
            "force_active": payload.force_active,
            "purge_history": payload.purge_history,
        },
        db_path=DB_PATH,
    )
    return {
        "status": "success",
        "message": f"Agent '{clean_id}' berhasil dihapus. {wazuh_res.get('detail', '')}".strip(),
        "deleted": deleted,
        "wazuh_sync": wazuh_res,
    }


@app.get("/api/v1/agents/{agent_id}/users/{user_id}/delete-preview", dependencies=[Depends(verify_super_admin)])
def preview_agent_user_deletion(agent_id: str, user_id: str):
    """Pratinjau dampak penghapusan 1 entitas pengguna (termasuk bucket __unauthenticated_*__) sebelum konfirmasi aman."""
    preview = get_agent_user_deletion_preview(agent_id, user_id, db_path=DB_PATH)
    if preview is None:
        raise HTTPException(status_code=404, detail=f"Entitas '{user_id}' pada agent '{agent_id}' tidak ditemukan.")
    return {
        "status": "ok",
        "read_only_locked": is_public_read_only_locked(),
        **preview,
    }


@app.post("/api/v1/agents/{agent_id}/users/{user_id}/delete")
def remove_agent_user_safely(
    agent_id: str,
    user_id: str,
    payload: AgentUserDeleteRequest,
    raw_actor: str = Depends(verify_super_admin),
):
    """
    Hapus 1 entitas user (mis. artefak __unauthenticated_ssh__) secara aman dengan RBAC super_admin,
    proteksi read-only lock, verifikasi ketik ulang user_id, konfirmasi purge riwayat, & Audit Log.
    """
    if is_public_read_only_locked():
        raise HTTPException(
            status_code=403,
            detail="Forbidden (Read-Only Locked): Penghapusan entitas pengguna dinonaktifkan saat APP_ENV=public.",
        )
    clean_aid = str(agent_id or "").strip()
    clean_uid = str(user_id or "").strip().lower()
    if payload.confirm_user_id.strip().lower() != clean_uid:
        raise HTTPException(
            status_code=422,
            detail="Verifikasi nama pengguna tidak cocok. Ketik ulang User ID secara persis untuk melanjutkan.",
        )

    preview = get_agent_user_deletion_preview(clean_aid, clean_uid, db_path=DB_PATH)
    if preview is None:
        raise HTTPException(status_code=404, detail=f"Entitas '{clean_uid}' pada agent '{clean_aid}' tidak ditemukan.")
    if preview["is_protected"]:
        raise HTTPException(
            status_code=403,
            detail=f"Entitas '{clean_uid}' pada '{clean_aid}' terproteksi sistem dan tidak boleh dihapus.",
        )
    if preview["has_forensic_history"] and not payload.purge_history:
        raise HTTPException(
            status_code=409,
            detail=(
                f"Entitas '{clean_uid}' memiliki {preview['evaluations_count']} evaluasi dan "
                f"{preview['alerts_count']} alert forensik. Centang konfirmasi penghapusan riwayat permanen."
            ),
        )

    try:
        deleted = delete_agent_user_safely(
            clean_aid,
            clean_uid,
            purge_history=payload.purge_history,
            db_path=DB_PATH,
        )
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except (ValueError, RuntimeError) as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc

    actor = _actor_label(raw_actor)
    insert_audit_log(
        actor=actor,
        action="DELETE_AGENT_USER",
        target=f"{clean_aid}/{clean_uid}",
        summary=(
            f"Menghapus entitas user '{clean_uid}' dari '{clean_aid}' "
            f"(evals={deleted['deleted_evaluations']}, alerts={deleted['deleted_alerts']}, "
            f"agent_baseline={deleted['agent_baseline_status']})."
        ),
        details={
            "deleted": deleted,
            "is_security_bucket": preview["is_security_bucket"],
            "purge_history": payload.purge_history,
        },
        db_path=DB_PATH,
    )
    return {
        "status": "success",
        "message": f"Entitas '{clean_uid}' berhasil dihapus dari '{clean_aid}'.",
        "deleted": deleted,
    }


# =============================================================================
# GUIDED BOOTSTRAP DEPLOYMENT GENERATOR BERBASIS ONE-TIME TOKEN (TAHAP 2)
# =============================================================================

@app.get("/api/v1/agents/deploy-defaults", dependencies=[Depends(verify_deploy_key)])
def get_agent_deploy_defaults():
    """
    Mengembalikan target koneksi Wazuh Manager (Tailscale & Publik) hanya untuk operator terautentikasi
    agar IP VPS tidak pernah perlu ditanamkan pada berkas statis publik Netlify.
    """
    defaults = get_deploy_defaults()
    return {
        "status": "success",
        "manager_tailscale_ip": defaults["manager_tailscale_ip"],
        "manager_public_host": defaults["manager_public_host"],
        "public_mode_available": bool(defaults["manager_public_host"]),
        "default_timezone": "Asia/Makassar",
    }


@app.post("/api/v1/agents/deploy-token", dependencies=[Depends(verify_deploy_key)])
def create_agent_deploy_token(payload: DeployTokenRequest, request: Request):
    """
    Menerbitkan One-Time Enrollment Token (OTT, default TTL 15 menit) untuk Portal Deployment terpisah.
    Mendukung pemilihan jalur koneksi fleksibel: 'tailscale' (internal/Azure) atau 'public' (uji perangkat dosen).
    """
    inferred_base = payload.public_api_base
    if not inferred_base and request is not None:
        inferred_base = str(request.base_url).rstrip("/")

    try:
        bundle = deploy_token_store.issue_token(
            agent_name=payload.agent_name,
            os_type=payload.os_type,
            manager_ip=payload.manager_ip,
            network_mode=payload.network_mode,
            group_name=payload.group_name,
            timezone_name=payload.timezone,
            ttl_minutes=payload.ttl_minutes,
            public_api_base=inferred_base,
            include_sysmon=payload.include_sysmon,
            include_heartbeat=payload.include_heartbeat,
        )
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc

    # Catat sebagai deploy_pending (belum muncul sebagai agent nyata sebelum benar-benar terdaftar di Wazuh)
    upsert_agent(
        agent_id=bundle["agent_name"],
        agent_name=bundle["agent_name"],
        os_type=bundle["os_type"],
        ip_address=bundle["manager_ip"],
        group_name=bundle["group_name"],
        timezone_name=bundle["timezone"],
        wazuh_status="pending",
        agent_source="deploy_pending",
        db_path=DB_PATH,
    )
    return {
        "status": "success",
        "message": f"One-Time Enrollment Token (TTL {bundle['ttl_minutes']} menit) siap untuk '{bundle['agent_name']}'.",
        "enrollment_mode": "pre_registered_key_no_1515" if wazuh_connector.is_configured() else "authd_1515",
        **bundle,
    }


@app.get("/api/v1/agents/bootstrap/{token}")
def download_bootstrap_by_ott(token: str):
    """
    Endpoint sekali pakai (OTT) untuk dieksekusi langsung di terminal target:
      Linux   : curl -sSL https://api.domainanda.com/api/v1/agents/bootstrap/<OTT> | sudo bash
      Windows : irm https://api.domainanda.com/api/v1/agents/bootstrap/<OTT> | iex
    """
    try:
        script_text, filename, meta = deploy_token_store.consume_token(
            token,
            preview_only=False,
            key_provisioner=wazuh_connector.provision_agent_key,
            heartbeat_key_provisioner=lambda ag_name: provision_agent_heartbeat_key(
                agent_name=ag_name,
                created_by="deploy_ott",
                db_path=DB_PATH,
            ),
        )
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except PermissionError as exc:
        raise HTTPException(status_code=410, detail=str(exc)) from exc

    if meta.get("heartbeat_key_provisioned"):
        insert_audit_log(
            actor="deploy_ott",
            action="AUTO_PROVISION_HEARTBEAT_KEY",
            target=str(meta.get("agent_name") or "unknown"),
            summary=(
                f"Auto-provisioning Service Key 'host_metrics_only' untuk heartbeat "
                f"agent '{meta.get('agent_name')}' (key_id={meta.get('heartbeat_key_id') or '-'})."
            ),
            details={
                "key_id": meta.get("heartbeat_key_id"),
                "scope": "host_metrics_only",
                "os_type": meta.get("os_type"),
                "network_mode": meta.get("network_mode"),
            },
            db_path=DB_PATH,
        )

    return PlainTextResponse(
        content=script_text,
        media_type="text/plain; charset=utf-8",
        headers={
            "Content-Disposition": f'inline; filename="{filename}"',
            "Cache-Control": "no-store, no-cache, must-revalidate",
            "X-Wazuh-Enrollment-Mode": str(meta.get("enrollment_mode", "authd_1515")),
            "X-UEBA-Heartbeat-Enabled": "1" if meta.get("include_heartbeat") else "0",
            "X-UEBA-Heartbeat-Key-Provisioned": "1" if meta.get("heartbeat_key_provisioned") else "0",
        },
    )


@app.get("/api/v1/agents/heartbeat-script/{os_type}")
def get_heartbeat_script(os_type: Literal["linux", "windows"]):
    """
    Menyajikan skrip collector heartbeat resource VM (60 detik) secara read-only
    untuk opsi Auto-Heartbeat pada bootstrap agent. Tidak memuat rahasia apa pun.
    """
    if os_type == "linux":
        script_path = SYSTEM_ROOT / "infra" / "monitoring" / "ueba_host_heartbeat.sh"
        filename = "ueba_host_heartbeat.sh"
    else:
        script_path = SYSTEM_ROOT / "infra" / "monitoring" / "ueba_host_heartbeat.ps1"
        filename = "ueba_host_heartbeat.ps1"

    if not script_path.exists():
        raise HTTPException(status_code=404, detail=f"Berkas skrip '{filename}' tidak ditemukan.")

    content = script_path.read_text(encoding="utf-8")
    if os_type == "linux":
        content = content.replace("\r\n", "\n").replace("\r", "\n")

    return PlainTextResponse(
        content=content,
        media_type="text/plain; charset=utf-8",
        headers={
            "Content-Disposition": f'inline; filename="{filename}"',
            "Cache-Control": "no-store, no-cache, must-revalidate",
        },
    )


@app.get("/api/v1/agents/sysmon-config")
def get_sysmon_config_xml():
    """
    Menyajikan konfigurasi Sysmon ringan resmi (sysmon_ueba_v3.xml) secara read-only
    untuk opsi Auto-Sysmon pada bootstrap Windows. Tidak memuat rahasia apa pun.
    """
    xml_path = SYSTEM_ROOT / "infra" / "windows_agent" / "sysmon_ueba_v3.xml"
    if not xml_path.exists():
        raise HTTPException(status_code=404, detail="Berkas konfigurasi sysmon_ueba_v3.xml tidak ditemukan.")
    return PlainTextResponse(
        content=xml_path.read_text(encoding="utf-8"),
        media_type="application/xml; charset=utf-8",
        headers={
            "Content-Disposition": 'inline; filename="sysmon_ueba_v3.xml"',
            "Cache-Control": "no-store, no-cache, must-revalidate",
        },
    )


@app.get("/api/v1/agents/deploy-script", dependencies=[Depends(verify_deploy_key)])
def get_deploy_script_authenticated(
    request: Request,
    os_type: Literal["linux", "windows"] = Query(default="linux"),
    agent_name: str = Query(default="LIN-NEW-02"),
    network_mode: Literal["tailscale", "public"] = Query(default="tailscale"),
    manager_ip: Optional[str] = Query(default=None),
    group_name: Optional[str] = Query(default=None),
    timezone_name: str = Query(default="Asia/Makassar"),
    include_sysmon: bool = Query(default=False),
    include_heartbeat: bool = Query(default=False),
):
    """Mengambil pratinjau skrip bootstrap dan tautan paket resmi Wazuh untuk integrasi API/Postman."""
    grp = group_name if isinstance(group_name, str) and group_name.strip() else ("linux-group" if os_type == "linux" else "windows-group")
    tz_clean = timezone_name if isinstance(timezone_name, str) and timezone_name.strip() else "Asia/Makassar"
    use_sysmon = bool(include_sysmon) if os_type == "windows" else False
    use_heartbeat = bool(include_heartbeat)
    api_root = re.sub(r"/api/v1/?$", "", str(request.base_url).strip().rstrip("/"))
    sysmon_cfg_url = f"{api_root}/api/v1/agents/sysmon-config" if use_sysmon else ""
    hb_script_url = f"{api_root}/api/v1/agents/heartbeat-script/{os_type}" if use_heartbeat else ""
    try:
        mgr, resolved_mode = resolve_manager_host(network_mode=network_mode, manager_ip_override=manager_ip)
        if os_type == "linux":
            script_text = render_linux_bootstrap_script(
                agent_name=agent_name,
                manager_ip=mgr,
                group_name=grp,
                timezone_name=tz_clean,
                authd_pass="",
                include_heartbeat=use_heartbeat,
                heartbeat_script_url=hb_script_url,
                heartbeat_api_base=api_root,
            )
            filename = "install_linux_agent.sh"
        else:
            script_text = render_windows_bootstrap_script(
                agent_name=agent_name,
                manager_ip=mgr,
                group_name=grp,
                authd_pass="",
                include_sysmon=use_sysmon,
                sysmon_config_url=sysmon_cfg_url,
                include_heartbeat=use_heartbeat,
                heartbeat_script_url=hb_script_url,
                heartbeat_api_base=api_root,
            )
            filename = "install_windows_agent.ps1"
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc

    return {
        "status": "success",
        "os_type": os_type,
        "agent_name": agent_name,
        "network_mode": resolved_mode,
        "manager_ip": mgr,
        "group_name": grp,
        "timezone": tz_clean,
        "include_sysmon": use_sysmon,
        "include_heartbeat": use_heartbeat,
        "filename": filename,
        "official_packages": OFFICIAL_WAZUH_PACKAGES,
        "script": script_text,
    }


# =============================================================================
# OS-AWARE POLYMORPHIC DETECTION ENDPOINT
# =============================================================================

@app.post("/api/v1/detect/evaluate", response_model=EvaluateResponse, dependencies=[Depends(verify_telemetry_ingest)])
def evaluate_telemetry(payload: EvaluateRequest, background_tasks: BackgroundTasks):
    if not engine.loaded:
        engine.load()

    os_type = payload.os_type
    feature_schema = payload.feature_schema or (
        "v3.0_18f" if os_type == "linux" or isinstance(payload.features, WindowsV3FeaturesInput) else "v2.5_16f"
    )
    agent_id = payload.agent_id or payload.host
    is_auto_default_profile = payload.profile_source == "auto_default"
    valid_os_profiles = (
        {"Linux_Standard_User", "Linux_Sudoer_Admin"}
        if os_type == "linux"
        else {"General_Staff", "Privileged_Staff"}
    )
    effective_profile = payload.profile_baseline
    if is_auto_default_profile:
        existing_db_profile = get_user_profile_baseline(agent_id, payload.user_id, db_path=DB_PATH)
        if existing_db_profile in valid_os_profiles:
            effective_profile = existing_db_profile

    features_dict = payload.features.model_dump()
    forensic = payload.forensic_evidence or ForensicEvidence()
    forensic_dict, _ = rules_registry.scrub_forensic_evidence(forensic.model_dump())

    prelim_mitre = map_forensic_to_mitre(forensic_dict, features_dict, "", os_type=os_type)
    pre_baseline_state = get_entity_baseline_state(agent_id, payload.user_id, db_path=DB_PATH)
    if os_type == "linux":
        if pre_baseline_state == "MATURE" and engine.has_mature_v3_pipeline("linux"):
            pred = engine.evaluate_v3_mature(
                features_dict=features_dict,
                profile_baseline=effective_profile,
                os_type="linux",
                has_mitre_threat=len(prelim_mitre) > 0,
            )
        else:
            pred = engine.evaluate_linux_profiling(
                features_dict=features_dict,
                profile_baseline=effective_profile,
                mitre_techniques=prelim_mitre,
                forensic_evidence=forensic_dict,
            )
    elif feature_schema == "v3.0_18f":
        if pre_baseline_state == "MATURE" and engine.has_mature_v3_pipeline("windows_v3"):
            pred = engine.evaluate_v3_mature(
                features_dict=features_dict,
                profile_baseline=effective_profile,
                os_type="windows_v3",
                has_mitre_threat=len(prelim_mitre) > 0,
            )
        else:
            pred = engine.evaluate_windows_v3_profiling(
                features_dict=features_dict,
                profile_baseline=effective_profile,
                mitre_techniques=prelim_mitre,
                forensic_evidence=forensic_dict,
            )
    else:
        pred = engine.evaluate_single(
            features_dict,
            effective_profile,
            has_mitre_threat=len(prelim_mitre) > 0,
            os_type="windows",
        )

    ens_sev = pred["hybrid_ensemble"]["severity"]
    ens_score = pred["hybrid_ensemble"]["combined_risk_score"]
    xgb_score = pred["xgboost"]["risk_score"]
    mitre_techniques = map_forensic_to_mitre(forensic_dict, features_dict, ens_sev, os_type=os_type)
    # Two-Hop Deterministic Command Attribution (tidak mengubah vektor 18F maupun skor deteksi)
    forensic_dict = apply_two_hop_attribution(
        pred=pred,
        mitre_techniques=mitre_techniques,
        forensic_evidence=forensic_dict,
        os_type=os_type,
        max_commands=15,
    )

    active_allowlist = get_active_allowlist_rules_for_eval(
        agent_id=agent_id,
        user_id=payload.user_id,
        profile_baseline=effective_profile,
        db_path=DB_PATH,
    )
    hook_res = apply_scoped_allowlist_post_eval(
        eval_result=pred,
        request_context={
            "agent_id": agent_id,
            "user_id": payload.user_id.strip().lower(),
            "os_type": os_type,
            "profile_baseline": effective_profile,
            "window_start": payload.window_start,
            "agent_timezone": get_agent_timezone(agent_id, db_path=DB_PATH),
            "features": features_dict,
            "forensic_evidence": forensic_dict,
            "mitre_techniques": mitre_techniques,
        },
        active_rules=active_allowlist,
    )
    has_hard_mitre = bool(hook_res["has_hard_mitre"])
    matched_allowlist_rule_id = hook_res["matched_rule_id"]
    pre_allowlist_score = hook_res["pre_allowlist_score"]
    if hook_res["matched"]:
        pred = hook_res["result"]
        ens_sev = pred["hybrid_ensemble"]["severity"]
        ens_score = pred["hybrid_ensemble"]["combined_risk_score"]
        xgb_score = pred["xgboost"]["risk_score"]
        if matched_allowlist_rule_id:
            increment_allowlist_rule_hit(matched_allowlist_rule_id, db_path=DB_PATH)

    context_flags = build_context_flags(
        features_dict,
        mitre_techniques,
        ens_sev,
        ens_score,
        matched_allowlist_rule_id=matched_allowlist_rule_id,
        pre_allowlist_score=pre_allowlist_score,
        quarantine_overridden=False,
    )
    recommended_playbook = build_response_playbook(
        os_type=os_type,
        severity_level=ens_sev,
        user_id=payload.user_id,
        agent_id=agent_id,
        mitre_techniques=mitre_techniques,
        explainability_mad=pred.get("explainability_mad"),
        forensic_evidence=forensic_dict,
    )

    # Evaluasi Context-Aware Sanitization Gate & Baseline Lifecycle State Machine
    if hook_res["matched"]:
        is_quarantined, quarantine_reasons = False, []
    else:
        is_quarantined, quarantine_reasons = evaluate_sanitization_gate(
            ensemble_score=ens_score,
            xgb_score=xgb_score,
            severity_level=ens_sev,
            mitre_techniques=mitre_techniques,
            forensic_dict=forensic_dict,
            features_dict=features_dict,
        )

    ts_tag = datetime.now(timezone.utc).strftime("%Y%m%d%H%M%S")
    eval_id = f"eval-{ts_tag}-{agent_id}-{payload.user_id}-{uuid.uuid4().hex[:6]}"
    prev_eval_snap = fetch_existing_eval_ai_meta(
        agent_id=agent_id,
        user_id=payload.user_id,
        window_start=payload.window_start,
        db_path=DB_PATH,
    )
    prev_ai_meta = (prev_eval_snap or {}).get("ai_sync_meta")
    if isinstance(prev_ai_meta, dict):
        forensic_dict["ai_sync_meta"] = dict(prev_ai_meta)

    effective_eval_id = save_evaluation_record(
        evaluation_id=eval_id,
        agent_id=agent_id,
        user_id=payload.user_id,
        profile_baseline=effective_profile,
        host=payload.host,
        os_type=os_type,
        window_start=payload.window_start,
        window_end=payload.window_end,
        features_dict=features_dict,
        pred_result=pred,
        forensic_dict=forensic_dict,
        baseline_state_at_eval=pre_baseline_state,
        is_quarantined=is_quarantined,
        preserve_existing_profile=is_auto_default_profile,
        matched_allowlist_rule_id=matched_allowlist_rule_id,
        pre_allowlist_score=pre_allowlist_score,
        has_hard_mitre=has_hard_mitre,
        db_path=DB_PATH,
    )

    lifecycle_info = update_baseline_lifecycle(
        agent_id=agent_id,
        user_id=payload.user_id,
        profile_baseline=effective_profile,
        window_start=payload.window_start,
        is_quarantined=is_quarantined,
        quarantine_reasons=quarantine_reasons,
        db_path=DB_PATH,
    )

    should_alert = payload.trigger_alert and ens_sev in {"CRITICAL", "WARNING"}
    sev_rank = {"NORMAL": 0, "NOTICE": 1, "WARNING": 2, "CRITICAL": 3}

    if should_alert:
        existing_alert = get_latest_alert_for_evaluation(effective_eval_id, db_path=DB_PATH)
        already_same_or_higher = (
            existing_alert is not None
            and sev_rank.get(str(existing_alert.get("severity_level", "")).upper(), 0) >= sev_rank.get(ens_sev, 0)
        )
        if already_same_or_higher:
            cur_total_events = int(features_dict.get("total_events") or 0)
            cur_mitre_ids = sorted({
                str(m.get("technique_id") or "").strip()
                for m in (mitre_techniques or [])
                if isinstance(m, dict) and str(m.get("technique_id") or "").strip()
            })
            prev_total_events = int((prev_eval_snap or {}).get("total_events") or 0)
            ref_total = int((prev_ai_meta or {}).get("total_events") or prev_total_events or 0)
            ref_mitre_ids = set(str(x).strip() for x in ((prev_ai_meta or {}).get("mitre_ids") or []) if str(x).strip())
            last_ai_ts = float((prev_ai_meta or {}).get("generated_at_ts") or 0.0)
            now_ts_ai = time.time()
            try:
                refresh_cooldown_sec = max(300.0, float(os.getenv("LLM_UPSERT_REFRESH_COOLDOWN_SECONDS", "300")))
            except ValueError:
                refresh_cooldown_sec = 300.0
            volume_jumped = (
                ref_total > 0
                and (cur_total_events - ref_total) >= 200
                and ((cur_total_events - ref_total) / float(ref_total)) >= 0.25
            )
            mitre_changed = bool(prev_ai_meta) and set(cur_mitre_ids) != ref_mitre_ids
            cooldown_ok = (last_ai_ts <= 0.0) or ((now_ts_ai - last_ai_ts) >= refresh_cooldown_sec)

            msg_text = format_critical_alert_message(
                user_id=payload.user_id,
                profile_baseline=effective_profile,
                host=agent_id,
                pred=pred,
                forensic=forensic_dict,
                mitre_techniques=mitre_techniques,
                alert_id=int(existing_alert["alert_id"]),
                playbook=recommended_playbook,
                ai_explanation=existing_alert.get("ai_explanation_text"),
            )
            refresh_existing_alert_snapshot(
                int(existing_alert["alert_id"]),
                risk_score=ens_score,
                message_preview=msg_text[:300],
                db_path=DB_PATH,
            )
            if payload.enable_llm_explainer and (volume_jumped or mitre_changed) and cooldown_ok:
                optimistic_meta = {
                    "total_events": cur_total_events,
                    "mitre_ids": cur_mitre_ids,
                    "generated_at_ts": now_ts_ai,
                }
                save_evaluation_ai_sync_meta(effective_eval_id, optimistic_meta, db_path=DB_PATH)

                def _refresh_ai_explanation_task(
                    *,
                    target_eval_id: str,
                    target_alert_id: int,
                    target_user: str,
                    target_profile: str,
                    target_host: str,
                    target_win_start: str,
                    target_pred: Dict[str, Any],
                    target_forensic: Dict[str, Any],
                    target_mitre: List[Dict[str, Any]],
                    target_playbook: Optional[Dict[str, Any]],
                    target_meta: Dict[str, Any],
                ) -> None:
                    ai_text, _ = investigate_and_explain_alert(
                        agent_id=target_host,
                        user_id=target_user,
                        profile_baseline=target_profile,
                        window_start=target_win_start,
                        pred=target_pred,
                        mitre_techniques=target_mitre,
                        forensic=target_forensic,
                        playbook=target_playbook,
                        enable_llm_explainer=True,
                        bypass_cooldown=True,
                        db_path=DB_PATH,
                    )
                    if ai_text:
                        update_alert_ai_explanation(target_alert_id, ai_text, db_path=DB_PATH)
                        save_evaluation_ai_sync_meta(target_eval_id, target_meta, db_path=DB_PATH)
                    refreshed_msg = format_critical_alert_message(
                        user_id=target_user,
                        profile_baseline=target_profile,
                        host=target_host,
                        pred=target_pred,
                        forensic=target_forensic,
                        mitre_techniques=target_mitre,
                        alert_id=target_alert_id,
                        playbook=target_playbook,
                        ai_explanation=ai_text,
                    )
                    update_alert_preview(target_alert_id, refreshed_msg[:300], db_path=DB_PATH)

                background_tasks.add_task(
                    _refresh_ai_explanation_task,
                    target_eval_id=effective_eval_id,
                    target_alert_id=int(existing_alert["alert_id"]),
                    target_user=payload.user_id,
                    target_profile=effective_profile,
                    target_host=agent_id,
                    target_win_start=payload.window_start,
                    target_pred=pred,
                    target_forensic=forensic_dict,
                    target_mitre=mitre_techniques,
                    target_playbook=recommended_playbook,
                    target_meta=optimistic_meta,
                )
                telegram_status = "AI_REFRESH_QUEUED_FOR_WINDOW"
            else:
                telegram_status = "ALREADY_ALERTED_FOR_WINDOW"
        else:
            alert_id = insert_alert_record(
                evaluation_id=effective_eval_id,
                agent_id=agent_id,
                user_id=payload.user_id,
                severity_level=ens_sev,
                risk_score=ens_score,
                delivery_status="DISPATCHED_ASYNC",
                message_preview=f"[{ens_sev}] {agent_id}/{payload.user_id} ({ens_score:.2f})",
                db_path=DB_PATH,
            )

            def _investigate_and_dispatch_task(
                *,
                target_eval_id: str,
                target_alert_id: int,
                target_user: str,
                target_profile: str,
                target_host: str,
                target_win_start: str,
                target_pred: Dict[str, Any],
                target_forensic: Dict[str, Any],
                target_mitre: List[Dict[str, Any]],
                target_playbook: Optional[Dict[str, Any]],
                use_llm: bool,
                total_events_snap: int,
            ) -> None:
                ai_text, _ = investigate_and_explain_alert(
                    agent_id=target_host,
                    user_id=target_user,
                    profile_baseline=target_profile,
                    window_start=target_win_start,
                    pred=target_pred,
                    mitre_techniques=target_mitre,
                    forensic=target_forensic,
                    playbook=target_playbook,
                    enable_llm_explainer=use_llm,
                    db_path=DB_PATH,
                )
                if ai_text:
                    update_alert_ai_explanation(target_alert_id, ai_text, db_path=DB_PATH)
                    save_evaluation_ai_sync_meta(
                        target_eval_id,
                        {
                            "total_events": int(total_events_snap),
                            "mitre_ids": sorted({
                                str(m.get("technique_id") or "").strip()
                                for m in (target_mitre or [])
                                if isinstance(m, dict) and str(m.get("technique_id") or "").strip()
                            }),
                            "generated_at_ts": time.time(),
                        },
                        db_path=DB_PATH,
                    )
                final_msg = format_critical_alert_message(
                    user_id=target_user,
                    profile_baseline=target_profile,
                    host=target_host,
                    pred=target_pred,
                    forensic=target_forensic,
                    mitre_techniques=target_mitre,
                    alert_id=target_alert_id,
                    playbook=target_playbook,
                    ai_explanation=ai_text,
                )
                update_alert_preview(target_alert_id, final_msg[:300], db_path=DB_PATH)
                dispatch_alert_background(target_alert_id, final_msg)

            background_tasks.add_task(
                _investigate_and_dispatch_task,
                target_eval_id=effective_eval_id,
                target_alert_id=alert_id,
                target_user=payload.user_id,
                target_profile=effective_profile,
                target_host=agent_id,
                target_win_start=payload.window_start,
                target_pred=pred,
                target_forensic=forensic_dict,
                target_mitre=mitre_techniques,
                target_playbook=recommended_playbook,
                use_llm=payload.enable_llm_explainer,
                total_events_snap=int(features_dict.get("total_events") or 0),
            )
            telegram_status = "DISPATCHED_ASYNC"
    else:
        telegram_status = "SKIPPED"

    return {
        "status": "success",
        "evaluation_id": effective_eval_id,
        "latency_ms": pred["latency_ms"],
        "ratio_recalculated": payload.features.ratio_recalculated,
        "entity": {
            "agent_id": agent_id,
            "os_type": os_type,
            "feature_schema": feature_schema,
            "user_id": payload.user_id,
            "profile_baseline": effective_profile,
            "host": payload.host,
        },
        "validated_features": features_dict,
        "model_predictions": {
            "isolation_forest": pred["isolation_forest"],
            "xgboost": pred["xgboost"],
            "hybrid_ensemble": pred["hybrid_ensemble"],
        },
        "explainability_mad": pred["explainability_mad"],
        "mitre_techniques": mitre_techniques,
        "context_flags": context_flags,
        "baseline_lifecycle": lifecycle_info,
        "recommended_playbook": recommended_playbook,
        "forensic_evidence": forensic_dict,
        "integrations": {
            "telegram_alert_triggered": should_alert,
            "telegram_status": telegram_status,
        },
    }


@app.get("/api/v1/telemetry/timeline", dependencies=[Depends(verify_soc_read)])
def get_telemetry_timeline(
    model: str = Query(default="ensemble", pattern="^(ensemble|iforest|xgboost|all)$"),
    triage_status: Optional[str] = Query(default=None),
    agent_id: Optional[str] = Query(default=None),
    user_id: Optional[str] = Query(default=None),
    os_type: Optional[str] = Query(default=None),
    limit: int = Query(default=300, ge=1, le=2000),
):
    if not engine.loaded:
        engine.load()
    clean_ts = triage_status if isinstance(triage_status, str) else None
    clean_aid = agent_id if isinstance(agent_id, str) else None
    clean_uid = user_id if isinstance(user_id, str) else None
    clean_os = os_type if isinstance(os_type, str) else None
    records = fetch_timeline(
        limit=limit,
        triage_status=clean_ts,
        agent_id=clean_aid,
        user_id=clean_uid,
        os_type=clean_os,
        db_path=DB_PATH,
    )
    # Jaga payload list timeline tetap ringan (maks 6 attributed_commands per baris)
    for rec in records:
        fe_item = rec.get("forensic_evidence")
        if isinstance(fe_item, dict) and isinstance(fe_item.get("attributed_commands"), list):
            if len(fe_item["attributed_commands"]) > 6:
                fe_item["attributed_commands"] = fe_item["attributed_commands"][:6]
    kpi_breakdown = fetch_evaluation_kpi_breakdown(
        triage_status=clean_ts,
        agent_id=clean_aid,
        user_id=clean_uid,
        os_type=clean_os,
        db_path=DB_PATH,
    )
    return {
        "status": "success",
        "selected_model": model,
        "triage_filter": clean_ts or "ALL",
        "agent_filter": clean_aid or "ALL",
        "user_filter": clean_uid or "ALL",
        "total_records": len(records),
        "total_db_records": kpi_breakdown["total_db_records"],
        "db_counts_summary": kpi_breakdown["rows"],
        "triage_summary": fetch_triage_summary(agent_id=clean_aid, db_path=DB_PATH),
        "thresholds": {
            "notice_p90": 65.0,
            "warning_p95": 78.5,
            "critical_p99": 91.2,
        },
        "timeline": records,
    }


@app.get("/api/v1/events", dependencies=[Depends(verify_soc_read)])
def get_events_drilldown(
    agent_id: Optional[str] = Query(default=None),
    user_id: Optional[str] = Query(default=None),
    os_type: Optional[str] = Query(default=None),
    triage_status: Optional[str] = Query(default=None),
    limit: int = Query(default=300, ge=1, le=2000),
):
    """Tingkat 3: User Deep-Dive Inspector dengan filter (agent_id, user_id, os_type, triage_status)."""
    records = fetch_timeline(
        limit=limit,
        triage_status=triage_status,
        agent_id=agent_id,
        user_id=user_id,
        os_type=os_type,
        db_path=DB_PATH,
    )
    return {
        "status": "success",
        "filters": {
            "agent_id": agent_id or "ALL",
            "user_id": user_id or "ALL",
            "os_type": os_type or "ALL",
            "triage_status": triage_status or "ALL",
        },
        "total_events": len(records),
        "events": records,
    }


@app.get("/api/v1/events/triage-summary", dependencies=[Depends(verify_soc_read)])
def get_events_triage_summary(agent_id: Optional[str] = Query(default=None)):
    if not engine.loaded:
        engine.load()
    summary = fetch_triage_summary(agent_id=agent_id, db_path=DB_PATH)
    return {
        "status": "success",
        **summary,
    }


@app.patch("/api/v1/events/{evaluation_id}/triage")
def triage_event_evaluation(
    evaluation_id: str,
    payload: TriageUpdateRequest,
    actor_info: Dict[str, Any] = Depends(get_current_soc_actor),
):
    if not engine.loaded:
        engine.load()
    eff_reviewer = (
        actor_info["actor"]
        if actor_info.get("auth_type") == "jwt"
        else ("SOC_Analyst_Telegram" if str(payload.reviewed_by or "").strip() == "SOC_Analyst_Telegram" else actor_info["actor"])
    )
    updated = triage_evaluation_record(
        evaluation_id=evaluation_id,
        triage_status=payload.triage_status,
        analyst_notes=payload.analyst_notes,
        reviewed_by=eff_reviewer,
        db_path=DB_PATH,
    )
    if not updated:
        raise HTTPException(status_code=404, detail=f"Event evaluasi '{evaluation_id}' tidak ditemukan.")
    return {
        "status": "success",
        "message": f"Status verifikasi event '{updated['evaluation_id']}' diperbarui menjadi {payload.triage_status}.",
        "event": updated,
        "triage_summary": fetch_triage_summary(db_path=DB_PATH),
    }


@app.get("/api/v1/models/comparison", dependencies=[Depends(verify_soc_read)])
def get_models_comparison():
    if not engine.loaded:
        engine.load()
    v3_benchmarks: Dict[str, Any] = {}
    for os_key in ("linux", "windows_v3"):
        b = engine.v3_pipelines.get(os_key)
        if b:
            v3_benchmarks[os_key] = {
                "label": "Linux 18F" if os_key == "linux" else "Windows 18F",
                "metrics": b.get("metrics") or {},
                "frozen_calibration": {
                    "raw_anchors_min_p90_p95_p99_max": b.get("xp_anchors"),
                    "target_risk_anchors": b.get("target_anchors"),
                },
                "ensemble_weights": b.get("weights") or {},
                "profile_mad_stats": b.get("mad_stats") or {},
            }
    return {
        "status": "success",
        "metrics": engine.evaluation_metrics,
        "frozen_calibration": engine.frozen_params.get("if_calibration", {}),
        "ensemble_weights": engine.frozen_params.get("ensemble_weights", {}),
        "profile_mad_stats": engine.frozen_params.get("profile_mad_stats", {}),
        "dual_pipeline_v3": engine.get_v3_status_summary(),
        "v3_benchmarks": v3_benchmarks,
    }


@app.get("/api/v1/users/profiles", dependencies=[Depends(verify_soc_read)])
def get_users_profiles(agent_id: Optional[str] = Query(default=None)):
    if not engine.loaded:
        engine.load()
    profiles = fetch_users_profiles(agent_id=agent_id, db_path=DB_PATH)
    return {
        "status": "success",
        "total_users": len(profiles),
        "users": profiles,
    }


@app.get("/api/v1/users/{user_id}/history", dependencies=[Depends(verify_soc_read)])
def get_user_history(
    user_id: str,
    agent_id: Optional[str] = Query(default=None),
    limit: int = Query(default=50, ge=1, le=500),
):
    if not engine.loaded:
        engine.load()
    data = fetch_user_history(user_id, limit=limit, agent_id=agent_id, db_path=DB_PATH)
    if data is None:
        raise HTTPException(status_code=404, detail=f"Entitas '{user_id}' tidak ditemukan.")
    return {
        "status": "success",
        **data,
    }


@app.get("/api/v1/alerts/recent", dependencies=[Depends(verify_soc_read)])
def get_recent_alerts(
    agent_id: Optional[str] = Query(default=None),
    limit: int = Query(default=20, ge=1, le=200),
):
    if not engine.loaded:
        engine.load()
    alerts = fetch_recent_alerts(limit=limit, agent_id=agent_id, db_path=DB_PATH)
    return {
        "status": "success",
        "total_alerts": len(alerts),
        "alerts": alerts,
    }


@app.post("/api/v1/integrations/telegram/test", dependencies=[Depends(verify_api_key)])
def test_telegram_integration(body: Optional[TelegramTestRequest] = None):
    req = body or TelegramTestRequest()
    token, chat_id = get_telegram_credentials()
    if not token or not chat_id:
        return {
            "status": "offline_fallback",
            "delivery_status": "QUEUED_OFFLINE",
            "detail": "TELEGRAM_BOT_TOKEN atau TELEGRAM_CHAT_ID belum dikonfigurasi pada berkas .env.",
        }
    ok = send_telegram_message(token, chat_id, req.message, timeout=5.0)
    return {
        "status": "success" if ok else "offline_fallback",
        "delivery_status": "SENT" if ok else "QUEUED_OFFLINE",
        "detail": "Pesan uji terkirim ke Telegram Bot SOC." if ok else "Gagal menghubungi api.telegram.org; fallback offline aktif.",
    }


@app.patch("/api/v1/alerts/{alert_id}/triage")
def triage_alert(
    alert_id: int,
    payload: TriageUpdateRequest,
    actor_info: Dict[str, Any] = Depends(get_current_soc_actor),
):
    if not engine.loaded:
        engine.load()
    eff_reviewer = (
        actor_info["actor"]
        if actor_info.get("auth_type") == "jwt"
        else ("SOC_Analyst_Telegram" if str(payload.reviewed_by or "").strip() == "SOC_Analyst_Telegram" else actor_info["actor"])
    )
    updated = triage_alert_record(
        alert_id=alert_id,
        triage_status=payload.triage_status,
        analyst_notes=payload.analyst_notes,
        reviewed_by=eff_reviewer,
        db_path=DB_PATH,
    )
    if not updated:
        raise HTTPException(status_code=404, detail=f"Alert dengan ID {alert_id} tidak ditemukan.")
    return {
        "status": "success",
        "message": f"Status triage alert #{alert_id} diperbarui menjadi {payload.triage_status}.",
        "alert": updated,
    }


def _build_audit_rows(
    dataset: str,
    include_seed: bool = True,
    agent_id: Optional[str] = None,
    user_id: Optional[str] = None,
) -> List[Dict[str, Any]]:
    """Menyusun baris laporan audit forensik untuk 47 window uji atau riwayat live DB."""
    if dataset == "live_db":
        clean_aid = agent_id.strip() if isinstance(agent_id, str) and agent_id.strip() and agent_id.strip().upper() != "ALL" else None
        clean_uid = user_id.strip().lower() if isinstance(user_id, str) and user_id.strip() and user_id.strip().upper() != "ALL" else None
        records = fetch_timeline(limit=2000, agent_id=clean_aid, user_id=clean_uid, db_path=DB_PATH)
        if not include_seed and (clean_aid is None):
            records = [
                r for r in records
                if not r.get("is_baseline_seed")
                and str(r.get("agent_id") or r.get("host_assigned") or "") != "WIN-SIM-VM01"
                and not str(r.get("evaluation_id") or "").startswith("SEED-")
            ]
        rows = []
        for idx, rec in enumerate(records, start=1):
            fe = rec.get("forensic_evidence", {})
            mitre = rec.get("mitre_techniques", [])
            rows.append({
                "no": idx,
                "record_id": rec["evaluation_id"],
                "agent_id": rec.get("agent_id", "WIN-SIM-VM01"),
                "os_type": rec.get("os_type", "windows"),
                "window_start": rec["window_start"],
                "user_id": rec["user_id"],
                "profile_baseline": rec["profile_baseline"],
                "context": "baseline_seed" if rec.get("is_baseline_seed") else "live_stream",
                "if_score": round(float(rec["if_risk_score"]), 2),
                "xgb_score": round(float(rec["xgb_risk_score"]), 2),
                "ensemble_score": round(float(rec["ensemble_risk_score"]), 2),
                "severity_level": rec["severity_level"],
                "detection_source": rec["detection_source"],
                "triage_status": rec.get("triage_status") or rec.get("alert_triage_status") or "AUTO_CLEARED",
                "mitre_attack": "; ".join(f"{m['technique_id']} ({m['name']})" for m in mitre) or "-",
                "wazuh_rules": "; ".join(fe.get("triggered_wazuh_rules") or []) or "-",
                "sample_command_lines": " | ".join(fe.get("sample_command_lines") or []) or "-",
            })
        return rows

    session_meta: Dict[str, Dict[str, Any]] = {}
    for csv_path in [BASELINE_CSV, SYSTEM_ROOT / "datasets" / "test_scenarios_labeled.csv"]:
        if csv_path.exists():
            df = pd.read_csv(csv_path)
            for _, r in df.iterrows():
                try:
                    cmds = json.loads(r.get("sample_command_lines", "[]"))
                except Exception:
                    cmds = []
                try:
                    rules = json.loads(r.get("triggered_wazuh_rules", "[]"))
                except Exception:
                    rules = []
                session_meta[str(r["session_id"])] = {
                    "window_start": str(r.get("window_start", "")),
                    "forensic_evidence": {
                        "sample_command_lines": cmds,
                        "triggered_wazuh_rules": rules,
                    },
                }

    preds = engine.evaluation_metrics.get("per_window_test_predictions", [])
    rows = []
    for idx, p in enumerate(preds, start=1):
        sid = str(p["session_id"])
        meta = session_meta.get(sid, {"window_start": "", "forensic_evidence": {"sample_command_lines": [], "triggered_wazuh_rules": []}})
        fe = meta["forensic_evidence"]
        s_ens = round(float(p["s_ensemble"]), 2)
        sev = engine.classify_severity(s_ens)
        mitre = map_forensic_to_mitre(fe, None, sev)
        rows.append({
            "no": idx,
            "record_id": sid,
            "agent_id": "WIN-SIM-VM01",
            "os_type": "windows",
            "window_start": meta["window_start"],
            "user_id": p["user_id"],
            "profile_baseline": p["profile_baseline"],
            "context": f"{p['threat_category']} ({p['split_role']})",
            "if_score": round(float(p["s_if"]), 2),
            "xgb_score": round(float(p["s_xgb"]), 2),
            "ensemble_score": s_ens,
            "severity_level": sev,
            "detection_source": p["detection_source"],
            "triage_status": f"gt={p['is_anomaly']}",
            "mitre_attack": "; ".join(f"{m['technique_id']} ({m['name']})" for m in mitre) or "-",
            "wazuh_rules": "; ".join(fe.get("triggered_wazuh_rules") or []) or "-",
            "sample_command_lines": " | ".join(fe.get("sample_command_lines") or []) or "-",
        })
    return rows


@app.get("/api/v1/reports/export", dependencies=[Depends(verify_soc_read)])
def export_audit_report(
    format: Literal["csv", "json", "html"] = Query(default="csv"),
    dataset: Literal["test_47", "live_db"] = Query(default="test_47"),
    include_seed: bool = Query(default=True),
    agent_id: Optional[str] = Query(default=None),
    user_id: Optional[str] = Query(default=None),
):
    if not engine.loaded:
        engine.load()
    rows = _build_audit_rows(dataset, include_seed=include_seed, agent_id=agent_id, user_id=user_id)

    if format == "json":
        return {"status": "success", "dataset": dataset, "total_rows": len(rows), "rows": rows}

    if format == "html":
        title = "Laporan Audit Forensik UEBA — 47 Unseen Test Windows" if dataset == "test_47" else "Laporan Audit Forensik UEBA — Live Telemetry DB"
        tr_html = "\n".join(
            f"<tr><td>{r['no']}</td><td>{html_lib.escape(str(r['agent_id']))}</td><td>{html_lib.escape(str(r['user_id']))}</td>"
            f"<td>{html_lib.escape(str(r['context']))}</td>"
            f"<td>{r['if_score']:.2f}</td><td>{r['xgb_score']:.2f}</td><td><strong>{r['ensemble_score']:.2f}</strong></td>"
            f"<td>{html_lib.escape(str(r['severity_level']))}</td><td>{html_lib.escape(str(r['detection_source']))}</td>"
            f"<td>{html_lib.escape(str(r['mitre_attack']))}</td>"
            f"<td style='font-family:monospace;font-size:11px'>{html_lib.escape(str(r['sample_command_lines']))}</td></tr>"
            for r in rows
        )
        html_doc = f"""<!DOCTYPE html><html lang="id"><head><meta charset="UTF-8"><title>{title}</title>
<style>body{{font-family:Segoe UI,Arial,sans-serif;margin:24px;color:#111}}h1{{font-size:18px;margin-bottom:4px}}
p.sub{{color:#555;font-size:12px;margin-top:0}}table{{border-collapse:collapse;width:100%;font-size:12px;margin-top:14px}}
th,td{{border:1px solid #ccc;padding:6px 8px;text-align:left;vertical-align:top}}th{{background:#f3f4f6}}
@media print{{button.no-print{{display:none}}}}</style></head><body>
<button class="no-print" onclick="window.print()" style="padding:8px 14px;margin-bottom:12px;cursor:pointer">Print / Save PDF</button>
<h1>{title}</h1><p class="sub">Total Observasi: {len(rows)} | Ambang Batas: Notice 65.0 · Warning 78.5 · Critical 91.2</p>
<table><thead><tr><th>No</th><th>Agent</th><th>User</th><th>Konteks</th><th>IF</th><th>XGB</th><th>Ensemble</th><th>Severity</th><th>Detection Source</th><th>MITRE ATT&amp;CK</th><th>Command Lines</th></tr></thead>
<tbody>{tr_html}</tbody></table></body></html>"""
        return HTMLResponse(content=html_doc)

    buf = io.StringIO()
    if rows:
        writer = csv.DictWriter(buf, fieldnames=list(rows[0].keys()))
        writer.writeheader()
        writer.writerows(rows)
    csv_bytes = ("\ufeff" + buf.getvalue()).encode("utf-8")
    fname = f"ueba_forensic_audit_{dataset}.csv"
    return Response(
        content=csv_bytes,
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="{fname}"'},
    )


@app.get("/api/v1/reports/activity-export", dependencies=[Depends(verify_soc_read)])
def export_activity_audit_report(
    format: Literal["csv", "json", "html"] = Query(default="csv"),
    mode: Literal["summary", "daily"] = Query(default="summary"),
    range: Literal["1d", "7d", "14d", "custom"] = Query(default="7d"),
    date_from: Optional[str] = Query(default=None),
    date_to: Optional[str] = Query(default=None),
    agent_id: Optional[str] = Query(default=None),
    user_id: Optional[str] = Query(default=None),
    include_seed: bool = Query(default=False),
):
    """Jalur 2 (SDM / Kepatuhan): laporan aktivitas non-ML & tanpa CLI/skor mentah (Least Privilege)."""
    try:
        report = build_activity_audit_report(
            mode=mode,
            range_preset=range,
            date_from=date_from,
            date_to=date_to,
            agent_id=agent_id,
            user_id=user_id,
            include_seed=include_seed,
            db_path=DB_PATH,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))

    if format == "json":
        return {"status": "success", **report}
    if format == "html":
        return HTMLResponse(content=render_activity_report_html(report))

    csv_bytes = render_activity_report_csv(report)
    fname = f"ueba_activity_audit_{report['mode']}_{report['date_from']}_{report['date_to']}.csv"
    return Response(
        content=csv_bytes,
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="{fname}"'},
    )


def _actor_label(raw_actor: Optional[str]) -> str:
    text = str(raw_actor or "").strip()
    if text.startswith("jwt:"):
        return text.split(":", 1)[1] or "soc_analyst"
    if text.startswith("svc:"):
        return text
    if not text:
        return "system"
    return "master_api_key"


def _expected_reset_phrase(scope: str, agent_id: Optional[str]) -> str:
    if scope == "simulation_only":
        return "RESET SIMULASI"
    if scope == "agent_specific":
        clean_aid = (agent_id or "").strip()
        if not clean_aid:
            raise HTTPException(
                status_code=422,
                detail="Parameter agent_id wajib diisi untuk reset scope 'agent_specific'.",
            )
        return f"RESET {clean_aid}"
    return "RESET FULL BASELINE"


def _verify_reset_admin_secret(raw_actor: str, provided_secret: str) -> None:
    secret_val = (provided_secret or "").strip()
    if not secret_val:
        raise HTTPException(
            status_code=403,
            detail="Verifikasi tambahan gagal: kata sandi Admin SOC wajib diisi.",
        )

    if str(raw_actor or "").startswith("jwt:"):
        username = str(raw_actor).split(":", 1)[1].strip()
        user_row = fetch_auth_user(username, db_path=DB_PATH)
        if not user_row or not verify_password(secret_val, user_row["password_hash"]):
            raise HTTPException(
                status_code=403,
                detail="Verifikasi tambahan gagal: kata sandi akun analis SOC salah.",
            )
        return

    admin_row = fetch_auth_user("admin_soc", db_path=DB_PATH)
    if admin_row and verify_password(secret_val, admin_row["password_hash"]):
        return
    try:
        if hmac.compare_digest(secret_val, get_expected_api_key()):
            return
    except HTTPException:
        pass
    raise HTTPException(
        status_code=403,
        detail="Verifikasi tambahan gagal: kata sandi akun Admin SOC atau API key salah.",
    )


COLLECTOR_STATE_DIR = SYSTEM_ROOT / "collector"


def _write_collector_reset_signal(scope: str, agent_id: Optional[str]) -> Optional[str]:
    if scope not in {"agent_specific", "full_seed"}:
        return None
    sig_dir = COLLECTOR_STATE_DIR
    sig_dir.mkdir(parents=True, exist_ok=True)
    reset_id = f"rst-{uuid.uuid4().hex[:12]}"
    sig_payload = {
        "reset_id": reset_id,
        "reset_at_utc": datetime.now(timezone.utc).isoformat(),
        "scope": scope,
        "agent_id": agent_id.strip() if agent_id else None,
    }
    sig_path = sig_dir / "reset_signal.json"
    tmp_path = sig_path.with_suffix(".tmp")
    tmp_path.write_text(json.dumps(sig_payload, indent=2), encoding="utf-8")
    os.replace(tmp_path, sig_path)
    return reset_id


@app.post("/api/v1/system/reset")
def reset_system_database(
    payload: SystemResetRequest,
    raw_actor: str = Depends(verify_super_admin),
):
    if not is_system_reset_allowed():
        raise HTTPException(
            status_code=403,
            detail="Forbidden: Operasi reset sistem dinonaktifkan di sisi server (ALLOW_SYSTEM_RESET=false atau APP_ENV=public tanpa izin edit).",
        )

    expected_phrase = _expected_reset_phrase(payload.scope, payload.agent_id)
    if payload.confirmation_phrase.strip() != expected_phrase:
        raise HTTPException(
            status_code=422,
            detail=f"Frasa konfirmasi tidak cocok. Ketik persis '{expected_phrase}'.",
        )
    _verify_reset_admin_secret(raw_actor, payload.admin_password)

    if not engine.loaded:
        engine.load()
    try:
        summary = reset_to_baseline(
            engine,
            scope=payload.scope,
            agent_id=payload.agent_id,
            db_path=DB_PATH,
        )
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc

    collector_reset_id = (
        _write_collector_reset_signal(payload.scope, payload.agent_id)
        if payload.reset_collector_cursor
        else None
    )

    actor = _actor_label(raw_actor)
    insert_audit_log(
        actor=actor,
        action="SYSTEM_RESET",
        target=payload.agent_id or ("WIN-SIM-VM01" if payload.scope == "simulation_only" else "global_baseline"),
        summary=f"Reset basis data selesai via verifikasi 2-lapis (scope={payload.scope}).",
        details={
            "scope": payload.scope,
            "agent_id": payload.agent_id,
            "reset_collector_cursor": payload.reset_collector_cursor,
            "collector_reset_id": collector_reset_id,
        },
        db_path=DB_PATH,
    )
    return {
        "status": "success",
        "message": f"Operasi reset basis data (scope={payload.scope}) berhasil diselesaikan.",
        "collector_reset_id": collector_reset_id,
        **summary,
    }


# =============================================================================
# TAHAP 6.3: MANAJEMEN PENGATURAN SISTEM, API KEY AMAN & DAY-2 OBSERVABILITY
# =============================================================================


@app.get("/api/v1/system/ui-preferences", dependencies=[Depends(verify_soc_read)])
def get_soc_ui_preferences():
    """Mengembalikan preferensi UI & status reset non-sensitif untuk seluruh peran SOC."""
    from backend.database import get_all_preferences
    return {
        "status": "ok",
        "app_env": get_app_env(),
        "allow_system_reset": is_system_reset_allowed(),
        "ui_preferences": get_all_preferences(DB_PATH),
    }


@app.get("/api/v1/system/settings", dependencies=[Depends(verify_super_admin)])
def get_system_settings(audit_limit: int = Query(default=25, ge=1, le=100)):
    logs = fetch_audit_logs(limit=audit_limit, db_path=DB_PATH)
    return build_settings_overview(env_path=ENV_FILE_PATH, db_path=DB_PATH, audit_logs=logs)


@app.patch("/api/v1/system/settings/policies")
def patch_operational_policies(
    payload: OperationalPoliciesUpdateRequest,
    raw_actor: str = Depends(verify_super_admin),
):
    if is_public_read_only_locked():
        raise HTTPException(
            status_code=403,
            detail="Forbidden (Read-Only Locked): Perubahan operational policies dinonaktifkan saat APP_ENV=public.",
        )
    updates = {k: v for k, v in payload.model_dump(exclude_none=True).items()}
    if not updates:
        raise HTTPException(status_code=422, detail="Tidak ada parameter operational_policies yang dikirim.")
    try:
        updated_policies = update_operational_policies(updates)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc

    actor = _actor_label(raw_actor)
    insert_audit_log(
        actor=actor,
        action="UPDATE_POLICIES",
        target="config/ueba_rules.json",
        summary=f"Memperbarui kebijakan deteksi ({', '.join(sorted(updates.keys()))}) + hot-reload.",
        details={"fields": sorted(updates.keys()), "operational_policies": updated_policies},
        db_path=DB_PATH,
    )
    return {
        "status": "success",
        "message": "Kebijakan operasional berhasil diperbarui dan di-hot-reload tanpa restart server.",
        "operational_policies": updated_policies,
        "rules_metadata": rules_registry.get_metadata(),
    }


@app.patch("/api/v1/system/settings/connectivity")
def patch_connectivity_settings(
    payload: ConnectivitySettingsUpdateRequest,
    raw_actor: str = Depends(verify_super_admin),
):
    if is_public_read_only_locked():
        raise HTTPException(
            status_code=403,
            detail="Forbidden (Read-Only Locked): Perubahan konektivitas .env dinonaktifkan saat APP_ENV=public.",
        )
    raw_dict = payload.model_dump(exclude_none=True)
    if not raw_dict:
        raise HTTPException(status_code=422, detail="Tidak ada parameter konektivitas yang dikirim.")
    try:
        validated = validate_connectivity_updates(raw_dict)
        changed = update_env_vars(validated, allowed_keys=CONNECTIVITY_ENV_ALLOWLIST, env_path=ENV_FILE_PATH)
        clear_llm_cache()
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc

    actor = _actor_label(raw_actor)
    insert_audit_log(
        actor=actor,
        action="UPDATE_CONNECTIVITY",
        target=".env",
        summary=f"Memperbarui parameter konektivitas: {', '.join(changed)}.",
        details={"updated_keys": changed},
        db_path=DB_PATH,
    )
    return {
        "status": "success",
        "message": f"Konfigurasi konektivitas ({', '.join(changed)}) berhasil disimpan dan diterapkan.",
        "updated_keys": changed,
        "connectivity": build_settings_overview(env_path=ENV_FILE_PATH, db_path=DB_PATH)["connectivity"],
    }


@app.post("/api/v1/system/settings/llm/test")
def test_llm_integration(
    payload: Optional[LlmTestRequest] = None,
    raw_actor: str = Depends(verify_super_admin),
):
    req = payload or LlmTestRequest()
    result = test_llm_connection(
        override_base_url=req.LLM_BASE_URL,
        override_model=req.LLM_MODEL,
        override_fallback_models=req.LLM_FALLBACK_MODELS,
    )
    actor = _actor_label(raw_actor)
    insert_audit_log(
        actor=actor,
        action="TEST_LLM_API",
        target=str(result.get("provider_label") or "llm"),
        summary=str(result.get("detail") or "Uji koneksi LLM API")[:240],
        details={
            "connected": bool(result.get("connected")),
            "model_used": result.get("model_used"),
            "status_code": result.get("status_code"),
            "latency_ms": result.get("latency_ms"),
        },
        db_path=DB_PATH,
    )
    return result


@app.get("/api/v1/system/settings/llm/models", dependencies=[Depends(verify_super_admin)])
def list_llm_models(base_url: Optional[str] = Query(default=None, max_length=256)):
    return fetch_available_llm_models(override_base_url=base_url)


@app.patch("/api/v1/system/settings/preferences")
def patch_ui_preferences(
    payload: UiPreferencesUpdateRequest,
    raw_actor: str = Depends(verify_super_admin),
):
    if is_public_read_only_locked():
        raise HTTPException(
            status_code=403,
            detail="Forbidden (Read-Only Locked): Perubahan preferensi UI dinonaktifkan saat APP_ENV=public.",
        )
    updates = payload.model_dump(exclude_none=True)
    if not updates:
        raise HTTPException(status_code=422, detail="Tidak ada preferensi UI yang dikirim.")
    actor = _actor_label(raw_actor)
    prefs = upsert_preferences(updates, updated_by=actor, db_path=DB_PATH)
    insert_audit_log(
        actor=actor,
        action="UPDATE_UI_PREFS",
        target="system_preferences",
        summary=f"Memperbarui preferensi dashboard: {', '.join(sorted(updates.keys()))}.",
        details=prefs,
        db_path=DB_PATH,
    )
    return {
        "status": "success",
        "message": "Preferensi tampilan dashboard berhasil disimpan.",
        "ui_preferences": prefs,
    }


@app.post("/api/v1/integrations/wazuh/test")
def test_wazuh_integration(raw_actor: str = Depends(verify_super_admin)):
    result = wazuh_connector.test_connection()
    actor = _actor_label(raw_actor)
    insert_audit_log(
        actor=actor,
        action="TEST_WAZUH_API",
        target=str(result.get("wazuh_api_url") or "wazuh"),
        summary=str(result.get("detail") or "Uji koneksi Wazuh API"),
        details={"connected": bool(result.get("connected")), "latency_ms": result.get("latency_ms")},
        db_path=DB_PATH,
    )
    return result


@app.get("/api/v1/system/api-keys", dependencies=[Depends(verify_super_admin)])
def get_system_api_keys_inventory():
    """Zero-Plaintext Inventory: Mengembalikan masked fingerprint .env & daftar service keys tanpa secret mentah."""
    return {
        "status": "ok",
        "app_env": get_app_env(),
        "read_only_locked": is_public_read_only_locked(),
        "environment_keys": get_env_key_inventory(env_path=ENV_FILE_PATH),
        "service_keys": list_service_api_keys(db_path=DB_PATH),
    }


@app.post("/api/v1/system/api-keys/rotate-env")
def rotate_environment_secrets(
    payload: RotateEnvSecretsRequest,
    raw_actor: str = Depends(verify_super_admin),
):
    if is_public_read_only_locked():
        raise HTTPException(
            status_code=403,
            detail="Forbidden (Read-Only Locked): Rotasi secret .env lewat web dinonaktifkan saat APP_ENV=public.",
        )
    non_empty = {k: str(v).strip() for k, v in payload.updates.items() if str(v or "").strip()}
    if not non_empty:
        raise HTTPException(status_code=422, detail="Minimal satu secret baru non-kosong harus diisi.")
    for k, val in non_empty.items():
        if len(val) < 8:
            raise HTTPException(status_code=422, detail=f"Secret '{k}' minimal harus 8 karakter.")
    try:
        changed = update_env_vars(non_empty, allowed_keys=SECRET_ENV_ALLOWLIST, env_path=ENV_FILE_PATH)
        clear_llm_cache()
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc

    actor = _actor_label(raw_actor)
    # ZERO-PLAINTEXT POLICY: Audit log hanya mencatat nama variabel yang dirotasi, TIDAK pernah nilai secret
    insert_audit_log(
        actor=actor,
        action="ROTATE_ENV_SECRET",
        target=".env",
        summary=f"Rotasi write-only secret untuk: {', '.join(changed)}.",
        details={"rotated_env_vars": changed},
        db_path=DB_PATH,
    )
    return {
        "status": "success",
        "message": f"Secret {', '.join(changed)} berhasil dirotasi secara aman.",
        "rotated_keys": changed,
        "environment_keys": get_env_key_inventory(env_path=ENV_FILE_PATH),
    }


@app.post("/api/v1/system/service-keys")
def create_internal_service_key(
    payload: ServiceApiKeyCreateRequest,
    raw_actor: str = Depends(verify_super_admin),
):
    actor = _actor_label(raw_actor)
    try:
        created = create_service_api_key(
            name=payload.name,
            scope=payload.scope,
            created_by=actor,
            db_path=DB_PATH,
        )
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc

    rec = created["record"]
    insert_audit_log(
        actor=actor,
        action="CREATE_SERVICE_KEY",
        target=rec["key_id"],
        summary=f"Membuat Service Key '{rec['name']}' (scope={rec['scope']}, prefix={rec['masked_key']}).",
        details={"key_id": rec["key_id"], "scope": rec["scope"]},
        db_path=DB_PATH,
    )
    return {
        "status": "success",
        "message": "Service API Key dibuat. Salin kunci sekarang — tidak akan ditampilkan ulang.",
        "plaintext_key": created["plaintext_key"],
        "record": rec,
    }


@app.post("/api/v1/system/service-keys/{key_id}/rotate")
def rotate_internal_service_key(
    key_id: str,
    raw_actor: str = Depends(verify_super_admin),
):
    actor = _actor_label(raw_actor)
    rotated = rotate_service_api_key(key_id=key_id, actor=actor, db_path=DB_PATH)
    if rotated is None:
        raise HTTPException(status_code=404, detail=f"Service Key '{key_id}' tidak ditemukan.")
    rec = rotated["record"]
    insert_audit_log(
        actor=actor,
        action="ROTATE_SERVICE_KEY",
        target=rec["key_id"],
        summary=f"Rotasi Service Key '{rec['name']}' (lama={key_id} dicabut -> baru={rec['key_id']}).",
        details={"revoked_key_id": key_id, "new_key_id": rec["key_id"], "scope": rec["scope"]},
        db_path=DB_PATH,
    )
    return {
        "status": "success",
        "message": "Service API Key berhasil dirotasi. Kunci lama dicabut otomatis.",
        "plaintext_key": rotated["plaintext_key"],
        "revoked_key_id": key_id,
        "record": rec,
    }


@app.post("/api/v1/system/service-keys/{key_id}/revoke")
def revoke_internal_service_key(
    key_id: str,
    raw_actor: str = Depends(verify_super_admin),
):
    actor = _actor_label(raw_actor)
    revoked = revoke_service_api_key(key_id=key_id, db_path=DB_PATH)
    if revoked is None:
        raise HTTPException(status_code=404, detail=f"Service Key '{key_id}' tidak ditemukan.")
    insert_audit_log(
        actor=actor,
        action="REVOKE_SERVICE_KEY",
        target=key_id,
        summary=f"Mencabut Service Key '{revoked['name']}' ({revoked['masked_key']}).",
        details={"key_id": key_id, "scope": revoked["scope"]},
        db_path=DB_PATH,
    )
    return {
        "status": "success",
        "message": f"Service Key '{revoked['name']}' telah dicabut.",
        "record": revoked,
    }


@app.post("/api/v1/system/host-metrics")
def ingest_host_metrics_heartbeat(
    payload: HostMetricsPayload,
    raw_actor: str = Depends(verify_metrics_ingest),
):
    """Layer-2 Observability: Menerima heartbeat metrik resource VM setiap 60 detik."""
    data = payload.model_dump()
    data["reported_by"] = _actor_label(raw_actor)
    saved = save_host_metrics_snapshot(data, db_path=DB_PATH)
    return {
        "status": "success",
        "message": f"Heartbeat resource dari '{saved['host_name']}' tercatat.",
        "snapshot": saved,
    }


@app.get("/api/v1/system/resources", dependencies=[Depends(verify_soc_read)])
def get_system_resources_observability(
    host_name: Optional[str] = Query(default=None),
    history_limit: int = Query(default=36, ge=5, le=120),
    record_local: bool = Query(default=False),
):
    """Menggabungkan Layer-1 (Backend + Wazuh Syscollector/Manager) & Layer-2 (Heartbeat 60s & Riwayat Tren)."""
    local_backend = collect_local_host_metrics(APP_STARTED_AT, db_path=DB_PATH)
    if record_local:
        existing_hb = fetch_latest_host_metrics(db_path=DB_PATH)
        local_name = str(local_backend.get("host_name") or "")
        matching = next((h for h in existing_hb if h.get("host_name") == local_name), None)
        should_record = matching is None
        if matching and matching.get("reported_at"):
            try:
                last_dt = datetime.fromisoformat(str(matching["reported_at"]).replace("Z", "+00:00"))
                if last_dt.tzinfo is None:
                    last_dt = last_dt.replace(tzinfo=timezone.utc)
                should_record = (datetime.now(timezone.utc) - last_dt).total_seconds() >= 10.0
            except Exception:
                should_record = True
        if should_record:
            _record_local_host_snapshot(local_backend)

    wazuh_obs = wazuh_connector.fetch_observability_snapshot()
    if record_local and wazuh_obs.get("connected"):
        _record_syscollector_endpoint_snapshots(obs=wazuh_obs)
    heartbeats = fetch_latest_host_metrics(db_path=DB_PATH)
    # Saring snapshot endpoint yatim/lama yang sudah dihapus dari Wazuh Manager maupun tabel agents
    local_name_low = str(local_backend.get("host_name") or "").strip().lower()
    wazuh_connected = bool(wazuh_obs.get("connected"))
    wazuh_agent_names = {
        str(a.get("agent_name") or "").strip().lower()
        for a in (wazuh_obs.get("syscollector_agents") or [])
        if isinstance(a, dict) and str(a.get("agent_name") or "").strip()
    }
    registered_agent_names = set()
    try:
        for ag_row in fetch_agents(include_simulated=False, db_path=DB_PATH):
            aid_l = str(ag_row.get("agent_id") or "").strip().lower()
            hn_l = str(ag_row.get("agent_name") or ag_row.get("hostname") or "").strip().lower()
            if aid_l:
                registered_agent_names.add(aid_l)
            if hn_l:
                registered_agent_names.add(hn_l)
    except Exception:
        pass
    if wazuh_connected or registered_agent_names:
        now_utc_hb = datetime.now(timezone.utc)

        def _is_fresh_heartbeat(row: Dict[str, Any], max_age_sec: float = 180.0) -> bool:
            rep_at = str(row.get("reported_at") or "").strip()
            if not rep_at:
                return False
            try:
                dt_hb = datetime.fromisoformat(rep_at.replace("Z", "+00:00"))
                if dt_hb.tzinfo is None:
                    dt_hb = dt_hb.replace(tzinfo=timezone.utc)
                return (now_utc_hb - dt_hb).total_seconds() <= max_age_sec
            except Exception:
                return False

        filtered_hb = []
        for hb in heartbeats:
            role_low = str(hb.get("host_role") or "").strip().lower()
            hname_low = str(hb.get("host_name") or "").strip().lower()
            rep_by = str(hb.get("reported_by") or "").strip().lower()
            if role_low in {"wazuh_manager", "ueba_backend"} or (local_name_low and hname_low == local_name_low):
                filtered_hb.append(hb)
                continue
            if rep_by == "syscollector_5m":
                if wazuh_connected:
                    if hname_low in wazuh_agent_names:
                        filtered_hb.append(hb)
                elif hname_low in registered_agent_names:
                    filtered_hb.append(hb)
            else:
                if (
                    hname_low in wazuh_agent_names
                    or hname_low in registered_agent_names
                    or _is_fresh_heartbeat(hb)
                ):
                    filtered_hb.append(hb)
        heartbeats = filtered_hb
    alerts = evaluate_resource_alerts(local_backend, heartbeats)

    selected_host = host_name
    if not selected_host and heartbeats:
        local_default = str(local_backend.get("host_name") or "").strip()
        default_match = next(
            (
                h
                for h in heartbeats
                if h.get("host_role") in {"wazuh_manager", "ueba_backend"}
                or (local_default and h.get("host_name") == local_default)
            ),
            heartbeats[0],
        )
        selected_host = str(default_match.get("host_name") or "")
    history = fetch_host_metrics_history(
        host_name=selected_host or None,
        limit=history_limit,
        db_path=DB_PATH,
    )
    return {
        "status": "ok",
        "layer_1": {
            "local_backend": local_backend,
            "wazuh_observability": wazuh_obs,
        },
        "layer_2": {
            "heartbeats": heartbeats,
            "selected_history_host": selected_host or None,
            "history": history,
        },
        "alerts": alerts,
    }


@app.get("/api/v1/system/syscollector/{wazuh_agent_id}/processes", dependencies=[Depends(verify_soc_read)])
def get_syscollector_agent_processes(
    wazuh_agent_id: str,
    limit: int = Query(default=25, ge=5, le=100),
    sort_by: Literal["resident", "cpu_time", "vm_size"] = Query(default="resident"),
):
    """Layer-1B Drill-down: Mengambil snapshot proses aktif & port endpoint dari Wazuh Syscollector (:55000)."""
    try:
        return wazuh_connector.fetch_agent_syscollector_processes(
            wazuh_numeric_id=wazuh_agent_id,
            limit=limit,
            sort_by=sort_by,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.get("/api/v1/system/local/processes", dependencies=[Depends(verify_soc_read)])
def get_local_host_processes_endpoint(
    limit: int = Query(default=40, ge=5, le=100),
    sort_by: Literal["resident", "cpu_time", "vm_size"] = Query(default="resident"),
):
    """Layer-1A/Layer-2 Drill-down: Mengambil daftar proses & port VPS manager/backend via psutil real-time."""
    return collect_local_host_processes(limit=limit, sort_by=sort_by)


# =============================================================================
# PIPELINE EKSPOR DATASET ML KE GOOGLE COLAB (JALUR B & C · ZERO-RAM STREAMING)
# =============================================================================


def _authorize_super_admin_or_ml_ott(
    *,
    expected_purpose: Literal["ml_export", "raw_backup"],
    ott: Optional[str],
    api_key: Optional[str],
    bearer: Optional[HTTPAuthorizationCredentials],
) -> Tuple[str, Optional[Dict[str, Any]]]:
    clean_ott = str(ott or "").strip()
    if clean_ott:
        try:
            rec = ml_ott_store.verify_and_consume(clean_ott, expected_purpose=expected_purpose)
            return f"ott:{rec['created_by']}", rec
        except ExportTokenError as exc:
            raise HTTPException(status_code=exc.status_code, detail=exc.detail) from exc
    raw_actor = verify_super_admin(api_key=api_key, bearer=bearer)
    return _actor_label(raw_actor), None


@app.get("/api/v1/datasets/export-manifest")
def get_dataset_export_manifest(
    os_type: Literal["linux", "windows_v3", "windows"] = Query(default="linux"),
    agent_id: Optional[str] = Query(default=None),
    only_clean: bool = Query(default=False),
    include_quarantined: bool = Query(default=True),
    include_seed: bool = Query(default=False),
    include_unauthenticated: bool = Query(default=False),
    include_raw_cli: bool = Query(default=False),
    start_date: Optional[str] = Query(default=None),
    end_date: Optional[str] = Query(default=None),
    raw_actor: str = Depends(verify_super_admin),
):
    filters = ExportFilterSpec(
        os_type=os_type,
        agent_id=agent_id,
        only_clean=only_clean,
        include_quarantined=include_quarantined,
        include_seed=include_seed,
        include_unauthenticated=include_unauthenticated,
        include_raw_cli=include_raw_cli,
        start_date=start_date,
        end_date=end_date,
    )
    manifest = compute_export_manifest(DB_PATH, filters)
    return {
        "status": "success",
        "requested_by": _actor_label(raw_actor),
        **manifest,
    }


@app.get("/api/v1/datasets/export-ml")
def export_ml_dataset_stream(
    os_type: Literal["linux", "windows_v3", "windows"] = Query(default="linux"),
    agent_id: Optional[str] = Query(default=None),
    only_clean: bool = Query(default=False),
    include_quarantined: bool = Query(default=True),
    include_seed: bool = Query(default=False),
    include_unauthenticated: bool = Query(default=False),
    include_raw_cli: bool = Query(default=False),
    start_date: Optional[str] = Query(default=None),
    end_date: Optional[str] = Query(default=None),
    format: Literal["csv", "zip"] = Query(default="csv"),
    ott: Optional[str] = Query(default=None),
    api_key: Optional[str] = Security(api_key_header),
    bearer: Optional[HTTPAuthorizationCredentials] = Security(bearer_scheme),
):
    actor, ott_rec = _authorize_super_admin_or_ml_ott(
        expected_purpose="ml_export",
        ott=ott,
        api_key=api_key,
        bearer=bearer,
    )
    if ott_rec is not None:
        bp = ott_rec["bound_params"]
        filters = ExportFilterSpec(
            os_type=bp["os_type"],
            agent_id=bp.get("agent_id"),
            only_clean=bool(bp.get("only_clean", False)),
            include_quarantined=bool(bp.get("include_quarantined", True)),
            include_seed=bool(bp.get("include_seed", False)),
            include_unauthenticated=bool(bp.get("include_unauthenticated", False)),
            include_raw_cli=bool(bp.get("include_raw_cli", False)),
            start_date=bp.get("start_date"),
            end_date=bp.get("end_date"),
        )
        export_fmt = str(bp.get("format") or "zip").lower()
    else:
        filters = ExportFilterSpec(
            os_type=os_type,
            agent_id=agent_id,
            only_clean=only_clean,
            include_quarantined=include_quarantined,
            include_seed=include_seed,
            include_unauthenticated=include_unauthenticated,
            include_raw_cli=include_raw_cli,
            start_date=start_date,
            end_date=end_date,
        )
        export_fmt = format

    csv_name, _ = build_export_filenames(filters)
    if export_fmt == "zip":
        spool_fp, zip_name, manifest_out = create_spooled_zip_export(DB_PATH, filters, exported_by=actor)
        insert_audit_log(
            actor=actor,
            action="DATASET_EXPORT_ML",
            target=zip_name,
            summary=f"Ekspor ZIP ML {filters.os_type} ({manifest_out['row_count_total']} baris).",
            details={
                **filters.to_dict(),
                "format": "zip",
                "row_count": manifest_out["row_count_total"],
                "csv_sha256": manifest_out["csv_sha256"],
            },
            db_path=DB_PATH,
        )
        return StreamingResponse(
            stream_and_close_spooled_file(spool_fp),
            media_type="application/zip",
            headers={"Content-Disposition": f'attachment; filename="{zip_name}"'},
        )

    def _audit_csv_complete(row_count: int, csv_sha256: str) -> None:
        insert_audit_log(
            actor=actor,
            action="DATASET_EXPORT_ML",
            target=csv_name,
            summary=f"Ekspor CSV ML {filters.os_type} ({row_count} baris).",
            details={
                **filters.to_dict(),
                "format": "csv",
                "row_count": row_count,
                "csv_sha256": csv_sha256,
            },
            db_path=DB_PATH,
        )

    return StreamingResponse(
        stream_csv_export(DB_PATH, filters, on_complete=_audit_csv_complete),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="{csv_name}"'},
    )


@app.get("/api/v1/datasets/raw-backups")
def list_raw_backups_endpoint(raw_actor: str = Depends(verify_super_admin)):
    return {
        "status": "success",
        "requested_by": _actor_label(raw_actor),
        **list_raw_backup_files(),
    }


@app.post("/api/v1/datasets/raw-backups/download-ticket")
def issue_raw_backup_download_ticket(
    request: Request,
    payload: RawBackupTicketRequest,
    raw_actor: str = Depends(verify_super_admin),
):
    actor = _actor_label(raw_actor)
    try:
        resolved = resolve_safe_backup_file(payload.rel_path)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except FileNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc

    clean_rel = str(payload.rel_path).strip()
    issued = ml_ott_store.create_token(
        purpose="raw_backup",
        created_by=actor,
        ttl_seconds=120,
        bound_params={"rel_path": clean_rel},
    )
    defaults = get_deploy_defaults()
    pub_base = defaults["public_api_base"].rstrip("/")
    api_base = pub_base if pub_base and pub_base != "http://127.0.0.1:8000" else str(request.base_url).rstrip("/")
    from urllib.parse import urlencode

    qs = urlencode({"rel_path": clean_rel, "ott": issued["token"]})
    download_url = f"{api_base}/api/v1/datasets/raw-backups/download?{qs}"

    insert_audit_log(
        actor=actor,
        action="RAW_BACKUP_TICKET",
        target=clean_rel,
        summary=f"Menerbitkan tiket OTT 2 menit untuk arsip '{resolved.name}'.",
        details={"rel_path": clean_rel, "expires_at_utc": issued["expires_at_utc"]},
        db_path=DB_PATH,
    )
    return {
        "status": "success",
        "rel_path": clean_rel,
        "filename": resolved.name,
        "size_bytes": int(resolved.stat().st_size),
        "token": issued["token"],
        "purpose": issued["purpose"],
        "expires_at_utc": issued["expires_at_utc"],
        "ttl_seconds": issued["ttl_seconds"],
        "single_use": True,
        "in_memory_only": True,
        "download_url": download_url,
    }


@app.get("/api/v1/datasets/raw-backups/download")
async def download_raw_backup_file(
    rel_path: Optional[str] = Query(default=None),
    ott: Optional[str] = Query(default=None),
    api_key: Optional[str] = Security(api_key_header),
    bearer: Optional[HTTPAuthorizationCredentials] = Security(bearer_scheme),
):
    actor, ott_rec = _authorize_super_admin_or_ml_ott(
        expected_purpose="raw_backup",
        ott=ott,
        api_key=api_key,
        bearer=bearer,
    )
    if ott_rec is not None:
        bound_rel = str(ott_rec["bound_params"]["rel_path"])
        if rel_path is not None and str(rel_path).strip() and str(rel_path).strip() != bound_rel:
            raise HTTPException(status_code=403, detail="Forbidden: Parameter rel_path tidak cocok dengan tiket OTT.")
        target_rel = bound_rel
    else:
        if not rel_path or not str(rel_path).strip():
            raise HTTPException(status_code=400, detail="Parameter rel_path wajib diisi.")
        target_rel = str(rel_path).strip()

    try:
        target = resolve_safe_backup_file(target_rel)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except FileNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc

    if RAW_DOWNLOAD_LOCK.locked():
        raise HTTPException(
            status_code=429,
            detail="Too Many Requests: Unduhan arsip backup lain sedang berjalan. Coba lagi sebentar.",
            headers={"Retry-After": "15"},
        )
    await RAW_DOWNLOAD_LOCK.acquire()

    try:
        fp = await asyncio.to_thread(open, target, "rb")
    except Exception:
        RAW_DOWNLOAD_LOCK.release()
        raise

    insert_audit_log(
        actor=actor,
        action="RAW_BACKUP_DOWNLOAD",
        target=target_rel,
        summary=f"Streaming unduhan arsip backup '{target.name}' ({target.stat().st_size} bytes).",
        details={"rel_path": target_rel, "size_bytes": int(target.stat().st_size)},
        db_path=DB_PATH,
    )

    async def _stream_backup_chunks():
        try:
            while True:
                chunk = await asyncio.to_thread(fp.read, 65536)
                if not chunk:
                    break
                yield chunk
        finally:
            try:
                await asyncio.to_thread(fp.close)
            except Exception:
                pass
            if RAW_DOWNLOAD_LOCK.locked():
                RAW_DOWNLOAD_LOCK.release()

    media_t = "application/gzip" if target.suffix.lower() == ".gz" else "text/plain; charset=utf-8"
    return StreamingResponse(
        _stream_backup_chunks(),
        media_type=media_t,
        headers={
            "Content-Disposition": f'attachment; filename="{target.name}"',
            "Content-Length": str(target.stat().st_size),
        },
    )


@app.post("/api/v1/datasets/colab-pull-token")
def issue_colab_pull_token(
    request: Request,
    payload: ColabPullTokenRequest,
    raw_actor: str = Depends(verify_super_admin),
):
    actor = _actor_label(raw_actor)
    filters = ExportFilterSpec(
        os_type=payload.os_type,
        agent_id=payload.agent_id,
        only_clean=payload.only_clean,
        include_quarantined=payload.include_quarantined,
        include_seed=payload.include_seed,
        include_unauthenticated=payload.include_unauthenticated,
        include_raw_cli=payload.include_raw_cli,
        start_date=payload.start_date,
        end_date=payload.end_date,
    )
    bound = {**filters.to_dict(), "format": payload.format}
    issued = ml_ott_store.create_token(
        purpose="ml_export",
        created_by=actor,
        ttl_seconds=payload.ttl_minutes * 60,
        bound_params=bound,
    )

    csv_name, zip_name = build_export_filenames(filters)
    out_file = zip_name if payload.format == "zip" else csv_name
    defaults = get_deploy_defaults()
    pub_base = defaults["public_api_base"].rstrip("/")
    api_base = pub_base if pub_base and pub_base != "http://127.0.0.1:8000" else str(request.base_url).rstrip("/")
    pull_url = f"{api_base}/api/v1/datasets/export-ml?ott={issued['token']}"
    curl_cmd = f'!curl -fSL "{pull_url}" -o "{out_file}"'

    insert_audit_log(
        actor=actor,
        action="COLAB_PULL_TOKEN_CREATE",
        target=out_file,
        summary=f"Menerbitkan OTT Colab 1x pakai ({payload.ttl_minutes} menit) untuk {payload.os_type} ({payload.format}).",
        details={**bound, "expires_at_utc": issued["expires_at_utc"]},
        db_path=DB_PATH,
    )
    return {
        "status": "success",
        "token": issued["token"],
        "purpose": issued["purpose"],
        "ttl_minutes": payload.ttl_minutes,
        "expires_at_utc": issued["expires_at_utc"],
        "single_use": True,
        "in_memory_only": True,
        "output_filename": out_file,
        "pull_url": pull_url,
        "curl_command": curl_cmd,
        "bound_params": bound,
    }


# ==============================================================================
# TAHAP 4A: ENDPOINT APPROVE & LEARN, SCOPED ALLOWLIST, & BULK SYNC (ETag)
# ==============================================================================

@app.post("/api/v1/events/{evaluation_id}/approve-and-learn")
def approve_and_learn_event(
    evaluation_id: str,
    payload: ApproveAndLearnRequest,
    actor_info: Dict[str, Any] = Depends(get_current_soc_actor),
):
    if not engine.loaded:
        engine.load()
    return execute_approve_and_learn(
        evaluation_id=evaluation_id,
        payload=payload,
        actor_info=actor_info,
        db_path=DB_PATH,
    )


@app.get("/api/v1/policies/allowlist")
def get_scoped_allowlist_policies(
    agent_id: Optional[str] = Query(default=None),
    user_id: Optional[str] = Query(default=None),
    active_only: bool = Query(default=False),
    actor_info: Dict[str, Any] = Depends(get_current_soc_actor),
):
    if not engine.loaded:
        engine.load()
    return list_allowlist_rules(
        actor_info=actor_info,
        agent_id=agent_id,
        user_id=user_id,
        active_only=active_only,
        db_path=DB_PATH,
    )


@app.patch("/api/v1/policies/allowlist/{rule_id}/toggle")
def toggle_scoped_allowlist_policy(
    rule_id: str,
    body: Optional[Dict[str, Any]] = Body(default=None),
    actor_info: Dict[str, Any] = Depends(get_current_soc_actor),
):
    if not engine.loaded:
        engine.load()
    target_active: Optional[bool] = None
    if isinstance(body, dict) and "is_active" in body and body["is_active"] is not None:
        target_active = bool(body["is_active"])
    return toggle_allowlist_rule(
        rule_id=rule_id,
        actor_info=actor_info,
        is_active=target_active,
        db_path=DB_PATH,
    )


@app.post("/api/v1/policies/allowlist/{rule_id}/rollback")
def rollback_scoped_allowlist_policy(
    rule_id: str,
    body: Optional[Dict[str, Any]] = Body(default=None),
    actor_info: Dict[str, Any] = Depends(get_current_soc_actor),
):
    if not engine.loaded:
        engine.load()
    reason = str(body.get("reason") or "") if isinstance(body, dict) else ""
    return rollback_allowlist_rule(
        rule_id=rule_id,
        actor_info=actor_info,
        reason=reason,
        db_path=DB_PATH,
    )


@app.get("/api/v1/policies/entity-profiles/bulk", dependencies=[Depends(verify_telemetry_ingest)])
def bulk_entity_learned_profiles(request: Request):
    if not engine.loaded:
        engine.load()
    bulk = get_bulk_entity_learned_profiles(db_path=DB_PATH)
    etag = str(bulk["etag"])
    quoted_etag = f'"{etag}"'
    if_none_match = str(request.headers.get("if-none-match") or "").strip()
    if if_none_match and (if_none_match == etag or if_none_match == quoted_etag or if_none_match.strip('"') == etag):
        return Response(status_code=304, headers={"ETag": quoted_etag, "Cache-Control": "no-cache"})
    return JSONResponse(content=bulk, headers={"ETag": quoted_etag, "Cache-Control": "no-cache"})


@app.post("/api/v1/agents/{agent_id}/users/{user_id}/reprofile")
def hitl_reprofile_entity(
    agent_id: str,
    user_id: str,
    body: Optional[Dict[str, Any]] = Body(default=None),
    raw_actor: str = Depends(verify_super_admin),
):
    """HITL Re-Profiling oleh super_admin untuk mengembalikan entitas DRIFT_DETECTED ke PROFILING."""
    actor = _actor_label(raw_actor)
    reason = str(body.get("reason") or "") if isinstance(body, dict) else ""
    res = reprofile_entity_baseline(
        agent_id=agent_id,
        user_id=user_id,
        actor=actor,
        reason=reason,
        db_path=DB_PATH,
    )
    if res is None:
        raise HTTPException(
            status_code=404,
            detail=f"Entitas '{user_id}' pada agent '{agent_id}' tidak ditemukan atau merupakan auth bucket sistem.",
        )
    return {
        "status": "success",
        "message": f"Baseline entitas '{res['user_id']}' pada '{res['agent_id']}' dikembalikan ke PROFILING.",
        **res,
    }


# ============================================================================
# STATIC HOSTING (VPS Manager / Same-Origin — tanpa kuota build Netlify)
# Ditempatkan paling bawah agar tidak membayangi rute /api/v1/*, /docs, /redoc
# ============================================================================
DEPLOY_PORTAL_DIR = SYSTEM_ROOT / "deploy-portal"
FRONTEND_DIR = SYSTEM_ROOT / "frontend"

if DEPLOY_PORTAL_DIR.is_dir():
    app.mount("/deploy", StaticFiles(directory=str(DEPLOY_PORTAL_DIR), html=True), name="deploy_portal")

if FRONTEND_DIR.is_dir():
    app.mount("/", StaticFiles(directory=str(FRONTEND_DIR), html=True), name="soc_frontend")
