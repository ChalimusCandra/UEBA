"""
TAHAP 1 (v3.0): Lapisan Persistensi SQLite Multi-Agent (5 Tabel Relasional)
1. agents                    (inventaris endpoint Windows/Linux, timezone, status Wazuh & baseline)
2. users_profile             (Composite Primary Key (agent_id, user_id) + progres baseline individual)
3. telemetry_evaluations     (riwayat evaluasi lintas OS + UNIQUE(agent_id, user_id, window_start))
4. agent_baseline_snapshots  (progres harian Hari-1..N, clean/quarantined windows, delta P95 & JSD)
5. incident_alerts           (log notifikasi Telegram/Web + kolom ai_explanation_text & triage)
"""

import hashlib
import json
import os
import secrets
import sqlite3
import threading
import uuid
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, Generator, List, Optional, Tuple
from zoneinfo import ZoneInfo
import pandas as pd

from backend.auth_service import get_default_seed_accounts, hash_password
from backend.inference_engine import build_context_flags
from backend.mitre_mapper import map_forensic_to_mitre
from backend.playbook_recommender import build_response_playbook
from backend.rules_registry import rules_registry
from backend.web_domain_filter import sanitize_forensic_web_domains

SYSTEM_ROOT = Path(__file__).resolve().parents[1]
DB_PATH = SYSTEM_ROOT / "backend" / "ueba_soc.db"
BASELINE_CSV = SYSTEM_ROOT / "datasets" / "baseline_normal_windows.csv"

# Hanya anchor internal untuk 75 jendela baseline Simulator Payload (TIDAK ditampilkan di daftar Armada Agent)
DEFAULT_AGENTS = [
    ("WIN-SIM-VM01", "WIN-SIM-VM01", "windows", "127.0.0.1", "simulator-local", "Asia/Makassar", "disconnected", "MATURE", "simulator_seed"),
]

DEFAULT_USERS = [
    ("WIN-SIM-VM01", "user_01", "General_Staff", "WIN-SIM-VM01", "windows", "MATURE"),
    ("WIN-SIM-VM01", "user_02", "General_Staff", "WIN-SIM-VM01", "windows", "MATURE"),
    ("WIN-SIM-VM01", "user_03", "Privileged_Staff", "WIN-SIM-VM01", "windows", "MATURE"),
    ("WIN-SIM-VM01", "user_04", "General_Staff", "WIN-SIM-VM01", "windows", "MATURE"),
    ("WIN-SIM-VM01", "user_05", "General_Staff", "WIN-SIM-VM01", "windows", "MATURE"),
]

# Bucket agregasi kegagalan autentikasi tanpa user valid (bukan akun staf baseline)
SYSTEM_SECURITY_BUCKET_USERS = ("__unauthenticated_ssh__", "__unauthenticated_win__")
_BUCKET_SQL_PLACEHOLDERS = ",".join("?" for _ in SYSTEM_SECURITY_BUCKET_USERS)


def is_system_security_bucket(user_id: Optional[str]) -> bool:
    return str(user_id or "").strip().lower() in SYSTEM_SECURITY_BUCKET_USERS


def recompute_agent_baseline_status(
    conn: sqlite3.Connection,
    agent_id: str,
    now_iso: Optional[str] = None,
) -> str:
    """Menghitung kematangan baseline tingkat host tanpa membiarkan bucket gagal login mengunci MATURE."""
    aid = str(agent_id or "").strip()
    if not aid:
        return "NEW"
    rows = conn.execute(
        f"""
        SELECT baseline_status
        FROM users_profile
        WHERE agent_id = ?
          AND LOWER(user_id) NOT IN ({_BUCKET_SQL_PLACEHOLDERS});
        """,
        (aid, *SYSTEM_SECURITY_BUCKET_USERS),
    ).fetchall()
    all_user_states = [str(r["baseline_status"]).upper() for r in rows]
    if any(s == "DRIFT_DETECTED" for s in all_user_states):
        agent_bstatus = "DRIFT_DETECTED"
    elif all_user_states and all(s == "MATURE" for s in all_user_states):
        agent_bstatus = "MATURE"
    elif any(s in {"PROFILING", "MATURE"} for s in all_user_states):
        agent_bstatus = "PROFILING"
    else:
        agent_bstatus = "NEW"

    cur_row = conn.execute("SELECT baseline_status FROM agents WHERE agent_id = ?;", (aid,)).fetchone()
    if cur_row is not None and str(cur_row["baseline_status"] or "").upper() != agent_bstatus:
        stamp = now_iso or datetime.now(timezone.utc).isoformat()
        conn.execute(
            "UPDATE agents SET baseline_status = ?, updated_at = ? WHERE agent_id = ?;",
            (agent_bstatus, stamp, aid),
        )
    return agent_bstatus

_db_lock = threading.RLock()


@contextmanager
def get_connection(db_path: Path = DB_PATH) -> Generator[sqlite3.Connection, None, None]:
    conn = sqlite3.connect(str(db_path), check_same_thread=False, timeout=15.0)
    conn.row_factory = sqlite3.Row
    try:
        conn.execute("PRAGMA foreign_keys = ON;")
        conn.execute("PRAGMA journal_mode = WAL;")
        yield conn
    finally:
        conn.close()


def _table_exists(conn: sqlite3.Connection, table_name: str) -> bool:
    row = conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name = ?;",
        (table_name,),
    ).fetchone()
    return row is not None


def _ensure_default_preferences(conn: sqlite3.Connection, now_iso: str) -> None:
    """Mengisi preferensi sistem default bila belum ada, dan migrasi satu kali default seed -> false."""
    default_prefs = (
        ("auto_refresh_ms", "15000"),
        ("live_sync_interval_ms", "30000"),
        ("show_seed_events", "false"),
        ("learned_policies_etag", "v0"),
    )
    for p_key, p_val in default_prefs:
        conn.execute(
            """
            INSERT OR IGNORE INTO system_preferences (pref_key, pref_value, updated_by, updated_at)
            VALUES (?, ?, 'system', ?)
            """,
            (p_key, p_val, now_iso),
        )
    migrated_seed_def = conn.execute(
        "SELECT 1 FROM system_preferences WHERE pref_key = 'seed_default_migrated_v3';"
    ).fetchone()
    if not migrated_seed_def:
        conn.execute(
            """
            UPDATE system_preferences
            SET pref_value = 'false', updated_at = ?
            WHERE pref_key = 'show_seed_events' AND updated_by = 'system';
            """,
            (now_iso,),
        )
        conn.execute(
            """
            INSERT OR IGNORE INTO system_preferences (pref_key, pref_value, updated_by, updated_at)
            VALUES ('seed_default_migrated_v3', 'true', 'system', ?)
            """,
            (now_iso,),
        )


def _table_columns(conn: sqlite3.Connection, table_name: str) -> set:
    if not _table_exists(conn, table_name):
        return set()
    return {row["name"] for row in conn.execute(f"PRAGMA table_info({table_name});").fetchall()}


def _seed_default_agents(conn: sqlite3.Connection, now_iso: str) -> None:
    for aid, aname, os_t, ip_addr, grp, tz, wst, bst, src in DEFAULT_AGENTS:
        conn.execute(
            """
            INSERT OR IGNORE INTO agents (
                agent_id, agent_name, os_type, ip_address, group_name,
                timezone, wazuh_status, baseline_status, agent_source, created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (aid, aname, os_t, ip_addr, grp, tz, wst, bst, src, now_iso, now_iso),
        )


def _migrate_v25_to_v30_if_needed(conn: sqlite3.Connection, now_iso: str) -> None:
    """Migrasi aman tanpa kehilangan data dari skema v2.5 (single-PK user_id) ke v3.0 (Composite PK)."""
    if not _table_exists(conn, "users_profile"):
        return

    user_cols = _table_columns(conn, "users_profile")
    eval_cols = _table_columns(conn, "telemetry_evaluations")
    alert_sql_row = conn.execute(
        "SELECT sql FROM sqlite_master WHERE type='table' AND name='incident_alerts';"
    ).fetchone()
    alert_sql = str(alert_sql_row["sql"]) if alert_sql_row and alert_sql_row["sql"] else ""

    needs_users_migration = "agent_id" not in user_cols
    needs_eval_migration = _table_exists(conn, "telemetry_evaluations") and ("agent_id" not in eval_cols)
    needs_alert_fk_repair = _table_exists(conn, "incident_alerts") and ("_v25_bak" in alert_sql)

    if not needs_users_migration and not needs_eval_migration and not needs_alert_fk_repair:
        return

    conn.execute("PRAGMA foreign_keys = OFF;")
    conn.execute("PRAGMA legacy_alter_table = ON;")
    try:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS agents (
                agent_id TEXT PRIMARY KEY,
                agent_name TEXT NOT NULL,
                os_type TEXT NOT NULL DEFAULT 'windows',
                ip_address TEXT NOT NULL DEFAULT '127.0.0.1',
                group_name TEXT NOT NULL DEFAULT 'windows-group',
                timezone TEXT NOT NULL DEFAULT 'Asia/Makassar',
                wazuh_status TEXT NOT NULL DEFAULT 'active',
                baseline_status TEXT NOT NULL DEFAULT 'NEW',
                last_keepalive TEXT DEFAULT NULL,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );
            """
        )
        _seed_default_agents(conn, now_iso)

        if needs_users_migration:
            conn.execute("ALTER TABLE users_profile RENAME TO users_profile_v25_bak;")
            conn.execute(
                """
                CREATE TABLE users_profile (
                    agent_id TEXT NOT NULL,
                    user_id TEXT NOT NULL,
                    profile_baseline TEXT NOT NULL,
                    host_assigned TEXT NOT NULL,
                    os_type TEXT NOT NULL DEFAULT 'windows',
                    latest_risk_score REAL NOT NULL DEFAULT 0.0,
                    account_status TEXT NOT NULL DEFAULT 'NORMAL',
                    baseline_status TEXT NOT NULL DEFAULT 'MATURE',
                    clean_window_count INTEGER NOT NULL DEFAULT 0,
                    quarantined_window_count INTEGER NOT NULL DEFAULT 0,
                    observation_days INTEGER NOT NULL DEFAULT 0,
                    updated_at TEXT NOT NULL,
                    PRIMARY KEY (agent_id, user_id),
                    FOREIGN KEY (agent_id) REFERENCES agents(agent_id) ON DELETE CASCADE
                );
                """
            )
            old_users = conn.execute("SELECT * FROM users_profile_v25_bak;").fetchall()
            for r in old_users:
                aid = (r["host_assigned"] or "WIN-SIM-VM01").strip()
                conn.execute(
                    """
                    INSERT OR IGNORE INTO agents (
                        agent_id, agent_name, os_type, ip_address, group_name,
                        timezone, wazuh_status, baseline_status, created_at, updated_at
                    ) VALUES (?, ?, 'windows', '192.168.56.101', 'windows-group', 'Asia/Makassar', 'active', 'MATURE', ?, ?)
                    """,
                    (aid, aid, now_iso, now_iso),
                )
                conn.execute(
                    """
                    INSERT OR REPLACE INTO users_profile (
                        agent_id, user_id, profile_baseline, host_assigned, os_type,
                        latest_risk_score, account_status, baseline_status,
                        clean_window_count, quarantined_window_count, observation_days, updated_at
                    ) VALUES (?, ?, ?, ?, 'windows', ?, ?, 'MATURE', 0, 0, 1, ?)
                    """,
                    (
                        aid,
                        r["user_id"],
                        r["profile_baseline"],
                        aid,
                        float(r["latest_risk_score"]),
                        r["account_status"],
                        r["updated_at"],
                    ),
                )
            conn.execute("DROP TABLE users_profile_v25_bak;")

        if needs_eval_migration:
            conn.execute("DROP TRIGGER IF EXISTS trg_enforce_triage_on_insert;")
            conn.execute("ALTER TABLE telemetry_evaluations RENAME TO telemetry_evaluations_v25_bak;")
            conn.execute(
                """
                CREATE TABLE telemetry_evaluations (
                    evaluation_id TEXT PRIMARY KEY,
                    agent_id TEXT NOT NULL DEFAULT 'WIN-SIM-VM01',
                    user_id TEXT NOT NULL,
                    os_type TEXT NOT NULL DEFAULT 'windows',
                    window_start TEXT NOT NULL,
                    window_end TEXT NOT NULL,
                    features_payload_json TEXT NOT NULL,
                    if_raw_score REAL NOT NULL,
                    if_risk_score REAL NOT NULL,
                    xgb_risk_score REAL NOT NULL,
                    ensemble_risk_score REAL NOT NULL,
                    severity_level TEXT NOT NULL,
                    detection_source TEXT NOT NULL,
                    baseline_state_at_eval TEXT NOT NULL DEFAULT 'MATURE',
                    is_quarantined INTEGER NOT NULL DEFAULT 0,
                    explainability_json TEXT NOT NULL,
                    forensic_evidence_json TEXT NOT NULL,
                    triage_status TEXT NOT NULL DEFAULT 'AUTO_CLEARED',
                    analyst_notes TEXT DEFAULT NULL,
                    reviewed_by TEXT DEFAULT NULL,
                    reviewed_at TEXT DEFAULT NULL,
                    is_baseline_seed INTEGER NOT NULL DEFAULT 0,
                    created_at TEXT NOT NULL,
                    UNIQUE (agent_id, user_id, window_start),
                    FOREIGN KEY (agent_id, user_id) REFERENCES users_profile(agent_id, user_id)
                );
                """
            )
            conn.execute(
                """
                INSERT OR IGNORE INTO telemetry_evaluations (
                    evaluation_id, agent_id, user_id, os_type, window_start, window_end,
                    features_payload_json, if_raw_score, if_risk_score, xgb_risk_score,
                    ensemble_risk_score, severity_level, detection_source,
                    baseline_state_at_eval, is_quarantined, explainability_json,
                    forensic_evidence_json, triage_status, analyst_notes,
                    reviewed_by, reviewed_at, is_baseline_seed, created_at
                )
                SELECT
                    e.evaluation_id,
                    COALESCE((SELECT u.agent_id FROM users_profile u WHERE u.user_id = e.user_id LIMIT 1), 'WIN-SIM-VM01'),
                    e.user_id,
                    'windows',
                    e.window_start,
                    e.window_end,
                    e.features_payload_json,
                    e.if_raw_score,
                    e.if_risk_score,
                    e.xgb_risk_score,
                    e.ensemble_risk_score,
                    e.severity_level,
                    e.detection_source,
                    'MATURE',
                    0,
                    e.explainability_json,
                    e.forensic_evidence_json,
                    COALESCE(e.triage_status, 'AUTO_CLEARED'),
                    e.analyst_notes,
                    e.reviewed_by,
                    e.reviewed_at,
                    COALESCE(e.is_baseline_seed, 0),
                    e.created_at
                FROM telemetry_evaluations_v25_bak e;
                """
            )
            conn.execute("DROP TABLE telemetry_evaluations_v25_bak;")

        if needs_alert_fk_repair:
            conn.execute("ALTER TABLE incident_alerts RENAME TO incident_alerts_repair_bak;")
            conn.execute(
                """
                CREATE TABLE incident_alerts (
                    alert_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    evaluation_id TEXT NOT NULL,
                    agent_id TEXT NOT NULL DEFAULT 'WIN-SIM-VM01',
                    user_id TEXT NOT NULL,
                    severity_level TEXT NOT NULL,
                    risk_score REAL NOT NULL,
                    target_channel TEXT NOT NULL,
                    delivery_status TEXT NOT NULL,
                    triage_status TEXT NOT NULL DEFAULT 'UNREVIEWED',
                    analyst_notes TEXT NOT NULL DEFAULT '',
                    ai_explanation_text TEXT DEFAULT NULL,
                    triaged_at TEXT DEFAULT NULL,
                    message_preview TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    FOREIGN KEY (evaluation_id) REFERENCES telemetry_evaluations(evaluation_id)
                );
                """
            )
            bak_cols = _table_columns(conn, "incident_alerts_repair_bak")
            has_aid = "agent_id" in bak_cols
            has_ai = "ai_explanation_text" in bak_cols
            conn.execute(
                f"""
                INSERT INTO incident_alerts (
                    alert_id, evaluation_id, agent_id, user_id, severity_level, risk_score,
                    target_channel, delivery_status, triage_status, analyst_notes,
                    ai_explanation_text, triaged_at, message_preview, created_at
                )
                SELECT
                    alert_id, evaluation_id,
                    {"agent_id" if has_aid else "'WIN-SIM-VM01'"},
                    user_id, severity_level, risk_score,
                    target_channel, delivery_status, triage_status, analyst_notes,
                    {"ai_explanation_text" if has_ai else "NULL"},
                    triaged_at, message_preview, created_at
                FROM incident_alerts_repair_bak;
                """
            )
            conn.execute("DROP TABLE incident_alerts_repair_bak;")

        conn.commit()
    finally:
        conn.execute("PRAGMA legacy_alter_table = OFF;")
        conn.execute("PRAGMA foreign_keys = ON;")


def _seed_auth_users(conn: sqlite3.Connection, now_iso: str) -> None:
    """Mengisi akun RBAC 3-peran bawaan dan menaikkan admin bawaan lama ke super_admin secara aman."""
    for acc in get_default_seed_accounts():
        conn.execute(
            """
            INSERT OR IGNORE INTO auth_users (
                username, password_hash, role, display_name, is_active, created_at
            ) VALUES (?, ?, ?, ?, 1, ?)
            """,
            (
                acc["username"],
                hash_password(acc["password"]),
                acc["role"],
                acc["display_name"],
                now_iso,
            ),
        )
    admin_username = os.getenv("UEBA_SOC_ADMIN_USER", "admin_soc").strip().lower() or "admin_soc"
    conn.execute(
        """
        UPDATE auth_users
        SET role = 'super_admin',
            display_name = CASE WHEN display_name = 'SOC Analyst Lead' THEN 'Super Admin SOC' ELSE display_name END
        WHERE username = ? AND role = 'soc_analyst';
        """,
        (admin_username,),
    )


def init_db(db_path: Path = DB_PATH) -> None:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    now_iso = datetime.now(timezone.utc).isoformat()
    with _db_lock, get_connection(db_path) as conn:
        _migrate_v25_to_v30_if_needed(conn, now_iso)

        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS agents (
                agent_id TEXT PRIMARY KEY,
                agent_name TEXT NOT NULL,
                os_type TEXT NOT NULL DEFAULT 'windows',
                ip_address TEXT NOT NULL DEFAULT '127.0.0.1',
                group_name TEXT NOT NULL DEFAULT 'windows-group',
                timezone TEXT NOT NULL DEFAULT 'Asia/Makassar',
                wazuh_status TEXT NOT NULL DEFAULT 'disconnected',
                baseline_status TEXT NOT NULL DEFAULT 'NEW',
                agent_source TEXT NOT NULL DEFAULT 'wazuh_live',
                last_keepalive TEXT DEFAULT NULL,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS users_profile (
                agent_id TEXT NOT NULL,
                user_id TEXT NOT NULL,
                profile_baseline TEXT NOT NULL,
                host_assigned TEXT NOT NULL,
                os_type TEXT NOT NULL DEFAULT 'windows',
                latest_risk_score REAL NOT NULL DEFAULT 0.0,
                account_status TEXT NOT NULL DEFAULT 'NORMAL',
                baseline_status TEXT NOT NULL DEFAULT 'NEW',
                clean_window_count INTEGER NOT NULL DEFAULT 0,
                quarantined_window_count INTEGER NOT NULL DEFAULT 0,
                observation_days INTEGER NOT NULL DEFAULT 0,
                updated_at TEXT NOT NULL,
                PRIMARY KEY (agent_id, user_id),
                FOREIGN KEY (agent_id) REFERENCES agents(agent_id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS telemetry_evaluations (
                evaluation_id TEXT PRIMARY KEY,
                agent_id TEXT NOT NULL DEFAULT 'WIN-SIM-VM01',
                user_id TEXT NOT NULL,
                os_type TEXT NOT NULL DEFAULT 'windows',
                window_start TEXT NOT NULL,
                window_end TEXT NOT NULL,
                features_payload_json TEXT NOT NULL,
                if_raw_score REAL NOT NULL,
                if_risk_score REAL NOT NULL,
                xgb_risk_score REAL NOT NULL,
                ensemble_risk_score REAL NOT NULL,
                severity_level TEXT NOT NULL,
                detection_source TEXT NOT NULL,
                baseline_state_at_eval TEXT NOT NULL DEFAULT 'MATURE',
                is_quarantined INTEGER NOT NULL DEFAULT 0,
                explainability_json TEXT NOT NULL,
                forensic_evidence_json TEXT NOT NULL,
                triage_status TEXT NOT NULL DEFAULT 'AUTO_CLEARED',
                analyst_notes TEXT DEFAULT NULL,
                reviewed_by TEXT DEFAULT NULL,
                reviewed_at TEXT DEFAULT NULL,
                is_baseline_seed INTEGER NOT NULL DEFAULT 0,
                quarantine_overridden INTEGER NOT NULL DEFAULT 0,
                matched_allowlist_rule_id TEXT DEFAULT NULL,
                pre_allowlist_score REAL DEFAULT NULL,
                created_at TEXT NOT NULL,
                UNIQUE (agent_id, user_id, window_start),
                FOREIGN KEY (agent_id, user_id) REFERENCES users_profile(agent_id, user_id)
            );

            CREATE TABLE IF NOT EXISTS agent_baseline_snapshots (
                snapshot_id INTEGER PRIMARY KEY AUTOINCREMENT,
                agent_id TEXT NOT NULL,
                user_id TEXT NOT NULL,
                profile_baseline TEXT NOT NULL,
                day_index INTEGER NOT NULL,
                snapshot_date TEXT NOT NULL,
                clean_window_count INTEGER NOT NULL DEFAULT 0,
                quarantined_count INTEGER NOT NULL DEFAULT 0,
                p90_score REAL DEFAULT NULL,
                p95_score REAL DEFAULT NULL,
                p99_score REAL DEFAULT NULL,
                delta_p95 REAL DEFAULT NULL,
                jsd_score REAL DEFAULT NULL,
                baseline_status TEXT NOT NULL DEFAULT 'NEW',
                stats_json TEXT NOT NULL DEFAULT '{}',
                created_at TEXT NOT NULL,
                UNIQUE (agent_id, user_id, snapshot_date),
                FOREIGN KEY (agent_id, user_id) REFERENCES users_profile(agent_id, user_id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS incident_alerts (
                alert_id INTEGER PRIMARY KEY AUTOINCREMENT,
                evaluation_id TEXT NOT NULL,
                agent_id TEXT NOT NULL DEFAULT 'WIN-SIM-VM01',
                user_id TEXT NOT NULL,
                severity_level TEXT NOT NULL,
                risk_score REAL NOT NULL,
                target_channel TEXT NOT NULL,
                delivery_status TEXT NOT NULL,
                triage_status TEXT NOT NULL DEFAULT 'UNREVIEWED',
                analyst_notes TEXT NOT NULL DEFAULT '',
                ai_explanation_text TEXT DEFAULT NULL,
                triaged_at TEXT DEFAULT NULL,
                message_preview TEXT NOT NULL,
                created_at TEXT NOT NULL,
                FOREIGN KEY (evaluation_id) REFERENCES telemetry_evaluations(evaluation_id)
            );

            CREATE TABLE IF NOT EXISTS auth_users (
                username TEXT PRIMARY KEY,
                password_hash TEXT NOT NULL,
                role TEXT NOT NULL,
                display_name TEXT NOT NULL,
                is_active INTEGER NOT NULL DEFAULT 1,
                created_at TEXT NOT NULL,
                last_login_at TEXT DEFAULT NULL
            );

            CREATE TABLE IF NOT EXISTS system_preferences (
                pref_key TEXT PRIMARY KEY,
                pref_value TEXT NOT NULL,
                updated_by TEXT NOT NULL DEFAULT 'system',
                updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS service_api_keys (
                key_id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                scope TEXT NOT NULL,
                key_prefix TEXT NOT NULL,
                key_hash TEXT NOT NULL UNIQUE,
                is_active INTEGER NOT NULL DEFAULT 1,
                created_by TEXT NOT NULL,
                created_at TEXT NOT NULL,
                last_used_at TEXT DEFAULT NULL,
                revoked_at TEXT DEFAULT NULL
            );

            CREATE TABLE IF NOT EXISTS system_audit_logs (
                audit_id INTEGER PRIMARY KEY AUTOINCREMENT,
                actor TEXT NOT NULL,
                action TEXT NOT NULL,
                target TEXT NOT NULL,
                summary TEXT NOT NULL,
                details_json TEXT NOT NULL DEFAULT '{}',
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS host_metrics_snapshots (
                snapshot_id INTEGER PRIMARY KEY AUTOINCREMENT,
                host_name TEXT NOT NULL,
                host_role TEXT NOT NULL DEFAULT 'monitored_vm',
                agent_id TEXT DEFAULT NULL,
                os_family TEXT NOT NULL DEFAULT 'linux',
                cpu_percent REAL DEFAULT NULL,
                cpu_cores INTEGER DEFAULT NULL,
                ram_used_mb REAL DEFAULT NULL,
                ram_total_mb REAL DEFAULT NULL,
                ram_percent REAL DEFAULT NULL,
                swap_used_mb REAL DEFAULT NULL,
                swap_total_mb REAL DEFAULT NULL,
                swap_percent REAL DEFAULT NULL,
                disk_used_gb REAL DEFAULT NULL,
                disk_total_gb REAL DEFAULT NULL,
                disk_percent REAL DEFAULT NULL,
                archives_size_mb REAL DEFAULT NULL,
                alerts_size_mb REAL DEFAULT NULL,
                db_size_mb REAL DEFAULT NULL,
                uptime_sec INTEGER DEFAULT NULL,
                load_avg_1m REAL DEFAULT NULL,
                extra_json TEXT NOT NULL DEFAULT '{}',
                reported_by TEXT NOT NULL DEFAULT 'heartbeat',
                reported_at TEXT NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_host_metrics_host_id
                ON host_metrics_snapshots (host_name, snapshot_id DESC);
            CREATE INDEX IF NOT EXISTS idx_system_audit_created
                ON system_audit_logs (audit_id DESC);

            CREATE TABLE IF NOT EXISTS scoped_allowlist_rules (
                rule_id TEXT PRIMARY KEY,
                source_evaluation_id TEXT NOT NULL,
                os_type TEXT NOT NULL,
                agent_id TEXT NOT NULL,
                user_id TEXT DEFAULT NULL,
                profile_baseline TEXT DEFAULT NULL,
                rule_scope TEXT NOT NULL,
                match_criteria_json TEXT NOT NULL,
                action_mode TEXT NOT NULL,
                reason_notes TEXT NOT NULL,
                created_by TEXT NOT NULL,
                created_role TEXT NOT NULL,
                created_at TEXT NOT NULL,
                expires_at TEXT NOT NULL,
                is_active INTEGER NOT NULL DEFAULT 1,
                rolled_back_at TEXT DEFAULT NULL,
                rolled_back_by TEXT DEFAULT NULL,
                hit_count INTEGER NOT NULL DEFAULT 0,
                last_hit_at TEXT DEFAULT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_scoped_allowlist_source_eval
                ON scoped_allowlist_rules (source_evaluation_id);
            CREATE INDEX IF NOT EXISTS idx_scoped_allowlist_scope_lookup
                ON scoped_allowlist_rules (agent_id, user_id, profile_baseline, is_active);

            CREATE TABLE IF NOT EXISTS entity_learned_profiles (
                agent_id TEXT NOT NULL,
                user_id TEXT NOT NULL,
                os_type TEXT NOT NULL,
                learned_processes_json TEXT NOT NULL DEFAULT '[]',
                learned_commands_json TEXT NOT NULL DEFAULT '[]',
                learned_source_ips_json TEXT NOT NULL DEFAULT '[]',
                learned_parent_child_json TEXT NOT NULL DEFAULT '[]',
                learned_from_rule_ids_json TEXT NOT NULL DEFAULT '{}',
                fp_count_rolling_30d INTEGER NOT NULL DEFAULT 0,
                drift_recommended INTEGER NOT NULL DEFAULT 0,
                last_learned_at TEXT DEFAULT NULL,
                PRIMARY KEY (agent_id, user_id)
            );
            """
        )

        # Tambah kolom baru pada tabel eksisting bila diperlukan
        agent_cols = _table_columns(conn, "agents")
        if "agent_source" not in agent_cols:
            conn.execute("ALTER TABLE agents ADD COLUMN agent_source TEXT NOT NULL DEFAULT 'wazuh_live';")
        eval_cols_now = _table_columns(conn, "telemetry_evaluations")
        if "quarantine_overridden" not in eval_cols_now:
            conn.execute("ALTER TABLE telemetry_evaluations ADD COLUMN quarantine_overridden INTEGER NOT NULL DEFAULT 0;")
        if "matched_allowlist_rule_id" not in eval_cols_now:
            conn.execute("ALTER TABLE telemetry_evaluations ADD COLUMN matched_allowlist_rule_id TEXT DEFAULT NULL;")
        if "pre_allowlist_score" not in eval_cols_now:
            conn.execute("ALTER TABLE telemetry_evaluations ADD COLUMN pre_allowlist_score REAL DEFAULT NULL;")

        # Bersihkan entri agent dummy lama yang tidak pernah terhubung ke Wazuh Manager
        conn.execute(
            """
            DELETE FROM agents
            WHERE agent_id IN ('LIN-NEW-02')
              AND last_keepalive IS NULL
              AND NOT EXISTS (SELECT 1 FROM telemetry_evaluations e WHERE e.agent_id = agents.agent_id);
            """
        )
        conn.execute(
            """
            DELETE FROM agents
            WHERE agent_id = 'LIN-AZURE-01'
              AND ip_address = '100.64.0.11'
              AND last_keepalive IS NULL
              AND NOT EXISTS (SELECT 1 FROM telemetry_evaluations e WHERE e.agent_id = agents.agent_id);
            """
        )
        conn.execute(
            """
            UPDATE agents
            SET agent_source = 'simulator_seed', wazuh_status = 'disconnected'
            WHERE agent_id = 'WIN-SIM-VM01'
              AND last_keepalive IS NULL;
            """
        )

        alert_cols = _table_columns(conn, "incident_alerts")
        if "agent_id" not in alert_cols:
            conn.execute("ALTER TABLE incident_alerts ADD COLUMN agent_id TEXT NOT NULL DEFAULT 'WIN-SIM-VM01';")
        if "ai_explanation_text" not in alert_cols:
            conn.execute("ALTER TABLE incident_alerts ADD COLUMN ai_explanation_text TEXT DEFAULT NULL;")
        if "triage_status" not in alert_cols:
            conn.execute("ALTER TABLE incident_alerts ADD COLUMN triage_status TEXT NOT NULL DEFAULT 'UNREVIEWED';")
        if "analyst_notes" not in alert_cols:
            conn.execute("ALTER TABLE incident_alerts ADD COLUMN analyst_notes TEXT NOT NULL DEFAULT '';")
        if "triaged_at" not in alert_cols:
            conn.execute("ALTER TABLE incident_alerts ADD COLUMN triaged_at TEXT DEFAULT NULL;")

        _seed_default_agents(conn, now_iso)
        _seed_auth_users(conn, now_iso)
        _ensure_default_preferences(conn, now_iso)

        # Pastikan seluruh baris memiliki triage_status valid: >= 65.0 wajib UNREVIEWED, < 65.0 NORMAL berstatus AUTO_CLEARED
        conn.execute(
            """
            UPDATE telemetry_evaluations
            SET triage_status = 'UNREVIEWED'
            WHERE (ensemble_risk_score >= 65.0 OR severity_level IN ('NOTICE', 'WARNING', 'CRITICAL'))
              AND (triage_status IS NULL OR triage_status IN ('', '-', 'AUTO_CLEARED', 'OPEN'))
              AND reviewed_by IS NULL;
            """
        )
        conn.execute(
            """
            UPDATE telemetry_evaluations
            SET triage_status = 'AUTO_CLEARED'
            WHERE ensemble_risk_score < 65.0
              AND severity_level = 'NORMAL'
              AND (triage_status IS NULL OR triage_status IN ('', '-', 'OPEN'))
              AND reviewed_by IS NULL;
            """
        )

        # Trigger SQLite agar proses INSERT apa pun otomatis menetapkan UNREVIEWED untuk >= 65.0
        conn.execute(
            """
            CREATE TRIGGER IF NOT EXISTS trg_enforce_triage_on_insert
            AFTER INSERT ON telemetry_evaluations
            FOR EACH ROW
            WHEN (NEW.ensemble_risk_score >= 65.0 OR NEW.severity_level IN ('NOTICE', 'WARNING', 'CRITICAL'))
                 AND (NEW.triage_status = 'AUTO_CLEARED' OR NEW.triage_status = 'OPEN')
                 AND NEW.reviewed_by IS NULL
            BEGIN
                UPDATE telemetry_evaluations
                SET triage_status = 'UNREVIEWED'
                WHERE evaluation_id = NEW.evaluation_id;
            END;
            """
        )

        # Jaga agar bucket keamanan tidak tercatat sebagai user baseline staf & perbarui agregasi host live
        conn.execute(
            f"""
            UPDATE users_profile
            SET baseline_status = 'NEW', clean_window_count = 0, observation_days = 0
            WHERE LOWER(user_id) IN ({_BUCKET_SQL_PLACEHOLDERS})
              AND (baseline_status != 'NEW' OR clean_window_count != 0 OR observation_days != 0);
            """,
            SYSTEM_SECURITY_BUCKET_USERS,
        )
        live_agents = conn.execute(
            "SELECT agent_id FROM agents WHERE agent_source != 'simulator_seed';"
        ).fetchall()
        for ag_r in live_agents:
            recompute_agent_baseline_status(conn, ag_r["agent_id"], now_iso)
        conn.commit()


def fetch_auth_user(username: str, db_path: Path = DB_PATH) -> Optional[Dict[str, Any]]:
    init_db(db_path)
    uname = username.strip().lower()
    with _db_lock, get_connection(db_path) as conn:
        row = conn.execute("SELECT * FROM auth_users WHERE username = ?;", (uname,)).fetchone()
    return dict(row) if row else None


def touch_auth_user_login(username: str, db_path: Path = DB_PATH) -> None:
    now_iso = datetime.now(timezone.utc).isoformat()
    with _db_lock, get_connection(db_path) as conn:
        conn.execute(
            "UPDATE auth_users SET last_login_at = ? WHERE username = ?;",
            (now_iso, username.strip().lower()),
        )
        conn.commit()


def default_triage_for_score(ensemble_score: float, severity_level: str = "NORMAL") -> str:
    sev = str(severity_level or "NORMAL").upper()
    if float(ensemble_score) >= 65.0 or sev in {"NOTICE", "WARNING", "CRITICAL"}:
        return "UNREVIEWED"
    return "AUTO_CLEARED"


def severity_to_account_status(severity: str) -> str:
    mapping = {
        "CRITICAL": "COMPROMISED_CANDIDATE",
        "WARNING": "WARNING",
        "NOTICE": "NOTICE",
        "NORMAL": "NORMAL",
    }
    return mapping.get(severity, "NORMAL")


def upsert_agent(
    agent_id: str,
    os_type: str = "windows",
    agent_name: Optional[str] = None,
    ip_address: str = "127.0.0.1",
    group_name: Optional[str] = None,
    timezone_name: str = "Asia/Makassar",
    wazuh_status: str = "active",
    baseline_status: Optional[str] = None,
    last_keepalive: Optional[str] = None,
    agent_source: Optional[str] = None,
    db_path: Path = DB_PATH,
) -> Dict[str, Any]:
    init_db(db_path)
    aid = agent_id.strip()
    raw_os = str(os_type).strip().lower()
    if raw_os in {"linux", "macos", "windows"}:
        os_clean = raw_os
    elif "mac" in raw_os or "darwin" in raw_os:
        os_clean = "macos"
    elif "lin" in raw_os:
        os_clean = "linux"
    else:
        os_clean = "windows"
    default_grp = "macos-group" if os_clean == "macos" else ("linux-group" if os_clean == "linux" else "windows-group")
    grp = group_name or default_grp
    aname = (agent_name or aid).strip()
    now_iso = datetime.now(timezone.utc).isoformat()
    resolved_src = (agent_source or "wazuh_live").strip()

    with _db_lock, get_connection(db_path) as conn:
        existing = conn.execute("SELECT baseline_status, timezone FROM agents WHERE agent_id = ?", (aid,)).fetchone()
        resolved_bstatus = baseline_status or (existing["baseline_status"] if existing else "NEW")
        resolved_tz = (timezone_name or (existing["timezone"] if existing else "Asia/Makassar")).strip() or "Asia/Makassar"
        normalized_keepalive = normalize_ts_to_timezone(last_keepalive, resolved_tz)
        conn.execute(
            """
            INSERT INTO agents (
                agent_id, agent_name, os_type, ip_address, group_name,
                timezone, wazuh_status, baseline_status, agent_source, last_keepalive, created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(agent_id) DO UPDATE SET
                agent_name = excluded.agent_name,
                os_type = excluded.os_type,
                ip_address = excluded.ip_address,
                group_name = excluded.group_name,
                timezone = excluded.timezone,
                wazuh_status = excluded.wazuh_status,
                baseline_status = COALESCE(?, agents.baseline_status),
                agent_source = COALESCE(?, agents.agent_source),
                last_keepalive = COALESCE(excluded.last_keepalive, agents.last_keepalive),
                updated_at = excluded.updated_at
            """,
            (
                aid, aname, os_clean, ip_address, grp,
                resolved_tz, wazuh_status, resolved_bstatus, resolved_src, normalized_keepalive, now_iso, now_iso,
                baseline_status, agent_source,
            ),
        )
        conn.commit()
        row = conn.execute("SELECT * FROM agents WHERE agent_id = ?", (aid,)).fetchone()
    res = dict(row)
    res["last_keepalive"] = normalize_ts_to_timezone(res.get("last_keepalive"), res.get("timezone") or "Asia/Makassar")
    return res


def prune_stale_live_agents(live_agent_ids: List[str], db_path: Path = DB_PATH) -> int:
    """
    Menyinkronkan daftar agent SQLite agar cocok 100% dengan Wazuh Manager live.
    - Agent 'wazuh_live' yang sudah dihapus dari Wazuh Manager akan dihapus bila tidak memiliki
      riwayat evaluasi; bila punya riwayat evaluasi, statusnya ditandai 'disconnected'.
    """
    init_db(db_path)
    live_set = {aid.strip() for aid in live_agent_ids if aid and aid.strip()}
    now_iso = datetime.now(timezone.utc).isoformat()
    removed = 0
    with _db_lock, get_connection(db_path) as conn:
        rows = conn.execute(
            "SELECT agent_id FROM agents WHERE agent_source = 'wazuh_live';"
        ).fetchall()
        for r in rows:
            aid = r["agent_id"]
            if aid in live_set:
                continue
            has_eval = conn.execute(
                "SELECT 1 FROM telemetry_evaluations WHERE agent_id = ? LIMIT 1;",
                (aid,),
            ).fetchone()
            if has_eval:
                conn.execute(
                    "UPDATE agents SET wazuh_status = 'disconnected', updated_at = ? WHERE agent_id = ?;",
                    (now_iso, aid),
                )
            else:
                conn.execute("DELETE FROM agents WHERE agent_id = ?;", (aid,))
                removed += 1
        conn.commit()
    return removed


def reset_to_baseline(
    engine,
    scope: str = "full_seed",
    agent_id: Optional[str] = None,
    db_path: Path = DB_PATH,
    baseline_csv: Path = BASELINE_CSV,
) -> Dict[str, Any]:
    """
    Scoped Reset v3.0:
    - 'simulation_only': hanya menghapus evaluasi non-seed (is_baseline_seed = 0) pada WIN-SIM-VM01.
    - 'agent_specific': menghapus evaluasi, alert, dan snapshot hanya untuk agent_id tertentu.
    - 'full_seed': memulihkan penuh 75 window baseline WIN-SIM-VM01 dan 3 agent default.
    """
    init_db(db_path)
    now_iso = datetime.now(timezone.utc).isoformat()
    clean_scope = str(scope or "full_seed").strip().lower()

    with _db_lock, get_connection(db_path) as conn:
        if clean_scope == "simulation_only":
            target_agent = (agent_id or "WIN-SIM-VM01").strip()
            del_alerts = conn.execute(
                """
                DELETE FROM incident_alerts
                WHERE evaluation_id IN (
                    SELECT evaluation_id FROM telemetry_evaluations
                    WHERE agent_id = ? AND is_baseline_seed = 0
                );
                """,
                (target_agent,),
            ).rowcount
            del_evals = conn.execute(
                "DELETE FROM telemetry_evaluations WHERE agent_id = ? AND is_baseline_seed = 0;",
                (target_agent,),
            ).rowcount
            conn.commit()
            return {
                "scope": "simulation_only",
                "target_agent": target_agent,
                "deleted_evaluations": int(del_evals),
                "deleted_alerts": int(del_alerts),
            }

        if clean_scope == "agent_specific":
            if not agent_id or not agent_id.strip():
                raise ValueError("Parameter agent_id wajib diisi untuk scope='agent_specific'.")
            target_agent = agent_id.strip()
            del_alerts = conn.execute(
                """
                DELETE FROM incident_alerts
                WHERE agent_id = ?
                   OR evaluation_id IN (SELECT evaluation_id FROM telemetry_evaluations WHERE agent_id = ?);
                """,
                (target_agent, target_agent),
            ).rowcount
            del_snaps = conn.execute("DELETE FROM agent_baseline_snapshots WHERE agent_id = ?;", (target_agent,)).rowcount
            del_evals = conn.execute("DELETE FROM telemetry_evaluations WHERE agent_id = ?;", (target_agent,)).rowcount
            del_users = conn.execute("DELETE FROM users_profile WHERE agent_id = ?;", (target_agent,)).rowcount
            del_allow = conn.execute("DELETE FROM scoped_allowlist_rules WHERE agent_id = ?;", (target_agent,)).rowcount
            del_learned = conn.execute("DELETE FROM entity_learned_profiles WHERE agent_id = ?;", (target_agent,)).rowcount
            bump_learned_policy_etag(conn, "system_reset", now_iso)
            conn.execute("UPDATE agents SET baseline_status = 'NEW', updated_at = ? WHERE agent_id = ?;", (now_iso, target_agent))
            conn.commit()
            return {
                "scope": "agent_specific",
                "target_agent": target_agent,
                "deleted_evaluations": int(del_evals),
                "deleted_alerts": int(del_alerts),
                "deleted_snapshots": int(del_snaps),
                "deleted_users": int(del_users),
                "deleted_allowlist_rules": int(del_allow),
                "deleted_learned_profiles": int(del_learned),
            }

        # Default: full_seed (pertahankan inventaris agent nyata 'wazuh_live' dengan status NEW bersih)
        conn.execute("DELETE FROM incident_alerts;")
        conn.execute("DELETE FROM agent_baseline_snapshots;")
        conn.execute("DELETE FROM telemetry_evaluations;")
        conn.execute("DELETE FROM users_profile;")
        conn.execute("DELETE FROM scoped_allowlist_rules;")
        conn.execute("DELETE FROM entity_learned_profiles;")
        bump_learned_policy_etag(conn, "system_reset", now_iso)
        conn.execute("DELETE FROM agents WHERE agent_source != 'wazuh_live';")
        conn.execute("UPDATE agents SET baseline_status = 'NEW', updated_at = ? WHERE agent_source = 'wazuh_live';", (now_iso,))

        _seed_default_agents(conn, now_iso)
        _seed_auth_users(conn, now_iso)
        _ensure_default_preferences(conn, now_iso)

        for aid, uid, prof, host, os_t, bstat in DEFAULT_USERS:
            conn.execute(
                """
                INSERT INTO users_profile (
                    agent_id, user_id, profile_baseline, host_assigned, os_type,
                    latest_risk_score, account_status, baseline_status,
                    clean_window_count, quarantined_window_count, observation_days, updated_at
                ) VALUES (?, ?, ?, ?, ?, 0.0, 'NORMAL', ?, 0, 0, 0, ?)
                """,
                (aid, uid, prof, host, os_t, bstat, now_iso),
            )

        seeded_count = 0
        if baseline_csv.exists():
            df_base = pd.read_csv(baseline_csv)
            batch_preds = engine.evaluate_batch_dataframe(df_base)
            feature_cols = engine.feature_columns

            latest_by_user: Dict[str, Dict[str, Any]] = {}
            user_clean_counts: Dict[str, int] = {}
            user_days: Dict[str, set] = {}

            for idx, row in df_base.iterrows():
                pred = batch_preds[idx]
                uid = str(row["user_id"]).strip().lower()
                aid = "WIN-SIM-VM01"
                eval_id = f"seed-{row['session_id'][:12]}-{uid}"

                feat_payload = {c: float(row[c]) for c in feature_cols}
                for int_col in [
                    "total_events", "logon_count", "privileged_logon_count", "failed_count",
                    "off_hours_events", "is_weekend", "unique_targets", "unique_processes",
                    "admin_action_count", "doc_action_count", "calc_count", "creative_count"
                ]:
                    feat_payload[int_col] = int(feat_payload[int_col])

                try:
                    cmds = json.loads(row.get("sample_command_lines", "[]"))
                except Exception:
                    cmds = []
                try:
                    rules = json.loads(row.get("triggered_wazuh_rules", "[]"))
                except Exception:
                    rules = []

                clean_fe, _ = rules_registry.scrub_forensic_evidence({
                    "sample_command_lines": cmds,
                    "triggered_wazuh_rules": rules,
                })
                forensic_json = json.dumps(clean_fe, ensure_ascii=False)
                init_triage = default_triage_for_score(pred["ensemble_risk_score"], pred["severity_level"])
                w_start = str(row["window_start"])

                conn.execute(
                    """
                    INSERT OR REPLACE INTO telemetry_evaluations (
                        evaluation_id, agent_id, user_id, os_type, window_start, window_end,
                        features_payload_json, if_raw_score, if_risk_score,
                        xgb_risk_score, ensemble_risk_score, severity_level,
                        detection_source, baseline_state_at_eval, is_quarantined,
                        explainability_json, forensic_evidence_json,
                        triage_status, is_baseline_seed, created_at
                    ) VALUES (?, ?, ?, 'windows', ?, ?, ?, ?, ?, ?, ?, ?, ?, 'MATURE', 0, ?, ?, ?, 1, ?)
                    """,
                    (
                        eval_id,
                        aid,
                        uid,
                        w_start,
                        str(row["window_end"]),
                        json.dumps(feat_payload),
                        pred["if_raw_score"],
                        pred["if_risk_score"],
                        pred["xgb_risk_score"],
                        pred["ensemble_risk_score"],
                        pred["severity_level"],
                        pred["detection_source"],
                        json.dumps(pred["explainability_mad"], ensure_ascii=False),
                        forensic_json,
                        init_triage,
                        w_start,
                    ),
                )
                seeded_count += 1
                user_clean_counts[uid] = user_clean_counts.get(uid, 0) + 1
                user_days.setdefault(uid, set()).add(w_start[:10])
                latest_by_user[uid] = {
                    "score": pred["ensemble_risk_score"],
                    "status": severity_to_account_status(pred["severity_level"]),
                    "ts": str(row["window_end"]),
                }

            for uid, info in latest_by_user.items():
                conn.execute(
                    """
                    UPDATE users_profile
                    SET latest_risk_score = ?, account_status = ?, baseline_status = 'MATURE',
                        clean_window_count = ?, observation_days = ?, updated_at = ?
                    WHERE agent_id = 'WIN-SIM-VM01' AND user_id = ?
                    """,
                    (
                        info["score"],
                        info["status"],
                        user_clean_counts.get(uid, 0),
                        len(user_days.get(uid, set())),
                        info["ts"],
                        uid,
                    ),
                )

        conn.commit()
    return {
        "scope": "full_seed",
        "baseline_windows_restored": seeded_count,
        "users_reset": len(DEFAULT_USERS),
        "agents_seeded": len(DEFAULT_AGENTS),
    }


def ensure_seeded(engine, db_path: Path = DB_PATH) -> None:
    init_db(db_path)
    with _db_lock:
        with get_connection(db_path) as conn:
            cnt = conn.execute("SELECT COUNT(*) FROM telemetry_evaluations;").fetchone()[0]
    if cnt == 0:
        reset_to_baseline(engine, scope="full_seed", db_path=db_path)


def get_user_profile_baseline(
    agent_id: str,
    user_id: str,
    db_path: Path = DB_PATH,
) -> Optional[str]:
    """Mengambil `profile_baseline` tersimpan di DB agar konfigurasi peran admin nyata tidak tertimpa default collector."""
    aid = str(agent_id or "").strip()
    uid = str(user_id or "").strip().lower()
    if not aid or not uid:
        return None
    with _db_lock, get_connection(db_path) as conn:
        row = conn.execute(
            "SELECT profile_baseline FROM users_profile WHERE agent_id = ? AND user_id = ?;",
            (aid, uid),
        ).fetchone()
    if row and row["profile_baseline"]:
        return str(row["profile_baseline"]).strip()
    return None


def save_evaluation_record(
    evaluation_id: str,
    user_id: str,
    profile_baseline: str,
    host: str,
    window_start: str,
    window_end: str,
    features_dict: Dict[str, Any],
    pred_result: Dict[str, Any],
    forensic_dict: Dict[str, Any],
    agent_id: Optional[str] = None,
    os_type: str = "windows",
    baseline_state_at_eval: str = "MATURE",
    is_quarantined: bool = False,
    preserve_existing_profile: bool = False,
    matched_allowlist_rule_id: Optional[str] = None,
    pre_allowlist_score: Optional[float] = None,
    has_hard_mitre: bool = False,
    db_path: Path = DB_PATH,
) -> str:
    """Menyimpan hasil evaluasi secara idempoten terhadap UNIQUE(agent_id, user_id, window_start)."""
    now_iso = datetime.now(timezone.utc).isoformat()
    aid = (agent_id or host or "WIN-SIM-VM01").strip()
    uid = user_id.strip().lower()
    os_clean = "linux" if str(os_type).strip().lower() == "linux" else "windows"
    ens_score = pred_result["hybrid_ensemble"]["combined_risk_score"]
    ens_sev = pred_result["hybrid_ensemble"]["severity"]
    acct_status = severity_to_account_status(ens_sev)
    init_triage = default_triage_for_score(ens_score, ens_sev)
    clean_fe, _ = rules_registry.scrub_forensic_evidence(forensic_dict)
    hard_flag = 1 if has_hard_mitre else 0
    eff_quarantined = True if has_hard_mitre else bool(is_quarantined)
    eff_rule_id = None if has_hard_mitre else matched_allowlist_rule_id
    eff_pre_score = None if has_hard_mitre else pre_allowlist_score

    with _db_lock, get_connection(db_path) as conn:
        # Pastikan agent terdaftar di tabel agents (WIN-SIM-VM01 tetap ditandai simulator_seed bila belum live)
        grp = "linux-group" if os_clean == "linux" else "windows-group"
        eval_agent_src = "simulator_seed" if aid == "WIN-SIM-VM01" else "wazuh_live"
        conn.execute(
            """
            INSERT OR IGNORE INTO agents (
                agent_id, agent_name, os_type, ip_address, group_name,
                timezone, wazuh_status, baseline_status, agent_source, created_at, updated_at
            ) VALUES (?, ?, ?, '127.0.0.1', ?, 'Asia/Makassar', 'active', ?, ?, ?, ?)
            """,
            (aid, aid, os_clean, grp, baseline_state_at_eval, eval_agent_src, now_iso, now_iso),
        )
        conn.execute(
            """
            INSERT INTO users_profile (
                agent_id, user_id, profile_baseline, host_assigned, os_type,
                latest_risk_score, account_status, baseline_status, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(agent_id, user_id) DO UPDATE SET
                profile_baseline = CASE WHEN ? THEN users_profile.profile_baseline ELSE excluded.profile_baseline END,
                host_assigned = excluded.host_assigned,
                os_type = excluded.os_type,
                latest_risk_score = excluded.latest_risk_score,
                account_status = excluded.account_status,
                updated_at = excluded.updated_at
            """,
            (
                aid, uid, profile_baseline, aid, os_clean, ens_score, acct_status, baseline_state_at_eval, now_iso,
                1 if preserve_existing_profile else 0,
            ),
        )

        # Upsert idempoten berbasis UNIQUE(agent_id, user_id, window_start)
        existing_row = conn.execute(
            "SELECT evaluation_id FROM telemetry_evaluations WHERE agent_id = ? AND user_id = ? AND window_start = ?;",
            (aid, uid, window_start),
        ).fetchone()
        effective_eval_id = existing_row["evaluation_id"] if existing_row else evaluation_id

        conn.execute(
            """
            INSERT INTO telemetry_evaluations (
                evaluation_id, agent_id, user_id, os_type, window_start, window_end,
                features_payload_json, if_raw_score, if_risk_score,
                xgb_risk_score, ensemble_risk_score, severity_level,
                detection_source, baseline_state_at_eval, is_quarantined,
                explainability_json, forensic_evidence_json,
                triage_status, is_baseline_seed,
                quarantine_overridden, matched_allowlist_rule_id, pre_allowlist_score,
                created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, 0, ?, ?, ?)
            ON CONFLICT(agent_id, user_id, window_start) DO UPDATE SET
                window_end = excluded.window_end,
                features_payload_json = excluded.features_payload_json,
                if_raw_score = excluded.if_raw_score,
                if_risk_score = excluded.if_risk_score,
                xgb_risk_score = excluded.xgb_risk_score,
                ensemble_risk_score = excluded.ensemble_risk_score,
                severity_level = excluded.severity_level,
                detection_source = excluded.detection_source,
                baseline_state_at_eval = excluded.baseline_state_at_eval,
                is_quarantined = CASE
                    WHEN ? = 1 THEN 1
                    WHEN telemetry_evaluations.quarantine_overridden = 1 THEN 0
                    ELSE excluded.is_quarantined
                END,
                quarantine_overridden = CASE
                    WHEN ? = 1 THEN 0
                    ELSE telemetry_evaluations.quarantine_overridden
                END,
                matched_allowlist_rule_id = CASE
                    WHEN ? = 1 THEN NULL
                    ELSE excluded.matched_allowlist_rule_id
                END,
                pre_allowlist_score = CASE
                    WHEN ? = 1 THEN NULL
                    ELSE excluded.pre_allowlist_score
                END,
                triage_status = CASE
                    WHEN ? = 1 AND telemetry_evaluations.triage_status = 'AUTO_CLEARED' THEN excluded.triage_status
                    ELSE telemetry_evaluations.triage_status
                END,
                explainability_json = excluded.explainability_json,
                forensic_evidence_json = excluded.forensic_evidence_json,
                created_at = excluded.created_at
            """,
            (
                effective_eval_id,
                aid,
                uid,
                os_clean,
                window_start,
                window_end,
                json.dumps(features_dict),
                pred_result["isolation_forest"]["raw_score"],
                pred_result["isolation_forest"]["risk_score"],
                pred_result["xgboost"]["risk_score"],
                ens_score,
                ens_sev,
                pred_result["hybrid_ensemble"]["detection_source"],
                baseline_state_at_eval,
                1 if eff_quarantined else 0,
                json.dumps(pred_result["explainability_mad"], ensure_ascii=False),
                json.dumps(clean_fe, ensure_ascii=False),
                init_triage,
                eff_rule_id,
                eff_pre_score,
                now_iso,
                hard_flag,
                hard_flag,
                hard_flag,
                hard_flag,
                hard_flag,
            ),
        )
        if ens_sev not in {"WARNING", "CRITICAL"}:
            # Bersihkan alert UNREVIEWED/OPEN bila evaluasi jam terbuka ini turun kembali ke NORMAL/NOTICE
            conn.execute(
                """
                DELETE FROM incident_alerts
                WHERE evaluation_id = ?
                  AND triage_status IN ('UNREVIEWED', 'OPEN');
                """,
                (effective_eval_id,),
            )
        conn.commit()
    return effective_eval_id


def get_latest_alert_for_evaluation(
    evaluation_id: str,
    db_path: Path = DB_PATH,
) -> Optional[Dict[str, Any]]:
    with _db_lock, get_connection(db_path) as conn:
        row = conn.execute(
            """
            SELECT alert_id, severity_level, risk_score, triage_status, delivery_status, ai_explanation_text
            FROM incident_alerts
            WHERE evaluation_id = ?
            ORDER BY alert_id DESC
            LIMIT 1
            """,
            (evaluation_id,),
        ).fetchone()
    return dict(row) if row else None


def fetch_existing_eval_ai_meta(
    agent_id: str,
    user_id: str,
    window_start: str,
    db_path: Path = DB_PATH,
) -> Optional[Dict[str, Any]]:
    """Membaca total_events & metadata sinkronisasi AI sebelum UPSERT menimpa telemetry_evaluations."""
    aid = str(agent_id or "").strip()
    uid = str(user_id or "").strip().lower()
    with _db_lock, get_connection(db_path) as conn:
        row = conn.execute(
            """
            SELECT evaluation_id, features_payload_json, forensic_evidence_json
            FROM telemetry_evaluations
            WHERE agent_id = ? AND user_id = ? AND window_start = ?
            LIMIT 1
            """,
            (aid, uid, window_start),
        ).fetchone()
    if row is None:
        return None
    try:
        feats = json.loads(row["features_payload_json"] or "{}")
    except Exception:
        feats = {}
    try:
        fe = json.loads(row["forensic_evidence_json"] or "{}")
    except Exception:
        fe = {}
    return {
        "evaluation_id": str(row["evaluation_id"]),
        "total_events": int(feats.get("total_events") or 0) if isinstance(feats, dict) else 0,
        "ai_sync_meta": fe.get("ai_sync_meta") if isinstance(fe, dict) and isinstance(fe.get("ai_sync_meta"), dict) else None,
    }


def save_evaluation_ai_sync_meta(
    evaluation_id: str,
    ai_sync_meta: Dict[str, Any],
    db_path: Path = DB_PATH,
) -> None:
    """Menyimpan jejak total_events/mitre/timestamp saat narasi AI terakhir dihasilkan (tanpa ubah kolom ML)."""
    clean_id = str(evaluation_id or "").strip()
    if not clean_id:
        return
    with _db_lock, get_connection(db_path) as conn:
        row = conn.execute(
            "SELECT forensic_evidence_json FROM telemetry_evaluations WHERE evaluation_id = ? LIMIT 1",
            (clean_id,),
        ).fetchone()
        if row is None:
            return
        try:
            fe = json.loads(row["forensic_evidence_json"] or "{}")
        except Exception:
            fe = {}
        if not isinstance(fe, dict):
            fe = {}
        fe["ai_sync_meta"] = dict(ai_sync_meta or {})
        conn.execute(
            "UPDATE telemetry_evaluations SET forensic_evidence_json = ? WHERE evaluation_id = ?",
            (json.dumps(fe, ensure_ascii=False), clean_id),
        )
        conn.commit()


def refresh_existing_alert_snapshot(
    alert_id: int,
    risk_score: float,
    message_preview: str,
    db_path: Path = DB_PATH,
) -> None:
    with _db_lock, get_connection(db_path) as conn:
        conn.execute(
            "UPDATE incident_alerts SET risk_score = ?, message_preview = ? WHERE alert_id = ?",
            (risk_score, message_preview, alert_id),
        )
        conn.commit()


def insert_alert_record(
    evaluation_id: str,
    user_id: str,
    severity_level: str,
    risk_score: float,
    delivery_status: str,
    message_preview: str,
    target_channel: str = "TELEGRAM_SOC_BOT",
    agent_id: str = "WIN-SIM-VM01",
    ai_explanation_text: Optional[str] = None,
    db_path: Path = DB_PATH,
) -> int:
    now_iso = datetime.now(timezone.utc).isoformat()
    with _db_lock, get_connection(db_path) as conn:
        cur = conn.execute(
            """
            INSERT INTO incident_alerts (
                evaluation_id, agent_id, user_id, severity_level, risk_score,
                target_channel, delivery_status, ai_explanation_text, message_preview, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                evaluation_id, agent_id, user_id, severity_level, risk_score,
                target_channel, delivery_status, ai_explanation_text, message_preview, now_iso,
            ),
        )
        conn.commit()
        return int(cur.lastrowid)


def update_alert_status(alert_id: int, new_status: str, db_path: Path = DB_PATH) -> None:
    with _db_lock, get_connection(db_path) as conn:
        conn.execute("UPDATE incident_alerts SET delivery_status = ? WHERE alert_id = ?", (new_status, alert_id))
        conn.commit()


def update_alert_preview(alert_id: int, preview_text: str, db_path: Path = DB_PATH) -> None:
    with _db_lock, get_connection(db_path) as conn:
        conn.execute("UPDATE incident_alerts SET message_preview = ? WHERE alert_id = ?", (preview_text, alert_id))
        conn.commit()


def update_alert_ai_explanation(alert_id: int, ai_text: str, db_path: Path = DB_PATH) -> None:
    with _db_lock, get_connection(db_path) as conn:
        conn.execute("UPDATE incident_alerts SET ai_explanation_text = ? WHERE alert_id = ?", (ai_text, alert_id))
        conn.commit()


def triage_alert_record(
    alert_id: int,
    triage_status: str,
    analyst_notes: str = "",
    reviewed_by: str = "SOC_Analyst_Web",
    db_path: Path = DB_PATH,
) -> Optional[Dict[str, Any]]:
    now_iso = datetime.now(timezone.utc).isoformat()
    with _db_lock, get_connection(db_path) as conn:
        row = conn.execute("SELECT alert_id, evaluation_id FROM incident_alerts WHERE alert_id = ?", (alert_id,)).fetchone()
        if not row:
            return None
        conn.execute(
            """
            UPDATE incident_alerts
            SET triage_status = ?, analyst_notes = ?, triaged_at = ?
            WHERE alert_id = ?
            """,
            (triage_status, analyst_notes.strip(), now_iso, alert_id),
        )
        conn.execute(
            """
            UPDATE telemetry_evaluations
            SET triage_status = ?, analyst_notes = ?, reviewed_by = ?, reviewed_at = ?
            WHERE evaluation_id = ?
            """,
            (triage_status, analyst_notes.strip(), reviewed_by, now_iso, row["evaluation_id"]),
        )
        conn.commit()
        updated = conn.execute("SELECT * FROM incident_alerts WHERE alert_id = ?", (alert_id,)).fetchone()
    return dict(updated) if updated else None


def triage_evaluation_record(
    evaluation_id: str,
    triage_status: str,
    analyst_notes: str = "",
    reviewed_by: str = "SOC_Analyst_Web",
    db_path: Path = DB_PATH,
) -> Optional[Dict[str, Any]]:
    now_iso = datetime.now(timezone.utc).isoformat()
    target_id = evaluation_id.strip()
    with _db_lock, get_connection(db_path) as conn:
        row = conn.execute(
            "SELECT evaluation_id FROM telemetry_evaluations WHERE evaluation_id = ?",
            (target_id,),
        ).fetchone()
        if not row:
            row = conn.execute(
                "SELECT evaluation_id FROM telemetry_evaluations WHERE evaluation_id LIKE ? LIMIT 1",
                (f"%{target_id}%",),
            ).fetchone()
        if not row:
            return None
        exact_id = row["evaluation_id"]
        conn.execute(
            """
            UPDATE telemetry_evaluations
            SET triage_status = ?, analyst_notes = ?, reviewed_by = ?, reviewed_at = ?
            WHERE evaluation_id = ?
            """,
            (triage_status, analyst_notes.strip(), reviewed_by, now_iso, exact_id),
        )
        conn.execute(
            """
            UPDATE incident_alerts
            SET triage_status = ?, analyst_notes = ?, triaged_at = ?
            WHERE evaluation_id = ?
            """,
            (triage_status, analyst_notes.strip(), now_iso, exact_id),
        )
        conn.commit()
        updated = conn.execute(
            """
            SELECT evaluation_id, agent_id, user_id, os_type, ensemble_risk_score, severity_level,
                   triage_status, analyst_notes, reviewed_by, reviewed_at
            FROM telemetry_evaluations WHERE evaluation_id = ?
            """,
            (exact_id,),
        ).fetchone()
    return dict(updated) if updated else None


def fetch_triage_summary(agent_id: Optional[str] = None, db_path: Path = DB_PATH) -> Dict[str, Any]:
    with _db_lock, get_connection(db_path) as conn:
        conn.execute(
            """
            UPDATE telemetry_evaluations
            SET triage_status = 'UNREVIEWED'
            WHERE (ensemble_risk_score >= 65.0 OR severity_level IN ('NOTICE', 'WARNING', 'CRITICAL'))
              AND (triage_status IS NULL OR triage_status IN ('', '-', 'AUTO_CLEARED', 'OPEN'))
              AND reviewed_by IS NULL;
            """
        )
        conn.commit()
        if agent_id:
            rows = conn.execute(
                "SELECT triage_status, COUNT(*) AS cnt FROM telemetry_evaluations WHERE agent_id = ? GROUP BY triage_status;",
                (agent_id,),
            ).fetchall()
            grey_cnt = conn.execute(
                "SELECT COUNT(*) FROM telemetry_evaluations WHERE agent_id = ? AND triage_status = 'AUTO_CLEARED' AND severity_level = 'NORMAL' AND ensemble_risk_score >= 45.0 AND ensemble_risk_score < 65.0;",
                (agent_id,),
            ).fetchone()[0]
            total = conn.execute("SELECT COUNT(*) FROM telemetry_evaluations WHERE agent_id = ?;", (agent_id,)).fetchone()[0]
        else:
            rows = conn.execute(
                "SELECT triage_status, COUNT(*) AS cnt FROM telemetry_evaluations GROUP BY triage_status;"
            ).fetchall()
            grey_cnt = conn.execute(
                "SELECT COUNT(*) FROM telemetry_evaluations WHERE triage_status = 'AUTO_CLEARED' AND severity_level = 'NORMAL' AND ensemble_risk_score >= 45.0 AND ensemble_risk_score < 65.0;"
            ).fetchone()[0]
            total = conn.execute("SELECT COUNT(*) FROM telemetry_evaluations;").fetchone()[0]

    counts = {
        "AUTO_CLEARED": 0,
        "UNREVIEWED": 0,
        "INVESTIGATING": 0,
        "CONFIRMED_TRUE": 0,
        "FALSE_POSITIVE": 0,
        "BENIGN_ANOMALY": 0,
    }
    for r in rows:
        st = r["triage_status"] or "AUTO_CLEARED"
        if st == "OPEN":
            counts["UNREVIEWED"] += int(r["cnt"])
        elif st == "CONFIRMED_COMPROMISE":
            counts["CONFIRMED_TRUE"] += int(r["cnt"])
        elif st in counts:
            counts[st] += int(r["cnt"])
        else:
            counts["UNREVIEWED"] += int(r["cnt"])

    return {
        "total_events": int(total),
        "counts": counts,
        "grey_zone_45_65": int(grey_cnt),
    }


def fetch_evaluation_kpi_breakdown(
    triage_status: Optional[str] = None,
    agent_id: Optional[str] = None,
    user_id: Optional[str] = None,
    os_type: Optional[str] = None,
    db_path: Path = DB_PATH,
) -> Dict[str, Any]:
    """Menghitung total evaluasi riil di DB (tidak terpotong limit timeline) per agent/user/seed/severity."""
    clauses: List[str] = []
    params: List[Any] = []
    if isinstance(triage_status, str) and triage_status.strip() and triage_status.upper() != "ALL":
        ts = triage_status.upper()
        if ts == "CONFIRMED_TRUE":
            clauses.append("e.triage_status IN ('CONFIRMED_TRUE', 'CONFIRMED_COMPROMISE')")
        elif ts == "UNREVIEWED":
            clauses.append("e.triage_status IN ('UNREVIEWED', 'OPEN')")
        else:
            clauses.append("e.triage_status = ?")
            params.append(ts)
    if agent_id and agent_id.strip():
        clauses.append("e.agent_id = ?")
        params.append(agent_id.strip())
    if user_id and user_id.strip():
        clauses.append("e.user_id = ?")
        params.append(user_id.strip().lower())
    if os_type and os_type.strip().lower() in {"windows", "linux"}:
        clauses.append("e.os_type = ?")
        params.append(os_type.strip().lower())

    where_clause = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    with _db_lock, get_connection(db_path) as conn:
        rows = conn.execute(
            f"""
            SELECT e.agent_id,
                   e.user_id,
                   CASE
                       WHEN COALESCE(e.is_baseline_seed, 0) = 1
                            OR e.agent_id = 'WIN-SIM-VM01'
                            OR e.evaluation_id LIKE 'SEED-%'
                       THEN 1 ELSE 0
                   END AS is_seed,
                   UPPER(COALESCE(e.severity_level, 'NORMAL')) AS severity_level,
                   COUNT(*) AS cnt
            FROM telemetry_evaluations e
            {where_clause}
            GROUP BY e.agent_id, e.user_id, is_seed, UPPER(COALESCE(e.severity_level, 'NORMAL'));
            """,
            params,
        ).fetchall()

    items: List[Dict[str, Any]] = []
    total_db = 0
    for r in rows:
        cnt = int(r["cnt"] or 0)
        total_db += cnt
        items.append({
            "agent_id": r["agent_id"] or "WIN-SIM-VM01",
            "user_id": r["user_id"] or "",
            "is_seed": int(r["is_seed"] or 0),
            "severity_level": str(r["severity_level"] or "NORMAL").upper(),
            "cnt": cnt,
        })
    return {
        "total_db_records": total_db,
        "rows": items,
    }


def _hydrate_evaluation_row(r: sqlite3.Row) -> Dict[str, Any]:
    d = dict(r)
    d["explainability_mad"] = json.loads(d.pop("explainability_json"))
    d["forensic_evidence"] = sanitize_forensic_web_domains(json.loads(d.pop("forensic_evidence_json")))
    d["features"] = json.loads(d.pop("features_payload_json"))
    os_t = d.get("os_type", "windows")
    d["mitre_techniques"] = map_forensic_to_mitre(
        d["forensic_evidence"],
        d["features"],
        d.get("severity_level", ""),
        os_type=os_t,
    )
    raw_ts = d.get("triage_status")
    sev = str(d.get("severity_level", "NORMAL")).upper()
    score = float(d.get("ensemble_risk_score", 0.0))
    if not raw_ts or (
        raw_ts in {"AUTO_CLEARED", "OPEN", "-"}
        and (score >= 65.0 or sev in {"NOTICE", "WARNING", "CRITICAL"})
        and not d.get("reviewed_by")
    ):
        d["triage_status"] = default_triage_for_score(score, sev)
    d["is_quarantined"] = bool(d.get("is_quarantined", 0))
    d["quarantine_overridden"] = bool(d.get("quarantine_overridden", 0))
    d["context_flags"] = build_context_flags(
        d["features"],
        d["mitre_techniques"],
        sev,
        score,
        matched_allowlist_rule_id=d.get("matched_allowlist_rule_id"),
        pre_allowlist_score=d.get("pre_allowlist_score"),
        quarantine_overridden=d["quarantine_overridden"],
    )
    d["recommended_playbook"] = build_response_playbook(
        os_type=os_t,
        severity_level=sev,
        user_id=str(d.get("user_id") or ""),
        agent_id=str(d.get("agent_id") or d.get("host_assigned") or ""),
        mitre_techniques=d["mitre_techniques"],
        explainability_mad=d["explainability_mad"],
        forensic_evidence=d["forensic_evidence"],
    )
    return d


def fetch_timeline(
    limit: int = 300,
    triage_status: Optional[str] = None,
    agent_id: Optional[str] = None,
    user_id: Optional[str] = None,
    os_type: Optional[str] = None,
    db_path: Path = DB_PATH,
) -> List[Dict[str, Any]]:
    clauses: List[str] = []
    params: List[Any] = []
    if isinstance(triage_status, str) and triage_status.strip() and triage_status.upper() != "ALL":
        ts = triage_status.upper()
        if ts == "CONFIRMED_TRUE":
            clauses.append("e.triage_status IN ('CONFIRMED_TRUE', 'CONFIRMED_COMPROMISE')")
        elif ts == "UNREVIEWED":
            clauses.append("e.triage_status IN ('UNREVIEWED', 'OPEN')")
        else:
            clauses.append("e.triage_status = ?")
            params.append(ts)
    if agent_id and agent_id.strip():
        clauses.append("e.agent_id = ?")
        params.append(agent_id.strip())
    if user_id and user_id.strip():
        clauses.append("e.user_id = ?")
        params.append(user_id.strip().lower())
    if os_type and os_type.strip().lower() in {"windows", "linux"}:
        clauses.append("e.os_type = ?")
        params.append(os_type.strip().lower())

    where_clause = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    params.append(limit)

    with _db_lock, get_connection(db_path) as conn:
        rows = conn.execute(
            f"""
            SELECT * FROM (
                SELECT e.evaluation_id, e.agent_id, e.user_id, e.os_type,
                       u.profile_baseline, u.host_assigned,
                       e.window_start, e.window_end, e.if_raw_score, e.if_risk_score,
                       e.xgb_risk_score, e.ensemble_risk_score, e.severity_level,
                       e.detection_source, e.baseline_state_at_eval, e.is_quarantined,
                       e.explainability_json, e.forensic_evidence_json,
                       e.features_payload_json, e.triage_status, e.analyst_notes,
                       e.reviewed_by, e.reviewed_at, e.is_baseline_seed,
                       e.quarantine_overridden, e.matched_allowlist_rule_id, e.pre_allowlist_score,
                       e.created_at,
                       a.alert_id AS latest_alert_id,
                       a.triage_status AS alert_triage_status,
                       a.analyst_notes AS alert_analyst_notes,
                       a.ai_explanation_text AS ai_explanation_text
                FROM telemetry_evaluations e
                JOIN users_profile u ON e.agent_id = u.agent_id AND e.user_id = u.user_id
                LEFT JOIN incident_alerts a ON a.alert_id = (
                    SELECT MAX(a2.alert_id) FROM incident_alerts a2 WHERE a2.evaluation_id = e.evaluation_id
                )
                {where_clause}
                ORDER BY e.is_baseline_seed ASC, e.window_start DESC, e.created_at DESC
                LIMIT ?
            ) sub
            ORDER BY sub.is_baseline_seed DESC, sub.window_start ASC, sub.created_at ASC
            """,
            tuple(params),
        ).fetchall()

    return [_hydrate_evaluation_row(r) for r in rows]


def fetch_agents(include_simulated: bool = False, db_path: Path = DB_PATH) -> List[Dict[str, Any]]:
    init_db(db_path)
    where_sql = "" if include_simulated else "WHERE ag.agent_source = 'wazuh_live'"
    with _db_lock, get_connection(db_path) as conn:
        rows = conn.execute(
            f"""
            SELECT ag.*,
                   (SELECT COUNT(*) FROM users_profile u WHERE u.agent_id = ag.agent_id AND LOWER(u.user_id) NOT IN ({_BUCKET_SQL_PLACEHOLDERS})) AS monitored_users,
                   (SELECT COUNT(*) FROM telemetry_evaluations e WHERE e.agent_id = ag.agent_id) AS total_evaluations,
                   (SELECT COUNT(*) FROM telemetry_evaluations e WHERE e.agent_id = ag.agent_id AND e.is_quarantined = 1) AS quarantined_windows,
                   (SELECT COUNT(*) FROM telemetry_evaluations e WHERE e.agent_id = ag.agent_id AND e.severity_level IN ('WARNING', 'CRITICAL')) AS active_alerts,
                   (SELECT COALESCE(SUM(u.clean_window_count), 0) FROM users_profile u WHERE u.agent_id = ag.agent_id AND LOWER(u.user_id) NOT IN ({_BUCKET_SQL_PLACEHOLDERS})) AS total_clean_windows
            FROM agents ag
            {where_sql}
            ORDER BY CASE WHEN LOWER(ag.wazuh_status) = 'active' THEN 0 ELSE 1 END, ag.agent_id ASC
            """,
            (*SYSTEM_SECURITY_BUCKET_USERS, *SYSTEM_SECURITY_BUCKET_USERS),
        ).fetchall()
    out: List[Dict[str, Any]] = []
    for r in rows:
        d = dict(r)
        raw_ka = d.get("last_keepalive")
        d["last_keepalive"] = normalize_ts_to_timezone(raw_ka, d.get("timezone") or "Asia/Makassar")
        effective_status, is_on, ka_age = resolve_live_agent_status(d.get("wazuh_status"), raw_ka)
        d["wazuh_status"] = effective_status
        d["is_online"] = is_on
        d["power_state"] = "ON" if is_on else "OFF"
        d["keepalive_age_seconds"] = ka_age
        out.append(d)
    out.sort(key=lambda a: (0 if a["is_online"] else 1, str(a.get("agent_id") or "")))
    return out


def fetch_users_profiles(agent_id: Optional[str] = None, db_path: Path = DB_PATH) -> List[Dict[str, Any]]:
    with _db_lock, get_connection(db_path) as conn:
        if agent_id and agent_id.strip():
            rows = conn.execute(
                f"""
                SELECT u.*,
                       COALESCE(lp.fp_count_rolling_30d, 0) AS fp_count_rolling_30d,
                       COALESCE(lp.drift_recommended, 0) AS drift_recommended,
                       (SELECT s.jsd_score FROM agent_baseline_snapshots s
                        WHERE s.agent_id = u.agent_id AND s.user_id = u.user_id
                        ORDER BY s.snapshot_date DESC LIMIT 1) AS latest_jsd_score,
                       (SELECT s.delta_p95 FROM agent_baseline_snapshots s
                        WHERE s.agent_id = u.agent_id AND s.user_id = u.user_id
                        ORDER BY s.snapshot_date DESC LIMIT 1) AS latest_delta_p95,
                       (SELECT COUNT(*) FROM telemetry_evaluations e WHERE e.agent_id = u.agent_id AND e.user_id = u.user_id) AS total_evaluations,
                       (SELECT COUNT(*) FROM telemetry_evaluations e WHERE e.agent_id = u.agent_id AND e.user_id = u.user_id AND e.severity_level IN ('WARNING', 'CRITICAL')) AS escalated_count
                FROM users_profile u
                LEFT JOIN entity_learned_profiles lp ON lp.agent_id = u.agent_id AND lp.user_id = u.user_id
                WHERE u.agent_id = ?
                ORDER BY CASE WHEN LOWER(u.user_id) IN ({_BUCKET_SQL_PLACEHOLDERS}) THEN 1 ELSE 0 END ASC, u.user_id ASC
                """,
                (agent_id.strip(), *SYSTEM_SECURITY_BUCKET_USERS),
            ).fetchall()
        else:
            rows = conn.execute(
                f"""
                SELECT u.*,
                       COALESCE(lp.fp_count_rolling_30d, 0) AS fp_count_rolling_30d,
                       COALESCE(lp.drift_recommended, 0) AS drift_recommended,
                       (SELECT s.jsd_score FROM agent_baseline_snapshots s
                        WHERE s.agent_id = u.agent_id AND s.user_id = u.user_id
                        ORDER BY s.snapshot_date DESC LIMIT 1) AS latest_jsd_score,
                       (SELECT s.delta_p95 FROM agent_baseline_snapshots s
                        WHERE s.agent_id = u.agent_id AND s.user_id = u.user_id
                        ORDER BY s.snapshot_date DESC LIMIT 1) AS latest_delta_p95,
                       (SELECT COUNT(*) FROM telemetry_evaluations e WHERE e.agent_id = u.agent_id AND e.user_id = u.user_id) AS total_evaluations,
                       (SELECT COUNT(*) FROM telemetry_evaluations e WHERE e.agent_id = u.agent_id AND e.user_id = u.user_id AND e.severity_level IN ('WARNING', 'CRITICAL')) AS escalated_count
                FROM users_profile u
                LEFT JOIN entity_learned_profiles lp ON lp.agent_id = u.agent_id AND lp.user_id = u.user_id
                ORDER BY u.agent_id ASC, CASE WHEN LOWER(u.user_id) IN ({_BUCKET_SQL_PLACEHOLDERS}) THEN 1 ELSE 0 END ASC, u.user_id ASC
                """,
                SYSTEM_SECURITY_BUCKET_USERS,
            ).fetchall()
    out: List[Dict[str, Any]] = []
    for r in rows:
        d = dict(r)
        d["is_security_bucket"] = is_system_security_bucket(d.get("user_id"))
        d["drift_recommended"] = bool(d.get("drift_recommended", 0))
        out.append(d)
    return out


def fetch_user_history(
    user_id: str,
    limit: int = 50,
    agent_id: Optional[str] = None,
    db_path: Path = DB_PATH,
) -> Optional[Dict[str, Any]]:
    uid = user_id.strip().lower()
    with _db_lock, get_connection(db_path) as conn:
        if agent_id and agent_id.strip():
            prof = conn.execute(
                "SELECT * FROM users_profile WHERE agent_id = ? AND user_id = ?",
                (agent_id.strip(), uid),
            ).fetchone()
        else:
            prof = conn.execute(
                "SELECT * FROM users_profile WHERE user_id = ? ORDER BY updated_at DESC LIMIT 1",
                (uid,),
            ).fetchone()
        if not prof:
            return None
        resolved_aid = prof["agent_id"]
        rows = conn.execute(
            """
            SELECT e.evaluation_id, e.agent_id, e.user_id, e.os_type,
                   e.window_start, e.window_end, e.if_raw_score, e.if_risk_score,
                   e.xgb_risk_score, e.ensemble_risk_score, e.severity_level, e.detection_source,
                   e.baseline_state_at_eval, e.is_quarantined,
                   e.explainability_json, e.forensic_evidence_json, e.features_payload_json,
                   e.triage_status, e.analyst_notes, e.reviewed_by, e.reviewed_at,
                   e.is_baseline_seed, e.quarantine_overridden, e.matched_allowlist_rule_id,
                   e.pre_allowlist_score, e.created_at,
                   a.alert_id AS latest_alert_id,
                   a.triage_status AS alert_triage_status,
                   a.analyst_notes AS alert_analyst_notes,
                   a.ai_explanation_text AS ai_explanation_text
            FROM telemetry_evaluations e
            LEFT JOIN incident_alerts a ON a.alert_id = (
                SELECT MAX(a2.alert_id) FROM incident_alerts a2 WHERE a2.evaluation_id = e.evaluation_id
            )
            WHERE e.agent_id = ? AND e.user_id = ?
            ORDER BY e.is_baseline_seed ASC, e.created_at DESC, e.window_start DESC
            LIMIT ?
            """,
            (resolved_aid, uid, limit),
        ).fetchall()

    return {"profile": dict(prof), "history": [_hydrate_evaluation_row(r) for r in rows]}


def bump_learned_policy_etag(
    conn: sqlite3.Connection,
    updated_by: str = "system",
    now_iso: Optional[str] = None,
) -> str:
    """Memperbarui versi ETag kebijakan allowlist / learned profiles di system_preferences."""
    ts = now_iso or _utc_now_iso()
    new_tag = f"etag-{uuid.uuid4().hex[:12]}"
    conn.execute(
        """
        INSERT INTO system_preferences (pref_key, pref_value, updated_by, updated_at)
        VALUES ('learned_policies_etag', ?, ?, ?)
        ON CONFLICT(pref_key) DO UPDATE SET
            pref_value = excluded.pref_value,
            updated_by = excluded.updated_by,
            updated_at = excluded.updated_at
        """,
        (new_tag, str(updated_by or "system")[:64], ts),
    )
    return new_tag


def get_learned_policy_etag(db_path: Optional[Path] = None) -> str:
    """Membaca ETag versi kebijakan learned profiles untuk validasi HTTP 304 collector."""
    target_db = db_path or DB_PATH
    init_db(target_db)
    with _db_lock, get_connection(target_db) as conn:
        row = conn.execute(
            "SELECT pref_value FROM system_preferences WHERE pref_key = 'learned_policies_etag' LIMIT 1"
        ).fetchone()
    return str(row["pref_value"]).strip() if row and row["pref_value"] else "v0"


def fetch_evaluation_by_id(
    evaluation_id: str,
    db_path: Optional[Path] = None,
) -> Optional[Dict[str, Any]]:
    """Mengambil 1 baris evaluasi lengkap beserta timezone agent & baseline user untuk Approve & Learn."""
    target_db = db_path or DB_PATH
    clean_id = str(evaluation_id or "").strip()
    if not clean_id:
        return None
    with _db_lock, get_connection(target_db) as conn:
        row = conn.execute(
            """
            SELECT e.evaluation_id, e.agent_id, e.user_id, e.os_type,
                   COALESCE(u.profile_baseline, '') AS profile_baseline,
                   COALESCE(u.host_assigned, e.agent_id) AS host_assigned,
                   COALESCE(u.baseline_status, 'NEW') AS user_baseline_status,
                   COALESCE(ag.timezone, 'Asia/Makassar') AS agent_timezone,
                   e.window_start, e.window_end, e.if_raw_score, e.if_risk_score,
                   e.xgb_risk_score, e.ensemble_risk_score, e.severity_level, e.detection_source,
                   e.baseline_state_at_eval, e.is_quarantined,
                   e.explainability_json, e.forensic_evidence_json, e.features_payload_json,
                   e.triage_status, e.analyst_notes, e.reviewed_by, e.reviewed_at,
                   e.is_baseline_seed, e.quarantine_overridden, e.matched_allowlist_rule_id,
                   e.pre_allowlist_score, e.created_at,
                   a.alert_id AS latest_alert_id,
                   a.triage_status AS alert_triage_status,
                   a.analyst_notes AS alert_analyst_notes,
                   a.ai_explanation_text AS ai_explanation_text
            FROM telemetry_evaluations e
            LEFT JOIN users_profile u ON e.agent_id = u.agent_id AND e.user_id = u.user_id
            LEFT JOIN agents ag ON e.agent_id = ag.agent_id
            LEFT JOIN incident_alerts a ON a.alert_id = (
                SELECT MAX(a2.alert_id) FROM incident_alerts a2 WHERE a2.evaluation_id = e.evaluation_id
            )
            WHERE e.evaluation_id = ?
            LIMIT 1
            """,
            (clean_id,),
        ).fetchone()
    if row is None:
        return None
    return _hydrate_evaluation_row(row)


def fetch_agent_baseline_progress(
    agent_id: str,
    user_id: Optional[str] = None,
    db_path: Path = DB_PATH,
) -> Optional[Dict[str, Any]]:
    aid = agent_id.strip()
    with _db_lock, get_connection(db_path) as conn:
        ag = conn.execute("SELECT * FROM agents WHERE agent_id = ?", (aid,)).fetchone()
        if not ag:
            return None
        users = conn.execute(
            """
            SELECT u.*,
                   COALESCE(lp.fp_count_rolling_30d, 0) AS fp_count_rolling_30d,
                   COALESCE(lp.drift_recommended, 0) AS drift_recommended
            FROM users_profile u
            LEFT JOIN entity_learned_profiles lp ON lp.agent_id = u.agent_id AND lp.user_id = u.user_id
            WHERE u.agent_id = ?
            ORDER BY u.user_id ASC
            """,
            (aid,),
        ).fetchall()
        if user_id and user_id.strip():
            snaps = conn.execute(
                """
                SELECT * FROM agent_baseline_snapshots
                WHERE agent_id = ? AND user_id = ?
                ORDER BY day_index ASC, snapshot_date ASC
                """,
                (aid, user_id.strip().lower()),
            ).fetchall()
        else:
            snaps = conn.execute(
                """
                SELECT * FROM agent_baseline_snapshots
                WHERE agent_id = ?
                ORDER BY user_id ASC, day_index ASC, snapshot_date ASC
                """,
                (aid,),
            ).fetchall()
    parsed_snaps = []
    for s in snaps:
        d = dict(s)
        try:
            d["stats"] = json.loads(d.pop("stats_json", "{}"))
        except Exception:
            d["stats"] = {}
        parsed_snaps.append(d)
    return {
        "agent": dict(ag),
        "users": [{**dict(u), "drift_recommended": bool(dict(u).get("drift_recommended", 0))} for u in users],
        "snapshots": parsed_snaps,
    }


def fetch_recent_alerts(limit: int = 20, agent_id: Optional[str] = None, db_path: Path = DB_PATH) -> List[Dict[str, Any]]:
    # Sembunyikan alert orphan maupun alert UNREVIEWED/OPEN yang jendela evaluasinya sudah turun kembali ke NORMAL/NOTICE
    base_sql = """
        SELECT a.alert_id, a.evaluation_id, a.agent_id, a.user_id, a.severity_level, a.risk_score,
               a.target_channel, a.delivery_status, a.triage_status, a.analyst_notes,
               a.ai_explanation_text, a.triaged_at, a.message_preview, a.created_at,
               e.os_type, e.detection_source, e.forensic_evidence_json, e.features_payload_json,
               e.is_baseline_seed, e.window_start, e.severity_level AS current_eval_severity
        FROM incident_alerts a
        INNER JOIN telemetry_evaluations e ON a.evaluation_id = e.evaluation_id
        WHERE NOT (
            a.triage_status IN ('UNREVIEWED', 'OPEN')
            AND e.severity_level NOT IN ('WARNING', 'CRITICAL')
        )
    """
    with _db_lock, get_connection(db_path) as conn:
        if agent_id and agent_id.strip():
            rows = conn.execute(
                base_sql + "\n  AND a.agent_id = ?\nORDER BY a.alert_id DESC\nLIMIT ?",
                (agent_id.strip(), limit),
            ).fetchall()
        else:
            rows = conn.execute(
                base_sql + "\nORDER BY a.alert_id DESC\nLIMIT ?",
                (limit,),
            ).fetchall()

    out = []
    for r in rows:
        d = dict(r)
        raw_fe = d.pop("forensic_evidence_json", None)
        raw_feats = d.pop("features_payload_json", None)
        d["forensic_evidence"] = sanitize_forensic_web_domains(json.loads(raw_fe)) if raw_fe else {"sample_command_lines": [], "triggered_wazuh_rules": []}
        feats = json.loads(raw_feats) if raw_feats else {}
        d["mitre_techniques"] = map_forensic_to_mitre(
            d["forensic_evidence"], feats, d.get("severity_level", ""), os_type=d.get("os_type", "windows")
        )
        d["recommended_playbook"] = build_response_playbook(
            os_type=d.get("os_type", "windows"),
            severity_level=str(d.get("severity_level") or "WARNING"),
            user_id=str(d.get("user_id") or ""),
            agent_id=str(d.get("agent_id") or ""),
            mitre_techniques=d["mitre_techniques"],
            explainability_mad=[],
            forensic_evidence=d["forensic_evidence"],
        )
        out.append(d)
    return out


# ==============================================================================
# TAHAP 6.3: Preferensi Sistem, Service API Key (Hash-Only), Audit Log & Metrics
# ==============================================================================

ALLOWED_SERVICE_KEY_SCOPES = ("host_metrics_only", "collector_ingest")


DEFAULT_AGENT_KEEPALIVE_STALE_SECONDS = 90


def get_keepalive_stale_seconds() -> int:
    """Ambang batas kedaluwarsa heartbeat agent Wazuh (detik) agar VM mati cepat terdeteksi OFF."""
    raw = os.getenv("UEBA_AGENT_KEEPALIVE_STALE_SECONDS", str(DEFAULT_AGENT_KEEPALIVE_STALE_SECONDS)).strip()
    try:
        return max(30, int(raw))
    except ValueError:
        return DEFAULT_AGENT_KEEPALIVE_STALE_SECONDS


def _parse_ts_utc(raw_ts: Optional[str]) -> Optional[datetime]:
    if raw_ts is None:
        return None
    clean = str(raw_ts).strip()
    if not clean:
        return None
    iso_str = clean[:-1] + "+00:00" if clean.endswith(("Z", "z")) else clean
    try:
        dt = datetime.fromisoformat(iso_str)
    except ValueError:
        try:
            dt = datetime.strptime(clean[:19], "%Y-%m-%d %H:%M:%S")
        except ValueError:
            return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def resolve_live_agent_status(
    raw_status: Optional[str],
    last_keepalive: Optional[str],
    stale_seconds: Optional[int] = None,
    now_utc: Optional[datetime] = None,
) -> Tuple[str, bool, Optional[int]]:
    """
    Menentukan status efektif agent (status, is_online, keepalive_age_seconds)
    dengan memvalidasi kesegaran timestamp lastKeepAlive, tidak sekadar string
    'active' dari Wazuh Manager (yang baru timeout setelah 15 menit).
    """
    status = str(raw_status or "disconnected").strip().lower() or "disconnected"
    ka_dt = _parse_ts_utc(last_keepalive)
    ref_now = now_utc.astimezone(timezone.utc) if now_utc is not None else datetime.now(timezone.utc)
    ka_age = int(max(0.0, (ref_now - ka_dt).total_seconds())) if ka_dt is not None else None
    threshold = max(30, int(stale_seconds)) if stale_seconds is not None else get_keepalive_stale_seconds()

    if status == "active":
        if ka_dt is None:
            return "never_connected", False, None
        if ka_age is not None and ka_age > threshold:
            return "disconnected", False, ka_age
        return "active", True, ka_age
    return status, False, ka_age


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def normalize_ts_to_timezone(raw_ts: Optional[str], tz_name: str = "Asia/Makassar") -> Optional[str]:
    """Mengonversi stempel waktu ISO/Wazuh (default UTC bila tanpa offset) ke timezone agent (default Asia/Makassar)."""
    if raw_ts is None:
        return None
    clean = str(raw_ts).strip()
    if not clean:
        return None
    dt = _parse_ts_utc(clean)
    if dt is None:
        return clean
    try:
        target_tz = ZoneInfo((tz_name or "Asia/Makassar").strip() or "Asia/Makassar")
    except Exception:
        target_tz = timezone(timedelta(hours=8))
    return dt.astimezone(target_tz).replace(microsecond=0).isoformat()


def _mask_prefix(prefix: str) -> str:
    clean = str(prefix or "").strip()
    if len(clean) <= 6:
        return f"{clean}•••••"
    return f"{clean[:10]}•••••{clean[-2:]}"


def insert_audit_log(
    actor: str,
    action: str,
    target: str,
    summary: str,
    details: Optional[Dict[str, Any]] = None,
    db_path: Optional[Path] = None,
) -> int:
    target_db = db_path or DB_PATH
    init_db(target_db)
    now_iso = _utc_now_iso()
    clean_details = details if isinstance(details, dict) else {}
    with _db_lock, get_connection(target_db) as conn:
        cur = conn.execute(
            """
            INSERT INTO system_audit_logs (actor, action, target, summary, details_json, created_at)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (
                str(actor or "system")[:80],
                str(action or "UPDATE")[:64],
                str(target or "system")[:128],
                str(summary or "")[:500],
                json.dumps(clean_details, ensure_ascii=False),
                now_iso,
            ),
        )
        conn.commit()
        return int(cur.lastrowid)


def fetch_audit_logs(limit: int = 30, db_path: Optional[Path] = None) -> List[Dict[str, Any]]:
    target_db = db_path or DB_PATH
    init_db(target_db)
    safe_limit = max(1, min(int(limit or 30), 200))
    with _db_lock, get_connection(target_db) as conn:
        rows = conn.execute(
            """
            SELECT audit_id, actor, action, target, summary, details_json, created_at
            FROM system_audit_logs
            ORDER BY audit_id DESC
            LIMIT ?
            """,
            (safe_limit,),
        ).fetchall()
    out: List[Dict[str, Any]] = []
    for r in rows:
        d = dict(r)
        raw_det = d.pop("details_json", "{}")
        try:
            d["details"] = json.loads(raw_det) if raw_det else {}
        except Exception:
            d["details"] = {}
        out.append(d)
    return out


def get_all_preferences(db_path: Optional[Path] = None) -> Dict[str, Any]:
    target_db = db_path or DB_PATH
    init_db(target_db)
    with _db_lock, get_connection(target_db) as conn:
        rows = conn.execute(
            "SELECT pref_key, pref_value, updated_by, updated_at FROM system_preferences"
        ).fetchall()
    raw_map = {str(r["pref_key"]): str(r["pref_value"]) for r in rows}

    def _as_int(key: str, default: int, min_v: int, max_v: int) -> int:
        try:
            val = int(str(raw_map.get(key, default)).strip())
            return max(min_v, min(max_v, val))
        except Exception:
            return default

    show_seed_raw = str(raw_map.get("show_seed_events", "false")).strip().lower()
    return {
        "auto_refresh_ms": _as_int("auto_refresh_ms", 15000, 5000, 300000),
        "live_sync_interval_ms": _as_int("live_sync_interval_ms", 30000, 10000, 300000),
        "show_seed_events": show_seed_raw in {"1", "true", "yes", "on"},
    }


def upsert_preferences(
    updates: Dict[str, Any],
    updated_by: str = "soc_analyst",
    db_path: Optional[Path] = None,
) -> Dict[str, Any]:
    target_db = db_path or DB_PATH
    init_db(target_db)
    now_iso = _utc_now_iso()
    allowed = {"auto_refresh_ms", "live_sync_interval_ms", "show_seed_events"}
    normalized_items: List[tuple] = []
    for k, v in (updates or {}).items():
        if k not in allowed or v is None:
            continue
        if k in {"auto_refresh_ms", "live_sync_interval_ms"}:
            val_int = int(v)
            if k == "auto_refresh_ms":
                val_int = max(5000, min(300000, val_int))
            else:
                val_int = max(10000, min(300000, val_int))
            normalized_items.append((k, str(val_int)))
        elif k == "show_seed_events":
            normalized_items.append((k, "true" if bool(v) else "false"))

    if normalized_items:
        with _db_lock, get_connection(target_db) as conn:
            for k, str_v in normalized_items:
                conn.execute(
                    """
                    INSERT INTO system_preferences (pref_key, pref_value, updated_by, updated_at)
                    VALUES (?, ?, ?, ?)
                    ON CONFLICT(pref_key) DO UPDATE SET
                        pref_value = excluded.pref_value,
                        updated_by = excluded.updated_by,
                        updated_at = excluded.updated_at
                    """,
                    (k, str_v, str(updated_by or "soc_analyst"), now_iso),
                )
            conn.commit()
    return get_all_preferences(target_db)


def create_service_api_key(
    name: str,
    scope: str,
    created_by: str,
    db_path: Optional[Path] = None,
) -> Dict[str, Any]:
    target_db = db_path or DB_PATH
    init_db(target_db)
    clean_scope = str(scope or "").strip()
    if clean_scope not in ALLOWED_SERVICE_KEY_SCOPES:
        raise ValueError(f"Scope Service Key tidak valid: {clean_scope}")
    clean_name = str(name or "").strip()[:80]
    if not clean_name:
        raise ValueError("Nama Service Key wajib diisi.")

    raw_key = f"ueba_svc_{secrets.token_urlsafe(24)}"
    key_hash = hashlib.sha256(raw_key.encode("utf-8")).hexdigest()
    key_prefix = raw_key[:14]
    key_id = f"svckey-{uuid.uuid4().hex[:10]}"
    now_iso = _utc_now_iso()

    with _db_lock, get_connection(target_db) as conn:
        conn.execute(
            """
            INSERT INTO service_api_keys (
                key_id, name, scope, key_prefix, key_hash, is_active, created_by, created_at
            ) VALUES (?, ?, ?, ?, ?, 1, ?, ?)
            """,
            (key_id, clean_name, clean_scope, key_prefix, key_hash, str(created_by or "soc_analyst"), now_iso),
        )
        conn.commit()

    return {
        "plaintext_key": raw_key,
        "record": {
            "key_id": key_id,
            "name": clean_name,
            "scope": clean_scope,
            "key_prefix": key_prefix,
            "masked_key": _mask_prefix(key_prefix),
            "is_active": True,
            "created_by": str(created_by or "soc_analyst"),
            "created_at": now_iso,
            "last_used_at": None,
            "revoked_at": None,
        },
    }


def provision_agent_heartbeat_key(
    agent_name: str,
    created_by: str = "deploy_ott",
    db_path: Optional[Path] = None,
) -> Dict[str, Any]:
    """
    Menerbitkan Service API Key unik per-agent dengan scope minimal 'host_metrics_only'
    saat OTT bootstrap dikonsumsi. Menutup key lama untuk agent_name yang sama agar tidak menumpuk.
    """
    target_db = db_path or DB_PATH
    init_db(target_db)
    clean_agent = str(agent_name or "").strip()
    if not clean_agent:
        raise ValueError("agent_name wajib diisi untuk auto-provisioning heartbeat key.")
    key_name = f"hb-auto:{clean_agent}"[:80]
    now_iso = _utc_now_iso()
    with _db_lock, get_connection(target_db) as conn:
        conn.execute(
            """
            UPDATE service_api_keys
            SET is_active = 0, revoked_at = COALESCE(revoked_at, ?)
            WHERE is_active = 1 AND scope = 'host_metrics_only' AND LOWER(name) = LOWER(?)
            """,
            (now_iso, key_name),
        )
        conn.commit()
    return create_service_api_key(
        name=key_name,
        scope="host_metrics_only",
        created_by=created_by,
        db_path=target_db,
    )


def revoke_agent_heartbeat_keys(
    agent_name: str,
    db_path: Optional[Path] = None,
) -> int:
    """Mencabut Service API Key auto-heartbeat (hb-auto:<agent>) milik agent yang dihapus."""
    target_db = db_path or DB_PATH
    init_db(target_db)
    clean_agent = str(agent_name or "").strip()
    if not clean_agent:
        return 0
    key_name = f"hb-auto:{clean_agent}"[:80]
    now_iso = _utc_now_iso()
    with _db_lock, get_connection(target_db) as conn:
        cnt = conn.execute(
            """
            UPDATE service_api_keys
            SET is_active = 0, revoked_at = COALESCE(revoked_at, ?)
            WHERE is_active = 1 AND scope = 'host_metrics_only' AND LOWER(name) = LOWER(?)
            """,
            (now_iso, key_name),
        ).rowcount
        conn.commit()
    return int(cnt or 0)


def list_service_api_keys(db_path: Optional[Path] = None) -> List[Dict[str, Any]]:
    target_db = db_path or DB_PATH
    init_db(target_db)
    with _db_lock, get_connection(target_db) as conn:
        rows = conn.execute(
            """
            SELECT key_id, name, scope, key_prefix, is_active, created_by, created_at, last_used_at, revoked_at
            FROM service_api_keys
            ORDER BY is_active DESC, created_at DESC
            """
        ).fetchall()
    out: List[Dict[str, Any]] = []
    for r in rows:
        out.append(
            {
                "key_id": str(r["key_id"]),
                "name": str(r["name"]),
                "scope": str(r["scope"]),
                "key_prefix": str(r["key_prefix"]),
                "masked_key": _mask_prefix(str(r["key_prefix"])),
                "is_active": bool(r["is_active"]),
                "created_by": str(r["created_by"]),
                "created_at": str(r["created_at"]),
                "last_used_at": r["last_used_at"],
                "revoked_at": r["revoked_at"],
            }
        )
    return out


def verify_service_api_key(raw_key: str, db_path: Optional[Path] = None) -> Optional[Dict[str, Any]]:
    target_db = db_path or DB_PATH
    init_db(target_db)
    clean_raw = str(raw_key or "").strip()
    if not clean_raw or not clean_raw.startswith("ueba_svc_"):
        return None
    digest = hashlib.sha256(clean_raw.encode("utf-8")).hexdigest()
    now_iso = _utc_now_iso()
    with _db_lock, get_connection(target_db) as conn:
        row = conn.execute(
            """
            SELECT key_id, name, scope, key_prefix, key_hash, is_active, created_by, created_at
            FROM service_api_keys
            WHERE key_hash = ?
            LIMIT 1
            """,
            (digest,),
        ).fetchone()
        if row is None or not bool(row["is_active"]):
            return None
        conn.execute(
            "UPDATE service_api_keys SET last_used_at = ? WHERE key_id = ?",
            (now_iso, str(row["key_id"])),
        )
        conn.commit()
    return {
        "key_id": str(row["key_id"]),
        "name": str(row["name"]),
        "scope": str(row["scope"]),
        "key_prefix": str(row["key_prefix"]),
        "created_by": str(row["created_by"]),
    }


def rotate_service_api_key(key_id: str, actor: str, db_path: Optional[Path] = None) -> Optional[Dict[str, Any]]:
    target_db = db_path or DB_PATH
    init_db(target_db)
    clean_id = str(key_id or "").strip()
    now_iso = _utc_now_iso()
    with _db_lock, get_connection(target_db) as conn:
        row = conn.execute(
            "SELECT key_id, name, scope, is_active FROM service_api_keys WHERE key_id = ?",
            (clean_id,),
        ).fetchone()
        if row is None:
            return None
        conn.execute(
            "UPDATE service_api_keys SET is_active = 0, revoked_at = COALESCE(revoked_at, ?) WHERE key_id = ?",
            (now_iso, clean_id),
        )
        conn.commit()
    created = create_service_api_key(
        name=str(row["name"]),
        scope=str(row["scope"]),
        created_by=actor,
        db_path=target_db,
    )
    created["revoked_key_id"] = clean_id
    return created


def revoke_service_api_key(key_id: str, db_path: Optional[Path] = None) -> Optional[Dict[str, Any]]:
    target_db = db_path or DB_PATH
    init_db(target_db)
    clean_id = str(key_id or "").strip()
    now_iso = _utc_now_iso()
    with _db_lock, get_connection(target_db) as conn:
        row = conn.execute(
            "SELECT key_id, name, scope, key_prefix, is_active, created_by, created_at, last_used_at, revoked_at FROM service_api_keys WHERE key_id = ?",
            (clean_id,),
        ).fetchone()
        if row is None:
            return None
        if bool(row["is_active"]):
            conn.execute(
                "UPDATE service_api_keys SET is_active = 0, revoked_at = ? WHERE key_id = ?",
                (now_iso, clean_id),
            )
            conn.commit()
            revoked_at = now_iso
        else:
            revoked_at = row["revoked_at"] or now_iso
    return {
        "key_id": str(row["key_id"]),
        "name": str(row["name"]),
        "scope": str(row["scope"]),
        "key_prefix": str(row["key_prefix"]),
        "masked_key": _mask_prefix(str(row["key_prefix"])),
        "is_active": False,
        "created_by": str(row["created_by"]),
        "created_at": str(row["created_at"]),
        "last_used_at": row["last_used_at"],
        "revoked_at": revoked_at,
    }


def save_host_metrics_snapshot(payload: Dict[str, Any], db_path: Optional[Path] = None) -> Dict[str, Any]:
    target_db = db_path or DB_PATH
    init_db(target_db)
    now_iso = _utc_now_iso()
    host_name = str(payload.get("host_name") or "").strip()[:80]
    if not host_name:
        raise ValueError("host_name wajib diisi.")
    host_role = str(payload.get("host_role") or "monitored_vm").strip()[:40]
    agent_id = str(payload.get("agent_id")).strip()[:80] if payload.get("agent_id") else None
    os_family = str(payload.get("os_family") or "linux").strip().lower()[:32]
    reported_by = str(payload.get("reported_by") or "heartbeat").strip()[:80]
    extra = payload.get("extra") if isinstance(payload.get("extra"), dict) else {}

    def _opt_float(val: Any) -> Optional[float]:
        if val is None or val == "":
            return None
        return round(float(val), 2)

    def _opt_int(val: Any) -> Optional[int]:
        if val is None or val == "":
            return None
        return int(val)

    with _db_lock, get_connection(target_db) as conn:
        cur = conn.execute(
            """
            INSERT INTO host_metrics_snapshots (
                host_name, host_role, agent_id, os_family,
                cpu_percent, cpu_cores,
                ram_used_mb, ram_total_mb, ram_percent,
                swap_used_mb, swap_total_mb, swap_percent,
                disk_used_gb, disk_total_gb, disk_percent,
                archives_size_mb, alerts_size_mb, db_size_mb,
                uptime_sec, load_avg_1m, extra_json, reported_by, reported_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                host_name,
                host_role,
                agent_id,
                os_family,
                _opt_float(payload.get("cpu_percent")),
                _opt_int(payload.get("cpu_cores")),
                _opt_float(payload.get("ram_used_mb")),
                _opt_float(payload.get("ram_total_mb")),
                _opt_float(payload.get("ram_percent")),
                _opt_float(payload.get("swap_used_mb")),
                _opt_float(payload.get("swap_total_mb")),
                _opt_float(payload.get("swap_percent")),
                _opt_float(payload.get("disk_used_gb")),
                _opt_float(payload.get("disk_total_gb")),
                _opt_float(payload.get("disk_percent")),
                _opt_float(payload.get("archives_size_mb")),
                _opt_float(payload.get("alerts_size_mb")),
                _opt_float(payload.get("db_size_mb")),
                _opt_int(payload.get("uptime_sec")),
                _opt_float(payload.get("load_avg_1m")),
                json.dumps(extra, ensure_ascii=False),
                reported_by,
                now_iso,
            ),
        )
        snapshot_id = int(cur.lastrowid)
        # Retensi ringan: simpan maksimal 500 snapshot terakhir per host agar SQLite tetap kecil
        conn.execute(
            """
            DELETE FROM host_metrics_snapshots
            WHERE host_name = ?
              AND snapshot_id NOT IN (
                  SELECT snapshot_id FROM host_metrics_snapshots
                  WHERE host_name = ?
                  ORDER BY snapshot_id DESC
                  LIMIT 500
              )
            """,
            (host_name, host_name),
        )
        conn.commit()

    return {
        "snapshot_id": snapshot_id,
        "host_name": host_name,
        "host_role": host_role,
        "agent_id": agent_id,
        "os_family": os_family,
        "cpu_percent": _opt_float(payload.get("cpu_percent")),
        "ram_percent": _opt_float(payload.get("ram_percent")),
        "swap_percent": _opt_float(payload.get("swap_percent")),
        "disk_percent": _opt_float(payload.get("disk_percent")),
        "archives_size_mb": _opt_float(payload.get("archives_size_mb")),
        "alerts_size_mb": _opt_float(payload.get("alerts_size_mb")),
        "reported_by": reported_by,
        "reported_at": now_iso,
    }


def fetch_latest_host_metrics(db_path: Optional[Path] = None) -> List[Dict[str, Any]]:
    target_db = db_path or DB_PATH
    init_db(target_db)
    with _db_lock, get_connection(target_db) as conn:
        rows = conn.execute(
            """
            SELECT h.*
            FROM host_metrics_snapshots h
            INNER JOIN (
                SELECT host_name, MAX(snapshot_id) AS max_id
                FROM host_metrics_snapshots
                GROUP BY host_name
            ) latest ON h.snapshot_id = latest.max_id
            ORDER BY h.host_role ASC, h.host_name ASC
            """
        ).fetchall()
    out: List[Dict[str, Any]] = []
    for r in rows:
        d = dict(r)
        raw_ex = d.pop("extra_json", "{}")
        try:
            d["extra"] = json.loads(raw_ex) if raw_ex else {}
        except Exception:
            d["extra"] = {}
        out.append(d)
    return out


def fetch_host_metrics_history(
    host_name: Optional[str] = None,
    limit: int = 36,
    db_path: Optional[Path] = None,
) -> List[Dict[str, Any]]:
    target_db = db_path or DB_PATH
    init_db(target_db)
    safe_limit = max(1, min(int(limit or 36), 240))
    with _db_lock, get_connection(target_db) as conn:
        if host_name and host_name.strip():
            rows = conn.execute(
                """
                SELECT snapshot_id, host_name, host_role, cpu_percent, ram_percent, swap_percent,
                       disk_percent, archives_size_mb, alerts_size_mb, load_avg_1m, reported_by, reported_at
                FROM host_metrics_snapshots
                WHERE host_name = ?
                ORDER BY snapshot_id DESC
                LIMIT ?
                """,
                (host_name.strip(), safe_limit),
            ).fetchall()
        else:
            rows = conn.execute(
                """
                SELECT snapshot_id, host_name, host_role, cpu_percent, ram_percent, swap_percent,
                       disk_percent, archives_size_mb, alerts_size_mb, load_avg_1m, reported_by, reported_at
                FROM host_metrics_snapshots
                ORDER BY snapshot_id DESC
                LIMIT ?
                """,
                (safe_limit,),
            ).fetchall()
    return [dict(r) for r in reversed(rows)]


PROTECTED_AGENT_IDS = frozenset({"WIN-SIM-VM01", "000"})


def get_agent_deletion_preview(
    agent_id: str,
    db_path: Optional[Path] = None,
) -> Optional[Dict[str, Any]]:
    """Menghitung dampak penghapusan agent (status online, jumlah user, evaluasi, alert, & proteksi)."""
    target_db = db_path or DB_PATH
    init_db(target_db)
    clean_id = str(agent_id or "").strip()
    if not clean_id:
        return None
    with _db_lock, get_connection(target_db) as conn:
        row = conn.execute("SELECT * FROM agents WHERE agent_id = ?", (clean_id,)).fetchone()
        if row is None:
            return None
        d = dict(row)
        effective_status, is_online, ka_age = resolve_live_agent_status(d.get("wazuh_status"), d.get("last_keepalive"))
        users_cnt = int(conn.execute("SELECT COUNT(*) FROM users_profile WHERE agent_id = ?", (clean_id,)).fetchone()[0])
        evals_cnt = int(conn.execute("SELECT COUNT(*) FROM telemetry_evaluations WHERE agent_id = ?", (clean_id,)).fetchone()[0])
        alerts_cnt = int(
            conn.execute(
                "SELECT COUNT(*) FROM incident_alerts WHERE agent_id = ? OR evaluation_id IN (SELECT evaluation_id FROM telemetry_evaluations WHERE agent_id = ?)",
                (clean_id, clean_id),
            ).fetchone()[0]
        )
        snaps_cnt = int(conn.execute("SELECT COUNT(*) FROM agent_baseline_snapshots WHERE agent_id = ?", (clean_id,)).fetchone()[0])
        allowlist_cnt = int(conn.execute("SELECT COUNT(*) FROM scoped_allowlist_rules WHERE agent_id = ?", (clean_id,)).fetchone()[0])
        learned_cnt = int(conn.execute("SELECT COUNT(*) FROM entity_learned_profiles WHERE agent_id = ?", (clean_id,)).fetchone()[0])

    is_protected = clean_id.upper() in {p.upper() for p in PROTECTED_AGENT_IDS} or d.get("agent_source") == "simulator_seed"
    return {
        "agent_id": d["agent_id"],
        "os_type": d.get("os_type", "windows"),
        "agent_source": d.get("agent_source", "wazuh_live"),
        "wazuh_status": effective_status,
        "is_online": is_online,
        "keepalive_age_seconds": ka_age,
        "is_protected": is_protected,
        "users_count": users_cnt,
        "evaluations_count": evals_cnt,
        "alerts_count": alerts_cnt,
        "snapshots_count": snaps_cnt,
        "allowlist_rules_count": allowlist_cnt,
        "learned_profiles_count": learned_cnt,
        "has_forensic_history": (evals_cnt > 0 or alerts_cnt > 0),
    }


def delete_agent_safely(
    agent_id: str,
    force_active: bool = False,
    purge_history: bool = False,
    db_path: Optional[Path] = None,
) -> Optional[Dict[str, Any]]:
    """
    Menghapus agent dari SQLite secara atomik dan aman (patuh FK & audit trail):
    - Melindungi agent anchor simulator ('WIN-SIM-VM01') & Manager ('000').
    - Menolak penghapusan agent berstatus ON kecuali force_active=True.
    - Menolak penghapusan jika masih memiliki riwayat evaluasi/alert kecuali purge_history=True.
    """
    target_db = db_path or DB_PATH
    preview = get_agent_deletion_preview(agent_id, db_path=target_db)
    if preview is None:
        return None

    clean_id = preview["agent_id"]
    if preview["is_protected"]:
        raise PermissionError(f"Agent '{clean_id}' adalah entitas sistem terproteksi dan tidak dapat dihapus.")
    if preview["is_online"] and not force_active:
        raise ValueError(
            f"Agent '{clean_id}' masih menyala (ON). Hentikan service wazuh-agent di VM terlebih dahulu atau aktifkan konfirmasi paksa."
        )
    if preview["has_forensic_history"] and not purge_history:
        raise RuntimeError(
            f"Agent '{clean_id}' memiliki {preview['evaluations_count']} evaluasi dan {preview['alerts_count']} alert forensik. Konfirmasi penghapusan riwayat diperlukan."
        )

    with _db_lock, get_connection(target_db) as conn:
        del_alerts = conn.execute(
            """
            DELETE FROM incident_alerts
            WHERE agent_id = ?
               OR evaluation_id IN (SELECT evaluation_id FROM telemetry_evaluations WHERE agent_id = ?)
            """,
            (clean_id, clean_id),
        ).rowcount
        del_evals = conn.execute("DELETE FROM telemetry_evaluations WHERE agent_id = ?", (clean_id,)).rowcount
        del_snaps = conn.execute("DELETE FROM agent_baseline_snapshots WHERE agent_id = ?", (clean_id,)).rowcount
        del_allow = conn.execute("DELETE FROM scoped_allowlist_rules WHERE agent_id = ?", (clean_id,)).rowcount
        del_learned = conn.execute("DELETE FROM entity_learned_profiles WHERE agent_id = ?", (clean_id,)).rowcount
        del_users = conn.execute("DELETE FROM users_profile WHERE agent_id = ?", (clean_id,)).rowcount
        ag_row = conn.execute("SELECT agent_name FROM agents WHERE agent_id = ?", (clean_id,)).fetchone()
        ag_name = str(ag_row["agent_name"] or "").strip() if ag_row else ""
        del_metrics = conn.execute(
            """
            DELETE FROM host_metrics_snapshots
            WHERE LOWER(COALESCE(agent_id, '')) = LOWER(?)
               OR LOWER(host_name) = LOWER(?)
               OR (? != '' AND LOWER(host_name) = LOWER(?))
            """,
            (clean_id, clean_id, ag_name, ag_name),
        ).rowcount
        now_rev_iso = _utc_now_iso()
        hb_names = [f"hb-auto:{clean_id}"[:80]]
        if ag_name and ag_name.lower() != clean_id.lower():
            hb_names.append(f"hb-auto:{ag_name}"[:80])
        rev_hb_keys = 0
        for hbn in hb_names:
            rev_hb_keys += int(
                conn.execute(
                    """
                    UPDATE service_api_keys
                    SET is_active = 0, revoked_at = COALESCE(revoked_at, ?)
                    WHERE is_active = 1 AND scope = 'host_metrics_only' AND LOWER(name) = LOWER(?)
                    """,
                    (now_rev_iso, hbn),
                ).rowcount
                or 0
            )
        del_agent = conn.execute("DELETE FROM agents WHERE agent_id = ?", (clean_id,)).rowcount
        if del_allow or del_learned:
            bump_learned_policy_etag(conn, "system_delete_agent")
        conn.commit()

    return {
        "agent_id": clean_id,
        "deleted_agents": int(del_agent),
        "deleted_users": int(del_users),
        "deleted_evaluations": int(del_evals),
        "deleted_alerts": int(del_alerts),
        "deleted_snapshots": int(del_snaps),
        "deleted_allowlist_rules": int(del_allow),
        "deleted_learned_profiles": int(del_learned),
        "deleted_host_metrics": int(del_metrics),
        "revoked_heartbeat_keys": int(rev_hb_keys),
    }


def get_agent_user_deletion_preview(
    agent_id: str,
    user_id: str,
    db_path: Optional[Path] = None,
) -> Optional[Dict[str, Any]]:
    """Menghitung pratinjau dampak penghapusan entitas user tunggal dalam suatu agent."""
    target_db = db_path or DB_PATH
    init_db(target_db)
    clean_aid = str(agent_id or "").strip()
    clean_uid = str(user_id or "").strip().lower()
    if not clean_aid or not clean_uid:
        return None
    with _db_lock, get_connection(target_db) as conn:
        row = conn.execute(
            "SELECT * FROM users_profile WHERE agent_id = ? AND LOWER(user_id) = ? LIMIT 1",
            (clean_aid, clean_uid),
        ).fetchone()
        if row is None:
            return None
        d = dict(row)
        ag_row = conn.execute("SELECT agent_source FROM agents WHERE agent_id = ? LIMIT 1", (clean_aid,)).fetchone()
        ag_source = str(ag_row["agent_source"] or "wazuh_live") if ag_row else "wazuh_live"
        exact_uid = str(d["user_id"])
        evals_cnt = int(
            conn.execute(
                "SELECT COUNT(*) FROM telemetry_evaluations WHERE agent_id = ? AND user_id = ?",
                (clean_aid, exact_uid),
            ).fetchone()[0]
        )
        alerts_cnt = int(
            conn.execute(
                """
                SELECT COUNT(*) FROM incident_alerts
                WHERE (agent_id = ? AND user_id = ?)
                   OR evaluation_id IN (
                       SELECT evaluation_id FROM telemetry_evaluations WHERE agent_id = ? AND user_id = ?
                   )
                """,
                (clean_aid, exact_uid, clean_aid, exact_uid),
            ).fetchone()[0]
        )
        snaps_cnt = int(
            conn.execute(
                "SELECT COUNT(*) FROM agent_baseline_snapshots WHERE agent_id = ? AND user_id = ?",
                (clean_aid, exact_uid),
            ).fetchone()[0]
        )
        allowlist_cnt = int(
            conn.execute(
                "SELECT COUNT(*) FROM scoped_allowlist_rules WHERE agent_id = ? AND user_id = ?",
                (clean_aid, exact_uid),
            ).fetchone()[0]
        )
        learned_cnt = int(
            conn.execute(
                "SELECT COUNT(*) FROM entity_learned_profiles WHERE agent_id = ? AND user_id = ?",
                (clean_aid, exact_uid),
            ).fetchone()[0]
        )

    is_protected = ag_source == "simulator_seed" or clean_aid.upper() in {p.upper() for p in PROTECTED_AGENT_IDS}
    return {
        "agent_id": clean_aid,
        "user_id": exact_uid,
        "profile_baseline": str(d.get("profile_baseline") or ""),
        "baseline_status": str(d.get("baseline_status") or "NEW"),
        "clean_window_count": int(d.get("clean_window_count") or 0),
        "quarantined_window_count": int(d.get("quarantined_window_count") or 0),
        "observation_days": int(d.get("observation_days") or 0),
        "is_security_bucket": is_system_security_bucket(exact_uid),
        "is_protected": is_protected,
        "evaluations_count": evals_cnt,
        "alerts_count": alerts_cnt,
        "snapshots_count": snaps_cnt,
        "allowlist_rules_count": allowlist_cnt,
        "learned_profiles_count": learned_cnt,
        "has_forensic_history": (evals_cnt > 0 or alerts_cnt > 0),
    }


def delete_agent_user_safely(
    agent_id: str,
    user_id: str,
    purge_history: bool = False,
    db_path: Optional[Path] = None,
) -> Optional[Dict[str, Any]]:
    """Menghapus 1 entitas user dari agent secara atomik (patuh FK & audit trail) lalu merekomputasi status agent."""
    target_db = db_path or DB_PATH
    preview = get_agent_user_deletion_preview(agent_id, user_id, db_path=target_db)
    if preview is None:
        return None

    clean_aid = preview["agent_id"]
    exact_uid = preview["user_id"]
    if preview["is_protected"]:
        raise PermissionError(f"Pengguna '{exact_uid}' pada '{clean_aid}' adalah entitas sistem/seed terproteksi.")
    if preview["has_forensic_history"] and not purge_history:
        raise RuntimeError(
            f"Entitas '{exact_uid}' memiliki {preview['evaluations_count']} evaluasi dan "
            f"{preview['alerts_count']} alert forensik. Konfirmasi penghapusan riwayat diperlukan."
        )

    now_iso = datetime.now(timezone.utc).isoformat()
    with _db_lock, get_connection(target_db) as conn:
        del_alerts = conn.execute(
            """
            DELETE FROM incident_alerts
            WHERE (agent_id = ? AND user_id = ?)
               OR evaluation_id IN (
                   SELECT evaluation_id FROM telemetry_evaluations WHERE agent_id = ? AND user_id = ?
               )
            """,
            (clean_aid, exact_uid, clean_aid, exact_uid),
        ).rowcount
        del_evals = conn.execute(
            "DELETE FROM telemetry_evaluations WHERE agent_id = ? AND user_id = ?",
            (clean_aid, exact_uid),
        ).rowcount
        del_snaps = conn.execute(
            "DELETE FROM agent_baseline_snapshots WHERE agent_id = ? AND user_id = ?",
            (clean_aid, exact_uid),
        ).rowcount
        del_allow = conn.execute(
            "DELETE FROM scoped_allowlist_rules WHERE agent_id = ? AND user_id = ?",
            (clean_aid, exact_uid),
        ).rowcount
        del_learned = conn.execute(
            "DELETE FROM entity_learned_profiles WHERE agent_id = ? AND user_id = ?",
            (clean_aid, exact_uid),
        ).rowcount
        del_user = conn.execute(
            "DELETE FROM users_profile WHERE agent_id = ? AND user_id = ?",
            (clean_aid, exact_uid),
        ).rowcount
        if del_allow or del_learned:
            bump_learned_policy_etag(conn, "system_delete_user", now_iso)
        new_agent_bstatus = recompute_agent_baseline_status(conn, clean_aid, now_iso)
        conn.commit()

    return {
        "agent_id": clean_aid,
        "user_id": exact_uid,
        "deleted_users": int(del_user),
        "deleted_evaluations": int(del_evals),
        "deleted_alerts": int(del_alerts),
        "deleted_snapshots": int(del_snaps),
        "deleted_allowlist_rules": int(del_allow),
        "deleted_learned_profiles": int(del_learned),
        "agent_baseline_status": new_agent_bstatus,
    }


def fetch_read_only_forensic_context(
    agent_id: str,
    user_id: str,
    current_window_start: str,
    db_path: Path = DB_PATH,
) -> Dict[str, Any]:
    """
    Konteks Read-Only untuk Forensic Investigator (maksimal 3 kueri SELECT ringan):
    1. Profil & status kematangan baseline entitas (agent_id, user_id).
    2. Riwayat 5 jendela evaluasi terakhir sebelum/pada window berjalan.
    3. Intipan aktivitas elevated user yang sama pada host/agent lain (indikasi lintas-host).
    """
    aid = str(agent_id or "").strip()
    uid = str(user_id or "").strip().lower()
    win = str(current_window_start or "").strip()

    with _db_lock, get_connection(db_path) as conn:
        prof_row = conn.execute(
            """
            SELECT agent_id, user_id, profile_baseline, baseline_status,
                   clean_window_count, quarantined_window_count, observation_days
            FROM users_profile
            WHERE agent_id = ? AND user_id = ?
            LIMIT 1
            """,
            (aid, uid),
        ).fetchone()

        recent_rows = conn.execute(
            """
            SELECT window_start, ensemble_risk_score, severity_level, detection_source, is_quarantined
            FROM telemetry_evaluations
            WHERE agent_id = ? AND user_id = ? AND is_baseline_seed = 0 AND window_start <= ?
            ORDER BY window_start DESC
            LIMIT 5
            """,
            (aid, uid, win or "9999"),
        ).fetchall()

        cross_rows = conn.execute(
            """
            SELECT agent_id, window_start, ensemble_risk_score, severity_level, detection_source
            FROM telemetry_evaluations
            WHERE user_id = ? AND agent_id != ? AND is_baseline_seed = 0
              AND severity_level IN ('WARNING', 'CRITICAL')
            ORDER BY window_start DESC
            LIMIT 3
            """,
            (uid, aid),
        ).fetchall()

    return {
        "entity_profile": dict(prof_row) if prof_row else {},
        "recent_windows": [dict(r) for r in recent_rows],
        "cross_agent_elevated": [dict(r) for r in cross_rows],
    }


