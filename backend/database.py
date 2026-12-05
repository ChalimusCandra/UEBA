"""
TAHAP 1 (v3.0): Lapisan Persistensi SQLite Multi-Agent (5 Tabel Relasional)
1. agents                    (inventaris endpoint Windows/Linux, timezone, status Wazuh & baseline)
2. users_profile             (Composite Primary Key (agent_id, user_id) + progres baseline individual)
3. telemetry_evaluations     (riwayat evaluasi lintas OS + UNIQUE(agent_id, user_id, window_start))
4. agent_baseline_snapshots  (progres harian Hari-1..N, clean/quarantined windows, delta P95 & JSD)
5. incident_alerts           (log notifikasi Telegram/Web + kolom ai_explanation_text & triage)
"""

import json
import sqlite3
import threading
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Generator, List, Optional
import pandas as pd

from backend.auth_service import get_default_seed_accounts, hash_password
from backend.inference_engine import build_context_flags
from backend.mitre_mapper import map_forensic_to_mitre
from backend.rules_registry import rules_registry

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
            """
        )

        # Tambah kolom baru pada tabel eksisting bila diperlukan
        agent_cols = _table_columns(conn, "agents")
        if "agent_source" not in agent_cols:
            conn.execute("ALTER TABLE agents ADD COLUMN agent_source TEXT NOT NULL DEFAULT 'wazuh_live';")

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
        existing = conn.execute("SELECT baseline_status FROM agents WHERE agent_id = ?", (aid,)).fetchone()
        resolved_bstatus = baseline_status or (existing["baseline_status"] if existing else "NEW")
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
                timezone_name, wazuh_status, resolved_bstatus, resolved_src, last_keepalive, now_iso, now_iso,
                baseline_status, agent_source,
            ),
        )
        conn.commit()
        row = conn.execute("SELECT * FROM agents WHERE agent_id = ?", (aid,)).fetchone()
    return dict(row)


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
            del_alerts = conn.execute("DELETE FROM incident_alerts WHERE agent_id = ?;", (target_agent,)).rowcount
            del_snaps = conn.execute("DELETE FROM agent_baseline_snapshots WHERE agent_id = ?;", (target_agent,)).rowcount
            del_evals = conn.execute("DELETE FROM telemetry_evaluations WHERE agent_id = ?;", (target_agent,)).rowcount
            conn.execute(
                """
                UPDATE users_profile
                SET latest_risk_score = 0.0, account_status = 'NORMAL', baseline_status = 'NEW',
                    clean_window_count = 0, quarantined_window_count = 0, observation_days = 0, updated_at = ?
                WHERE agent_id = ?;
                """,
                (now_iso, target_agent),
            )
            conn.execute("UPDATE agents SET baseline_status = 'NEW', updated_at = ? WHERE agent_id = ?;", (now_iso, target_agent))
            conn.commit()
            return {
                "scope": "agent_specific",
                "target_agent": target_agent,
                "deleted_evaluations": int(del_evals),
                "deleted_alerts": int(del_alerts),
                "deleted_snapshots": int(del_snaps),
            }

        # Default: full_seed (pertahankan inventaris agent nyata 'wazuh_live')
        conn.execute("DELETE FROM incident_alerts;")
        conn.execute("DELETE FROM agent_baseline_snapshots;")
        conn.execute("DELETE FROM telemetry_evaluations;")
        conn.execute("DELETE FROM users_profile;")
        conn.execute("DELETE FROM agents WHERE agent_source != 'wazuh_live';")

        _seed_default_agents(conn, now_iso)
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
                profile_baseline = excluded.profile_baseline,
                host_assigned = excluded.host_assigned,
                os_type = excluded.os_type,
                latest_risk_score = excluded.latest_risk_score,
                account_status = excluded.account_status,
                updated_at = excluded.updated_at
            """,
            (aid, uid, profile_baseline, aid, os_clean, ens_score, acct_status, baseline_state_at_eval, now_iso),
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
                triage_status, is_baseline_seed, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?)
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
                is_quarantined = excluded.is_quarantined,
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
                1 if is_quarantined else 0,
                json.dumps(pred_result["explainability_mad"], ensure_ascii=False),
                json.dumps(clean_fe, ensure_ascii=False),
                init_triage,
                now_iso,
            ),
        )
        conn.commit()
    return effective_eval_id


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


def _hydrate_evaluation_row(r: sqlite3.Row) -> Dict[str, Any]:
    d = dict(r)
    d["explainability_mad"] = json.loads(d.pop("explainability_json"))
    d["forensic_evidence"] = json.loads(d.pop("forensic_evidence_json"))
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
    d["context_flags"] = build_context_flags(
        d["features"],
        d["mitre_techniques"],
        sev,
        score,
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
            SELECT e.evaluation_id, e.agent_id, e.user_id, e.os_type,
                   u.profile_baseline, u.host_assigned,
                   e.window_start, e.window_end, e.if_raw_score, e.if_risk_score,
                   e.xgb_risk_score, e.ensemble_risk_score, e.severity_level,
                   e.detection_source, e.baseline_state_at_eval, e.is_quarantined,
                   e.explainability_json, e.forensic_evidence_json,
                   e.features_payload_json, e.triage_status, e.analyst_notes,
                   e.reviewed_by, e.reviewed_at, e.is_baseline_seed, e.created_at,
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
            ORDER BY e.is_baseline_seed DESC, e.window_start ASC, e.created_at ASC
            LIMIT ?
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
                   (SELECT COUNT(*) FROM users_profile u WHERE u.agent_id = ag.agent_id) AS monitored_users,
                   (SELECT COUNT(*) FROM telemetry_evaluations e WHERE e.agent_id = ag.agent_id) AS total_evaluations,
                   (SELECT COUNT(*) FROM telemetry_evaluations e WHERE e.agent_id = ag.agent_id AND e.is_quarantined = 1) AS quarantined_windows,
                   (SELECT COUNT(*) FROM telemetry_evaluations e WHERE e.agent_id = ag.agent_id AND e.severity_level IN ('WARNING', 'CRITICAL')) AS active_alerts,
                   (SELECT COALESCE(SUM(u.clean_window_count), 0) FROM users_profile u WHERE u.agent_id = ag.agent_id) AS total_clean_windows
            FROM agents ag
            {where_sql}
            ORDER BY CASE WHEN LOWER(ag.wazuh_status) = 'active' THEN 0 ELSE 1 END, ag.agent_id ASC
            """
        ).fetchall()
    out: List[Dict[str, Any]] = []
    for r in rows:
        d = dict(r)
        has_keepalive = bool(d.get("last_keepalive") and str(d.get("last_keepalive")).strip())
        is_on = str(d.get("wazuh_status", "")).strip().lower() == "active" and has_keepalive
        if str(d.get("wazuh_status", "")).strip().lower() == "active" and not has_keepalive:
            d["wazuh_status"] = "never_connected"
        d["is_online"] = is_on
        d["power_state"] = "ON" if is_on else "OFF"
        out.append(d)
    return out


def fetch_users_profiles(agent_id: Optional[str] = None, db_path: Path = DB_PATH) -> List[Dict[str, Any]]:
    with _db_lock, get_connection(db_path) as conn:
        if agent_id and agent_id.strip():
            rows = conn.execute(
                """
                SELECT u.*,
                       (SELECT COUNT(*) FROM telemetry_evaluations e WHERE e.agent_id = u.agent_id AND e.user_id = u.user_id) AS total_evaluations,
                       (SELECT COUNT(*) FROM telemetry_evaluations e WHERE e.agent_id = u.agent_id AND e.user_id = u.user_id AND e.severity_level IN ('WARNING', 'CRITICAL')) AS escalated_count
                FROM users_profile u
                WHERE u.agent_id = ?
                ORDER BY u.user_id ASC
                """,
                (agent_id.strip(),),
            ).fetchall()
        else:
            rows = conn.execute(
                """
                SELECT u.*,
                       (SELECT COUNT(*) FROM telemetry_evaluations e WHERE e.agent_id = u.agent_id AND e.user_id = u.user_id) AS total_evaluations,
                       (SELECT COUNT(*) FROM telemetry_evaluations e WHERE e.agent_id = u.agent_id AND e.user_id = u.user_id AND e.severity_level IN ('WARNING', 'CRITICAL')) AS escalated_count
                FROM users_profile u
                ORDER BY u.agent_id ASC, u.user_id ASC
                """
            ).fetchall()
    return [dict(r) for r in rows]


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
                   e.is_baseline_seed, e.created_at,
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
            "SELECT * FROM users_profile WHERE agent_id = ? ORDER BY user_id ASC",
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
        "users": [dict(u) for u in users],
        "snapshots": parsed_snaps,
    }


def fetch_recent_alerts(limit: int = 20, agent_id: Optional[str] = None, db_path: Path = DB_PATH) -> List[Dict[str, Any]]:
    with _db_lock, get_connection(db_path) as conn:
        if agent_id and agent_id.strip():
            rows = conn.execute(
                """
                SELECT a.alert_id, a.evaluation_id, a.agent_id, a.user_id, a.severity_level, a.risk_score,
                       a.target_channel, a.delivery_status, a.triage_status, a.analyst_notes,
                       a.ai_explanation_text, a.triaged_at, a.message_preview, a.created_at,
                       e.os_type, e.detection_source, e.forensic_evidence_json, e.features_payload_json
                FROM incident_alerts a
                LEFT JOIN telemetry_evaluations e ON a.evaluation_id = e.evaluation_id
                WHERE a.agent_id = ?
                ORDER BY a.alert_id DESC
                LIMIT ?
                """,
                (agent_id.strip(), limit),
            ).fetchall()
        else:
            rows = conn.execute(
                """
                SELECT a.alert_id, a.evaluation_id, a.agent_id, a.user_id, a.severity_level, a.risk_score,
                       a.target_channel, a.delivery_status, a.triage_status, a.analyst_notes,
                       a.ai_explanation_text, a.triaged_at, a.message_preview, a.created_at,
                       e.os_type, e.detection_source, e.forensic_evidence_json, e.features_payload_json
                FROM incident_alerts a
                LEFT JOIN telemetry_evaluations e ON a.evaluation_id = e.evaluation_id
                ORDER BY a.alert_id DESC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()

    out = []
    for r in rows:
        d = dict(r)
        raw_fe = d.pop("forensic_evidence_json", None)
        raw_feats = d.pop("features_payload_json", None)
        d["forensic_evidence"] = json.loads(raw_fe) if raw_fe else {"sample_command_lines": [], "triggered_wazuh_rules": []}
        feats = json.loads(raw_feats) if raw_feats else {}
        d["mitre_techniques"] = map_forensic_to_mitre(
            d["forensic_evidence"], feats, d.get("severity_level", ""), os_type=d.get("os_type", "windows")
        )
        out.append(d)
    return out
