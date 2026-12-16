"""
TAHAP 1 (v3.0): Kerangka Awal Cold-Start Baseline Lifecycle Engine & Context-Aware Sanitization Gate.
Mengelola transisi NEW -> PROFILING -> MATURE per (agent_id, user_id), mengkarantina window
mencurigakan agar tidak meracuni baseline, dan merekam snapshot harian ke agent_baseline_snapshots.
"""

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
import numpy as np

from backend.database import (
    DB_PATH,
    _db_lock,
    get_connection,
    is_system_security_bucket,
    recompute_agent_baseline_status,
)
from backend.rules_registry import rules_registry

CRITICAL_WAZUH_RULES = {
    "5404", "5405", "5551", "5712", "5763",
    "60109", "60122", "92032", "92039", "92041",
}

MIN_CLEAN_WINDOWS_FOR_MATURE = 50
MIN_STABLE_DAYS_FOR_MATURE = 3
DELTA_P95_EPSILON = 0.05
TAU_FLOOR = 0.05


def extract_critical_wazuh_rules(
    triggered_rules: List[str],
    failed_val: float,
    bf_threshold: float,
    has_failed_context: bool = True,
) -> List[str]:
    """Menyaring rule Wazuh kritikal aktif (mengecualikan rule 60122 bila masih di bawah ambang brute force)."""
    matched_critical_rules: List[str] = []
    for r in triggered_rules:
        r_str = str(r)
        matched_codes = [code for code in CRITICAL_WAZUH_RULES if code in r_str]
        if not matched_codes:
            continue
        # 1x-2x salah ketik password (rule 60122) di bawah ambang brute force tidak mengkarantina baseline
        if matched_codes == ["60122"] and has_failed_context and failed_val < bf_threshold:
            continue
        matched_critical_rules.append(r_str)
    return matched_critical_rules


def evaluate_sanitization_gate(
    ensemble_score: float,
    xgb_score: float,
    severity_level: str,
    mitre_techniques: List[Dict[str, Any]],
    forensic_dict: Optional[Dict[str, Any]],
    features_dict: Optional[Dict[str, Any]] = None,
) -> Tuple[bool, List[str]]:
    """
    Context-Aware Sanitization Gate:
    Memblokir jendela mencurigakan agar tidak masuk ke perhitungan baseline (anti-poisoning).
    Karena pemeta MITRE bersifat kontekstual (Tahap 0), aktivitas normal seperti backup tar standar
    atau curl -I serta 1x salah ketik password (60122 di bawah ambang brute force) tidak memicu karantina palsu.
    """
    reasons: List[str] = []
    if mitre_techniques:
        ids = ",".join(str(m.get("technique_id", "")) for m in mitre_techniques)
        reasons.append(f"MITRE_MATCH({ids})")

    if float(xgb_score) >= 50.0:
        reasons.append(f"XGB_SIGNATURE({xgb_score:.2f}>=50.0)")

    sev = str(severity_level or "NORMAL").upper()
    if float(ensemble_score) >= 65.0 or sev in {"NOTICE", "WARNING", "CRITICAL"}:
        reasons.append(f"ELEVATED_RISK({sev}:{ensemble_score:.2f})")

    fe = forensic_dict or {}
    feats = features_dict or {}
    policies = rules_registry.get_policies()
    bf_threshold = float(policies.get("failed_count_brute_force_threshold", 3))
    auth_ctx = fe.get("auth_context") if isinstance(fe.get("auth_context"), dict) else {}
    failed_val = float(
        feats.get(
            "failed_logon_count",
            feats.get("failed_auth_count", feats.get("failed_count", auth_ctx.get("failed_logons", 0))),
        )
        or 0
    )
    has_failed_context = bool(feats) or ("failed_logons" in auth_ctx)

    triggered_rules = [str(r) for r in (fe.get("triggered_wazuh_rules") or [])]
    matched_critical_rules = extract_critical_wazuh_rules(
        triggered_rules,
        failed_val=failed_val,
        bf_threshold=bf_threshold,
        has_failed_context=has_failed_context,
    )

    if matched_critical_rules:
        reasons.append(f"WAZUH_HIGH_RULE({','.join(matched_critical_rules[:3])})")

    return len(reasons) > 0, reasons


def get_entity_baseline_state(agent_id: str, user_id: str, db_path: Path = DB_PATH) -> str:
    aid = agent_id.strip()
    uid = user_id.strip().lower()
    with _db_lock, get_connection(db_path) as conn:
        row = conn.execute(
            "SELECT baseline_status FROM users_profile WHERE agent_id = ? AND user_id = ?;",
            (aid, uid),
        ).fetchone()
        if row and row["baseline_status"]:
            return str(row["baseline_status"]).upper()
        ag = conn.execute("SELECT baseline_status FROM agents WHERE agent_id = ?;", (aid,)).fetchone()
        if ag and ag["baseline_status"]:
            return str(ag["baseline_status"]).upper()
    return "NEW"


def update_baseline_lifecycle(
    agent_id: str,
    user_id: str,
    profile_baseline: str,
    window_start: str,
    is_quarantined: bool,
    quarantine_reasons: List[str],
    db_path: Path = DB_PATH,
) -> Dict[str, Any]:
    """
    Memperbarui statistik progres baseline pada users_profile, agent_baseline_snapshots,
    dan status agregat di tabel agents setelah evaluasi tersimpan.
    """
    aid = agent_id.strip()
    uid = user_id.strip().lower()
    snap_date = str(window_start or datetime.now(timezone.utc).isoformat())[:10]
    now_iso = datetime.now(timezone.utc).isoformat()

    with _db_lock, get_connection(db_path) as conn:
        user_row = conn.execute(
            "SELECT baseline_status FROM users_profile WHERE agent_id = ? AND user_id = ?;",
            (aid, uid),
        ).fetchone()
        prev_status = str(user_row["baseline_status"]).upper() if user_row else "NEW"

        # Hitung seluruh window bersih & terkarantina untuk entitas (agent_id, user_id)
        eval_rows = conn.execute(
            """
            SELECT window_start, if_raw_score, ensemble_risk_score, is_quarantined
            FROM telemetry_evaluations
            WHERE agent_id = ? AND user_id = ?
            ORDER BY window_start ASC;
            """,
            (aid, uid),
        ).fetchall()

        clean_rows = [r for r in eval_rows if int(r["is_quarantined"]) == 0]
        quarantined_cnt = sum(1 for r in eval_rows if int(r["is_quarantined"]) == 1)

        if is_system_security_bucket(uid):
            # Bucket kegagalan auth (__unauthenticated_ssh__ / __unauthenticated_win__) tidak pernah membangun
            # baseline staf normal maupun menghalangi transisi MATURE pada level host.
            conn.execute(
                """
                UPDATE users_profile
                SET baseline_status = 'NEW', clean_window_count = 0, quarantined_window_count = ?,
                    observation_days = 0, updated_at = ?
                WHERE agent_id = ? AND user_id = ?;
                """,
                (quarantined_cnt, now_iso, aid, uid),
            )
            agent_bstatus = recompute_agent_baseline_status(conn, aid, now_iso)
            conn.commit()
            return {
                "agent_id": aid,
                "user_id": uid,
                "entity_baseline_status": "NEW",
                "agent_baseline_status": agent_bstatus,
                "clean_window_count": 0,
                "quarantined_window_count": quarantined_cnt,
                "observation_days": 0,
                "target_clean_windows": MIN_CLEAN_WINDOWS_FOR_MATURE,
                "progress_pct": 0.0,
                "delta_p95": None,
                "quarantined_this_window": is_quarantined,
                "quarantine_reasons": quarantine_reasons,
                "is_security_bucket": True,
            }

        clean_cnt = len(clean_rows)
        obs_dates = sorted({str(r["window_start"])[:10] for r in clean_rows})
        obs_days = len(obs_dates)

        # Hitung persentil skor komposit mentah IF (atau skor fallback > 0) untuk konvergensi bebas pembagian nol
        raw_vals = [float(r["if_raw_score"]) for r in clean_rows if float(r["if_raw_score"]) > 0.0]
        if not raw_vals and clean_rows:
            raw_vals = [max(TAU_FLOOR, float(r["ensemble_risk_score"]) / 100.0) for r in clean_rows]

        p90 = round(float(np.percentile(raw_vals, 90)), 6) if raw_vals else None
        p95 = round(float(np.percentile(raw_vals, 95)), 6) if raw_vals else None
        p99 = round(float(np.percentile(raw_vals, 99)), 6) if raw_vals else None

        # Ambil P95 snapshot hari sebelumnya untuk menghitung delta_p95 bebas pembagian nol
        prev_snap = conn.execute(
            """
            SELECT p95_score FROM agent_baseline_snapshots
            WHERE agent_id = ? AND user_id = ? AND snapshot_date < ?
            ORDER BY snapshot_date DESC LIMIT 1;
            """,
            (aid, uid, snap_date),
        ).fetchone()

        delta_p95: Optional[float] = None
        if p95 is not None and prev_snap and prev_snap["p95_score"] is not None:
            prev_p95 = float(prev_snap["p95_score"])
            delta_p95 = round(abs(p95 - prev_p95) / max(prev_p95, TAU_FLOOR), 6)

        # Cek kestabilan 3 hari berturut-turut pada snapshot sebelumnya
        recent_deltas = conn.execute(
            """
            SELECT delta_p95 FROM agent_baseline_snapshots
            WHERE agent_id = ? AND user_id = ? AND snapshot_date < ?
            ORDER BY snapshot_date DESC LIMIT 2;
            """,
            (aid, uid, snap_date),
        ).fetchall()
        stable_streak = 0
        if delta_p95 is not None and delta_p95 < DELTA_P95_EPSILON:
            stable_streak = 1
            for rd in recent_deltas:
                if rd["delta_p95"] is not None and float(rd["delta_p95"]) < DELTA_P95_EPSILON:
                    stable_streak += 1
                else:
                    break

        # Transisi State Machine: NEW -> PROFILING -> MATURE
        if prev_status == "MATURE":
            new_status = "MATURE"
        elif clean_cnt == 0:
            new_status = "NEW"
        elif (
            clean_cnt >= MIN_CLEAN_WINDOWS_FOR_MATURE
            and obs_days >= MIN_STABLE_DAYS_FOR_MATURE
            and stable_streak >= MIN_STABLE_DAYS_FOR_MATURE
        ):
            new_status = "MATURE"
        else:
            new_status = "PROFILING"

        day_index = max(1, obs_days)
        stats_payload = {
            "min_clean_windows_target": MIN_CLEAN_WINDOWS_FOR_MATURE,
            "stable_days_streak": stable_streak,
            "progress_pct": round(min(100.0, (clean_cnt / MIN_CLEAN_WINDOWS_FOR_MATURE) * 100.0), 1),
        }

        conn.execute(
            """
            UPDATE users_profile
            SET baseline_status = ?, clean_window_count = ?, quarantined_window_count = ?,
                observation_days = ?, updated_at = ?
            WHERE agent_id = ? AND user_id = ?;
            """,
            (new_status, clean_cnt, quarantined_cnt, obs_days, now_iso, aid, uid),
        )

        conn.execute(
            """
            INSERT INTO agent_baseline_snapshots (
                agent_id, user_id, profile_baseline, day_index, snapshot_date,
                clean_window_count, quarantined_count, p90_score, p95_score, p99_score,
                delta_p95, jsd_score, baseline_status, stats_json, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, ?, ?, ?)
            ON CONFLICT(agent_id, user_id, snapshot_date) DO UPDATE SET
                profile_baseline = excluded.profile_baseline,
                day_index = excluded.day_index,
                clean_window_count = excluded.clean_window_count,
                quarantined_count = excluded.quarantined_count,
                p90_score = excluded.p90_score,
                p95_score = excluded.p95_score,
                p99_score = excluded.p99_score,
                delta_p95 = excluded.delta_p95,
                baseline_status = excluded.baseline_status,
                stats_json = excluded.stats_json,
                created_at = excluded.created_at;
            """,
            (
                aid, uid, profile_baseline, day_index, snap_date,
                clean_cnt, quarantined_cnt, p90, p95, p99,
                delta_p95, new_status, json.dumps(stats_payload), now_iso,
            ),
        )

        # Agregasi status baseline pada level agent (mengecualikan bucket gagal autentikasi sistem)
        agent_bstatus = recompute_agent_baseline_status(conn, aid, now_iso)
        conn.commit()

    return {
        "agent_id": aid,
        "user_id": uid,
        "entity_baseline_status": new_status,
        "agent_baseline_status": agent_bstatus,
        "clean_window_count": clean_cnt,
        "quarantined_window_count": quarantined_cnt,
        "observation_days": obs_days,
        "target_clean_windows": MIN_CLEAN_WINDOWS_FOR_MATURE,
        "progress_pct": stats_payload["progress_pct"],
        "delta_p95": delta_p95,
        "quarantined_this_window": is_quarantined,
        "quarantine_reasons": quarantine_reasons,
    }
