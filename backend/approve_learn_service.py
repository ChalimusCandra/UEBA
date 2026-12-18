"""
TAHAP 4A (v3.0): Layanan Approve & Learn (Scoped Allowlist + Entity Learned Profiles).
Mematuhi 5 Pagar Pengaman Anti-Poisoning:
1. Autentikasi RBAC Server-Side (JWT via get_current_soc_actor; mengabaikan reviewed_by klien).
2. Hard MITRE & Critical Rule Non-Bypassable Guardrail.
3. Scoped Criteria minimal 3 atribut spesifik tanpa wildcard + derivasi deterministik time_context.
4. Larangan release_quarantine pada jendela jam berjalan (window_end > now_utc).
5. Transparansi & Reversibilitas penuh (TTL 30/90h, ETag bulk sync, 1-Click Rollback, Audit Trail).
"""

import json
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from fastapi import HTTPException, status

from backend.baseline_lifecycle import update_baseline_lifecycle
from backend.database import (
    DB_PATH,
    _db_lock,
    bump_learned_policy_etag,
    fetch_evaluation_by_id,
    get_connection,
    get_learned_policy_etag,
    init_db,
    insert_audit_log,
)
from backend.inference_engine import (
    check_hard_mitre_guard,
    derive_deterministic_time_context,
)
from backend.rules_registry import rules_registry
from backend.schemas import ApproveAndLearnRequest


def _parse_iso_utc(raw_ts: Optional[str]) -> Optional[datetime]:
    clean = str(raw_ts or "").strip()
    if not clean:
        return None
    iso = clean[:-1] + "+00:00" if clean.endswith(("Z", "z")) else clean
    try:
        dt = datetime.fromisoformat(iso)
    except ValueError:
        try:
            dt = datetime.strptime(clean[:19], "%Y-%m-%d %H:%M:%S")
        except ValueError:
            return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _normalize_str_list(items: Any, lower: bool = True) -> List[str]:
    out: List[str] = []
    seen = set()
    for raw in items or []:
        val = str(raw or "").strip()
        if lower:
            val = val.lower()
        if val and val not in seen:
            seen.add(val)
            out.append(val)
    return out


def _recompute_entity_learned_unions(rule_map: Dict[str, Any]) -> Dict[str, List[str]]:
    procs = set()
    cmds = set()
    ips = set()
    pairs = set()
    for entry in (rule_map or {}).values():
        if not isinstance(entry, dict) or not entry.get("active", True):
            continue
        procs.update(_normalize_str_list(entry.get("processes"), lower=True))
        cmds.update(_normalize_str_list(entry.get("commands"), lower=False))
        ips.update(_normalize_str_list(entry.get("source_ips"), lower=True))
        pairs.update(_normalize_str_list(entry.get("parent_child_pairs"), lower=True))
    return {
        "processes": sorted(procs),
        "commands": sorted(cmds),
        "source_ips": sorted(ips),
        "parent_child_pairs": sorted(pairs),
    }


def _apply_rule_items_to_entity_profile(
    conn,
    agent_id: str,
    user_id: str,
    os_type: str,
    rule_id: str,
    learn_items: Optional[Dict[str, List[str]]],
    active: bool,
    remove_rule: bool,
    increment_fp: bool,
    drift_threshold: int,
    now_iso: str,
) -> None:
    """Memperbarui atau mencabut kontribusi 1 rule_id pada entity_learned_profiles secara idempoten."""
    row = conn.execute(
        "SELECT * FROM entity_learned_profiles WHERE agent_id = ? AND user_id = ?;",
        (agent_id, user_id),
    ).fetchone()
    if row is None and remove_rule:
        return

    if row is None:
        rule_map: Dict[str, Any] = {}
        fp_count = 0
        drift_rec = 0
    else:
        try:
            rule_map = json.loads(row["learned_from_rule_ids_json"] or "{}")
            if not isinstance(rule_map, dict):
                rule_map = {}
        except Exception:
            rule_map = {}
        fp_count = int(row["fp_count_rolling_30d"] or 0)
        drift_rec = int(row["drift_recommended"] or 0)

    if remove_rule:
        rule_map.pop(rule_id, None)
    elif learn_items is not None:
        rule_map[rule_id] = {
            "active": bool(active),
            "processes": _normalize_str_list(learn_items.get("processes"), lower=True),
            "commands": _normalize_str_list(learn_items.get("commands"), lower=False),
            "source_ips": _normalize_str_list(learn_items.get("source_ips"), lower=True),
            "parent_child_pairs": _normalize_str_list(learn_items.get("parent_child_pairs"), lower=True),
        }
    elif rule_id in rule_map and isinstance(rule_map[rule_id], dict):
        rule_map[rule_id]["active"] = bool(active)

    unions = _recompute_entity_learned_unions(rule_map)

    if increment_fp:
        cutoff_30d = (datetime.now(timezone.utc) - timedelta(days=30)).isoformat()
        cutoff_14d = (datetime.now(timezone.utc) - timedelta(days=14)).isoformat()
        fp_30d = int(
            conn.execute(
                """
                SELECT COUNT(*) FROM scoped_allowlist_rules
                WHERE agent_id = ? AND (user_id = ? OR user_id IS NULL)
                  AND created_at >= ?
                """,
                (agent_id, user_id, cutoff_30d),
            ).fetchone()[0]
        )
        fp_14d = int(
            conn.execute(
                """
                SELECT COUNT(*) FROM scoped_allowlist_rules
                WHERE agent_id = ? AND (user_id = ? OR user_id IS NULL)
                  AND created_at >= ?
                """,
                (agent_id, user_id, cutoff_14d),
            ).fetchone()[0]
        )
        fp_count = max(fp_count, fp_30d)
        drift_rec = 1 if fp_14d >= max(1, int(drift_threshold)) else drift_rec

    conn.execute(
        """
        INSERT INTO entity_learned_profiles (
            agent_id, user_id, os_type,
            learned_processes_json, learned_commands_json,
            learned_source_ips_json, learned_parent_child_json,
            learned_from_rule_ids_json, fp_count_rolling_30d,
            drift_recommended, last_learned_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(agent_id, user_id) DO UPDATE SET
            os_type = excluded.os_type,
            learned_processes_json = excluded.learned_processes_json,
            learned_commands_json = excluded.learned_commands_json,
            learned_source_ips_json = excluded.learned_source_ips_json,
            learned_parent_child_json = excluded.learned_parent_child_json,
            learned_from_rule_ids_json = excluded.learned_from_rule_ids_json,
            fp_count_rolling_30d = excluded.fp_count_rolling_30d,
            drift_recommended = excluded.drift_recommended,
            last_learned_at = excluded.last_learned_at
        """,
        (
            agent_id,
            user_id,
            os_type,
            json.dumps(unions["processes"], ensure_ascii=False),
            json.dumps(unions["commands"], ensure_ascii=False),
            json.dumps(unions["source_ips"], ensure_ascii=False),
            json.dumps(unions["parent_child_pairs"], ensure_ascii=False),
            json.dumps(rule_map, ensure_ascii=False),
            fp_count,
            drift_rec,
            now_iso,
        ),
    )


def _sync_rule_into_learned_profiles(
    conn,
    rule_row: Dict[str, Any],
    learn_items: Optional[Dict[str, List[str]]],
    active: bool,
    remove_rule: bool,
    increment_fp: bool,
    drift_threshold: int,
    now_iso: str,
) -> None:
    aid = str(rule_row["agent_id"]).strip()
    os_t = str(rule_row["os_type"]).strip().lower()
    rid = str(rule_row["rule_id"]).strip()
    scope = str(rule_row["rule_scope"]).strip()

    target_users: List[str] = []
    if scope == "entity_only" and rule_row.get("user_id"):
        target_users = [str(rule_row["user_id"]).strip().lower()]
    elif scope == "profile_policy" and rule_row.get("profile_baseline"):
        u_rows = conn.execute(
            "SELECT user_id FROM users_profile WHERE agent_id = ? AND profile_baseline = ?;",
            (aid, str(rule_row["profile_baseline"]).strip()),
        ).fetchall()
        target_users = [str(r["user_id"]).strip().lower() for r in u_rows]

    # Saat rollback/toggle, bersihkan pula entri mana pun yang masih mereferensikan rule_id tersebut
    if remove_rule or not active:
        ref_rows = conn.execute(
            "SELECT agent_id, user_id FROM entity_learned_profiles WHERE agent_id = ?;",
            (aid,),
        ).fetchall()
        for rr in ref_rows:
            uid_cand = str(rr["user_id"]).strip().lower()
            if uid_cand not in target_users:
                target_users.append(uid_cand)

    for uid in target_users:
        _apply_rule_items_to_entity_profile(
            conn=conn,
            agent_id=aid,
            user_id=uid,
            os_type=os_t,
            rule_id=rid,
            learn_items=learn_items,
            active=active,
            remove_rule=remove_rule,
            increment_fp=increment_fp,
            drift_threshold=drift_threshold,
            now_iso=now_iso,
        )


def expire_stale_allowlist_rules(db_path: Optional[Path] = None) -> int:
    """Menonaktifkan aturan Scoped Allowlist yang melewati expires_at dan membersihkan learned profiles."""
    target_db = db_path or DB_PATH
    init_db(target_db)
    now_iso = datetime.now(timezone.utc).replace(microsecond=0).isoformat()
    policy = rules_registry.get_approve_and_learn_policy()
    drift_th = int(policy.get("drift_fp_threshold_14d", 5))
    expired_ids: List[str] = []

    with _db_lock, get_connection(target_db) as conn:
        rows = conn.execute(
            """
            SELECT * FROM scoped_allowlist_rules
            WHERE is_active = 1 AND rolled_back_at IS NULL AND expires_at <= ?
            """,
            (now_iso,),
        ).fetchall()
        if not rows:
            return 0
        for r in rows:
            rd = dict(r)
            expired_ids.append(str(rd["rule_id"]))
            conn.execute(
                "UPDATE scoped_allowlist_rules SET is_active = 0 WHERE rule_id = ?;",
                (rd["rule_id"],),
            )
            _sync_rule_into_learned_profiles(
                conn=conn,
                rule_row=rd,
                learn_items=None,
                active=False,
                remove_rule=False,
                increment_fp=False,
                drift_threshold=drift_th,
                now_iso=now_iso,
            )
        bump_learned_policy_etag(conn, "ttl_expiry", now_iso)
        conn.commit()

    if expired_ids:
        insert_audit_log(
            actor="system_ttl_cleaner",
            action="EXPIRE_ALLOWLIST_RULES",
            target=",".join(expired_ids[:5]),
            summary=f"{len(expired_ids)} aturan Scoped Allowlist kedaluwarsa otomatis dan dinonaktifkan.",
            details={"expired_rule_ids": expired_ids},
            db_path=target_db,
        )
    return len(expired_ids)


def _format_rule_row(row: Any, now_utc: datetime, actor_info: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    d = dict(row)
    try:
        criteria = json.loads(d.pop("match_criteria_json", "{}") or "{}")
    except Exception:
        criteria = {}
    d["match_criteria"] = criteria
    d["is_active"] = bool(d.get("is_active", 0))
    exp_dt = _parse_iso_utc(d.get("expires_at"))
    is_expired = bool(exp_dt is not None and exp_dt <= now_utc)
    if d.get("rolled_back_at"):
        eff_status = "ROLLED_BACK"
    elif is_expired:
        eff_status = "EXPIRED"
    elif d["is_active"]:
        eff_status = "ACTIVE"
    else:
        eff_status = "DISABLED"
    d["effective_status"] = eff_status
    d["remaining_ttl_days"] = (
        max(0, int((exp_dt - now_utc).total_seconds() // 86400))
        if exp_dt is not None and exp_dt > now_utc
        else 0
    )
    if actor_info is not None:
        role = str(actor_info.get("role") or "")
        actor = str(actor_info.get("actor") or "").lower()
        d["can_manage"] = bool(
            role == "super_admin"
            or (
                role == "soc_analyst"
                and d.get("rule_scope") == "entity_only"
                and str(d.get("created_by") or "").lower() == actor
            )
        )
    return d


def get_active_allowlist_rules_for_eval(
    agent_id: str,
    user_id: str,
    profile_baseline: str,
    db_path: Optional[Path] = None,
) -> List[Dict[str, Any]]:
    target_db = db_path or DB_PATH
    expire_stale_allowlist_rules(target_db)
    now_utc = datetime.now(timezone.utc)
    now_iso = now_utc.replace(microsecond=0).isoformat()
    aid = str(agent_id or "").strip()
    uid = str(user_id or "").strip().lower()
    prof = str(profile_baseline or "").strip()
    with _db_lock, get_connection(target_db) as conn:
        rows = conn.execute(
            """
            SELECT * FROM scoped_allowlist_rules
            WHERE is_active = 1
              AND rolled_back_at IS NULL
              AND expires_at > ?
              AND agent_id = ?
              AND (
                  (rule_scope = 'entity_only' AND LOWER(user_id) = ?)
                  OR
                  (rule_scope = 'profile_policy' AND (profile_baseline = ? OR profile_baseline IS NULL))
              )
            ORDER BY CASE WHEN rule_scope = 'entity_only' THEN 0 ELSE 1 END ASC, created_at DESC
            """,
            (now_iso, aid, uid, prof),
        ).fetchall()
    return [_format_rule_row(r, now_utc) for r in rows]


def get_agent_timezone(agent_id: str, db_path: Optional[Path] = None) -> str:
    """Mengambil timezone terdaftar milik agent dari SQLite (fallback Asia/Makassar)."""
    target_db = db_path or DB_PATH
    with _db_lock, get_connection(target_db) as conn:
        row = conn.execute(
            "SELECT timezone FROM agents WHERE agent_id = ? LIMIT 1;",
            (str(agent_id or "").strip(),),
        ).fetchone()
    if row and row["timezone"]:
        return str(row["timezone"]).strip() or "Asia/Makassar"
    return "Asia/Makassar"


def increment_allowlist_rule_hit(rule_id: str, db_path: Optional[Path] = None) -> None:
    target_db = db_path or DB_PATH
    now_iso = datetime.now(timezone.utc).replace(microsecond=0).isoformat()
    with _db_lock, get_connection(target_db) as conn:
        conn.execute(
            """
            UPDATE scoped_allowlist_rules
            SET hit_count = hit_count + 1, last_hit_at = ?
            WHERE rule_id = ? AND is_active = 1
            """,
            (now_iso, str(rule_id).strip()),
        )
        conn.commit()


def _derive_default_learn_items(
    criteria: Dict[str, Any],
    payload: ApproveAndLearnRequest,
) -> Dict[str, List[str]]:
    learn = payload.learn_to_entity_profile
    procs = _normalize_str_list(learn.processes if learn else [], lower=True)
    cmds = _normalize_str_list(learn.commands if learn else [], lower=False)
    ips = _normalize_str_list(learn.source_ips if learn else [], lower=True)
    pairs = _normalize_str_list(learn.parent_child_pairs if learn else [], lower=True)

    if criteria.get("process_name") and criteria["process_name"].lower() not in procs:
        procs.append(criteria["process_name"].lower())
    if criteria.get("command_pattern") and criteria["command_pattern"] not in cmds:
        cmds.append(criteria["command_pattern"])
    if criteria.get("source_ip") and criteria["source_ip"].lower() not in ips:
        ips.append(criteria["source_ip"].lower())
    if criteria.get("parent_process") and criteria.get("process_name"):
        pair = f"{criteria['parent_process'].lower()}->{criteria['process_name'].lower()}"
        if pair not in pairs:
            pairs.append(pair)

    return {
        "processes": procs,
        "commands": cmds,
        "source_ips": ips,
        "parent_child_pairs": pairs,
    }


def execute_approve_and_learn(
    evaluation_id: str,
    payload: ApproveAndLearnRequest,
    actor_info: Dict[str, Any],
    db_path: Optional[Path] = None,
) -> Dict[str, Any]:
    """Menjalankan 5 Pagar Pengaman & 3 jalur pembelajaran Approve & Learn secara atomik."""
    target_db = db_path or DB_PATH
    init_db(target_db)
    expire_stale_allowlist_rules(target_db)

    eval_row = fetch_evaluation_by_id(evaluation_id, db_path=target_db)
    if eval_row is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Evaluation ID '{evaluation_id}' tidak ditemukan.",
        )

    actor = str(actor_info.get("actor") or "soc_user").strip().lower()
    role = str(actor_info.get("role") or "").strip()
    policy = rules_registry.get_approve_and_learn_policy()
    max_ttl_soc = int(policy.get("max_ttl_days_soc_analyst", 30))
    max_ttl_super = int(policy.get("max_ttl_days_super_admin", 90))
    drift_th = int(policy.get("drift_fp_threshold_14d", 5))

    eval_agent = str(eval_row["agent_id"]).strip()
    eval_user = str(eval_row["user_id"]).strip().lower()
    eval_prof = str(eval_row.get("profile_baseline") or "").strip()
    eval_os = str(eval_row.get("os_type") or "windows").strip().lower()
    crit = payload.match_criteria

    # Pagar 1: Validasi RBAC server-side (JWT)
    if role not in {"soc_analyst", "super_admin"}:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Forbidden: Peran Anda tidak diizinkan menjalankan Approve & Learn.",
        )
    if role == "soc_analyst":
        if payload.rule_scope != "entity_only":
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Forbidden: soc_analyst hanya diizinkan membuat aturan scope entity_only.",
            )
        if payload.ttl_days > max_ttl_soc:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Forbidden: TTL maksimal untuk soc_analyst adalah {max_ttl_soc} hari.",
            )
        if crit.agent_id != eval_agent:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Forbidden: agent_id pada match_criteria wajib cocok dengan event terkait.",
            )
        if not crit.user_id or crit.user_id.lower() != eval_user:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Forbidden: soc_analyst hanya boleh mengikat aturan ke user_id pada event terkait.",
            )
    else:
        if payload.ttl_days > max_ttl_super:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"TTL melebihi batas maksimal ({max_ttl_super} hari).",
            )
        if crit.agent_id != eval_agent:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="agent_id pada match_criteria wajib cocok dengan agent evaluasi.",
            )

    # Pagar 2: Hard MITRE & Critical Rule Non-Bypassable Guard
    has_hard, hard_reasons = check_hard_mitre_guard(
        mitre_techniques=eval_row.get("mitre_techniques"),
        forensic_evidence=eval_row.get("forensic_evidence"),
        features_dict=eval_row.get("features"),
        os_type=eval_os,
    )
    if has_hard:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Ditolak oleh Hard MITRE Guardrail (anti-poisoning): {', '.join(hard_reasons)}",
        )

    # Pagar 3: Pengaman Open-Bucket pada release_quarantine
    now_utc = datetime.now(timezone.utc)
    now_iso = now_utc.replace(microsecond=0).isoformat()
    win_end_dt = _parse_iso_utc(eval_row.get("window_end"))
    if payload.release_quarantine:
        if win_end_dt is None or win_end_dt > now_utc:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="release_quarantine=true ditolak: jendela evaluasi masih berjalan (window_end > now_utc). Tunggu jendela jam ini selesai.",
            )

    # Pagar 4: Susun Match Criteria terstruktur + derivasi deterministik time_context
    criteria_dict: Dict[str, Any] = {"agent_id": eval_agent}
    target_user_id: Optional[str] = None
    target_profile: Optional[str] = None

    if payload.rule_scope == "entity_only":
        target_user_id = (crit.user_id or eval_user).strip().lower()
        criteria_dict["user_id"] = target_user_id
        if crit.profile_baseline:
            criteria_dict["profile_baseline"] = crit.profile_baseline
            target_profile = crit.profile_baseline
    else:
        target_profile = str(crit.profile_baseline or eval_prof or ("Linux_Standard_User" if eval_os == "linux" else "General_Staff"))
        criteria_dict["profile_baseline"] = target_profile
        target_user_id = None

    for opt_k in ("process_name", "command_pattern", "parent_process", "target_path_prefix", "source_ip", "detection_source"):
        val = getattr(crit, opt_k, None)
        if val:
            criteria_dict[opt_k] = val

    if payload.bind_time_context or crit.time_context is not None:
        criteria_dict["time_context"] = derive_deterministic_time_context(
            window_start=eval_row.get("window_start"),
            timezone_name=str(eval_row.get("agent_timezone") or "Asia/Makassar"),
        )

    attr_count = sum(1 for v in criteria_dict.values() if v)
    min_attrs = int(policy.get("min_criteria_attributes", 3))
    if attr_count < min_attrs:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=f"Scoped Allowlist wajib mengikat minimal {min_attrs} atribut spesifik.",
        )

    learn_items = _derive_default_learn_items(criteria_dict, payload)
    rule_id = f"alr-{now_utc:%Y%m%d}-{uuid.uuid4().hex[:6]}"
    expires_at = (now_utc + timedelta(days=int(payload.ttl_days))).replace(microsecond=0).isoformat()
    clean_notes = payload.analyst_notes.strip()

    quarantine_released = False
    with _db_lock, get_connection(target_db) as conn:
        if payload.release_quarantine and bool(eval_row.get("is_quarantined")):
            conn.execute(
                """
                UPDATE telemetry_evaluations
                SET triage_status = ?, analyst_notes = ?, reviewed_by = ?, reviewed_at = ?,
                    is_quarantined = 0, quarantine_overridden = 1
                WHERE evaluation_id = ?
                """,
                (payload.triage_status, clean_notes, actor, now_iso, evaluation_id),
            )
            quarantine_released = True
        else:
            conn.execute(
                """
                UPDATE telemetry_evaluations
                SET triage_status = ?, analyst_notes = ?, reviewed_by = ?, reviewed_at = ?
                WHERE evaluation_id = ?
                """,
                (payload.triage_status, clean_notes, actor, now_iso, evaluation_id),
            )

        if eval_row.get("latest_alert_id"):
            conn.execute(
                """
                UPDATE incident_alerts
                SET triage_status = ?, analyst_notes = ?, triaged_at = ?
                WHERE alert_id = ?
                """,
                (payload.triage_status, clean_notes, now_iso, int(eval_row["latest_alert_id"])),
            )

        conn.execute(
            """
            INSERT INTO scoped_allowlist_rules (
                rule_id, source_evaluation_id, os_type, agent_id, user_id,
                profile_baseline, rule_scope, match_criteria_json, action_mode,
                reason_notes, created_by, created_role, created_at, expires_at,
                is_active, hit_count
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, 0)
            """,
            (
                rule_id,
                evaluation_id,
                eval_os,
                eval_agent,
                target_user_id,
                target_profile,
                payload.rule_scope,
                json.dumps(criteria_dict, ensure_ascii=False),
                payload.action_mode,
                clean_notes,
                actor,
                role,
                now_iso,
                expires_at,
            ),
        )

        rule_row = {
            "rule_id": rule_id,
            "agent_id": eval_agent,
            "user_id": target_user_id,
            "profile_baseline": target_profile,
            "os_type": eval_os,
            "rule_scope": payload.rule_scope,
        }
        _sync_rule_into_learned_profiles(
            conn=conn,
            rule_row=rule_row,
            learn_items=learn_items,
            active=True,
            remove_rule=False,
            increment_fp=True,
            drift_threshold=drift_th,
            now_iso=now_iso,
        )
        new_etag = bump_learned_policy_etag(conn, actor, now_iso)
        conn.commit()

    baseline_res = None
    if quarantine_released:
        fallback_prof = eval_prof or ("Linux_Standard_User" if eval_os == "linux" else "General_Staff")
        baseline_res = update_baseline_lifecycle(
            agent_id=eval_agent,
            user_id=eval_user,
            profile_baseline=fallback_prof,
            window_start=str(eval_row.get("window_start") or now_iso),
            is_quarantined=False,
            quarantine_reasons=[],
            db_path=target_db,
        )

    target_label = f"{eval_agent}:{target_user_id or target_profile}"
    insert_audit_log(
        actor=actor,
        action="APPROVE_AND_LEARN",
        target=target_label,
        summary=(
            f"Menyetujui & mempelajari pola ({payload.rule_scope}, TTL={payload.ttl_days}d) "
            f"dari evaluasi {evaluation_id}; release_quarantine={quarantine_released}."
        ),
        details={
            "rule_id": rule_id,
            "evaluation_id": evaluation_id,
            "triage_status": payload.triage_status,
            "rule_scope": payload.rule_scope,
            "action_mode": payload.action_mode,
            "ttl_days": int(payload.ttl_days),
            "expires_at": expires_at,
            "quarantine_released": quarantine_released,
            "match_criteria": criteria_dict,
            "learned_items": learn_items,
            "learned_policies_etag": new_etag,
        },
        db_path=target_db,
    )

    with _db_lock, get_connection(target_db) as conn:
        created_row = conn.execute(
            "SELECT * FROM scoped_allowlist_rules WHERE rule_id = ? LIMIT 1;",
            (rule_id,),
        ).fetchone()

    return {
        "status": "learned",
        "evaluation_id": evaluation_id,
        "triage_status": payload.triage_status,
        "reviewed_by": actor,
        "reviewed_role": role,
        "quarantine_released": quarantine_released,
        "learned_policies_etag": new_etag,
        "baseline_lifecycle": baseline_res,
        "rule": _format_rule_row(created_row, now_utc, actor_info),
    }


def list_allowlist_rules(
    actor_info: Dict[str, Any],
    agent_id: Optional[str] = None,
    user_id: Optional[str] = None,
    active_only: bool = False,
    db_path: Optional[Path] = None,
) -> Dict[str, Any]:
    target_db = db_path or DB_PATH
    init_db(target_db)
    expire_stale_allowlist_rules(target_db)
    now_utc = datetime.now(timezone.utc)

    clauses: List[str] = []
    params: List[Any] = []
    if agent_id and agent_id.strip():
        clauses.append("agent_id = ?")
        params.append(agent_id.strip())
    if user_id and user_id.strip():
        clauses.append("(LOWER(user_id) = ? OR rule_scope = 'profile_policy')")
        params.append(user_id.strip().lower())
    if active_only:
        clauses.append("is_active = 1 AND rolled_back_at IS NULL")

    where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    with _db_lock, get_connection(target_db) as conn:
        rows = conn.execute(
            f"SELECT * FROM scoped_allowlist_rules {where_sql} ORDER BY created_at DESC LIMIT 500;",
            tuple(params),
        ).fetchall()

    items = [_format_rule_row(r, now_utc, actor_info) for r in rows]
    return {
        "total": len(items),
        "learned_policies_etag": get_learned_policy_etag(target_db),
        "rules": items,
    }


def _assert_rule_manage_permission(rule_row: Dict[str, Any], actor_info: Dict[str, Any]) -> None:
    actor = str(actor_info.get("actor") or "").strip().lower()
    role = str(actor_info.get("role") or "").strip()
    if role == "super_admin":
        return
    if role == "soc_analyst":
        if rule_row.get("rule_scope") != "entity_only":
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Forbidden: soc_analyst hanya diizinkan mengelola aturan entity_only.",
            )
        if str(rule_row.get("created_by") or "").strip().lower() != actor:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Forbidden: soc_analyst hanya dapat mengelola aturan yang dibuatnya sendiri.",
            )
        return
    raise HTTPException(
        status_code=status.HTTP_403_FORBIDDEN,
        detail="Forbidden: Peran akun tidak memiliki akses manajemen allowlist.",
    )


def toggle_allowlist_rule(
    rule_id: str,
    actor_info: Dict[str, Any],
    is_active: Optional[bool] = None,
    db_path: Optional[Path] = None,
) -> Dict[str, Any]:
    target_db = db_path or DB_PATH
    init_db(target_db)
    expire_stale_allowlist_rules(target_db)
    now_utc = datetime.now(timezone.utc)
    now_iso = now_utc.replace(microsecond=0).isoformat()
    actor = str(actor_info.get("actor") or "soc_user").strip().lower()
    drift_th = int(rules_registry.get_approve_and_learn_policy().get("drift_fp_threshold_14d", 5))

    with _db_lock, get_connection(target_db) as conn:
        row = conn.execute(
            "SELECT * FROM scoped_allowlist_rules WHERE rule_id = ? LIMIT 1;",
            (rule_id.strip(),),
        ).fetchone()
        if row is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"Rule '{rule_id}' tidak ditemukan.")
        rd = dict(row)
        _assert_rule_manage_permission(rd, actor_info)
        if rd.get("rolled_back_at"):
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Aturan yang sudah di-rollback tidak dapat diaktifkan kembali.")
        exp_dt = _parse_iso_utc(rd.get("expires_at"))
        if exp_dt is not None and exp_dt <= now_utc:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Aturan sudah melewati masa berlaku (TTL kedaluwarsa).")

        new_state = (not bool(rd["is_active"])) if is_active is None else bool(is_active)
        conn.execute(
            "UPDATE scoped_allowlist_rules SET is_active = ? WHERE rule_id = ?;",
            (1 if new_state else 0, rd["rule_id"]),
        )
        _sync_rule_into_learned_profiles(
            conn=conn,
            rule_row=rd,
            learn_items=None,
            active=new_state,
            remove_rule=False,
            increment_fp=False,
            drift_threshold=drift_th,
            now_iso=now_iso,
        )
        new_etag = bump_learned_policy_etag(conn, actor, now_iso)
        conn.commit()
        updated_row = conn.execute(
            "SELECT * FROM scoped_allowlist_rules WHERE rule_id = ? LIMIT 1;",
            (rd["rule_id"],),
        ).fetchone()

    insert_audit_log(
        actor=actor,
        action="TOGGLE_ALLOWLIST_RULE",
        target=str(rd["rule_id"]),
        summary=f"Status aturan allowlist '{rd['rule_id']}' diubah menjadi {'AKTIF' if new_state else 'NONAKTIF'}.",
        details={"rule_id": rd["rule_id"], "is_active": new_state, "learned_policies_etag": new_etag},
        db_path=target_db,
    )
    return {
        "status": "updated",
        "learned_policies_etag": new_etag,
        "rule": _format_rule_row(updated_row, now_utc, actor_info),
    }


def rollback_allowlist_rule(
    rule_id: str,
    actor_info: Dict[str, Any],
    reason: str = "",
    db_path: Optional[Path] = None,
) -> Dict[str, Any]:
    target_db = db_path or DB_PATH
    init_db(target_db)
    now_utc = datetime.now(timezone.utc)
    now_iso = now_utc.replace(microsecond=0).isoformat()
    actor = str(actor_info.get("actor") or "soc_user").strip().lower()
    drift_th = int(rules_registry.get_approve_and_learn_policy().get("drift_fp_threshold_14d", 5))

    with _db_lock, get_connection(target_db) as conn:
        row = conn.execute(
            "SELECT * FROM scoped_allowlist_rules WHERE rule_id = ? LIMIT 1;",
            (rule_id.strip(),),
        ).fetchone()
        if row is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"Rule '{rule_id}' tidak ditemukan.")
        rd = dict(row)
        _assert_rule_manage_permission(rd, actor_info)

        conn.execute(
            """
            UPDATE scoped_allowlist_rules
            SET is_active = 0,
                rolled_back_at = COALESCE(rolled_back_at, ?),
                rolled_back_by = COALESCE(rolled_back_by, ?)
            WHERE rule_id = ?
            """,
            (now_iso, actor, rd["rule_id"]),
        )
        _sync_rule_into_learned_profiles(
            conn=conn,
            rule_row=rd,
            learn_items=None,
            active=False,
            remove_rule=True,
            increment_fp=False,
            drift_threshold=drift_th,
            now_iso=now_iso,
        )
        new_etag = bump_learned_policy_etag(conn, actor, now_iso)
        conn.commit()
        updated_row = conn.execute(
            "SELECT * FROM scoped_allowlist_rules WHERE rule_id = ? LIMIT 1;",
            (rd["rule_id"],),
        ).fetchone()

    insert_audit_log(
        actor=actor,
        action="ROLLBACK_ALLOWLIST_RULE",
        target=str(rd["rule_id"]),
        summary=f"1-Click Rollback dijalankan pada aturan allowlist '{rd['rule_id']}' ({rd['agent_id']}:{rd.get('user_id') or rd.get('profile_baseline')}).",
        details={
            "rule_id": rd["rule_id"],
            "agent_id": rd["agent_id"],
            "user_id": rd.get("user_id"),
            "reason": str(reason or "").strip(),
            "learned_policies_etag": new_etag,
        },
        db_path=target_db,
    )
    return {
        "status": "rolled_back",
        "learned_policies_etag": new_etag,
        "rule": _format_rule_row(updated_row, now_utc, actor_info),
    }


def get_bulk_entity_learned_profiles(db_path: Optional[Path] = None) -> Dict[str, Any]:
    """Mengembalikan seluruh peta entity_learned_profiles aktif dalam 1 panggilan bulk (ber-ETag)."""
    target_db = db_path or DB_PATH
    init_db(target_db)
    expire_stale_allowlist_rules(target_db)
    etag = get_learned_policy_etag(target_db)

    with _db_lock, get_connection(target_db) as conn:
        rows = conn.execute(
            """
            SELECT agent_id, user_id, os_type,
                   learned_processes_json, learned_commands_json,
                   learned_source_ips_json, learned_parent_child_json,
                   fp_count_rolling_30d, drift_recommended, last_learned_at
            FROM entity_learned_profiles
            ORDER BY agent_id ASC, user_id ASC;
            """
        ).fetchall()

    profiles: Dict[str, Dict[str, Any]] = {}
    for r in rows:
        d = dict(r)
        key = f"{d['agent_id']}::{d['user_id']}"
        try:
            procs = json.loads(d["learned_processes_json"] or "[]")
            cmds = json.loads(d["learned_commands_json"] or "[]")
            ips = json.loads(d["learned_source_ips_json"] or "[]")
            pairs = json.loads(d["learned_parent_child_json"] or "[]")
        except Exception:
            procs, cmds, ips, pairs = [], [], [], []
        profiles[key] = {
            "agent_id": d["agent_id"],
            "user_id": d["user_id"],
            "os_type": d["os_type"],
            "learned_processes": procs,
            "learned_commands": cmds,
            "learned_source_ips": ips,
            "learned_parent_child_pairs": pairs,
            "fp_count_rolling_30d": int(d["fp_count_rolling_30d"] or 0),
            "drift_recommended": bool(d["drift_recommended"]),
            "last_learned_at": d["last_learned_at"],
        }

    return {
        "etag": etag,
        "count": len(profiles),
        "profiles": profiles,
    }
