"""
FASE 2 - M2.2 & TAHAP 0 (v3.0): Mesin Inferensi Multi-Model UEBA
(Isolation Forest + XGBoost + 5-Condition Adaptive Gate + Impact-Aware Benign Guard)
yang terintegrasi dengan Dynamic Rules Registry (config/ueba_rules.json).
"""

import copy
import json
import re
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from zoneinfo import ZoneInfo
import joblib
import numpy as np
import pandas as pd
import xgboost as xgb
from xgboost import XGBClassifier

from backend.rules_registry import rules_registry

SYSTEM_ROOT = Path(__file__).resolve().parents[1]
ARTIFACTS_DIR = SYSTEM_ROOT / "artifacts"


def get_feature_impact_tier(feature_name: str, os_type: str = "windows") -> str:
    tiers = rules_registry.get_os_feature_tiers(os_type)
    if feature_name in tiers["high_impact"]:
        return "High-Impact"
    if feature_name in tiers["contextual_amplifier"]:
        return "Contextual Amplifier"
    return "Low-Impact (Benign)"


def get_feature_category(feature_name: str, os_type: str = "windows") -> str:
    tiers = rules_registry.get_os_feature_tiers(os_type)
    return tiers["categories"].get(feature_name, "General")


def build_context_flags(
    features_dict: Optional[Dict[str, Any]],
    mitre_techniques: Optional[List[Dict[str, Any]]],
    severity_level: str,
    ensemble_score: float,
    matched_allowlist_rule_id: Optional[str] = None,
    pre_allowlist_score: Optional[float] = None,
    quarantine_overridden: bool = False,
) -> Dict[str, Any]:
    """Menyusun penanda konteks analitis untuk UI (Statistical Deviation, Allowlist & Low-Volume Context)."""
    policies = rules_registry.get_policies()
    low_vol_th = int(policies.get("low_volume_event_threshold", 10))
    feats = features_dict or {}
    total_ev = int(float(feats.get("total_events", 0) or 0))
    mitre_empty = len(mitre_techniques or []) == 0
    sev = str(severity_level or "NORMAL").upper()
    is_elevated = float(ensemble_score or 0.0) >= 65.0 or sev in {"NOTICE", "WARNING", "CRITICAL"}
    allow_learned = bool(matched_allowlist_rule_id and str(matched_allowlist_rule_id).strip())

    flags: Dict[str, Any] = {
        "statistical_deviation_only": bool(is_elevated and mitre_empty),
        "mitre_signature_empty": mitre_empty,
        "low_volume_ratio_context": bool(0 < total_ev <= low_vol_th),
        "low_volume_threshold": low_vol_th,
        "total_events": total_ev,
        "allowlist_learned": allow_learned,
        "quarantine_overridden": bool(quarantine_overridden),
    }
    if allow_learned:
        flags["matched_allowlist_rule_id"] = str(matched_allowlist_rule_id).strip()
    if pre_allowlist_score is not None:
        flags["pre_allowlist_score"] = round(float(pre_allowlist_score), 2)
    return flags


def _parse_ts_utc_safe(raw_ts: Optional[str]) -> Optional[datetime]:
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


def derive_deterministic_time_context(
    window_start: Optional[str],
    timezone_name: str = "Asia/Makassar",
) -> str:
    """
    Menurunkan time_context secara deterministik di backend dari window_start, timezone agent,
    business_hours_range, dan holiday_dates (tidak mempercayai klaim waktu dari klien).
    """
    policies = rules_registry.get_policies()
    bh_range = policies.get("business_hours_range", [8.0, 17.5])
    bh_start = float(bh_range[0]) if len(bh_range) >= 2 else 8.0
    bh_end = float(bh_range[1]) if len(bh_range) >= 2 else 17.5
    holidays = {str(d).strip() for d in policies.get("holiday_dates", ["2026-12-25"]) if str(d).strip()}

    dt_utc = _parse_ts_utc_safe(window_start) or datetime.now(timezone.utc)
    try:
        tz = ZoneInfo((timezone_name or "Asia/Makassar").strip() or "Asia/Makassar")
    except Exception:
        from datetime import timedelta

        tz = timezone(timedelta(hours=8))
    dt_local = dt_utc.astimezone(tz)

    if dt_local.weekday() >= 5 or dt_local.strftime("%Y-%m-%d") in holidays:
        return "weekend_or_holiday"

    hour_dec = dt_local.hour + (dt_local.minute / 60.0)
    if bh_start <= hour_dec <= bh_end:
        return "business_hours"
    if bh_end < hour_dec < 22.0:
        return "evening_overtime"
    return "late_night"


def _basename_lower(proc: str) -> str:
    return str(proc or "").strip().replace("\\", "/").split("/")[-1].lower()


def _extract_proc_basenames_from_cmds(cmd_lines: List[str]) -> set:
    procs = set()
    for line in cmd_lines:
        txt = str(line or "").strip()
        if not txt:
            continue
        if txt.startswith('"') and '"' in txt[1:]:
            head = txt[1:].split('"', 1)[0]
        else:
            head = txt.split()[0]
        base = _basename_lower(head)
        if base and not base.startswith("["):
            procs.add(base)
    return procs


def check_hard_mitre_guard(
    mitre_techniques: Optional[List[Dict[str, Any]]] = None,
    forensic_evidence: Optional[Dict[str, Any]] = None,
    features_dict: Optional[Dict[str, Any]] = None,
    os_type: str = "windows",
) -> Tuple[bool, List[str]]:
    """
    Memeriksa apakah sebuah evaluasi mengandung indikator Hard MITRE / Critical Rules
    yang dilarang keras dilewati oleh Approve & Learn (anti-baseline poisoning).
    """
    al_policy = rules_registry.get_approve_and_learn_policy()
    op_policy = rules_registry.get_policies()
    non_bypassable = {str(x).strip().upper() for x in al_policy.get("non_bypassable_mitre", [])}
    forbidden_lolbins = [str(x).strip().lower() for x in al_policy.get("forbidden_lolbins", []) if str(x).strip()]
    lolbin_orig_names = {
        str(x).strip().lower()
        for x in (
            al_policy.get("lolbin_original_filenames")
            or [
                "powershell.exe", "pwsh.exe", "certutil.exe", "mshta.exe",
                "bitsadmin.exe", "rundll32.exe", "regsvr32.exe", "installutil.exe",
                "wmic.exe", "cscript.exe", "wscript.exe",
            ]
        )
        if str(x).strip()
    }
    bf_th = float(op_policy.get("failed_count_brute_force_threshold", 3))

    reasons: List[str] = []
    fe = forensic_evidence or {}
    feats = features_dict or {}
    obs_procs = [_basename_lower(p) for p in (fe.get("observed_processes") or []) if str(p).strip()]
    raw_procs_lower = [str(p).strip().lower() for p in (fe.get("observed_processes") or []) if str(p).strip()]
    obs_targets = [str(t).strip().lower() for t in (fe.get("observed_targets") or []) if str(t).strip()]
    obs_orig_fnames = [str(x).strip().lower() for x in (fe.get("observed_original_filenames") or []) if str(x).strip()]
    cmd_lines = [str(c).strip() for c in (fe.get("sample_command_lines") or []) if str(c).strip()]

    # Deteksi indikator hard Tier-1 pada command line (fail-safe untuk pemisahan 2-tier T1059.001).
    # -WindowStyle Hidden berdiri sendiri pada probe lokal bersih AI IDE masuk Tier-2 context_sensitive;
    # hanya mengunci Tier-1 hard apabila berpasangan dengan indikator berbahaya/network cradle/path berisiko.
    _tier1_hard_tokens = (
        "frombase64string", "downloadstring", "invoke-expression",
        "invoke-webrequest", "net.webclient",
        "iex ", "iex(", "|iex",
        "http://", "https://", "mshta", "bitsadmin", "certutil",
        "mimikatz", "procdump", "\\users\\public\\",
    )
    _tier1_hidden_combo_tokens = _tier1_hard_tokens + ("\\temp\\",)
    _iwr_irm_re = re.compile(r"(?i)(?<![a-z0-9_\\/.-])(?:iwr|irm)(?![a-z0-9_.-])")
    _enc_flag_re = re.compile(r"(?i)(?:^|\s)-(?:enc|encodedcommand)(?:\s|$)")
    _hidden_flag_re = re.compile(r"(?i)-w(?:indowstyle)?\s+hidden\b")

    def _cmd_has_tier1_hard(cmd_str: str) -> bool:
        clow = cmd_str.lower()
        has_direct_hard = (
            bool(_enc_flag_re.search(cmd_str))
            or bool(_iwr_irm_re.search(cmd_str))
            or any(tok in clow for tok in _tier1_hard_tokens)
        )
        if has_direct_hard:
            return True
        if _hidden_flag_re.search(cmd_str):
            if any(tok in clow for tok in _tier1_hidden_combo_tokens):
                return True
        return False

    has_tier1_hard_cmd = any(_cmd_has_tier1_hard(cmd) for cmd in cmd_lines)

    # Lapis 1: Non-Bypassable MITRE (pengecualian sempit HANYA T1059.001 dengan guard_tier=context_sensitive)
    for m in mitre_techniques or []:
        if not isinstance(m, dict):
            continue
        tid = str(m.get("technique_id") or "").strip().upper()
        tid_base = tid.split(".")[0]
        m_tier = str(m.get("guard_tier") or "hard").strip().lower()
        if tid and (tid in non_bypassable or tid_base in non_bypassable):
            if tid == "T1059.001" and m_tier == "context_sensitive" and not has_tier1_hard_cmd:
                continue
            reasons.append(f"MITRE:{tid}")

    failed_val = float(
        feats.get("failed_logon_count", feats.get("failed_auth_count", feats.get("failed_count", 0))) or 0
    )
    triggered_rules = [str(r).strip() for r in (fe.get("triggered_wazuh_rules") or []) if str(r).strip()]
    if triggered_rules:
        from backend.baseline_lifecycle import extract_critical_wazuh_rules

        crit_rules = extract_critical_wazuh_rules(
            triggered_rules,
            failed_val=failed_val,
            bf_threshold=bf_th,
            has_failed_context=bool(feats),
        )
        if crit_rules:
            reasons.append(f"CRITICAL_RULE:{','.join(crit_rules)}")

    if failed_val >= bf_th:
        reasons.append(f"BRUTE_FORCE:{int(failed_val)}")
    sens_val = float(feats.get("object_access_denied_count", feats.get("sensitive_file_access_count", 0)) or 0)
    if sens_val >= 1:
        reasons.append(f"SENSITIVE_ACCESS:{int(sens_val)}")
    persist_val = float(feats.get("persistence_or_account_mod_count", 0) or 0)
    if persist_val >= 1:
        reasons.append(f"PERSISTENCE_MOD:{int(persist_val)}")

    # Anti-masquerading LOLBin via metadata Sysmon EID 1 OriginalFileName (Opsi A)
    has_masqueraded_lolbin = False
    for orig_fn in obs_orig_fnames:
        orig_base = _basename_lower(orig_fn)
        if orig_base in lolbin_orig_names:
            if orig_base not in {"powershell.exe", "pwsh.exe"} or orig_base not in obs_procs:
                has_masqueraded_lolbin = True
                reasons.append(f"MASQUERADED_LOLBIN:{orig_base}")

    # Lapis 2: EVASION_LOLBIN berbasis rincian forensik hard_evasion_lolbin_count (fallback fail-safe ke encoded_or_lolbin_count)
    evasion_val = float(feats.get("encoded_or_lolbin_count", feats.get("exec_from_temp_or_obfuscated_count", 0)) or 0)
    raw_hard_ev = fe.get("hard_evasion_lolbin_count")
    if raw_hard_ev is not None:
        if float(raw_hard_ev) >= 1:
            reasons.append(f"EVASION_LOLBIN:{int(float(raw_hard_ev))}")
    elif evasion_val >= 1:
        reasons.append(f"EVASION_LOLBIN:{int(evasion_val)}")

    for lol in forbidden_lolbins:
        if lol in obs_procs or f"{lol}.exe" in obs_procs or any(
            re.search(rf"(?i)(?:^|[\s\"'\\/]){re.escape(lol)}(?:\.exe)?(?:\s|$)", cmd) for cmd in cmd_lines
        ):
            reasons.append(f"FORBIDDEN_LOLBIN:{lol}")

    if any(re.search(r"(?i)(?:^|\s)-(?:enc|encodedcommand)(?:\s|$)", cmd) for cmd in cmd_lines):
        reasons.append("ENCODED_POWERSHELL")

    # Lapis 3: FORBIDDEN_PATH_OR_CREDENTIAL_MARKER dengan pengecualian sempit bersyarat untuk \AppData\Local\Temp\<subfolder>\
    always_forbidden_proc_markers = ("/dev/shm/", "/tmp/", "/var/tmp/", "\\users\\public\\")
    allow_appdata_temp_narrow = (
        str(os_type or "windows").strip().lower() == "windows"
        and raw_hard_ev is not None
        and float(raw_hard_ev) == 0
        and not has_masqueraded_lolbin
        and not any(r.startswith("MITRE:") or r.startswith("FORBIDDEN_LOLBIN:") for r in reasons)
    )
    if any(any(mk in rp for mk in always_forbidden_proc_markers) for rp in raw_procs_lower):
        reasons.append("FORBIDDEN_PATH_OR_CREDENTIAL_MARKER")
    elif not allow_appdata_temp_narrow and any("\\temp\\" in rp for rp in raw_procs_lower):
        reasons.append("FORBIDDEN_PATH_OR_CREDENTIAL_MARKER")
    elif allow_appdata_temp_narrow and any("\\temp\\" in rp and "\\appdata\\local\\temp\\" not in rp for rp in raw_procs_lower):
        reasons.append("FORBIDDEN_PATH_OR_CREDENTIAL_MARKER")

    _cred_and_public_re = re.compile(
        r"(?i)(?:/dev/shm/|/tmp/|/var/tmp/|/etc/shadow|/etc/sudoers|authorized_keys|"
        r"\\restricted\\|\\users\\public\\|lsass\.exe|mimikatz|ntds\.dit|\bsam\b)"
    )
    _other_temp_exec_re = re.compile(
        r"(?i)(?<!\\appdata\\local)\\temp\\[^\\/\s\"']+\.(?:exe|ps1|bat|cmd|vbs|py|sh)\b"
    )
    _any_temp_exec_re = re.compile(
        r"(?i)(?:\\temp\\|\\users\\public\\)[^\\/\s\"']+\.(?:exe|ps1|bat|cmd|vbs|py|sh)\b"
    )
    if any(
        _cred_and_public_re.search(txt)
        or (
            _other_temp_exec_re.search(txt)
            if allow_appdata_temp_narrow
            else _any_temp_exec_re.search(txt)
        )
        for txt in (cmd_lines + obs_targets)
    ):
        reasons.append("FORBIDDEN_PATH_OR_CREDENTIAL_MARKER")

    deduped = list(dict.fromkeys(reasons))
    return (len(deduped) > 0), deduped


def _norm_target_path(val: str) -> str:
    return str(val or "").strip().replace("/", "\\").lower()


def apply_scoped_allowlist_post_eval(
    eval_result: Dict[str, Any],
    request_context: Dict[str, Any],
    active_rules: List[Dict[str, Any]],
) -> Dict[str, Any]:
    """
    Post-Evaluation Hook (Tahap 4A): memeriksa apakah deviasi non-Hard-MITRE (>= 65.0)
    cocok 100% dengan aturan Scoped Allowlist aktif. Jika cocok, meredam ke zona NORMAL
    sambil mempertahankan nilai asli di pre_allowlist_score.
    """
    he = eval_result.get("hybrid_ensemble") or {}
    orig_score = float(he.get("combined_risk_score", 0.0) or 0.0)
    mitre_list = request_context.get("mitre_techniques") or []
    fe = request_context.get("forensic_evidence") or {}
    feats = request_context.get("features") or {}
    os_t = str(request_context.get("os_type") or "windows").strip().lower()

    has_hard, hard_reasons = check_hard_mitre_guard(
        mitre_techniques=mitre_list,
        forensic_evidence=fe,
        features_dict=feats,
        os_type=os_t,
    )
    if has_hard or orig_score < 65.0 or not active_rules:
        return {
            "matched": False,
            "has_hard_mitre": has_hard,
            "hard_reasons": hard_reasons,
            "matched_rule_id": None,
            "pre_allowlist_score": None,
            "result": eval_result,
        }

    req_agent = str(request_context.get("agent_id") or "").strip()
    req_user = str(request_context.get("user_id") or "").strip().lower()
    req_prof = str(request_context.get("profile_baseline") or "").strip()
    cmd_lines = [str(c).strip() for c in (fe.get("sample_command_lines") or []) if str(c).strip()]

    obs_procs = {_basename_lower(p) for p in (fe.get("observed_processes") or []) if str(p).strip()}
    obs_procs.update(_basename_lower(p) for p in (request_context.get("observed_processes") or []) if str(p).strip())
    if not obs_procs and cmd_lines:
        obs_procs.update(_extract_proc_basenames_from_cmds(cmd_lines))

    obs_targets = [_norm_target_path(t) for t in (fe.get("observed_targets") or []) if str(t).strip()]
    obs_targets.extend(_norm_target_path(t) for t in (request_context.get("observed_targets") or []) if str(t).strip())

    obs_pairs = {str(p).strip().lower() for p in (fe.get("parent_child_pairs") or []) if str(p).strip()}
    obs_pairs.update(str(p).strip().lower() for p in (request_context.get("parent_child_pairs") or []) if str(p).strip())

    obs_ips = {str(ip).strip().lower() for ip in (fe.get("observed_source_ips") or []) if str(ip).strip()}
    obs_ips.update(str(ip).strip().lower() for ip in (request_context.get("source_ips") or []) if str(ip).strip())
    if not obs_ips:
        for cmd in cmd_lines:
            for ip_m in re.findall(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", cmd):
                obs_ips.add(ip_m.lower())

    derived_tc = str(
        request_context.get("derived_time_context")
        or derive_deterministic_time_context(
            request_context.get("window_start"),
            str(request_context.get("agent_timezone") or "Asia/Makassar"),
        )
    )
    orig_src = str(he.get("detection_source") or "")
    now_utc = datetime.now(timezone.utc)

    matched_rule: Optional[Dict[str, Any]] = None
    for rule in active_rules:
        if not rule.get("is_active", True) or rule.get("rolled_back_at"):
            continue
        if rule.get("action_mode") == "entity_profile_only":
            continue
        exp_dt = _parse_ts_utc_safe(rule.get("expires_at"))
        if exp_dt is not None and exp_dt <= now_utc:
            continue

        crit = rule.get("match_criteria") or {}
        if str(crit.get("agent_id") or rule.get("agent_id") or "").strip() != req_agent:
            continue
        scope = str(rule.get("rule_scope") or "entity_only")
        if scope == "entity_only":
            crit_uid = str(crit.get("user_id") or rule.get("user_id") or "").strip().lower()
            if not crit_uid or crit_uid != req_user:
                continue
        elif scope == "profile_policy":
            crit_prof = str(crit.get("profile_baseline") or rule.get("profile_baseline") or "").strip()
            if crit_prof and crit_prof != req_prof:
                continue

        crit_proc = _basename_lower(crit["process_name"]) if crit.get("process_name") else ""
        if crit_proc and crit_proc not in obs_procs:
            continue

        crit_cmd = str(crit.get("command_pattern") or "").strip().lower()
        if crit_cmd and not any(crit_cmd in c.lower() for c in cmd_lines):
            continue

        crit_parent = _basename_lower(crit["parent_process"]) if crit.get("parent_process") else ""
        if crit_parent:
            expected_pair = f"{crit_parent}->{crit_proc}" if crit_proc else f"{crit_parent}->"
            if crit_proc:
                if expected_pair not in obs_pairs:
                    continue
            elif not any(p.startswith(expected_pair) for p in obs_pairs):
                continue

        crit_target = _norm_target_path(crit.get("target_path_prefix") or "")
        if crit_target:
            target_matched = any(t.startswith(crit_target) for t in obs_targets)
            if not target_matched:
                target_matched = any(crit_target in _norm_target_path(c) for c in cmd_lines)
            if not target_matched:
                continue

        crit_tc = str(crit.get("time_context") or "").strip()
        if crit_tc and crit_tc != derived_tc:
            continue

        crit_ip = str(crit.get("source_ip") or "").strip().lower()
        if crit_ip and crit_ip not in obs_ips:
            continue

        crit_src = str(crit.get("detection_source") or "").strip().lower()
        if crit_src and crit_src not in orig_src.lower():
            continue

        # Anti-leak: jika ada teknik MITRE ringan non-Hard, pastikan indikatornya terkait proses/pola aturan ini
        if mitre_list:
            approved_tokens = [tok for tok in (crit_proc.replace(".exe", ""), crit_cmd) if tok]
            if not approved_tokens:
                continue
            unmatched_mitre = False
            for m in mitre_list:
                ind = str(m.get("matched_indicator") or "").lower()
                if not any(tok in ind for tok in approved_tokens):
                    unmatched_mitre = True
                    break
            if unmatched_mitre:
                continue

        matched_rule = rule
        break

    if matched_rule is None:
        return {
            "matched": False,
            "has_hard_mitre": False,
            "hard_reasons": [],
            "matched_rule_id": None,
            "pre_allowlist_score": None,
            "result": eval_result,
        }

    dampened_score = round(min(orig_score, 32.0), 2)
    out = copy.deepcopy(eval_result)
    out_he = out.setdefault("hybrid_ensemble", {})
    out_he["combined_risk_score"] = dampened_score
    out_he["severity"] = "NORMAL"
    out_he["is_compromised"] = False
    out_he["benign_guard_active"] = True
    out_he["detection_source"] = f"{orig_src} [ALLOWLIST_LEARNED]"
    return {
        "matched": True,
        "has_hard_mitre": False,
        "hard_reasons": [],
        "matched_rule_id": str(matched_rule["rule_id"]),
        "pre_allowlist_score": round(orig_score, 2),
        "result": out,
    }


_HIGH_SEVERITY_DISCOVERY_MARKERS = (
    "4663",
    "60109",
    "object access denied",
    "snooping",
    "whoami /all",
    "whoami /priv",
    "whoami /groups",
    "whoami /user",
    "net user",
    "net localgroup",
    "net group",
    "nltest",
    "dsquery",
    "4798",
    "4799",
    "get-acl",
    "cat /etc/passwd",
    "getent passwd",
    "sudo -l",
    "compgen -u",
    "-perm -4000",
    "-perm /4000",
    "-perm -u=s",
    "/etc/shadow",
    "/etc/sudoers",
)


class UEBAInferenceEngine:
    """Singleton engine yang memuat artefak v2.5 (16F) dan opsional Dual-Pipeline v3.0 (18F Linux & Windows)."""

    def __init__(self, artifacts_dir: Path = ARTIFACTS_DIR):
        self.artifacts_dir = Path(artifacts_dir)
        self.if_model = None
        self.xgb_model = None
        self.frozen_params: Dict[str, Any] = {}
        self.evaluation_metrics: Dict[str, Any] = {}
        self.feature_columns: List[str] = []
        self.xp_anchors: List[float] = []
        self.target_anchors: List[float] = [0.0, 65.0, 78.5, 91.2, 100.0]
        self.weights: Dict[str, float] = {}
        self.mad_stats: Dict[str, Any] = {}
        self.v3_pipelines: Dict[str, Dict[str, Any]] = {}
        self.loaded = False

    def _load_v3_pipeline(self, os_key: str) -> Optional[Dict[str, Any]]:
        """Memuat artefak Dual-Pipeline 18F (`artifacts/linux/` atau `artifacts/windows_v3/`) bila tersedia."""
        sub_dir = self.artifacts_dir / os_key
        tag = "linux" if os_key == "linux" else "windows"
        if_path = sub_dir / f"if_{tag}.pkl"
        xgb_path = sub_dir / f"xgb_{tag}.json"
        frozen_path = sub_dir / f"frozen_params_{tag}.json"
        eval_path = sub_dir / f"evaluation_metrics_{tag}.json"
        if not (if_path.exists() and xgb_path.exists() and frozen_path.exists()):
            return None
        try:
            with open(frozen_path, "r", encoding="utf-8") as f:
                frozen = json.load(f)
            f_cols = list(frozen.get("feature_columns") or [])
            if len(f_cols) != 18:
                return None
            metrics: Dict[str, Any] = {}
            if eval_path.exists():
                with open(eval_path, "r", encoding="utf-8") as f:
                    metrics = json.load(f)
            if_m = joblib.load(if_path)
            if hasattr(if_m, "n_jobs"):
                if_m.n_jobs = 1
            xgb_m = XGBClassifier()
            xgb_m.load_model(str(xgb_path))
            if hasattr(xgb_m, "n_jobs"):
                xgb_m.set_params(n_jobs=1)
            if_cal = frozen["if_calibration"]
            return {
                "loaded": True,
                "os_key": os_key,
                "feature_columns": f_cols,
                "if_model": if_m,
                "xgb_model": xgb_m,
                "xp_anchors": list(if_cal["raw_anchors_min_p90_p95_p99_max"]),
                "target_anchors": list(if_cal.get("target_risk_anchors", [0.0, 65.0, 78.5, 91.2, 100.0])),
                "weights": dict(frozen["ensemble_weights"]),
                "mad_stats": dict(frozen["profile_mad_stats"]),
                "metrics": metrics,
                "version": str(frozen.get("version") or f"v3.0_18f_{tag}"),
                "generated_at_utc": frozen.get("generated_at_utc"),
            }
        except Exception:
            return None

    def load(self) -> None:
        rules_registry.ensure_loaded()
        if_path = self.artifacts_dir / "isolation_forest.pkl"
        xgb_path = self.artifacts_dir / "xgboost_model.json"
        frozen_path = self.artifacts_dir / "frozen_params.json"
        eval_path = self.artifacts_dir / "evaluation_metrics.json"

        with open(frozen_path, "r", encoding="utf-8") as f:
            self.frozen_params = json.load(f)

        if eval_path.exists():
            with open(eval_path, "r", encoding="utf-8") as f:
                self.evaluation_metrics = json.load(f)

        self.if_model = joblib.load(if_path)
        # Single-thread inference pada single-row REST request agar latensi < 15 ms (bebas overhead thread pool)
        if hasattr(self.if_model, "n_jobs"):
            self.if_model.n_jobs = 1

        self.xgb_model = XGBClassifier()
        self.xgb_model.load_model(str(xgb_path))
        if hasattr(self.xgb_model, "n_jobs"):
            self.xgb_model.set_params(n_jobs=1)

        self.feature_columns = self.frozen_params["feature_columns"]
        if_cal = self.frozen_params["if_calibration"]
        self.xp_anchors = if_cal["raw_anchors_min_p90_p95_p99_max"]
        self.target_anchors = if_cal["target_risk_anchors"]
        self.weights = self.frozen_params["ensemble_weights"]
        self.mad_stats = self.frozen_params["profile_mad_stats"]

        self.v3_pipelines = {}
        for os_key in ("linux", "windows_v3"):
            bundle = self._load_v3_pipeline(os_key)
            if bundle is not None:
                self.v3_pipelines[os_key] = bundle
        self.loaded = True

    def has_mature_v3_pipeline(self, os_type: str) -> bool:
        if not self.loaded:
            self.load()
        key = "linux" if str(os_type or "").strip().lower() == "linux" else "windows_v3"
        return bool(self.v3_pipelines.get(key, {}).get("loaded"))

    def get_v3_status_summary(self) -> Dict[str, Any]:
        if not self.loaded:
            self.load()
        summary: Dict[str, Any] = {}
        for key in ("linux", "windows_v3"):
            b = self.v3_pipelines.get(key)
            if b:
                summary[key] = {
                    "ready": True,
                    "version": b["version"],
                    "feature_count": len(b["feature_columns"]),
                    "generated_at_utc": b.get("generated_at_utc"),
                    "overall_test_comparison": (b.get("metrics") or {}).get("overall_test_comparison"),
                }
            else:
                summary[key] = {
                    "ready": False,
                    "status": "AWAITING_14D_COLAB_TRAINING",
                    "feature_count": 18,
                }
        return summary

    @staticmethod
    def classify_severity(score: float) -> str:
        if score >= 91.2:
            return "CRITICAL"
        if score >= 78.5:
            return "WARNING"
        if score >= 65.0:
            return "NOTICE"
        return "NORMAL"

    @staticmethod
    def classify_if_threshold(score: float) -> str:
        if score >= 91.2:
            return "P99"
        if score >= 78.5:
            return "P95"
        if score >= 65.0:
            return "P90"
        return "NONE"

    @staticmethod
    def classify_xgb_boundary(score: float) -> str:
        if score >= 80.0:
            return "PROB_80_CRITICAL"
        if score >= 50.0:
            return "PROB_50_WARNING"
        return "NORMAL"

    def has_high_impact_deviation(
        self,
        features_dict: Dict[str, Any],
        profile_baseline: str,
        z_threshold: Optional[float] = None,
        os_type: str = "windows",
        feature_columns: Optional[List[str]] = None,
        mad_stats: Optional[Dict[str, Any]] = None,
    ) -> Tuple[bool, List[str]]:
        """
        Memeriksa apakah terdapat minimal 1 fitur High-Impact yang mengalami
        deviasi positif signifikan (X_i > Median_{p,i} dan Z_{robust} > z_threshold).
        """
        policies = rules_registry.get_policies()
        active_z = float(z_threshold if z_threshold is not None else policies.get("high_impact_z_threshold", 3.0))
        high_impact_cols = rules_registry.get_os_feature_tiers(os_type)["high_impact"]
        active_mad = mad_stats or self.mad_stats
        active_cols = feature_columns or self.feature_columns

        prof_stats = (
            active_mad.get(profile_baseline)
            or active_mad.get("General_Staff")
            or next(iter(active_mad.values()))
        )
        triggered: List[str] = []
        for col in active_cols:
            if col not in high_impact_cols or col not in features_dict or col not in prof_stats:
                continue
            obs = float(features_dict[col])
            st = prof_stats[col]
            med = float(st["median"])
            denom = float(st["safe_denominator"])
            z_val = abs(obs - med) / denom
            if obs > med and z_val > active_z:
                triggered.append(col)
        return len(triggered) > 0, triggered

    def _compute_adaptive_gate(
        self,
        s_if: float,
        s_xgb: float,
        has_high_impact: bool = True,
        has_mitre_threat: bool = False,
        weights: Optional[Dict[str, float]] = None,
    ) -> Tuple[float, str, bool]:
        policies = rules_registry.get_policies()
        damped_cap = float(policies.get("benign_guard_max_score", 55.0))
        active_w = weights or self.weights

        w_conv_max = float(active_w.get("w_convergent_max", 0.75))
        w_conv_min = float(active_w.get("w_convergent_min", 0.25))
        w1 = float(active_w.get("w1_known_xgb", 0.85))
        w2 = float(active_w.get("w2_novel_if", 0.65))
        w3 = float(active_w.get("w3_notice_if", 0.65))
        w4 = float(active_w.get("w4_normal_if", 0.50))
        benign_guard_active = False

        if s_xgb >= 50.0 and s_if >= 78.5:
            # Kondisi 1: Convergent Threat Reinforcement (Max-Anchored Fusion)
            s_ens = w_conv_max * max(s_xgb, s_if) + w_conv_min * min(s_xgb, s_if)
            src = "CONVERGENT_THREAT (Both Models Agree)"
        elif s_xgb >= 50.0:
            # Kondisi 2: Known Attack Signature Domination (S_XGB >= 50 dan S_IF < 78.5)
            s_ens = w1 * s_xgb + (1.0 - w1) * s_if
            src = "KNOWN_SIGNATURE (XGBoost Dominant)"
        elif s_if >= 78.5:
            # Kondisi 3: Novel / Zero-Day Anomaly Fallback (S_XGB < 50 dan S_IF >= 78.5)
            s_ens = w2 * s_if + (1.0 - w2) * s_xgb
            if not has_high_impact and not has_mitre_threat:
                # Opsi 1: Impact-Aware Benign Guard (Benign Drift Dampening)
                s_ens = min(s_ens, damped_cap)
                src = "BENIGN_BEHAVIOR_DRIFT (Low Security Impact)"
                benign_guard_active = True
            else:
                src = "NOVEL_BEHAVIOR_ANOMALY (Isolation Forest Dominant)"
        elif s_if >= 65.0:
            # Kondisi 4: Transitional / Early Notice Zone (S_XGB < 50 dan 65.0 <= S_IF < 78.5)
            s_ens = w3 * s_if + (1.0 - w3) * s_xgb
            if not has_high_impact and not has_mitre_threat:
                # Opsi 1: Impact-Aware Benign Guard (Benign Drift Dampening)
                s_ens = min(s_ens, damped_cap)
                src = "BENIGN_BEHAVIOR_DRIFT (Low Security Impact)"
                benign_guard_active = True
            else:
                src = "EARLY_BEHAVIOR_DRIFT (Notice Zone)"
        else:
            # Kondisi 5: Normal Baseline Zone (S_XGB < 50 dan S_IF < 65.0)
            s_ens = w4 * s_if + (1.0 - w4) * s_xgb
            src = "NORMAL_BASELINE"

        return round(float(np.clip(s_ens, 0.0, 100.0)), 2), src, benign_guard_active

    def _build_reason(self, feature: str, observed: float, median: float, profile: str) -> str:
        if abs(observed - median) < 1e-6 or (feature != "avg_hour" and observed <= median):
            return f"Berada dalam batas wajar baseline profil ({profile}, median={median:g})"
        if feature in {"admin_action_count", "admin_ratio", "sudo_exec_count", "admin_cmd_ratio"} and observed > median:
            if profile in {"General_Staff", "Linux_Standard_User"}:
                return f"Lonjakan eksekusi utilitas administratif di luar profil {profile}"
            return f"Peningkatan intensitas perintah administratif di atas median {profile}"
        if feature == "privileged_logon_count" and observed > median:
            return "Terdeteksi logon hak istimewa (EID 4672) di atas baseline profil"
        if feature in {"failed_count", "failed_auth_count"} and observed > median:
            return "Lonjakan kegagalan autentikasi atau penolakan akses di atas baseline"
        if feature in {"off_hours_events", "avg_hour", "is_weekend"}:
            return "Penguat kontekstual: aktivitas berlangsung di luar jam kerja reguler"
        if feature in {"unique_targets", "unique_processes", "process_diversity", "unique_commands", "command_diversity"} and observed > median:
            return "Eksplorasi target berkas/jaringan atau keragaman proses di atas kebiasaan normal"
        if observed > median:
            return f"Nilai {feature} ({observed:g}) melampaui median baseline profil ({median:g})"
        return f"Berada dalam batas wajar baseline profil ({profile}, median={median:g})"

    def explain_zero_safe_mad(
        self,
        features_dict: Dict[str, float],
        profile_baseline: str,
        top_k: int = 3,
        os_type: str = "windows",
        feature_columns: Optional[List[str]] = None,
        mad_stats: Optional[Dict[str, Any]] = None,
    ) -> List[Dict[str, Any]]:
        policies = rules_registry.get_policies()
        bh_range = policies.get("business_hours_range", [8.0, 17.5])
        bh_start, bh_end = float(bh_range[0]), float(bh_range[1])
        active_mad = mad_stats or self.mad_stats
        active_cols = feature_columns or self.feature_columns

        prof_stats = active_mad.get(profile_baseline) or active_mad.get("General_Staff") or next(iter(active_mad.values()))
        items = []
        off_hours_val = float(features_dict.get("off_hours_events", 0.0))
        for col in active_cols:
            if col not in features_dict or col not in prof_stats:
                continue
            obs = float(features_dict[col])
            st = prof_stats[col]
            med = float(st["median"])
            denom = float(st["safe_denominator"])
            if col == "avg_hour":
                # Jam kerja reguler tanpa off_hours_events tidak dianggap menyimpang
                if off_hours_val <= 0 and bh_start <= obs <= bh_end:
                    z_val = 0.0
                else:
                    z_val = abs(obs - med) / denom
            else:
                # Untuk fitur hitung/rasio aktivitas, hanya lonjakan di atas median (obs > med) yang dihitung sebagai deviasi risiko
                z_val = max(0.0, obs - med) / denom
            items.append({
                "feature": col,
                "category": get_feature_category(col, os_type),
                "impact_tier": get_feature_impact_tier(col, os_type),
                "observed_value": round(obs, 4),
                "profile_median": round(med, 4),
                "robust_z_score": round(float(z_val), 2),
                "reason": self._build_reason(col, obs, med, profile_baseline),
            })

        items.sort(key=lambda x: x["robust_z_score"], reverse=True)
        return items[:top_k]

    def evaluate_single(
        self,
        features_dict: Dict[str, Any],
        profile_baseline: str,
        has_mitre_threat: bool = False,
        os_type: str = "windows",
    ) -> Dict[str, Any]:
        if not self.loaded:
            self.load()

        t0 = time.perf_counter()
        X_df = pd.DataFrame([{col: float(features_dict[col]) for col in self.feature_columns}])[self.feature_columns]

        raw_if = float(-self.if_model.score_samples(X_df)[0])
        s_if = round(float(np.clip(np.interp(raw_if, self.xp_anchors, self.target_anchors), 0.0, 100.0)), 2)

        xgb_prob = float(self.xgb_model.predict_proba(X_df)[0, 1])
        s_xgb = round(xgb_prob * 100.0, 2)

        has_hi, hi_cols = self.has_high_impact_deviation(features_dict, profile_baseline, os_type=os_type)
        s_ens, src, guard_active = self._compute_adaptive_gate(
            s_if, s_xgb, has_high_impact=has_hi, has_mitre_threat=has_mitre_threat
        )
        mad_top3 = self.explain_zero_safe_mad(features_dict, profile_baseline, top_k=3, os_type=os_type)
        latency_ms = round((time.perf_counter() - t0) * 1000.0, 2)

        return {
            "latency_ms": latency_ms,
            "isolation_forest": {
                "raw_score": round(raw_if, 4),
                "risk_score": s_if,
                "severity": self.classify_severity(s_if),
                "threshold_crossed": self.classify_if_threshold(s_if),
            },
            "xgboost": {
                "compromise_probability": round(xgb_prob, 4),
                "risk_score": s_xgb,
                "severity": self.classify_severity(s_xgb),
                "decision_boundary": self.classify_xgb_boundary(s_xgb),
            },
            "hybrid_ensemble": {
                "combined_risk_score": s_ens,
                "severity": self.classify_severity(s_ens),
                "detection_source": src,
                "is_compromised": s_ens >= 78.5,
                "benign_guard_active": guard_active,
                "high_impact_features_triggered": hi_cols,
            },
            "explainability_mad": mad_top3,
        }

    def evaluate_v3_mature(
        self,
        features_dict: Dict[str, Any],
        profile_baseline: str,
        os_type: str = "windows_v3",
        has_mitre_threat: bool = False,
    ) -> Dict[str, Any]:
        """
        Evaluasi Hybrid Ensemble (IF + XGBoost 18F) khusus untuk entitas berstatus MATURE
        saat artefak Dual-Pipeline 18F (`artifacts/linux/` / `artifacts/windows_v3/`) tersedia.
        """
        if not self.loaded:
            self.load()
        os_key = "linux" if str(os_type or "").strip().lower() == "linux" else "windows_v3"
        bundle = self.v3_pipelines.get(os_key)
        if not bundle:
            raise RuntimeError(f"Artefak Dual-Pipeline 18F '{os_key}' belum tersedia.")

        t0 = time.perf_counter()
        cols = bundle["feature_columns"]
        X_df = pd.DataFrame([{col: float(features_dict[col]) for col in cols}])[cols]

        raw_if = float(-bundle["if_model"].score_samples(X_df)[0])
        s_if = round(
            float(np.clip(np.interp(raw_if, bundle["xp_anchors"], bundle["target_anchors"]), 0.0, 100.0)),
            2,
        )
        xgb_prob = float(bundle["xgb_model"].predict_proba(X_df)[0, 1])
        s_xgb = round(xgb_prob * 100.0, 2)

        has_hi, hi_cols = self.has_high_impact_deviation(
            features_dict,
            profile_baseline,
            os_type=os_key,
            feature_columns=cols,
            mad_stats=bundle["mad_stats"],
        )
        xgb_top_contribs = compute_xgb_tree_contribs(bundle["xgb_model"], X_df, cols, top_k=3)
        s_ens, src, guard_active = self._compute_adaptive_gate(
            s_if,
            s_xgb,
            has_high_impact=has_hi,
            has_mitre_threat=has_mitre_threat,
            weights=bundle["weights"],
        )
        mad_top3 = self.explain_zero_safe_mad(
            features_dict,
            profile_baseline,
            top_k=3,
            os_type=os_key,
            feature_columns=cols,
            mad_stats=bundle["mad_stats"],
        )
        latency_ms = round((time.perf_counter() - t0) * 1000.0, 2)

        return {
            "latency_ms": latency_ms,
            "isolation_forest": {
                "raw_score": round(raw_if, 4),
                "risk_score": s_if,
                "severity": self.classify_severity(s_if),
                "threshold_crossed": self.classify_if_threshold(s_if),
                "mode": f"DUAL_18F_MATURE ({os_key})",
            },
            "xgboost": {
                "compromise_probability": round(xgb_prob, 4),
                "risk_score": s_xgb,
                "severity": self.classify_severity(s_xgb),
                "decision_boundary": self.classify_xgb_boundary(s_xgb),
                "xgb_top_contribs": xgb_top_contribs,
            },
            "hybrid_ensemble": {
                "combined_risk_score": s_ens,
                "severity": self.classify_severity(s_ens),
                "detection_source": src,
                "is_compromised": s_ens >= 78.5,
                "benign_guard_active": guard_active,
                "high_impact_features_triggered": hi_cols,
                "pipeline_mode": f"DUAL_18F_MATURE ({os_key})",
            },
            "explainability_mad": mad_top3,
        }

    def _evaluate_v3_cold_start_profiling(
        self,
        features_dict: Dict[str, Any],
        profile_baseline: str,
        mitre_techniques: Optional[List[Dict[str, Any]]],
        tier_os: str,
        os_label: str,
        is_admin: bool,
        priors: Dict[str, Any],
        signals: Dict[str, str],
        forensic_evidence: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """Mesin Cold-Start Guard & Baseline Profiling bersama untuk skema simetris 18F (Linux & Windows v3.0)."""
        t0 = time.perf_counter()
        mitre_list = mitre_techniques or []
        off_hrs = float(features_dict.get("off_hours_events", 0))

        failed_key = signals["failed"]
        priv_key = signals["priv"]
        sens_key = signals["sens"]
        recon_key = signals["recon"]
        arch_key = signals["arch"]
        novel_ip_key = signals["novel_ip"]
        persist_key = signals["persist"]
        evasion_key = signals["evasion"]
        unseen_key = signals["unseen_tool"]

        failed_val = float(features_dict.get(failed_key, 0))
        priv_val = float(features_dict.get(priv_key, 0))
        sens_val = float(features_dict.get(sens_key, 0))
        recon_val = float(features_dict.get(recon_key, 0))
        arch_val = float(features_dict.get(arch_key, 0))
        novel_ip_val = float(features_dict.get(novel_ip_key, 0))
        persist_val = float(features_dict.get(persist_key, 0))
        evasion_val = float(features_dict.get(evasion_key, 0))
        unseen_val = float(features_dict.get(unseen_key, 0))
        admin_ratio_val = float(features_dict.get("admin_cmd_ratio", 0) or 0)

        policies = rules_registry.get_policies()
        bf_threshold = float(policies.get("failed_count_brute_force_threshold", 3))
        fe = forensic_evidence or {}
        triggered_rules = [str(r) for r in (fe.get("triggered_wazuh_rules") or [])]
        has_critical_rule = False
        if triggered_rules:
            from backend.baseline_lifecycle import extract_critical_wazuh_rules

            has_critical_rule = bool(
                extract_critical_wazuh_rules(
                    triggered_rules,
                    failed_val=failed_val,
                    bf_threshold=bf_threshold,
                    has_failed_context=bool(features_dict),
                )
            )

        is_priv_profile = is_admin and profile_baseline in {"Privileged_Staff", "Linux_Sudoer_Admin"}
        admin_explicit_safe = (
            is_priv_profile
            and not mitre_list
            and not has_critical_rule
            and failed_val < bf_threshold
            and sens_val == 0
            and arch_val == 0
            and novel_ip_val == 0
            and persist_val == 0
            and evasion_val == 0
        )

        risk = 12.0
        triggered_hi: List[str] = []
        if sens_val >= 1:
            risk += 55.0 + min(25.0, (sens_val - 1) * 12.0)
            triggered_hi.append(sens_key)
        if failed_val >= bf_threshold:
            risk += 45.0 + min(30.0, (failed_val - bf_threshold) * 4.0)
            triggered_hi.append(failed_key)

        if not is_priv_profile:
            if priv_val >= 1:
                risk += 68.0 + min(20.0, (priv_val - 1) * 10.0)
                triggered_hi.append(priv_key)
        elif priv_key == "privileged_logon_count":
            # Windows Privileged_Staff: privileged logon rutin (0 sinyal serangan) tidak dianggap anomali High-Impact
            if not admin_explicit_safe and priv_val >= 12:
                risk += 25.0
                triggered_hi.append(priv_key)
        elif priv_val > 6:
            # Linux_Sudoer_Admin: toleransi rutin sudo_exec_count <= 6
            triggered_hi.append(priv_key)
            risk += 25.0 if priv_val >= 12 else (14.0 + (priv_val - 7) * 2.0)

        admin_routine_applied = False
        admin_extreme_recon = is_priv_profile and (
            recon_val >= 10 or (admin_ratio_val > 0.50 and (recon_val >= 3 or priv_val > 6))
        )
        if not is_priv_profile:
            if recon_val >= 2:
                risk += 30.0 + min(20.0, (recon_val - 2) * 8.0)
                triggered_hi.append(recon_key)
        elif admin_extreme_recon:
            risk += 68.0 + min(20.0, max(0.0, recon_val - 10.0) * 3.0 + max(0.0, admin_ratio_val - 0.50) * 20.0)
            triggered_hi.append(recon_key)
        elif admin_explicit_safe and recon_val <= 8 and admin_ratio_val <= 0.40:
            admin_routine_applied = True
            if recon_val > 2:
                risk += min(14.0, (recon_val - 2) * 2.0)
            if admin_ratio_val > 0.20:
                risk += min(8.0, (admin_ratio_val - 0.20) * 30.0)
        elif admin_explicit_safe:
            if recon_val >= 9:
                risk = max(risk + 38.0, 66.0)
                triggered_hi.append(recon_key)
            elif recon_val > 2:
                risk += min(16.0, (recon_val - 2) * 2.5)
            if admin_ratio_val > 0.40:
                risk = max(risk + min(14.0, 6.0 + (admin_ratio_val - 0.40) * 80.0), 66.0)
                if recon_key not in triggered_hi:
                    triggered_hi.append(recon_key)
        elif recon_val >= 2:
            risk += 30.0 + min(20.0, (recon_val - 2) * 8.0)
            triggered_hi.append(recon_key)

        if arch_val >= 1 and (not is_priv_profile or tier_os == "windows_v3"):
            risk += 35.0
            triggered_hi.append(arch_key)
        if novel_ip_val >= 1:
            risk += 28.0 + min(20.0, (novel_ip_val - 1) * 10.0)
            triggered_hi.append(novel_ip_key)
        if persist_val >= 1:
            risk += 45.0 + min(25.0, (persist_val - 1) * 12.0)
            triggered_hi.append(persist_key)

        # Behavior-Chain Gating (Pilar 1 & Opsi A): eksekusi %TEMP% non-LOLBin tunggal tanpa sinyal Kelas A
        # ditahan di zona observasi NOTICE (~68.0), bukan melonjak ke CRITICAL 95.00.
        raw_hard_ev = fe.get("hard_evasion_lolbin_count")
        raw_ambig_temp = fe.get("ambiguous_temp_exec_count")
        ambiguous_temp_only = (
            tier_os == "windows_v3"
            and evasion_val >= 1
            and raw_hard_ev is not None
            and int(raw_hard_ev) == 0
            and raw_ambig_temp is not None
            and int(raw_ambig_temp) >= 1
            and not mitre_list
            and not has_critical_rule
            and sens_val == 0
            and failed_val < bf_threshold
            and persist_val == 0
            and arch_val == 0
            and novel_ip_val == 0
            and not triggered_hi
        )
        if ambiguous_temp_only:
            risk = max(risk, 68.0)
        elif evasion_val >= 1:
            risk += 48.0 + min(25.0, (evasion_val - 1) * 12.0)
            if tier_os == "windows_v3" and raw_hard_ev is not None and int(raw_hard_ev) >= 1:
                # Fail-safe LOLBin / hard evasion nyata (mis. rundll32 comsvcs/Users\Public, masqueraded LOLBin)
                # wajib minimal WARNING (>=79.5), sementara %TEMP% ambigu (hard_evasion=0) tetap di NOTICE 68-74.
                risk = max(risk, 79.5)
            triggered_hi.append(evasion_key)
        # Novelty Tier (2D Gating): unseen_process_count / unseen_command_count sendirian
        # tanpa High-Impact atau MITRE dibatasi di bawah 65.0 agar aplikasi GUI baru dipelajari.
        if triggered_hi or mitre_list:
            if unseen_val >= 2:
                risk += min(18.0, max(4.0, (unseen_val - 1) * 4.0))
        elif unseen_val >= 4:
            risk += min(18.0, (unseen_val - 3) * 3.5)

        if off_hrs > 0:
            if triggered_hi or mitre_list:
                risk += 6.0
            elif admin_routine_applied and (recon_val >= 1 or priv_val >= 1):
                risk += 4.0

        # Score Ceiling v1.6: tahan di < 65.0 hanya untuk Privileged_Staff tanpa Crown-Jewel/Hard MITRE
        # DAN masih dalam batas wajar (recon <= 8 dan admin_cmd_ratio <= 0.40) anti-Cold-Start Poisoning.
        if admin_routine_applied and not triggered_hi and not mitre_list:
            risk = min(risk, 64.0)

        if ambiguous_temp_only:
            # Tahan di pita NOTICE (65.0-78.4) agar tetap teramati & dapat dipelajari via Approve & Learn
            risk = min(74.0, max(68.0, risk))

        unique_tactics = sorted({
            str(m.get("tactic") or "").strip()
            for m in mitre_list
            if isinstance(m, dict) and str(m.get("tactic") or "").strip()
        })
        unique_tactic_count = len(unique_tactics)

        if mitre_list:
            esc_pol = rules_registry.get_mitre_escalation_policy()
            disc_tactics = set(esc_pol["discovery_only_tactics"])
            high_sev_tactics = set(esc_pol["high_severity_tactics"])
            single_disc_floor = float(esc_pol["single_discovery_score_floor"])
            single_disc_cap = float(esc_pol["single_discovery_score_cap"])
            single_hi_floor = float(esc_pol["single_high_severity_score_floor"])
            multi_warn_floor = float(esc_pol["multi_tactic_warning_floor"])
            multi_crit_floor = float(esc_pol["multi_tactic_critical_floor"])

            heavy_impact = [f for f in triggered_hi if f != recon_key]
            ind_corpus = " ".join(str(m.get("matched_indicator") or "") for m in mitre_list if isinstance(m, dict)).lower().replace(".exe", "")
            has_high_sev_discovery = (
                bool(heavy_impact)
                or recon_val >= 3
                or any(tok in ind_corpus for tok in _HIGH_SEVERITY_DISCOVERY_MARKERS)
            )
            valid_mitre_dicts = [m for m in mitre_list if isinstance(m, dict)]
            all_context_sensitive = bool(valid_mitre_dicts) and all(
                str(m.get("guard_tier") or "hard").strip().lower() == "context_sensitive"
                for m in valid_mitre_dicts
            )
            is_discovery_only = bool(unique_tactics) and set(unique_tactics).issubset(disc_tactics)
            has_high_sev_tactic = bool(set(unique_tactics) & high_sev_tactics)

            if unique_tactic_count >= 2:
                # Kill-Chain Reinforcement (Revisi 2 / MT-03): >=2 taktik berbeda dalam 1 jendela
                has_critical_tactic = bool(set(unique_tactics) & {"Exfiltration", "Initial Access", "Credential Access"})
                if unique_tactic_count >= 3 or has_critical_tactic:
                    risk = max(risk, multi_crit_floor + min(7.0, (len(mitre_list) - 2) * 2.0))
                else:
                    risk = max(risk, multi_warn_floor + min(5.5, (len(mitre_list) - 1) * 2.5))
            elif (
                (is_discovery_only and not has_high_sev_discovery)
                or (len(valid_mitre_dicts) == 1 and all_context_sensitive and not heavy_impact and not has_critical_rule)
            ):
                # Risk-Tiered Single-MITRE (ADS v1.1 / MT-01): 1 Discovery ringan atau 1 aturan context_sensitive
                # tanpa rantai proses maupun indikator dampak berat ditahan di NOTICE (65.0-78.4)
                risk = min(single_disc_cap, max(risk, single_disc_floor))
            elif has_high_sev_tactic or has_high_sev_discovery or not all_context_sensitive:
                # Atomic High-Severity (MT-02): tetap WARNING >= 78.5 + karantina
                risk = max(risk, single_hi_floor + min(12.0, (len(mitre_list) - 1) * 5.0))
            else:
                risk = max(risk, single_hi_floor + min(12.0, (len(mitre_list) - 1) * 5.0))

        s_ens = round(float(np.clip(risk, 0.0, 99.5)), 2)
        raw_proxy = round(0.40 + (s_ens / 100.0) * 0.25, 4)
        sev = self.classify_severity(s_ens)
        src = (
            f"COLD_START_GUARD ({os_label} Rule + MITRE Profiling)"
            if s_ens >= 65.0
            else f"PROFILING_BASELINE_INGESTION ({os_label})"
        )

        mad_items = []
        for col, (med, denom) in priors.items():
            if col not in features_dict:
                continue
            obs = float(features_dict[col])
            if col == "avg_hour":
                z_val = 0.0 if (off_hrs <= 0 and 8.0 <= obs <= 17.5) else abs(obs - med) / denom
            else:
                z_val = max(0.0, obs - med) / denom
            mad_items.append({
                "feature": col,
                "category": get_feature_category(col, tier_os),
                "impact_tier": get_feature_impact_tier(col, tier_os),
                "observed_value": round(obs, 4),
                "profile_median": round(med, 4),
                "robust_z_score": round(float(z_val), 2),
                "reason": self._build_reason(col, obs, med, profile_baseline),
            })
        mad_items.sort(key=lambda x: x["robust_z_score"], reverse=True)
        latency_ms = round((time.perf_counter() - t0) * 1000.0, 2)

        return {
            "latency_ms": latency_ms,
            "isolation_forest": {
                "raw_score": raw_proxy,
                "risk_score": s_ens,
                "severity": sev,
                "threshold_crossed": self.classify_if_threshold(s_ens),
                "mode": "COLD_START_PROFILING_PROXY",
            },
            "xgboost": {
                "compromise_probability": round(s_ens / 100.0, 4) if mitre_list else 0.0,
                "risk_score": s_ens if mitre_list else 0.0,
                "severity": sev if mitre_list else "NORMAL",
                "decision_boundary": "COLD_START_GUARD" if mitre_list else "NOT_TRAINED_YET",
                "xgb_top_contribs": [],
            },
            "hybrid_ensemble": {
                "combined_risk_score": s_ens,
                "severity": sev,
                "detection_source": src,
                "is_compromised": s_ens >= 78.5,
                "benign_guard_active": False,
                "high_impact_features_triggered": triggered_hi,
                "cold_start_triggers": list(dict.fromkeys(
                    [str(m.get("technique_id") or "") for m in mitre_list if isinstance(m, dict) and m.get("technique_id")]
                    + list(triggered_hi)
                )),
                "unique_tactic_count": unique_tactic_count,
                "mitre_tactics": unique_tactics,
            },
            "explainability_mad": mad_items[:3],
        }

    def evaluate_linux_profiling(
        self,
        features_dict: Dict[str, Any],
        profile_baseline: str,
        mitre_techniques: Optional[List[Dict[str, Any]]] = None,
        forensic_evidence: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """Pipeline Linux 18F (Opsi W-1) — Cold-Start Guard & Baseline Profiling sebelum artefak ML Linux dibekukan."""
        is_admin = profile_baseline == "Linux_Sudoer_Admin"
        priors = {
            "total_events": (14.0 if is_admin else 10.0, 5.0),
            "ssh_logon_count": (1.0, 1.0),
            "sudo_exec_count": (3.0 if is_admin else 0.0, 1.5 if is_admin else 0.1),
            "failed_auth_count": (0.0, 0.1),
            "off_hours_events": (0.0, 2.0),
            "is_weekend": (0.0, 0.35),
            "avg_hour": (12.0, 3.5),
            "unique_commands": (6.0, 2.5),
            "command_diversity": (0.45, 0.15),
            "unique_targets": (3.0, 1.5),
            "shell_recon_count": (0.0, 0.2),
            "sensitive_file_access_count": (0.0, 0.1),
            "archive_transfer_count": (1.0 if is_admin else 0.0, 0.5 if is_admin else 0.1),
            "admin_cmd_ratio": (0.25 if is_admin else 0.0, 0.12 if is_admin else 0.1),
            "unseen_source_ip_count": (0.0, 0.1),
            "persistence_or_account_mod_count": (0.0, 0.1),
            "exec_from_temp_or_obfuscated_count": (0.0, 0.1),
            "unseen_command_count": (0.0, 0.5),
        }
        signals = {
            "failed": "failed_auth_count",
            "priv": "sudo_exec_count",
            "sens": "sensitive_file_access_count",
            "recon": "shell_recon_count",
            "arch": "archive_transfer_count",
            "novel_ip": "unseen_source_ip_count",
            "persist": "persistence_or_account_mod_count",
            "evasion": "exec_from_temp_or_obfuscated_count",
            "unseen_tool": "unseen_command_count",
        }
        return self._evaluate_v3_cold_start_profiling(
            features_dict=features_dict,
            profile_baseline=profile_baseline,
            mitre_techniques=mitre_techniques,
            tier_os="linux",
            os_label="Linux 18F",
            is_admin=is_admin,
            priors=priors,
            signals=signals,
            forensic_evidence=forensic_evidence,
        )

    def evaluate_windows_v3_profiling(
        self,
        features_dict: Dict[str, Any],
        profile_baseline: str,
        mitre_techniques: Optional[List[Dict[str, Any]]] = None,
        forensic_evidence: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """Pipeline Windows v3.0 18F (Opsi W-1) — Cold-Start Guard & Baseline Profiling sebelum re-train 18F."""
        is_admin = profile_baseline == "Privileged_Staff"
        priors = {
            "total_events": (18.0 if is_admin else 12.0, 6.0),
            "logon_count": (2.0, 1.0),
            "privileged_logon_count": (2.0 if is_admin else 0.0, 1.0 if is_admin else 0.1),
            "failed_logon_count": (0.0, 0.1),
            "off_hours_events": (0.0, 2.0),
            "is_weekend": (0.0, 0.35),
            "avg_hour": (12.0, 3.5),
            "unique_processes": (7.0, 2.5),
            "process_diversity": (0.45, 0.15),
            "unique_targets": (3.0, 1.5),
            "recon_or_admin_cmd_count": (2.0 if is_admin else 0.0, 1.0 if is_admin else 0.2),
            "object_access_denied_count": (0.0, 0.1),
            "archive_or_nonbrowser_net_count": (0.0, 0.2),
            "admin_cmd_ratio": (0.20 if is_admin else 0.0, 0.10 if is_admin else 0.1),
            "remote_or_explicit_logon_count": (0.0, 0.1),
            "persistence_or_account_mod_count": (0.0, 0.1),
            "encoded_or_lolbin_count": (0.0, 0.1),
            "unseen_process_count": (0.0, 0.5),
        }
        signals = {
            "failed": "failed_logon_count",
            "priv": "privileged_logon_count",
            "sens": "object_access_denied_count",
            "recon": "recon_or_admin_cmd_count",
            "arch": "archive_or_nonbrowser_net_count",
            "novel_ip": "remote_or_explicit_logon_count",
            "persist": "persistence_or_account_mod_count",
            "evasion": "encoded_or_lolbin_count",
            "unseen_tool": "unseen_process_count",
        }
        return self._evaluate_v3_cold_start_profiling(
            features_dict=features_dict,
            profile_baseline=profile_baseline,
            mitre_techniques=mitre_techniques,
            tier_os="windows_v3",
            os_label="Windows v3.0 18F",
            is_admin=is_admin,
            priors=priors,
            signals=signals,
            forensic_evidence=forensic_evidence,
        )

    def evaluate_batch_dataframe(self, df: pd.DataFrame, os_type: str = "windows") -> List[Dict[str, Any]]:
        if not self.loaded:
            self.load()
        from backend.mitre_mapper import map_forensic_to_mitre

        X_df = df[self.feature_columns].astype(float)
        raw_ifs = -self.if_model.score_samples(X_df)
        s_ifs = np.clip(np.interp(raw_ifs, self.xp_anchors, self.target_anchors), 0.0, 100.0)
        xgb_probs = self.xgb_model.predict_proba(X_df)[:, 1]
        s_xgbs = xgb_probs * 100.0

        results = []
        for idx in range(len(df)):
            row = df.iloc[idx]
            s_if = round(float(s_ifs[idx]), 2)
            s_xgb = round(float(s_xgbs[idx]), 2)
            feat_d = {c: float(row[c]) for c in self.feature_columns}
            prof = str(row.get("profile_baseline", "General_Staff"))
            try:
                cmds = json.loads(row.get("sample_command_lines", "[]"))
            except Exception:
                cmds = []
            try:
                rules = json.loads(row.get("triggered_wazuh_rules", "[]"))
            except Exception:
                rules = []
            has_mitre = len(map_forensic_to_mitre({"sample_command_lines": cmds, "triggered_wazuh_rules": rules}, feat_d, "", os_type=os_type)) > 0
            has_hi, _ = self.has_high_impact_deviation(feat_d, prof, os_type=os_type)
            s_ens, src, _ = self._compute_adaptive_gate(s_if, s_xgb, has_high_impact=has_hi, has_mitre_threat=has_mitre)
            mad_top3 = self.explain_zero_safe_mad(feat_d, prof, top_k=3, os_type=os_type)
            results.append({
                "if_raw_score": round(float(raw_ifs[idx]), 4),
                "if_risk_score": s_if,
                "xgb_risk_score": s_xgb,
                "ensemble_risk_score": s_ens,
                "severity_level": self.classify_severity(s_ens),
                "detection_source": src,
                "explainability_mad": mad_top3,
            })
        return results


def compute_xgb_tree_contribs(
    xgb_model: Any,
    X_df: pd.DataFrame,
    feature_names: List[str],
    top_k: int = 3,
) -> List[Dict[str, Any]]:
    """Menghitung kontribusi lokal Native TreeSHAP (pred_contribs=True) tanpa pustaka shap eksternal."""
    if xgb_model is None or X_df is None or X_df.empty:
        return []
    try:
        booster = xgb_model.get_booster() if hasattr(xgb_model, "get_booster") else xgb_model
        dmat = xgb.DMatrix(X_df[feature_names], feature_names=feature_names)
        contribs = booster.predict(dmat, pred_contribs=True)
        if contribs is None or len(contribs) == 0:
            return []
        row = contribs[0]
        feat_vals = list(zip(feature_names, [float(v) for v in row[: len(feature_names)]]))
        positives = sorted(
            ((name, val) for name, val in feat_vals if val > 0.0),
            key=lambda kv: kv[1],
            reverse=True,
        )[:top_k]
        if not positives:
            positives = sorted(feat_vals, key=lambda kv: abs(kv[1]), reverse=True)[:top_k]
        return [{"feature": name, "contrib": round(val, 4)} for name, val in positives]
    except Exception:
        return []


def apply_two_hop_attribution(
    pred: Dict[str, Any],
    mitre_techniques: List[Dict[str, Any]],
    forensic_evidence: Dict[str, Any],
    os_type: str = "windows",
    max_commands: int = 15,
) -> Dict[str, Any]:
    """
    Two-Hop Deterministic Command Attribution:
    - Lompatan 1: ekstrak fitur pendorong dari MAD Top-3, XGBoost TreeSHAP, & Cold-Start Trigger Ledger.
    - Lompatan 2: gabungkan (deterministic join) dengan attributed_commands dari collector + pemetaan MITRE per baris.
    """
    from backend.mitre_mapper import build_tactic_sequence_and_summary, map_single_command_to_mitre

    fe = dict(forensic_evidence or {})
    ens = pred.get("hybrid_ensemble") or {}
    xgb_d = pred.get("xgboost") or {}
    mad_list = (pred.get("explainability_mad") or [])[:3]
    xgb_contribs = (xgb_d.get("xgb_top_contribs") or [])[:3]
    cs_triggers = list(ens.get("cold_start_triggers") or ens.get("high_impact_features_triggered") or [])

    mad_top_features = [
        {
            "feature": str(m.get("feature") or ""),
            "actual": float(m.get("observed_value", 0.0) or 0.0),
            "normal": float(m.get("profile_median", 0.0) or 0.0),
            "z_score": float(m.get("robust_z_score", 0.0) or 0.0),
        }
        for m in mad_list
        if isinstance(m, dict) and m.get("feature")
    ]
    fe["model_feature_drivers"] = {
        "mad_top_features": mad_top_features,
        "xgb_top_contribs": xgb_contribs,
        "cold_start_triggers": cs_triggers,
    }

    mad_rank = {item["feature"]: f"MAD_TOP{idx}" for idx, item in enumerate(mad_top_features, start=1)}
    xgb_rank = {str(item.get("feature") or ""): f"XGB_TOP{idx}" for idx, item in enumerate(xgb_contribs, start=1) if item.get("feature")}
    hi_set = {str(x) for x in cs_triggers if x and not str(x).upper().startswith("T")}
    mitre_lookup = {
        str(m.get("technique_id") or ""): str(m.get("tactic") or "Unknown")
        for m in (mitre_techniques or [])
        if isinstance(m, dict) and m.get("technique_id")
    }
    raw_cands = list(fe.get("attributed_commands") or [])
    rule_ids = {str(r).strip().lower() for r in (fe.get("triggered_wazuh_rules") or []) if str(r).strip()}
    omitted_routine = int(fe.get("routine_commands_omitted_count") or 0)

    enriched: List[Dict[str, Any]] = []
    risk_order = {"DANGEROUS": 0, "AMBIGUOUS": 1, "NOVEL": 2}
    is_cold_start = "COLD_START" in str(ens.get("pipeline_mode") or ens.get("detection_source") or "")
    window_mitre_ids = {
        str(m.get("technique_id") or "")
        for m in (mitre_techniques or [])
        if isinstance(m, dict) and m.get("technique_id")
    }
    window_hard_mitre_ids = {
        str(m.get("technique_id") or "")
        for m in (mitre_techniques or [])
        if isinstance(m, dict) and m.get("technique_id") and str(m.get("guard_tier") or "hard").lower() == "hard"
    }
    for cand in raw_cands:
        if not isinstance(cand, dict):
            continue
        cmd_txt = str(cand.get("cmd") or "").strip()[:220]
        proc_txt = str(cand.get("process") or "").strip()
        parent_txt = str(cand.get("parent") or "").strip()
        feats_hit = [str(f) for f in (cand.get("triggered_features") or []) if str(f).strip()]
        # Anti-broadcast: cocokkan MITRE per baris HANYA terhadap teks perintah/proses/parent/EID baris ini
        cmd_mitre = map_single_command_to_mitre(
            cmd_txt,
            os_type=os_type,
            rule_ids=None,
            process_name=proc_txt,
            parent_name=parent_txt,
        )
        # Sinkronisasi Tier-2 (Bug #7): jangan tempelkan MITRE context_sensitive ke Two-Hop
        # bila di level jendela tidak ada teknik aktif yang sama.
        effective_cmd_mitre = [
            m for m in cmd_mitre
            if str(m.get("guard_tier") or "hard").lower() == "hard"
            or (m["technique_id"] in window_mitre_ids)
        ]
        verified_cmd_ids = {m["technique_id"] for m in effective_cmd_mitre}
        mitre_ids = list(dict.fromkeys(
            [str(x) for x in (cand.get("mitre_ids") or []) if str(x).strip() and str(x) in verified_cmd_ids]
            + [m["technique_id"] for m in effective_cmd_mitre]
        ))
        for m in effective_cmd_mitre:
            mitre_lookup.setdefault(m["technique_id"], m["tactic"])
        has_hard_mitre = any(m.get("guard_tier") == "hard" for m in effective_cmd_mitre)
        has_ctx_mitre = any(m.get("guard_tier") == "context_sensitive" for m in effective_cmd_mitre)

        drivers: List[str] = []
        if mitre_ids and (has_hard_mitre or (any(mid in window_hard_mitre_ids for mid in mitre_ids)) or (window_mitre_ids and not xgb_contribs)):
            drivers.append("COLD_START_MITRE" if is_cold_start else "MITRE_RULE")
        for f_name in feats_hit:
            if f_name in hi_set and "COLD_START_HI" not in drivers:
                drivers.append("COLD_START_HI")
            if f_name in xgb_rank and xgb_rank[f_name] not in drivers:
                drivers.append(xgb_rank[f_name])
            if f_name in mad_rank and mad_rank[f_name] not in drivers:
                drivers.append(mad_rank[f_name])

        base_risk = str(cand.get("risk_level") or "").upper()
        if (
            base_risk == "DANGEROUS"
            or has_hard_mitre
            or any(f in {"object_access_denied_count", "sensitive_file_access_count", "persistence_or_account_mod_count", "hard_evasion_lolbin_count"} for f in feats_hit)
        ):
            risk_lvl = "DANGEROUS"
        elif (
            base_risk == "AMBIGUOUS"
            or has_ctx_mitre
            or any(f in {"encoded_or_lolbin_count", "exec_from_temp_or_obfuscated_count", "recon_or_admin_cmd_count", "shell_recon_count", "archive_or_nonbrowser_net_count", "archive_transfer_count"} for f in feats_hit)
        ):
            risk_lvl = "AMBIGUOUS"
        elif base_risk == "NOVEL" or any(f in {"unseen_process_count", "unseen_command_count"} for f in feats_hit) or drivers:
            risk_lvl = "NOVEL"
        else:
            omitted_routine += 1
            continue

        enriched.append({
            "ts": str(cand.get("ts") or ""),
            "process": str(cand.get("process") or ""),
            "parent": str(cand.get("parent") or ""),
            "pid": str(cand.get("pid") or ""),
            "ppid": str(cand.get("ppid") or ""),
            "cmd": cmd_txt,
            "risk_level": risk_lvl,
            "triggered_features": list(dict.fromkeys(feats_hit)),
            "mitre_ids": mitre_ids,
            "score_drivers": drivers,
        })

    enriched.sort(key=lambda x: (risk_order.get(x["risk_level"], 9), -len(x["score_drivers"]), x["ts"]))
    fe["attributed_commands"] = enriched[:max_commands]
    fe["routine_commands_omitted_count"] = omitted_routine

    raw_trees = [dict(tr) for tr in ((fe.get("command_chains") or {}).get("process_trees") or []) if isinstance(tr, dict)]
    if not raw_trees and enriched:
        seen_paths: set = set()
        for item in enriched:
            if item["parent"] and item["process"]:
                p_str = f"{item['parent']} -> {item['process']}"
                if p_str.lower() not in seen_paths and len(raw_trees) < 10:
                    seen_paths.add(p_str.lower())
                    raw_trees.append({
                        "root": item["parent"],
                        "path": p_str,
                        "max_risk": item["risk_level"],
                        "mitre_ids": list(item["mitre_ids"]),
                    })
    else:
        for tr in raw_trees:
            tr["mitre_ids"] = list(dict.fromkeys(str(m).strip() for m in (tr.get("mitre_ids") or []) if str(m).strip()))
        # Reset/cocokkan ulang mitre_ids pohon secara ketat per node/edge (anti-substring leak & hubungkan child ke tail)
        for item in enriched:
            i_proc = str(item.get("process") or "").strip()
            i_par = str(item.get("parent") or "").strip()
            i_proc_l = i_proc.lower()
            i_par_l = i_par.lower()
            matched_any = False
            for tr in raw_trees:
                nodes = [n.strip() for n in str(tr.get("path") or "").split("->") if n.strip()]
                nodes_l = [n.lower() for n in nodes]
                if not nodes_l:
                    continue
                is_exact_edge = False
                if i_proc_l and i_proc_l in nodes_l:
                    if not i_par_l:
                        is_exact_edge = True
                    else:
                        for idx in range(1, len(nodes_l)):
                            if nodes_l[idx] == i_proc_l and nodes_l[idx - 1] == i_par_l:
                                is_exact_edge = True
                                break
                elif i_proc_l and i_par_l and nodes_l[-1] == i_par_l and i_proc_l not in nodes_l:
                    # Sambungkan node anak langsung ke ujung rantai yang sama (mis. powershell.exe -> whoami.exe)
                    nodes.append(i_proc)
                    tr["path"] = " -> ".join(nodes)
                    is_exact_edge = True
                if is_exact_edge:
                    matched_any = True
                    best_r = str(tr.get("max_risk") or "NOVEL").upper()
                    if risk_order.get(item["risk_level"], 9) < risk_order.get(best_r, 9):
                        tr["max_risk"] = item["risk_level"]
                    for mid in item["mitre_ids"]:
                        if mid not in tr["mitre_ids"]:
                            tr["mitre_ids"].append(mid)
            if not matched_any and i_par and i_proc and len(raw_trees) < 10:
                raw_trees.append({
                    "root": i_par,
                    "path": f"{i_par} -> {i_proc}",
                    "max_risk": item["risk_level"],
                    "mitre_ids": list(item["mitre_ids"]),
                })

    fe["command_chains"] = build_tactic_sequence_and_summary(
        attributed_commands=fe["attributed_commands"],
        process_trees=raw_trees,
        mitre_lookup=mitre_lookup,
    )
    return fe
