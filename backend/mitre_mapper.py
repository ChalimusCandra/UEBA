"""
Context-Aware & OS-Separated Rule-to-MITRE ATT&CK Mapper (v3.0 Stage 0).
Membaca aturan pemetaan Windows & Linux secara dinamis dari config/ueba_rules.json
melalui UEBARulesRegistry (mendukung hot-reload dan pencocokan konteks argumen/target).
"""

import re
from typing import Any, Dict, List, Optional, Set

from backend.rules_registry import rules_registry

_BARE_WHOAMI_RE = re.compile(r"\bwhoami(?:\.exe)?\b", re.IGNORECASE)
_LIN_WHOAMI_OR_ID_RE = re.compile(
    r"(?:^|[;&|]\s*|&&\s*|\bsudo\s+)(?:/usr/bin/)?(?:whoami|id(?:\s+-a)?)(?=\s*$|\s*[;&|])",
    re.IGNORECASE,
)
_SUSPICIOUS_WIN_LINEAGE_RE = re.compile(
    r"(?:suspicious lineage|(?:winword|excel|powerpnt|outlook|msaccess|acrobat|acrord32|msedge|chrome|firefox)\.exe\s*->)",
    re.IGNORECASE,
)


def summarize_mitre_kill_chain(mitre_techniques: Optional[List[Dict[str, Any]]]) -> Dict[str, Any]:
    """Menghitung konektivitas multi-taktik MITRE ATT&CK dalam satu jendela evaluasi."""
    tactics = sorted({
        str(m.get("tactic") or "").strip()
        for m in (mitre_techniques or [])
        if isinstance(m, dict) and str(m.get("tactic") or "").strip()
    })
    return {
        "unique_tactic_count": len(tactics),
        "mitre_tactics": tactics,
        "is_multi_tactic_kill_chain": len(tactics) >= 2,
    }


def _infer_os_type(features_dict: Optional[Dict[str, Any]], explicit_os: Optional[str] = None) -> str:
    if explicit_os and str(explicit_os).strip().lower() in {"windows", "linux"}:
        return str(explicit_os).strip().lower()
    feats = features_dict or {}
    if any(k in feats for k in ("ssh_logon_count", "sudo_exec_count", "failed_auth_count", "shell_recon_count")):
        return "linux"
    return "windows"


def _match_keyword_safely(kw: str, text_low: str, raw_text: str, rule_ids: Set[str]) -> bool:
    """Mencocokkan kata kunci non-numerik secara langsung, dan menolak angka polos sebagai substring bebas."""
    if not kw:
        return False
    if kw.isdigit():
        if kw in rule_ids:
            return True
        return bool(
            re.search(
                rf"(?<![a-z0-9_])(?:eid|event[\s_-]*id|eventid|wazuh[\s_-]*rule|rule)[\s:=#]*{re.escape(kw)}\b",
                raw_text,
                flags=re.IGNORECASE,
            )
        )
    return kw in text_low


def _rule_matches_corpus(
    rule: Dict[str, Any],
    corpus: str,
    cmd_lines: Optional[List[str]] = None,
    rule_ids: Optional[Set[str]] = None,
) -> Optional[str]:
    active_rule_ids: Set[str] = set(rule_ids or set())
    keywords = [str(k).lower() for k in rule.get("keywords", [])]
    wazuh_rules = [str(w).strip().lower() for w in rule.get("wazuh_rules", []) if str(w).strip()]
    req_ctx = [str(c).lower() for c in rule.get("required_any_context", [])]
    req_wazuh_rules = [str(w).strip().lower() for w in rule.get("required_any_wazuh_rules", []) if str(w).strip()]
    excl_ctx = [str(x).lower() for x in rule.get("exclude_patterns", [])]
    regex_list = [str(rx) for rx in rule.get("regex_patterns", [])]

    excl_corpus = f"{corpus} {' '.join(sorted(active_rule_ids))}".strip()
    if excl_ctx and any(ex in excl_corpus for ex in excl_ctx):
        return None

    has_req_ctx = bool(req_ctx or req_wazuh_rules)

    def _find_primary_hit(text_low: str, raw_text: str) -> Optional[str]:
        rule_hit = next((wr for wr in wazuh_rules if wr in active_rule_ids), None)
        if rule_hit:
            return rule_hit
        hit_kw = next((kw for kw in keywords if _match_keyword_safely(kw, text_low, raw_text, active_rule_ids)), None)
        if hit_kw:
            return hit_kw.strip()
        for rx in regex_list:
            m = re.search(rx, raw_text, flags=re.IGNORECASE)
            if m:
                return m.group(0).strip()[:64]
        return None

    def _find_required_context(line_low: str, raw_line: str) -> Optional[str]:
        wr_hit = next((wr for wr in req_wazuh_rules if wr in active_rule_ids), None)
        if wr_hit:
            return wr_hit
        for ctx in req_ctx:
            if _match_keyword_safely(ctx, line_low, raw_line, active_rule_ids):
                return ctx.strip()
        return None

    if has_req_ctx and cmd_lines:
        # Cocokkan keyword/regex & konteks dalam baris perintah yang sama agar flag perintah A tidak bocor ke perintah B
        for line in cmd_lines:
            line_lower = line.lower()
            if excl_ctx and any(ex in line_lower for ex in excl_ctx):
                continue
            primary = _find_primary_hit(line_lower, line)
            if primary:
                ctx_hit = _find_required_context(line_lower, line)
                if ctx_hit:
                    return f"{primary} + {ctx_hit}"
        return None

    primary = _find_primary_hit(corpus, corpus)
    if primary:
        if has_req_ctx:
            ctx_hit = _find_required_context(corpus, corpus)
            if not ctx_hit:
                return None
            return f"{primary} + {ctx_hit}"
        return primary

    return None


def map_forensic_to_mitre(
    forensic_dict: Optional[Dict[str, Any]],
    features_dict: Optional[Dict[str, Any]] = None,
    severity_level: str = "",
    os_type: Optional[str] = None,
) -> List[Dict[str, str]]:
    """Memetakan evidence forensik dan fitur perilaku ke daftar teknik MITRE ATT&CK unik secara kontekstual."""
    fe = forensic_dict or {}
    feats = features_dict or {}
    resolved_os = _infer_os_type(feats, os_type)

    cmds = [str(c) for c in (fe.get("sample_command_lines") or [])]
    rules = [str(r) for r in (fe.get("triggered_wazuh_rules") or [])]
    rule_ids = {r.strip().lower() for r in rules if r.strip()}
    corpus = " ".join(cmds).lower()

    active_rules = rules_registry.get_mitre_rules(resolved_os)
    policies = rules_registry.get_policies()
    bf_threshold = float(policies.get("failed_count_brute_force_threshold", 3))

    matched: List[Dict[str, str]] = []
    seen_idx: Dict[str, int] = {}

    arch_val = float(
        feats.get(
            "archive_transfer_count" if resolved_os == "linux" else "archive_or_nonbrowser_net_count",
            feats.get("archive_or_zip_count", 0),
        )
        or 0
    )
    sens_access_val = float(
        feats.get(
            "sensitive_file_access_count" if resolved_os == "linux" else "object_access_denied_count",
            feats.get("sensitive_access_count", 0),
        )
        or 0
    )

    for rule in active_rules:
        tech_id = str(rule["technique_id"])
        if tech_id == "T1052.001" and arch_val < 1 and sens_access_val < 1:
            # USB storage biasa tanpa aktivitas staging/arsip/akses ditolak tidak boleh memicu T1052.001 (Celah #5)
            continue
        indicator = _rule_matches_corpus(rule, corpus, cmd_lines=cmds, rule_ids=rule_ids)
        if not indicator:
            continue
        rule_tier = str(rule.get("guard_tier") or "hard").strip().lower()
        if rule_tier not in {"hard", "context_sensitive"}:
            rule_tier = "hard"
        entry = {
            "technique_id": tech_id,
            "name": str(rule["name"]),
            "tactic": str(rule["tactic"]),
            "matched_indicator": indicator,
            "guard_tier": rule_tier,
        }
        if tech_id not in seen_idx:
            seen_idx[tech_id] = len(matched)
            matched.append(entry)
        elif rule_tier == "hard" and matched[seen_idx[tech_id]].get("guard_tier") != "hard":
            # Fail-safe: jika Tier-1 hard dan Tier-2 context_sensitive sama-sama cocok, hard selalu menang.
            matched[seen_idx[tech_id]] = entry

    seen_ids = set(seen_idx.keys())

    # Pemetaan kondisional untuk perintah dual-use polos `whoami` / `id` (Revisi 1 Palantir ADS)
    if resolved_os == "windows" and "T1087" not in seen_ids and any(_BARE_WHOAMI_RE.search(c) for c in cmds):
        win_recon_val = float(feats.get("recon_or_admin_cmd_count", feats.get("admin_action_count", 0)) or 0)
        win_failed_val = float(feats.get("failed_logon_count", feats.get("failed_count", 0)) or 0)
        win_has_hi = (
            win_failed_val >= bf_threshold
            or float(feats.get("object_access_denied_count", 0) or 0) >= 1
            or float(feats.get("encoded_or_lolbin_count", 0) or 0) >= 1
            or float(feats.get("persistence_or_account_mod_count", 0) or 0) >= 1
            or float(feats.get("remote_or_explicit_logon_count", 0) or 0) >= 1
            or bool(_SUSPICIOUS_WIN_LINEAGE_RE.search(corpus))
            or bool(matched)
        )
        if win_recon_val >= 2 or win_has_hi:
            seen_ids.add("T1087")
            matched.append({
                "technique_id": "T1087",
                "name": "Account Discovery",
                "tactic": "Discovery",
                "matched_indicator": "whoami (contextual recon/impact)",
            })
    elif resolved_os == "linux" and "T1087.001" not in seen_ids and any(_LIN_WHOAMI_OR_ID_RE.search(c) for c in cmds):
        lin_recon_val = float(feats.get("shell_recon_count", 0) or 0)
        lin_failed_val = float(feats.get("failed_auth_count", feats.get("failed_count", 0)) or 0)
        lin_has_hi = (
            lin_failed_val >= bf_threshold
            or float(feats.get("sensitive_file_access_count", 0) or 0) >= 1
            or float(feats.get("persistence_or_account_mod_count", 0) or 0) >= 1
            or float(feats.get("exec_from_temp_or_obfuscated_count", 0) or 0) >= 1
            or float(feats.get("unseen_source_ip_count", 0) or 0) >= 1
            or bool(matched)
        )
        if lin_recon_val >= 2 or lin_has_hi:
            seen_ids.add("T1087.001")
            matched.append({
                "technique_id": "T1087.001",
                "name": "Account Discovery (Local Account)",
                "tactic": "Discovery",
                "matched_indicator": "whoami/id (contextual recon/impact)",
            })

    # Pemetaan berbasis fitur apabila indikator gagal login melampaui ambang batas
    if resolved_os == "linux":
        failed_key = "failed_auth_count"
    elif "failed_logon_count" in feats:
        failed_key = "failed_logon_count"
    else:
        failed_key = "failed_count"
    failed_val = float(feats.get(failed_key, feats.get("failed_count", 0)) or 0)
    if failed_val >= bf_threshold and "T1110" not in seen_ids:
        seen_ids.add("T1110")
        matched.append({
            "technique_id": "T1110",
            "name": "SSH Brute Force" if resolved_os == "linux" else "Brute Force",
            "tactic": "Credential Access",
            "matched_indicator": f"{failed_key}={int(failed_val)}",
        })

    # Fallback hak istimewa anomali ketika severity WARNING/CRITICAL namun belum ada signature spesifik
    priv_key = "sudo_exec_count" if resolved_os == "linux" else "privileged_logon_count"
    priv_val = float(feats.get(priv_key, feats.get("privileged_logon_count", 0)) or 0)
    if (
        str(severity_level or "").upper() in {"WARNING", "CRITICAL"}
        and not matched
        and priv_val >= 1
    ):
        matched.append({
            "technique_id": "T1078",
            "name": "Valid Accounts",
            "tactic": "Privilege Escalation",
            "matched_indicator": f"Anomalous privileged behavioral window ({priv_key}={int(priv_val)})",
        })

    return matched
