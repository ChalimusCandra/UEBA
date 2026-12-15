"""
Context-Aware & OS-Separated Rule-to-MITRE ATT&CK Mapper (v3.0 Stage 0).
Membaca aturan pemetaan Windows & Linux secara dinamis dari config/ueba_rules.json
melalui UEBARulesRegistry (mendukung hot-reload dan pencocokan konteks argumen/target).
"""

import re
from typing import Any, Dict, List, Optional

from backend.rules_registry import rules_registry


def _infer_os_type(features_dict: Optional[Dict[str, Any]], explicit_os: Optional[str] = None) -> str:
    if explicit_os and str(explicit_os).strip().lower() in {"windows", "linux"}:
        return str(explicit_os).strip().lower()
    feats = features_dict or {}
    if any(k in feats for k in ("ssh_logon_count", "sudo_exec_count", "failed_auth_count", "shell_recon_count")):
        return "linux"
    return "windows"


def _rule_matches_corpus(rule: Dict[str, Any], corpus: str, cmd_lines: Optional[List[str]] = None) -> Optional[str]:
    keywords = [str(k).lower() for k in rule.get("keywords", [])]
    req_ctx = [str(c).lower() for c in rule.get("required_any_context", [])]
    excl_ctx = [str(x).lower() for x in rule.get("exclude_patterns", [])]
    regex_list = [str(rx) for rx in rule.get("regex_patterns", [])]

    if excl_ctx and any(ex in corpus for ex in excl_ctx):
        return None

    def _find_primary_hit(text_low: str, raw_text: str) -> Optional[str]:
        hit_kw = next((kw for kw in keywords if kw in text_low), None)
        if hit_kw:
            return hit_kw.strip()
        for rx in regex_list:
            m = re.search(rx, raw_text, flags=re.IGNORECASE)
            if m:
                return m.group(0).strip()[:64]
        return None

    if req_ctx and cmd_lines:
        # Cocokkan keyword/regex & konteks dalam baris perintah yang sama agar flag perintah A tidak bocor ke perintah B
        for line in cmd_lines:
            line_lower = line.lower()
            if excl_ctx and any(ex in line_lower for ex in excl_ctx):
                continue
            primary = _find_primary_hit(line_lower, line)
            if primary:
                ctx_hit = next((ctx for ctx in req_ctx if ctx in line_lower), None)
                if ctx_hit:
                    return f"{primary} + {ctx_hit.strip()}"
        return None

    primary = _find_primary_hit(corpus, corpus)
    if primary:
        if req_ctx:
            ctx_hit = next((ctx for ctx in req_ctx if ctx in corpus), None)
            if not ctx_hit:
                return None
            return f"{primary} + {ctx_hit.strip()}"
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
    corpus = (" ".join(cmds) + " " + " ".join(rules)).lower()

    active_rules = rules_registry.get_mitre_rules(resolved_os)
    policies = rules_registry.get_policies()
    bf_threshold = float(policies.get("failed_count_brute_force_threshold", 3))

    matched: List[Dict[str, str]] = []
    seen_ids = set()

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
        indicator = _rule_matches_corpus(rule, corpus, cmd_lines=cmds)
        if indicator and tech_id not in seen_ids:
            seen_ids.add(tech_id)
            matched.append({
                "technique_id": tech_id,
                "name": str(rule["name"]),
                "tactic": str(rule["tactic"]),
                "matched_indicator": indicator,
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
