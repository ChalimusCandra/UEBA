"""
Context-Aware & OS-Separated Rule-to-MITRE ATT&CK Mapper (v3.0 Stage 0).
Membaca aturan pemetaan Windows & Linux secara dinamis dari config/ueba_rules.json
melalui UEBARulesRegistry (mendukung hot-reload dan pencocokan konteks argumen/target).
"""

import re
from typing import Any, Dict, List, Optional, Set, Tuple

from backend.rules_registry import rules_registry

_BARE_WHOAMI_RE = re.compile(r"\bwhoami(?:\.exe)?\b", re.IGNORECASE)
_WHOAMI_USER_ONLY_RE = re.compile(
    r"^\s*(?:\"?(?:[a-z]:\\windows\\system32\\)?whoami(?:\.exe)?\"?)(?:\s+/user)?(?:\s+/fo\s+\w+)?(?:\s+/nh)?\s*$",
    re.IGNORECASE,
)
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
        if tech_id == "T1547.001":
            # Saring per-baris kunci notifikasi UI Windows RunNotification agar tidak memicu T1547.001 lewat
            # keyword 'eid 13', tanpa menyembunyikan persistensi Run\ asli yang mungkin muncul di jendela sama.
            eff_cmds = [c for c in cmds if "\\currentversion\\runnotification" not in c.lower()]
            eff_corpus = " ".join(eff_cmds).lower()
            if cmds and not eff_cmds:
                continue
            indicator = _rule_matches_corpus(rule, eff_corpus, cmd_lines=eff_cmds, rule_ids=rule_ids)
        else:
            indicator = _rule_matches_corpus(rule, corpus, cmd_lines=cmds, rule_ids=rule_ids)
        if not indicator:
            continue
        rule_tier = str(rule.get("guard_tier") or "hard").strip().lower()
        if rule_tier not in {"hard", "context_sensitive"}:
            rule_tier = "hard"
        if tech_id == "T1082":
            rule_tier = "context_sensitive"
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
            # whoami /user atau whoami polos dari parent aman tidak ikut memicu T1087 hanya karena
            # recon_or_admin_cmd_count >= 2 tanpa sinyal High-Impact / parent berisiko / MITRE lain.
            only_whoami_user = all(
                bool(_WHOAMI_USER_ONLY_RE.match(c))
                for c in cmds if _BARE_WHOAMI_RE.search(c)
            )
            if only_whoami_user and not win_has_hi:
                pass
            else:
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


_TACTIC_STAGE_ORDER: Dict[str, int] = {
    "Initial Access": 1,
    "Execution": 2,
    "Persistence": 3,
    "Privilege Escalation": 4,
    "Defense Evasion": 5,
    "Credential Access": 6,
    "Discovery": 7,
    "Lateral Movement": 8,
    "Collection": 9,
    "Command and Control": 10,
    "Exfiltration": 11,
    "Impact": 12,
}


_T1059_INTERPRETERS = frozenset({
    "powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe", "mshta.exe",
})

_NON_T1059_PROCS = frozenset({
    "rundll32.exe", "sc.exe", "schtasks.exe", "msedge.exe", "chrome.exe", "firefox.exe", "brave.exe",
})

_SENSITIVE_TARGET_RE = re.compile(
    r"(?:[a-z]:\\(?:[^\\:*?\"<>|\s]+\\)*(?:restricted|secret|credential|password|payroll|gaji|lsass)[^\"'\s]*|"
    r"/etc/(?:shadow|sudoers|passwd)|/[^\s\"']*\.ssh/[^\s\"']*|[^\s\"']*lsass\.dmp)",
    re.IGNORECASE,
)


def dedupe_process_trees(trees: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """
    Memangkas subtree pendek yang sudah menjadi bagian kontigu dari pohon proses yang lebih panjang
    (mis. buang `ueipoobecheck.exe -> schtasks.exe` bila `svchost.exe -> ueipoobecheck.exe -> schtasks.exe` ada),
    sambil menggabungkan `mitre_ids` dan `max_risk` tertinggi ke pohon induknya.
    """
    risk_rank = {"DANGEROUS": 0, "AMBIGUOUS": 1, "NOVEL": 2}
    cleaned: List[Dict[str, Any]] = []
    for raw in trees or []:
        if not isinstance(raw, dict):
            continue
        raw_path = str(raw.get("path") or "").strip()
        nodes = [n.strip() for n in raw_path.split("->") if n.strip()]
        if not nodes:
            continue
        norm_path = " -> ".join(n.lower() for n in nodes)
        cleaned.append({
            "root": str(raw.get("root") or nodes[0]).strip(),
            "path": " -> ".join(nodes),
            "_norm": norm_path,
            "_len": len(nodes),
            "max_risk": str(raw.get("max_risk") or "NOVEL").upper(),
            "mitre_ids": list(dict.fromkeys(str(m).strip() for m in (raw.get("mitre_ids") or []) if str(m).strip())),
        })
    merged_exact: Dict[str, Dict[str, Any]] = {}
    for tr in cleaned:
        key = tr["_norm"]
        prev = merged_exact.get(key)
        if prev is None:
            merged_exact[key] = tr
        else:
            if risk_rank.get(tr["max_risk"], 9) < risk_rank.get(prev["max_risk"], 9):
                prev["max_risk"] = tr["max_risk"]
            for m in tr["mitre_ids"]:
                if m not in prev["mitre_ids"]:
                    prev["mitre_ids"].append(m)

    ordered = sorted(merged_exact.values(), key=lambda x: (-x["_len"], risk_rank.get(x["max_risk"], 9), x["_norm"]))
    kept: List[Dict[str, Any]] = []
    for cand in ordered:
        c_norm = cand["_norm"]
        enclosing = None
        for existing in kept:
            e_norm = existing["_norm"]
            if (
                existing["_len"] > cand["_len"]
                and (
                    e_norm.startswith(c_norm + " -> ")
                    or e_norm.endswith(" -> " + c_norm)
                    or (" -> " + c_norm + " -> ") in e_norm
                )
            ):
                enclosing = existing
                break
        if enclosing is not None:
            if risk_rank.get(cand["max_risk"], 9) < risk_rank.get(enclosing["max_risk"], 9):
                enclosing["max_risk"] = cand["max_risk"]
            for m in cand["mitre_ids"]:
                if m not in enclosing["mitre_ids"]:
                    enclosing["mitre_ids"].append(m)
            continue
        kept.append(cand)

    kept.sort(key=lambda x: (risk_rank.get(x["max_risk"], 9), -len(x["mitre_ids"]), -x["_len"], x["_norm"]))
    return [
        {
            "root": tr["root"],
            "path": tr["path"],
            "max_risk": tr["max_risk"],
            "mitre_ids": tr["mitre_ids"],
        }
        for tr in kept
    ]


def map_single_command_to_mitre(
    cmd_line: str,
    os_type: str = "windows",
    rule_ids: Optional[Set[str]] = None,
    process_name: str = "",
    parent_name: str = "",
) -> List[Dict[str, str]]:
    """
    Memetakan 1 baris perintah spesifik ke teknik MITRE secara ketat (ANTI-BROADCAST):
    hanya mencocokkan teks perintah, nama proses, parent, atau Event ID yang benar-benar ada
    pada baris tersebut (TIDAK membroadcast wazuh_rules tingkat jendela).
    """
    txt = str(cmd_line or "").strip()
    proc_low = str(process_name or "").strip().lower()
    if not txt and not proc_low:
        return []
    resolved_os = "linux" if str(os_type or "windows").strip().lower() == "linux" else "windows"
    active_rules = rules_registry.get_mitre_rules(resolved_os)
    eval_txt = txt
    if proc_low and proc_low not in txt.lower():
        eval_txt = f"{proc_low} {txt}".strip()
    low = eval_txt.lower()
    # Anti-broadcast: abaikan rule_ids tingkat jendela global agar 92032/92052 tidak menempel ke semua proses.
    active_rule_ids: Set[str] = set()
    matched: List[Dict[str, str]] = []
    seen_idx: Dict[str, int] = {}

    for rule in active_rules:
        tech_id = str(rule["technique_id"])
        # T1052.001 butuh koroborasi staging/arsip level jendela sehingga tidak dinilai dari 1 baris polos USB
        if tech_id == "T1052.001":
            continue
        if tech_id == "T1547.001" and "\\currentversion\\runnotification" in low:
            continue
        if tech_id == "T1059.001":
            if proc_low in _NON_T1059_PROCS:
                continue
            if proc_low and proc_low not in _T1059_INTERPRETERS and not any(
                interp in low for interp in ("powershell", "pwsh", "cmd.exe", "wscript", "cscript", "mshta", "bitsadmin")
            ):
                continue
        if tech_id == "T1053.005" and proc_low and proc_low not in {"schtasks.exe", "at.exe", "eid_4698"}:
            if not any(tok in low for tok in ("schtasks", "at.exe", "eid 4698", "eventid 4698", "event id 4698")):
                continue
        if tech_id == "T1547.001":
            if not any(tok in low for tok in ("eid 13", "sysmon eid 13", "officesynchelper", "\\currentversion\\run")):
                continue
        indicator = _rule_matches_corpus(rule, low, cmd_lines=[eval_txt], rule_ids=active_rule_ids)
        if not indicator:
            continue
        rule_tier = str(rule.get("guard_tier") or "hard").strip().lower()
        if rule_tier not in {"hard", "context_sensitive"}:
            rule_tier = "hard"
        if tech_id == "T1082":
            rule_tier = "context_sensitive"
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
            matched[seen_idx[tech_id]] = entry
    return matched


def build_tactic_sequence_and_summary(
    attributed_commands: List[Dict[str, Any]],
    process_trees: List[Dict[str, Any]],
    mitre_lookup: Optional[Dict[str, str]] = None,
) -> Dict[str, Any]:
    """Menyusun urutan taktik MITRE kronologis, status rantai terkoordinasi berbasis 1 pohon/aset, dan ringkasan ID."""
    id_to_tactic = dict(mitre_lookup or {})
    seq_items: List[Dict[str, str]] = []
    seen_seq: Set[Tuple[str, str, str]] = set()
    target_to_procs: Dict[str, Set[str]] = {}

    sorted_cmds = sorted(
        (c for c in (attributed_commands or []) if isinstance(c, dict)),
        key=lambda x: str(x.get("ts") or ""),
    )
    for cmd_obj in sorted_cmds:
        ts_val = str(cmd_obj.get("ts") or "")
        proc_val = str(cmd_obj.get("process") or "")
        cmd_val = str(cmd_obj.get("cmd") or "")
        for m_tgt in _SENSITIVE_TARGET_RE.findall(cmd_val):
            t_norm = m_tgt.strip().lower()
            if t_norm and proc_val:
                target_to_procs.setdefault(t_norm, set()).add(proc_val.lower())
        for mid in cmd_obj.get("mitre_ids") or []:
            mid_s = str(mid or "").strip()
            if not mid_s:
                continue
            tac = id_to_tactic.get(mid_s, "Unknown")
            if tac == "Unknown":
                continue
            key = (ts_val, mid_s, proc_val)
            if key not in seen_seq:
                seen_seq.add(key)
                seq_items.append({
                    "ts": ts_val,
                    "tactic": tac,
                    "mitre_id": mid_s,
                    "process": proc_val,
                })

    seq_items.sort(key=lambda x: (x["ts"], _TACTIC_STAGE_ORDER.get(x["tactic"], 99), x["mitre_id"]))
    unique_tactics: List[str] = []
    for item in seq_items:
        t = item["tactic"]
        if t and t != "Unknown" and t not in unique_tactics:
            unique_tactics.append(t)

    trees = dedupe_process_trees([tr for tr in (process_trees or []) if isinstance(tr, dict)])
    has_single_tree_multi_tactic = False
    best_tree_tactics: List[str] = []
    for tr in trees:
        tr_tactics: List[str] = []
        for mid in tr.get("mitre_ids") or []:
            tac = id_to_tactic.get(str(mid or "").strip(), "Unknown")
            if tac and tac != "Unknown" and tac not in tr_tactics:
                tr_tactics.append(tac)
        if len(tr_tactics) >= 2:
            has_single_tree_multi_tactic = True
            if len(tr_tactics) > len(best_tree_tactics):
                best_tree_tactics = tr_tactics

    shared_sensitive_targets = [t for t, ps in target_to_procs.items() if len(ps) >= 2]
    has_shared_sensitive_target = bool(shared_sensitive_targets)
    is_coordinated = has_single_tree_multi_tactic or has_shared_sensitive_target

    has_connected_multi_hop_danger = any(
        "->" in str(tr.get("path") or "")
        and str(tr.get("max_risk") or "").upper() in {"DANGEROUS", "AMBIGUOUS"}
        and len(tr.get("mitre_ids") or []) >= 1
        for tr in trees
    )

    tree_cnt = len(trees)
    if has_single_tree_multi_tactic:
        tactic_arrow = " -> ".join(best_tree_tactics[:4])
        chain_summary = (
            f"Terdeteksi rantai terkoordinasi dalam 1 pohon proses "
            f"dengan {len(best_tree_tactics)} taktik MITRE berurutan ({tactic_arrow})."
        )
    elif has_shared_sensitive_target:
        chain_summary = (
            f"Terdeteksi aktivitas lintas-proses terkoordinasi pada aset sensitif yang sama "
            f"({shared_sensitive_targets[0][:60]})."
        )
    elif tree_cnt >= 2:
        if len(unique_tactics) >= 2:
            t_txt = f"{len(unique_tactics)} taktik MITRE berbeda muncul pada pohon terpisah ({', '.join(unique_tactics[:3])})"
        elif len(unique_tactics) == 1:
            t_txt = f"hanya 1 taktik MITRE aktif ({unique_tactics[0]})"
        else:
            t_txt = "belum ada taktik MITRE terkonfirmasi"
        chain_summary = f"Terdeteksi {tree_cnt} rantai proses terpisah (tidak saling berhubungan); {t_txt}."
    elif tree_cnt == 1 and has_connected_multi_hop_danger:
        t_txt = f"taktik {', '.join(unique_tactics)}" if unique_tactics else "anomali perilaku"
        chain_summary = f"Terdeteksi 1 rantai proses terhubung ({trees[0].get('path', '')}); {t_txt}."
    elif len(unique_tactics) == 1:
        chain_summary = f"Aktivitas terbatas pada 1 taktik MITRE ({unique_tactics[0]})."
    else:
        chain_summary = "Tidak ditemukan rantai serangan terhubung dalam jendela ini."

    return {
        "process_trees": trees[:5],
        "tactic_sequence": seq_items[:12],
        "is_coordinated_chain": is_coordinated,
        "chain_summary": chain_summary,
    }
