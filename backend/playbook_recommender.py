"""
GELOMBANG 1 - HITL Response Playbook Recommender (Berbasis NIST SP 800-61).
Lapis deterministik (0 ms, offline, konsisten) dari config/ueba_rules.json:
- Memetakan (OS + Severity + Teknik MITRE + Fitur Pemicu) ke 3 tahap respons:
  1. Verifikasi Cepat (Triage)
  2. Kontainmen Out-of-Band (siap salin, 100% Human-in-the-Loop, remote_commands=0)
  3. Preservasi Bukti & Pemulihan
"""

from __future__ import annotations

import html
import ipaddress
import re
from typing import Any, Dict, List, Optional

from backend.rules_registry import rules_registry

SAFE_ID_RE = re.compile(r"[^A-Za-z0-9._-]")


def _sanitize_identifier(raw_val: Optional[str], fallback: str) -> str:
    cleaned = SAFE_ID_RE.sub("", str(raw_val or "").strip())
    return cleaned[:48] if cleaned else fallback


def _extract_primary_source_ip(forensic_evidence: Optional[Dict[str, Any]]) -> str:
    auth_ctx = (forensic_evidence or {}).get("auth_context") or {}
    candidates = auth_ctx.get("source_ips") or []
    if not isinstance(candidates, list):
        candidates = [candidates]
    for raw in candidates:
        text = str(raw or "").strip()
        if not text:
            continue
        try:
            ip_obj = ipaddress.ip_address(text)
            if not ip_obj.is_loopback:
                return str(ip_obj)
        except ValueError:
            continue
    return "<IP_SUMBER>"


def _render_template(text: str, user_id: str, agent_id: str, source_ip: str) -> str:
    return (
        str(text or "")
        .replace("{user_id}", user_id)
        .replace("{agent_id}", agent_id)
        .replace("{source_ip}", source_ip)
    )


def _select_playbook_template(
    os_key: str,
    mitre_ids: List[str],
    mad_features: List[str],
) -> Optional[Dict[str, Any]]:
    playbooks = rules_registry.get_response_playbooks(os_key)
    if not playbooks:
        return None

    mitre_set = {str(m).upper() for m in mitre_ids if m}
    feat_set = {str(f).lower() for f in mad_features if f}
    best_item = None
    best_score = -1

    for pb in playbooks:
        pb_techs = {str(t).upper() for t in pb.get("match_techniques", [])}
        pb_feats = {str(f).lower() for f in pb.get("match_features", [])}
        tech_hits = sum(
            1 for tid in mitre_set if tid in pb_techs or any(tid.startswith(pt + ".") or pt.startswith(tid + ".") for pt in pb_techs)
        )
        feat_hits = len(feat_set & pb_feats)
        is_fallback = not pb_techs and not pb_feats
        score = (tech_hits * 10) + (feat_hits * 3) + (0 if is_fallback else 1 if (tech_hits or feat_hits) else -10)
        if score > best_score:
            best_score = score
            best_item = pb

    return best_item or playbooks[-1]


def build_response_playbook(
    *,
    os_type: str = "windows",
    severity_level: str = "NORMAL",
    user_id: str = "",
    agent_id: str = "",
    mitre_techniques: Optional[List[Dict[str, Any]]] = None,
    explainability_mad: Optional[List[Dict[str, Any]]] = None,
    forensic_evidence: Optional[Dict[str, Any]] = None,
) -> Optional[Dict[str, Any]]:
    """Menyusun rekomendasi langkah respons NIST SP 800-61 khusus jendela NOTICE/WARNING/CRITICAL."""
    sev = str(severity_level or "NORMAL").strip().upper()
    if sev not in {"NOTICE", "WARNING", "CRITICAL"}:
        return None

    os_key = "linux" if str(os_type or "windows").strip().lower() == "linux" else "windows"
    mitre_ids = [str(m.get("technique_id") or "") for m in (mitre_techniques or []) if isinstance(m, dict)]
    mad_feats = [
        str(m.get("feature") or "")
        for m in (explainability_mad or [])
        if isinstance(m, dict) and float(m.get("robust_z_score", 0.0) or 0.0) > 0.0
    ]

    tpl = _select_playbook_template(os_key, mitre_ids, mad_feats)
    if tpl is None:
        return None

    raw_user = str(user_id or "").strip().lower()
    is_unauthenticated = raw_user in {"__unauthenticated_ssh__", "__unauthenticated_win__"}
    safe_user = _sanitize_identifier(user_id, "<USER_TARGET>")
    safe_agent = _sanitize_identifier(agent_id, "<HOST_AGENT>")
    safe_ip = _extract_primary_source_ip(forensic_evidence)

    triage_steps = [
        _render_template(step, safe_user, safe_agent, safe_ip)
        for step in tpl.get("triage_steps", [])
    ]
    containment_applicable = sev in {"WARNING", "CRITICAL"}
    raw_cmds = tpl.get("containment_commands", []) if containment_applicable else []
    commands: List[Dict[str, str]] = []
    for item in raw_cmds:
        if is_unauthenticated and item.get("skip_if_unauthenticated"):
            continue
        commands.append(
            {
                "label": str(item.get("label") or "Perintah Kontainmen"),
                "command": _render_template(str(item.get("command") or ""), safe_user, safe_agent, safe_ip),
            }
        )

    recovery_steps = [
        _render_template(step, safe_user, safe_agent, safe_ip)
        for step in tpl.get("recovery_steps", [])
    ]

    return {
        "playbook_id": str(tpl.get("playbook_id") or "default_playbook"),
        "title": str(tpl.get("title") or "Rekomendasi Respons Insiden SOC"),
        "framework": "NIST SP 800-61 (Human-in-the-Loop)",
        "execution_mode": "ADVISORY_ONLY (remote_commands=0)",
        "os_type": os_key,
        "severity_level": sev,
        "matched_triggers": mitre_ids[:4] or mad_feats[:3],
        "phases": {
            "triage_verification": triage_steps,
            "containment_out_of_band": {
                "applicable": containment_applicable,
                "summary": _render_template(
                    str(tpl.get("containment_summary") or ""),
                    safe_user,
                    safe_agent,
                    safe_ip,
                ),
                "commands": commands,
            },
            "evidence_and_recovery": recovery_steps,
        },
    }


def format_playbook_telegram_html(playbook: Optional[Dict[str, Any]]) -> str:
    """Merangkum aksi HITL NIST SP 800-61 dalam blok terstruktur yang rapi dan mudah dibaca di Telegram."""
    if not playbook:
        return ""
    phases = playbook.get("phases") or {}
    triage = (phases.get("triage_verification") or [])[:2]
    contain = phases.get("containment_out_of_band") or {}
    cmds = (contain.get("commands") or [])[:3]
    recovery = (phases.get("evidence_and_recovery") or [])[:2]

    lines: List[str] = ["<b>Saran Tindakan (NIST SP 800-61 · HITL)</b>"]
    title = str(playbook.get("title") or "").strip()
    if title:
        lines.append(f"<i>{html.escape(title, quote=False)}</i>")

    step_num = 1
    if triage:
        lines.append("")
        lines.append(f"<b>{step_num}. Verifikasi Awal</b>")
        for step in triage:
            lines.append(f"• {html.escape(str(step).strip()[:220], quote=False)}")
        step_num += 1

    if contain.get("applicable") and cmds:
        lines.append("")
        lines.append(f"<b>{step_num}. Isolasi Out-of-Band (Manual)</b>")
        for cmd_item in cmds:
            lbl = str(cmd_item.get("label") or "").strip()
            cmd_txt = str(cmd_item.get("command") or "").strip()
            if lbl:
                lines.append(f"• {html.escape(lbl[:120], quote=False)}:")
            if cmd_txt:
                lines.append(f"<pre>{html.escape(cmd_txt[:320], quote=False)}</pre>")
        step_num += 1

    if recovery:
        lines.append("")
        lines.append(f"<b>{step_num}. Preservasi &amp; Pemulihan</b>")
        for step in recovery:
            lines.append(f"• {html.escape(str(step).strip()[:220], quote=False)}")

    return "\n".join(lines)
