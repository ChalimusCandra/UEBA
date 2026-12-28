"""
FASE 2 - M2.4: Layanan Notifikasi Telegram Asinkron & Bot Interaktif Dua Arah
- Push alert asinkron via fastapi.BackgroundTasks dengan Graceful Offline Fallback (QUEUED_OFFLINE)
- Menggunakan parse_mode="HTML" dengan tipografi minimalis bebas emoji dan sanitasi html.escape.
- Two-way polling handler: /status, /alerts, /ack, /confirm, /fp, dan /verify.
"""

import html
import os
import re
import threading
import time
from pathlib import Path
from typing import Any, Dict, List, Optional
import requests
from dotenv import load_dotenv

from backend.database import update_alert_status
from backend.playbook_recommender import format_playbook_telegram_html
from backend.security import get_expected_api_key

SYSTEM_ROOT = Path(__file__).resolve().parents[1]
load_dotenv(SYSTEM_ROOT / ".env")


def _esc(val: Any) -> str:
    return html.escape(str(val if val is not None else ""), quote=False)


def _render_inline_md_html(text: str) -> str:
    """Mengescape HTML dan mengonversi **bold** / `code` ringan dari ringkasan AI secara aman."""
    escaped = _esc(text)
    escaped = re.sub(r"`([^`\n]{1,140})`", r"<code>\1</code>", escaped)
    escaped = re.sub(r"\*\*([^*\n]{1,120})\*\*", r"<b>\1</b>", escaped)
    # Bersihkan sisa tanda ** yang tidak berpasangan agar tidak bocor mentah ke Telegram
    escaped = escaped.replace("**", "")
    return escaped


def _clean_legacy_ai_header(raw_tag: str) -> str:
    low = raw_tag.lower()
    if "unsupported_country_region_terri" in low or ("403" in low and "region" in low):
        return "Analisis Deterministik (Wilayah VPS tidak didukung API OpenAI HTTP 403)"
    if "fallback deterministik" in low and "http " in low:
        m_code = re.search(r"HTTP\s+\d{3}", raw_tag, re.IGNORECASE)
        code_txt = f" ({m_code.group(0).upper()})" if m_code else ""
        return f"Analisis Deterministik{code_txt}"
    return raw_tag.strip()


def _format_ai_explanation_telegram_html(clean_ai: str, has_playbook: bool = False) -> str:
    """Memformat teks Investigator Forensik agar berstruktur rapi & nyaman dibaca di layar ponsel."""
    raw_lines: List[str] = []
    for ln in clean_ai.splitlines():
        s = ln.strip()
        if not s:
            continue
        # Dukungan format lama: "[Fallback Deterministik (...)] Entitas ..."
        m_legacy = re.match(r"^\[([^\]]+)\]\s*(.+)$", s)
        if m_legacy and ("deterministik" in m_legacy.group(1).lower() or "fallback" in m_legacy.group(1).lower()):
            raw_lines.append(f"Mode: {_clean_legacy_ai_header(m_legacy.group(1))}")
            raw_lines.append(f"• Ringkasan: {m_legacy.group(2)}")
            continue
        raw_lines.append(ln.rstrip())

    formatted: List[str] = []
    cur_len = 0
    for ln in raw_lines:
        stripped = ln.strip()[:420]
        if has_playbook and stripped.startswith(("• Verifikasi Awal:", "• Langkah Verifikasi Awal (HITL):")):
            continue
        if stripped.startswith("Mode:"):
            mode_body = stripped.split(":", 1)[1].strip()
            line_html = f"<i>Mode: {_esc(mode_body)}</i>"
            formatted.append(line_html)
            formatted.append("")
            cur_len += len(line_html) + 2
            continue

        is_bullet = stripped.startswith(("• ", "- ", "* "))
        body = stripped[2:].strip() if is_bullet else stripped
        # Normalisasi "**Label**: isi" atau "Label: isi" menjadi label tebal rapi
        m_lbl = re.match(r"^(?:\*\*)?([^:*\n]{2,36})(?:\*\*)?:\s*(?![\\/])(.+)$", body)
        if is_bullet or (m_lbl and len(m_lbl.group(1).split()) <= 5 and "=" not in m_lbl.group(1)):
            if m_lbl:
                lbl_txt = m_lbl.group(1).strip().strip("*")
                rest_txt = m_lbl.group(2).strip()
                line_html = f"• <b>{_esc(lbl_txt)}:</b> {_render_inline_md_html(rest_txt)}"
            else:
                line_html = f"• {_render_inline_md_html(body)}"
        elif re.match(r"^\d+\.\s+", stripped):
            line_html = f"  {_render_inline_md_html(stripped)}"
        else:
            line_html = _render_inline_md_html(stripped)

        if cur_len + len(line_html) + 1 > 1050 and formatted:
            break
        formatted.append(line_html)
        cur_len += len(line_html) + 1

    while formatted and not formatted[-1]:
        formatted.pop()
    return "\n".join(formatted)


def get_telegram_credentials() -> tuple[str, str]:
    load_dotenv(SYSTEM_ROOT / ".env", override=True)
    token = os.getenv("TELEGRAM_BOT_TOKEN", "").strip()
    chat_id = os.getenv("TELEGRAM_CHAT_ID", "").strip()
    if token.startswith("YOUR_") or chat_id.startswith("YOUR_"):
        return "", ""
    return token, chat_id


def format_critical_alert_message(
    user_id: str,
    profile_baseline: str,
    host: str,
    pred: Dict[str, Any],
    forensic: Dict[str, Any],
    mitre_techniques: Optional[List[Dict[str, Any]]] = None,
    alert_id: Optional[int] = None,
    playbook: Optional[Dict[str, Any]] = None,
    ai_explanation: Optional[str] = None,
) -> str:
    ens = pred["hybrid_ensemble"]
    if_p = pred["isolation_forest"]
    xgb_p = pred["xgboost"]
    top_mad = pred.get("explainability_mad", [])[:3]

    sev = str(ens.get("severity", "WARNING")).upper()
    header_id = f" · Alert #{alert_id}" if alert_id is not None else ""

    score_table = (
        f"Hybrid Ensemble  : {float(ens['combined_risk_score']):6.2f} / 100\n"
        f"XGBoost          : {float(xgb_p['risk_score']):6.2f} / 100\n"
        f"Isolation Forest : {float(if_p['risk_score']):6.2f} / 100 (raw {if_p['raw_score']})"
    )

    mitre_list = mitre_techniques or []
    if mitre_list:
        mitre_lines = "\n".join(
            f"- <code>{_esc(m['technique_id'])}</code> {_esc(m['name'])} ({_esc(m['tactic'])})"
            for m in mitre_list
        )
    else:
        mitre_lines = "- Tidak ada teknik spesifik"

    if top_mad:
        mad_rows = []
        for idx, item in enumerate(top_mad, start=1):
            mad_rows.append(
                f"{idx}. <code>{_esc(item['feature'])}</code> = <b>{_esc(item['observed_value'])}</b> "
                f"(normal {_esc(item['profile_median'])}, Z = {_esc(item['robust_z_score'])})"
            )
        mad_text = "\n".join(mad_rows)
    else:
        mad_text = "- Tidak ada deviasi signifikan"

    rules_raw = forensic.get("triggered_wazuh_rules", []) or []
    if rules_raw:
        rules_text = "\n".join(f"- <code>{_esc(r)}</code>" for r in rules_raw)
    else:
        rules_text = "- Tidak ada aturan spesifik"

    attr_cmds = [a for a in (forensic.get("attributed_commands", []) or []) if isinstance(a, dict)]
    cmd_chains = forensic.get("command_chains") or {}
    chain_summary = str(cmd_chains.get("chain_summary") or "").strip()
    omitted_routine = int(forensic.get("routine_commands_omitted_count") or 0)
    win_mins = int(forensic.get("window_minutes") or 60)
    win_label = "1 jam" if win_mins == 60 else f"{win_mins} menit"

    chain_html = ""
    if attr_cmds:
        lbl_map = {"DANGEROUS": "BERBAHAYA", "AMBIGUOUS": "AMBIGU", "NOVEL": "BARU"}
        attr_rows = []
        for ac in attr_cmds[:4]:
            tag = lbl_map.get(str(ac.get("risk_level") or "NOVEL").upper(), "INFO")
            c_txt = str(ac.get("cmd") or ac.get("process") or "").strip()[:120]
            dr_list = [str(d) for d in (ac.get("score_drivers") or [])[:2]]
            dr_suffix = f" ({', '.join(dr_list)})" if dr_list else ""
            attr_rows.append(f"[{tag}] {c_txt}{dr_suffix}")
        cmd_block = _esc("\n".join(attr_rows))
        cmd_title = f"Perintah Pemicu Skor ({win_label})"
        meta_notes: List[str] = []
        if chain_summary:
            meta_notes.append(f"<i>Rantai: {_esc(chain_summary[:180])}</i>")
        if omitted_routine > 0:
            meta_notes.append(f"<i>+ {omitted_routine} aktivitas rutin lain tidak menaikkan skor risiko</i>")
        if meta_notes:
            chain_html = "\n" + "\n".join(meta_notes)
    else:
        cmd_title = "Perintah Terminal"
        cmds = [str(c).strip() for c in (forensic.get("sample_command_lines", []) or []) if str(c).strip()][:3]
        if cmds:
            cmd_block = "\n".join(_esc(c[:140]) for c in cmds)
        else:
            cmd_block = "(Tidak ada sampel perintah)"

    triage_footer = (
        f"<code>/ack {alert_id}</code> — Tandai sedang diinvestigasi\n"
        f"<code>/confirm {alert_id}</code> — Konfirmasi insiden valid\n"
        f"<code>/fp {alert_id}</code> — Tandai false positive\n"
        if alert_id is not None
        else ""
    )

    playbook_block = ""
    pb_html = format_playbook_telegram_html(playbook)
    if pb_html:
        playbook_block = f"\n\n{pb_html}"

    ai_block = ""
    clean_ai = str(ai_explanation or "").strip()
    if clean_ai:
        ai_formatted = _format_ai_explanation_telegram_html(clean_ai, has_playbook=bool(pb_html))
        if ai_formatted:
            ai_block = f"\n\n<b>Investigator Forensik (AI / Read-Only)</b>\n{ai_formatted}"

    msg = (
        f"<b>UEBA Wazuh — Peringatan Keamanan [{_esc(sev)}]{_esc(header_id)}</b>\n\n"
        f"<b>Akun</b>    : <code>{_esc(user_id)}</code> ({_esc(profile_baseline)})\n"
        f"<b>Host</b>    : <code>{_esc(host)}</code>\n"
        f"<b>Deteksi</b> : <code>{_esc(ens['detection_source'])}</code>\n\n"
        f"<b>Skor Risiko</b>\n"
        f"<pre>{_esc(score_table)}</pre>\n\n"
        f"<b>MITRE ATT&amp;CK</b>\n"
        f"{mitre_lines}\n\n"
        f"<b>Penyimpangan Perilaku Utama (MAD)</b>\n"
        f"{mad_text}\n\n"
        f"<b>Aturan Wazuh</b>\n"
        f"{rules_text}\n\n"
        f"<b>{_esc(cmd_title)}</b>\n"
        f"<pre>{cmd_block}</pre>{chain_html}"
        f"{ai_block}"
        f"{playbook_block}\n\n"
        f"<b>Tindak Lanjut</b>\n"
        f"{triage_footer}"
        f"<code>/status {_esc(user_id)}</code> — Lihat profil akun\n"
        f"<code>/alerts</code> — Lihat daftar insiden"
    )
    if len(msg) > 3950:
        msg = msg[:3950].rsplit("\n", 1)[0]
    return msg


def send_telegram_message(token: str, chat_id: str, text: str, timeout: float = 4.0) -> bool:
    if not token or not chat_id:
        return False
    url = f"https://api.telegram.org/bot{token}/sendMessage"
    try:
        resp = requests.post(
            url,
            json={"chat_id": chat_id, "text": text, "parse_mode": "HTML"},
            timeout=timeout,
        )
        if resp.status_code == 200:
            return True
        clean_plain = html.unescape(re.sub(r"<[^>]+>", "", text))
        resp_plain = requests.post(
            url,
            json={"chat_id": chat_id, "text": clean_plain},
            timeout=timeout,
        )
        if resp_plain.status_code != 200:
            print(f"[TelegramBot] Gagal kirim pesan (HTTP {resp_plain.status_code}): {resp_plain.text[:200]}")
        return resp_plain.status_code == 200
    except Exception as e:
        print(f"[TelegramBot] Error jaringan saat kirim pesan: {e}")
        return False


def dispatch_alert_background(alert_id: int, message_text: str) -> None:
    """Tugas latar belakang (BackgroundTasks) agar endpoint evaluate tetap < 50 ms."""
    token, chat_id = get_telegram_credentials()
    if not token or not chat_id:
        update_alert_status(alert_id, "QUEUED_OFFLINE")
        return

    ok = send_telegram_message(token, chat_id, message_text, timeout=4.0)
    update_alert_status(alert_id, "SENT" if ok else "QUEUED_OFFLINE")


class TelegramTwoWayBot:
    """
    Klien Telegram interaktif ringan yang memanggil REST API lokal (/api/v1/...)
    saat analis mengetik /status <user_id>, /alerts, /ack, /confirm, /fp, atau /verify di HP.
    """

    def __init__(self, api_base_url: str = "http://127.0.0.1:8000"):
        self.api_base_url = api_base_url.rstrip("/")
        self._stop_event = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._last_update_id = 0

    def start(self) -> bool:
        token, _ = get_telegram_credentials()
        if not token:
            print("[TelegramBot] Token belum dikonfigurasi; polling dinonaktifkan.")
            return False
        if self._thread and self._thread.is_alive():
            return True
        try:
            requests.get(f"https://api.telegram.org/bot{token}/deleteWebhook", timeout=3.0)
        except Exception:
            pass
        self._stop_event.clear()
        self._thread = threading.Thread(target=self._poll_loop, daemon=True, name="TelegramBotPoller")
        self._thread.start()
        print("[TelegramBot] Two-way polling aktif (/start, /status, /alerts, /ack, /verify).")
        return True

    def stop(self) -> None:
        self._stop_event.set()

    @staticmethod
    def _auth_headers() -> Dict[str, str]:
        return {"X-API-Key": get_expected_api_key()}

    def _handle_command(self, token: str, chat_id: str, text: str) -> None:
        cmd_parts = text.strip().split()
        if not cmd_parts:
            return
        cmd = cmd_parts[0].lower().split("@")[0]

        if cmd in {"/start", "/help"}:
            reply = (
                "<b>UEBA Wazuh — Panduan Perintah Bot SOC</b>\n\n"
                "<b>Pemantauan</b>\n"
                "<code>/status &lt;user_id&gt; [agent_id]</code> — Cek profil risiko akun (contoh: <code>/status lin_user03</code> atau <code>/status user_02</code>)\n"
                "<code>/alerts</code> — Tampilkan 5 peringatan terbaru\n\n"
                "<b>Tindak Lanjut Alert</b>\n"
                "<code>/ack &lt;id&gt; [catatan]</code> — Ubah status ke Dalam Investigasi\n"
                "<code>/confirm &lt;id&gt; [catatan]</code> — Konfirmasi insiden valid\n"
                "<code>/fp &lt;id&gt; [catatan]</code> — Tandai sebagai False Positive\n\n"
                "<b>Verifikasi Event</b>\n"
                "<code>/verify &lt;eval_id&gt; &lt;true|fp|inv|benign&gt; [catatan]</code>"
            )
            send_telegram_message(token, chat_id, reply)

        elif cmd == "/verify":
            if len(cmd_parts) < 3:
                send_telegram_message(
                    token,
                    chat_id,
                    "<b>Format perintah:</b>\n"
                    "<code>/verify &lt;evaluation_id&gt; &lt;true|fp|inv|benign&gt; [catatan]</code>\n\n"
                    "<b>Contoh:</b>\n"
                    "<code>/verify seed-0bcb97a7 true Temuan threat hunting</code>",
                )
                return
            ev_id = cmd_parts[1].strip()
            verdict_arg = cmd_parts[2].strip().lower()
            verdict_map = {
                "true": "CONFIRMED_TRUE",
                "confirmed": "CONFIRMED_TRUE",
                "fp": "FALSE_POSITIVE",
                "false": "FALSE_POSITIVE",
                "inv": "INVESTIGATING",
                "benign": "BENIGN_ANOMALY",
                "clear": "AUTO_CLEARED",
            }
            target_status = verdict_map.get(verdict_arg)
            if not target_status:
                send_telegram_message(
                    token,
                    chat_id,
                    "Pilihan status yang didukung: <code>true</code>, <code>fp</code>, <code>inv</code>, atau <code>benign</code>.",
                )
                return
            note = " ".join(cmd_parts[3:]).strip() or f"Diverifikasi via Telegram (/verify {verdict_arg})"
            try:
                r = requests.patch(
                    f"{self.api_base_url}/api/v1/events/{ev_id}/triage",
                    headers=self._auth_headers(),
                    json={
                        "triage_status": target_status,
                        "analyst_notes": note,
                        "reviewed_by": "SOC_Analyst_Telegram",
                    },
                    timeout=3.0,
                )
                if r.status_code == 404:
                    send_telegram_message(token, chat_id, f"Event <code>{_esc(ev_id)}</code> tidak ditemukan.")
                    return
                if r.status_code != 200:
                    send_telegram_message(
                        token,
                        chat_id,
                        f"Gagal memperbarui event <code>{_esc(ev_id)}</code> (HTTP {r.status_code}).",
                    )
                    return
                ev = r.json().get("event", {})
                send_telegram_message(
                    token,
                    chat_id,
                    (
                        f"<b>Verifikasi Event Diperbarui</b>\n\n"
                        f"<b>Event ID</b>  : <code>{_esc(ev.get('evaluation_id', ev_id))}</code>\n"
                        f"<b>Akun</b>      : <code>{_esc(ev.get('user_id', '-'))}</code> (skor {_esc(ev.get('ensemble_risk_score', '-'))})\n"
                        f"<b>Status</b>    : <b>{_esc(ev.get('triage_status', target_status))}</b>\n"
                        f"<b>Pemeriksa</b> : <code>{_esc(ev.get('reviewed_by', 'SOC_Analyst_Telegram'))}</code>\n"
                        f"<b>Catatan</b>   : {_esc(ev.get('analyst_notes', note))}"
                    ),
                )
            except Exception as e:
                send_telegram_message(token, chat_id, f"Gagal menghubungi REST API: <code>{_esc(e)}</code>")

        elif cmd in {"/ack", "/confirm", "/fp"}:
            if len(cmd_parts) < 2 or not cmd_parts[1].isdigit():
                send_telegram_message(
                    token,
                    chat_id,
                    f"<b>Format perintah:</b>\n<code>{_esc(cmd)} &lt;alert_id&gt; [catatan]</code>\n"
                    f"Contoh: <code>{_esc(cmd)} 11 Sedang diinvestigasi</code>",
                )
                return
            aid = int(cmd_parts[1])
            note = " ".join(cmd_parts[2:]).strip() or f"Ditindaklanjuti via Telegram ({cmd})"
            status_map = {
                "/ack": "INVESTIGATING",
                "/confirm": "CONFIRMED_TRUE",
                "/fp": "FALSE_POSITIVE",
            }
            target_status = status_map[cmd]
            try:
                r = requests.patch(
                    f"{self.api_base_url}/api/v1/alerts/{aid}/triage",
                    headers=self._auth_headers(),
                    json={
                        "triage_status": target_status,
                        "analyst_notes": note,
                        "reviewed_by": "SOC_Analyst_Telegram",
                    },
                    timeout=3.0,
                )
                if r.status_code == 404:
                    send_telegram_message(token, chat_id, f"Alert <code>#{aid}</code> tidak ditemukan.")
                    return
                if r.status_code != 200:
                    send_telegram_message(
                        token,
                        chat_id,
                        f"Gagal memperbarui alert <code>#{aid}</code> (HTTP {r.status_code}).",
                    )
                    return
                upd = r.json().get("alert", {})
                fp_hint = (
                    "\n\n<i>Catatan (Audit Only): Buka Web Dashboard SOC jika ingin mengaktifkan fitur Approve &amp; Learn secara terkontrol.</i>"
                    if cmd == "/fp"
                    else ""
                )
                send_telegram_message(
                    token,
                    chat_id,
                    (
                        f"<b>Status Alert #{aid} Diperbarui</b>\n\n"
                        f"<b>Akun</b>    : <code>{_esc(upd.get('user_id', '-'))}</code>\n"
                        f"<b>Status</b>  : <b>{_esc(upd.get('triage_status', target_status))}</b>\n"
                        f"<b>Catatan</b> : {_esc(upd.get('analyst_notes', note))}"
                        f"{fp_hint}"
                    ),
                )
            except Exception as e:
                send_telegram_message(token, chat_id, f"Gagal menghubungi REST API: <code>{_esc(e)}</code>")

        elif cmd == "/status":
            if len(cmd_parts) < 2:
                send_telegram_message(
                    token,
                    chat_id,
                    "Format perintah: <code>/status &lt;user_id&gt; [agent_id]</code>\n"
                    "Contoh: <code>/status lin_user03</code> atau <code>/status user_01</code>",
                )
                return
            uid = cmd_parts[1].strip().lower()
            target_agent = cmd_parts[2].strip() if len(cmd_parts) >= 3 else None
            params = {"agent_id": target_agent} if target_agent else None
            try:
                r = requests.get(
                    f"{self.api_base_url}/api/v1/users/{uid}/history",
                    headers=self._auth_headers(),
                    params=params,
                    timeout=3.0,
                )
                if r.status_code == 404:
                    send_telegram_message(token, chat_id, f"Akun <code>{_esc(uid)}</code> tidak ditemukan.")
                    return
                if r.status_code != 200:
                    send_telegram_message(
                        token,
                        chat_id,
                        f"Gagal mengambil profil <code>{_esc(uid)}</code> (HTTP {r.status_code}).",
                    )
                    return
                data = r.json()
                prof = data.get("profile") or {}
                hist = data.get("history") or []
                latest = hist[0] if hist else None
                b_stat = prof.get("baseline_status", "NEW")
                clean_w = int(prof.get("clean_window_count", 0) or 0)
                quar_w = int(prof.get("quarantined_window_count", 0) or 0)
                msg = (
                    f"<b>Profil Risiko Akun — {_esc(prof.get('user_id', uid))}</b>\n\n"
                    f"<b>Profil</b>      : <code>{_esc(prof.get('profile_baseline', '-'))}</code>\n"
                    f"<b>Host</b>        : <code>{_esc(prof.get('agent_id') or prof.get('host_assigned') or '-')}</code>\n"
                    f"<b>Status Akun</b> : <b>{_esc(prof.get('account_status', 'NORMAL'))}</b>\n"
                    f"<b>Baseline</b>    : <code>{_esc(b_stat)}</code> (Clean: {clean_w} | Karantina: {quar_w})\n"
                    f"<b>Skor Risiko</b> : <b>{float(prof.get('latest_risk_score', 0.0) or 0.0):.2f} / 100</b>\n"
                )
                if latest:
                    msg += (
                        f"\n<b>Evaluasi Terakhir</b>\n"
                        f"<b>Event ID</b> : <code>{_esc(latest.get('evaluation_id', '-'))}</code>\n"
                        f"<b>Level</b>    : <b>{_esc(latest.get('severity_level', '-'))}</b> ({_esc(latest.get('triage_status', 'AUTO_CLEARED'))})\n"
                        f"<b>Deteksi</b>  : <code>{_esc(latest.get('detection_source', '-'))}</code>\n"
                        f"<b>Rincian</b>  : IF <code>{_esc(latest.get('if_risk_score', '-'))}</code> | XGB <code>{_esc(latest.get('xgb_risk_score', '-'))}</code>"
                    )
                send_telegram_message(token, chat_id, msg)
            except Exception as e:
                send_telegram_message(token, chat_id, f"Gagal menghubungi REST API: <code>{_esc(e)}</code>")

        elif cmd == "/alerts":
            try:
                r = requests.get(
                    f"{self.api_base_url}/api/v1/alerts/recent?limit=5",
                    headers=self._auth_headers(),
                    timeout=3.0,
                )
                if r.status_code != 200:
                    send_telegram_message(token, chat_id, f"Gagal mengambil daftar alert (HTTP {r.status_code}).")
                    return
                alerts = r.json().get("alerts", [])
                if not alerts:
                    send_telegram_message(token, chat_id, "Belum ada peringatan insiden yang tercatat.")
                    return
                lines = ["<b>5 Peringatan Insiden Terbaru</b>\n"]
                for a in alerts:
                    triage = a.get("triage_status", "UNREVIEWED")
                    ag_id = a.get("agent_id") or "-"
                    lines.append(
                        f"- <b>#{a['alert_id']}</b> <code>{_esc(ag_id)}/{_esc(a['user_id'])}</code> · "
                        f"<b>{_esc(a['severity_level'])}</b> ({float(a['risk_score']):.1f}) · "
                        f"Status: <code>{_esc(triage)}</code>"
                    )
                lines.append("\nKetik <code>/ack &lt;id&gt;</code> untuk menandai sedang diinvestigasi.")
                send_telegram_message(token, chat_id, "\n".join(lines))
            except Exception as e:
                send_telegram_message(token, chat_id, f"Gagal mengambil daftar alert: <code>{_esc(e)}</code>")

    def _poll_loop(self) -> None:
        while not self._stop_event.is_set():
            token, _ = get_telegram_credentials()
            if not token:
                time.sleep(5)
                continue
            try:
                resp = requests.get(
                    f"https://api.telegram.org/bot{token}/getUpdates",
                    params={"offset": self._last_update_id + 1, "timeout": 10},
                    timeout=15,
                )
                if resp.status_code == 200:
                    updates = resp.json().get("result", [])
                    for upd in updates:
                        self._last_update_id = max(self._last_update_id, int(upd["update_id"]))
                        msg = upd.get("message") or {}
                        text = msg.get("text", "")
                        cid = str((msg.get("chat") or {}).get("id", ""))
                        if text.startswith("/") and cid:
                            self._handle_command(token, cid, text)
            except Exception:
                time.sleep(3)
            time.sleep(0.5)
