"""
Layanan Ekspor Laporan Aktivitas & Audit User (SDM / Kepatuhan Operasional).
Terpisah tegas dari jalur ekspor Dataset Pelatihan ML (`export-ml`) dan Audit Forensik SOC.

Prinsip keamanan (Least Privilege):
- 100% read-only terhadap SQLite (`telemetry_evaluations`, `users_profile`).
- Tidak mengekspos argumen CLI sensitif, kredensial, skor mentah ML (IF/XGB/Ensemble/MAD),
  detection_source, maupun rincian teknis MITRE ATT&CK / aturan Wazuh.
- Berbasis telemetri tingkat OS (tanpa keylogger atau screen capture).
- Penyaringan proses latar belakang (driver/updater/OEM/helper) dan pemetaan nama ramah-manusia
  hanya diterapkan pada lapisan presentasi Audit/SDM (tanpa mengubah data mentah DB maupun ML).
"""

from __future__ import annotations

import csv
import html as html_lib
import io
import json
import re
from collections import Counter, defaultdict
from datetime import date, datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from backend.database import DB_PATH, _db_lock, get_connection
from backend.rules_registry import rules_registry
from backend.web_domain_filter import filter_display_web_domains

LOCAL_TZ = timezone(timedelta(hours=8))  # WITA (UTC+08:00)

_EXE_EXTRACT_RE = re.compile(r'^\s*"?([^"\s|;&]+)')
_IGNORE_PROC_TOKENS = {
    "", "-", "unknown", "none", "null", "n/a", "eid", "sysmon", "audit",
    "objectaccess", "persistence/accountmod", "suspicious",
}

# Daftar proses latar belakang OS / OEM / driver / updater / helper browser
# Disaring KHUSUS di lapisan presentasi jalur Audit/SDM (tidak memodifikasi DB atau ML).
_SDM_BACKGROUND_PLUMBING = frozenset({
    "nvshim.exe",
    "oawrapper.exe",
    "rtkauduservice64.exe",
    "aqauserps.exe",
    "securityhealthsystray.exe",
    "jsrtmon2.exe",
    "pingsender.exe",
    "bravecrashhandler.exe",
    "bravecrashhandler64.exe",
    "identity_helper.exe",
    "dismhost.exe",
    "gpu_encoder_helper.exe",
    "updater.exe",
    "braveupdate.exe",
    "braveupdatecore.exe",
    "opera_autoupdate.exe",
    "inno_updater.exe",
    "msedgewebview2.exe",
    "gameinputrawinputproxy.exe",
    "ace-updater.exe",
    "accuserps.exe",
    "accnvmedst.exe",
    "codemetercc.exe",
    "geminicrashpadhandler.exe",
    "runonce.exe",
})

# Peta nama ramah-manusia untuk aplikasi kerja umum (fallback: nama biner bersih).
_FRIENDLY_APP_NAMES: Dict[str, str] = {
    "msedge.exe": "Microsoft Edge",
    "winword.exe": "Microsoft Word",
    "excel.exe": "Microsoft Excel",
    "powerpnt.exe": "Microsoft PowerPoint",
    "outlook.exe": "Microsoft Outlook",
    "code.exe": "VS Code",
    "antigravity.exe": "Antigravity IDE",
    "brave.exe": "Brave",
    "firefox.exe": "Firefox",
    "chrome.exe": "Google Chrome",
    "discord.exe": "Discord",
    "spotify.exe": "Spotify",
    "notepad.exe": "Notepad",
    "soffice.com": "LibreOffice",
    "soffice.bin": "LibreOffice",
    "wsl.exe": "WSL",
    "explorer.exe": "File Explorer",
}

SUMMARY_FIELDS: List[str] = [
    "periode_laporan",
    "user_id",
    "agent_id",
    "divisi_peran",
    "total_hari_aktif",
    "rata_rata_jam_mulai",
    "rata_rata_jam_selesai",
    "jendela_jam_kerja",
    "jendela_lembur_sore",
    "jendela_dini_hari",
    "jendela_akhir_pekan",
    "total_jendela_aktif",
    "top_aplikasi_proses",
    "top_web_domains",
    "jumlah_jendela_normal",
    "jumlah_alert_notice",
    "jumlah_alert_warning",
    "jumlah_alert_critical",
    "ringkasan_triage_soc",
]

DAILY_FIELDS: List[str] = [
    "tanggal",
    "jam_jendela",
    "kategori_waktu",
    "user_id",
    "agent_id",
    "divisi_peran",
    "volume_kejadian",
    "daftar_aplikasi_proses",
    "top_web_domains",
    "status_keamanan",
    "status_verifikasi_soc",
]

_SAFE_TRIAGE_LABELS: Dict[str, str] = {
    "AUTO_CLEARED": "-",
    "UNREVIEWED": "Menunggu Tinjauan",
    "OPEN": "Menunggu Tinjauan",
    "INVESTIGATING": "Sedang Ditinjau",
    "CONFIRMED_TRUE": "Terkonfirmasi",
    "CONFIRMED_COMPROMISE": "Terkonfirmasi",
    "FALSE_POSITIVE": "False Positive",
    "BENIGN_ANOMALY": "Anomali Wajar",
}


def resolve_division_label(agent_id: str, user_id: str, profile_baseline: str = "") -> str:
    """Memetakan label divisi ramah-manusia dari config/ueba_rules.json (display-only)."""
    roles = rules_registry.get_entity_roles()
    div_map = roles.get("user_division_labels") or {}
    aid_low = str(agent_id or "").strip().lower()
    uid_low = str(user_id or "").strip().lower()
    for key in (f"{aid_low}::{uid_low}", uid_low):
        if key in div_map:
            return str(div_map[key])
    pb = str(profile_baseline or "").strip()
    if pb in {"Privileged_Staff", "Linux_Sudoer_Admin"}:
        return "Staf IT / Hak Istimewa"
    return "Staf Umum"


def resolve_date_range(
    range_preset: str = "7d",
    date_from: Optional[str] = None,
    date_to: Optional[str] = None,
    today_local: Optional[date] = None,
) -> Tuple[date, date, str]:
    """Mengubah preset 1d/7d/14d/custom menjadi rentang tanggal lokal inklusif (WITA)."""
    ref_today = today_local or datetime.now(LOCAL_TZ).date()
    preset = str(range_preset or "7d").strip().lower()

    if preset == "1d":
        target = ref_today
        if date_from:
            target = date.fromisoformat(date_from.strip())
        elif date_to:
            target = date.fromisoformat(date_to.strip())
        return target, target, f"{target.isoformat()} (1 Hari)"
    if preset == "7d":
        end_d = date.fromisoformat(date_to.strip()) if date_to else ref_today
        start_d = end_d - timedelta(days=6)
        days = (end_d - start_d).days + 1
        return start_d, end_d, f"{start_d.isoformat()} s/d {end_d.isoformat()} ({days} Hari)"
    if preset == "14d":
        end_d = date.fromisoformat(date_to.strip()) if date_to else ref_today
        start_d = end_d - timedelta(days=13)
        days = (end_d - start_d).days + 1
        return start_d, end_d, f"{start_d.isoformat()} s/d {end_d.isoformat()} ({days} Hari)"
    if preset == "custom":
        if not date_from or not date_to:
            raise ValueError("Rentang custom wajib menyertakan date_from dan date_to (YYYY-MM-DD).")
        start_d = date.fromisoformat(date_from.strip())
        end_d = date.fromisoformat(date_to.strip())
        if start_d > end_d:
            raise ValueError("Tanggal mulai (date_from) tidak boleh melebihi tanggal akhir (date_to).")
        days = (end_d - start_d).days + 1
        if days > 93:
            raise ValueError("Rentang custom dibatasi maksimal 93 hari per laporan.")
        return start_d, end_d, f"{start_d.isoformat()} s/d {end_d.isoformat()} ({days} Hari)"
    raise ValueError("Parameter range tidak valid. Gunakan: 1d, 7d, 14d, atau custom.")


def _parse_local_dt(raw_ts: str) -> Optional[datetime]:
    txt = str(raw_ts or "").strip()
    if not txt:
        return None
    if txt.endswith("Z"):
        txt = txt[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(txt)
    except ValueError:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=LOCAL_TZ)
    return dt.astimezone(LOCAL_TZ)


def _classify_time_bucket(dt_local: datetime, biz_range: Tuple[float, float], holidays: set[str]) -> str:
    if dt_local.weekday() >= 5 or dt_local.date().isoformat() in holidays:
        return "akhir_pekan"
    hr = dt_local.hour + (dt_local.minute / 60.0)
    biz_start, biz_end = biz_range
    # Jam kerja normal dibulatkan ke akhir jam kerja penuh (mis. 17.5 -> batas 18:00)
    biz_end_ceil = max(biz_end, 18.0) if biz_end <= 18.0 else biz_end
    if biz_start <= hr < biz_end_ceil:
        return "jam_kerja"
    if biz_end_ceil <= hr < 22.0:
        return "lembur_sore"
    return "dini_hari"


def _fmt_hhmm(avg_hour_float: float) -> str:
    clamped = max(0.0, min(23.9833, float(avg_hour_float)))
    hh = int(clamped)
    mm = int(round((clamped - hh) * 60))
    if mm >= 60:
        hh = min(23, hh + 1)
        mm = 0
    return f"{hh:02d}:{mm:02d}"


def _clean_single_proc_token(raw_val: Any) -> str:
    """Membersihkan 1 token nama proses agar bebas spasi liar, koma, path, atau argumen CLI."""
    if raw_val is None:
        return ""
    s = str(raw_val).strip().strip(",").strip()
    if not s:
        return ""
    tok = s.replace("\\", "/").rsplit("/", 1)[-1].strip().strip(",").strip().lower()
    if not tok or tok in _IGNORE_PROC_TOKENS or len(tok) > 64:
        return ""
    if any(ch in tok for ch in (" ", "=", "?", "&", ";", ":")):
        return ""
    return tok


def _extract_raw_process_tokens(forensic: Dict[str, Any]) -> List[str]:
    """
    Hanya mengembalikan token nama biner/aplikasi (tanpa argumen CLI, path sensitif, atau kredensial).
    Menangani input kotor (string kosong, None, koma ganda/awal seperti ', wsl.exe').
    """
    clean_names: List[str] = []
    seen = set()

    for raw_entry in (forensic.get("observed_processes") or []):
        if raw_entry is None:
            continue
        # Jika ada entri string yang berisi daftar dipisah koma, pecah dulu
        parts = str(raw_entry).split(",") if isinstance(raw_entry, str) else [raw_entry]
        for part in parts:
            tok = _clean_single_proc_token(part)
            if tok and tok not in seen:
                seen.add(tok)
                clean_names.append(tok)

    if clean_names:
        return clean_names

    # Fallback legacy/seed: hanya ambil basename executable pertama tanpa argumen apa pun
    for raw_cmd in (forensic.get("sample_command_lines") or []):
        if raw_cmd is None:
            continue
        m = _EXE_EXTRACT_RE.match(str(raw_cmd))
        if not m:
            continue
        tok = _clean_single_proc_token(m.group(1))
        if tok and tok not in seen:
            seen.add(tok)
            clean_names.append(tok)
    return clean_names


def _filter_and_humanize_processes(raw_tokens: List[str]) -> Tuple[List[str], bool]:
    """
    Menyaring proses background plumbing OS/OEM/updater/helper dan memetakan nama ramah-manusia.
    Return: (daftar_nama_tampil_bersih_unik, semua_proses_adalah_plumbing).
    """
    if not raw_tokens:
        return [], False
    work_apps: List[str] = []
    seen = set()
    for tok in raw_tokens:
        if tok in _SDM_BACKGROUND_PLUMBING:
            continue
        friendly = _FRIENDLY_APP_NAMES.get(tok, tok).strip()
        if not friendly or friendly.lower() in _IGNORE_PROC_TOKENS:
            continue
        key = friendly.lower()
        if key not in seen:
            seen.add(key)
            work_apps.append(friendly)
    if not work_apps:
        return [], True
    return work_apps, False


def _format_process_list_for_display(
    display_apps: List[str],
    all_plumbing: bool,
    limit: int = 8,
) -> str:
    """Menggabungkan daftar aplikasi kerja bersih bebas koma liar dengan fallback informatif."""
    cleaned = [str(a).strip().strip(",") for a in (display_apps or []) if a and str(a).strip().strip(",")]
    if cleaned:
        return ", ".join(cleaned[:limit])
    if all_plumbing:
        return "Aktivitas latar belakang OS"
    return "Event non-proses"


def _triage_label_for_event(raw_status: Optional[str], severity: str) -> str:
    """Baris NORMAL ditampilkan sebagai '-' agar baris eskalasi/verifikasi menonjol."""
    sev = str(severity or "NORMAL").strip().upper()
    if sev == "NORMAL":
        return "-"
    key = str(raw_status or "UNREVIEWED").strip().upper()
    if key == "AUTO_CLEARED":
        return "Menunggu Tinjauan"
    return _SAFE_TRIAGE_LABELS.get(key, "Menunggu Tinjauan")


def _build_triage_summary_text(triage_counts: Counter[str]) -> str:
    parts: List[str] = []
    for label in ("Terkonfirmasi", "Sedang Ditinjau", "Menunggu Tinjauan", "Anomali Wajar", "False Positive"):
        cnt = int(triage_counts.get(label, 0))
        if cnt > 0:
            parts.append(f"{label}: {cnt}")
    return "; ".join(parts) if parts else "Tidak ada alert eskalasi"


def _compute_dynamic_title(mode: str, total_days: int) -> str:
    if mode == "summary":
        return "Laporan Rekapitulasi Aktivitas Mingguan / Periode (Audit / SDM)"
    if total_days <= 1:
        return "Laporan Detail Aktivitas Harian Pengguna (Audit / SDM)"
    return "Laporan Aktivitas & Audit Pengguna (Audit / SDM)"


def build_activity_audit_report(
    *,
    mode: str = "summary",
    range_preset: str = "7d",
    date_from: Optional[str] = None,
    date_to: Optional[str] = None,
    agent_id: Optional[str] = None,
    user_id: Optional[str] = None,
    include_seed: bool = False,
    top_n_apps: int = 8,
    db_path: Path = DB_PATH,
    today_local: Optional[date] = None,
) -> Dict[str, Any]:
    """Menyusun data Laporan Aktivitas & Audit User (SDM / Kepatuhan) secara read-only."""
    eff_mode = "daily" if str(mode or "summary").strip().lower() == "daily" else "summary"
    start_d, end_d, period_label = resolve_date_range(
        range_preset=range_preset,
        date_from=date_from,
        date_to=date_to,
        today_local=today_local,
    )
    total_days = (end_d - start_d).days + 1
    report_title = _compute_dynamic_title(eff_mode, total_days)

    policies = rules_registry.get_policies()
    raw_biz = policies.get("business_hours_range") or [8.0, 17.5]
    biz_range = (float(raw_biz[0]), float(raw_biz[1]))
    biz_end_ceil = max(biz_range[1], 18.0) if biz_range[1] <= 18.0 else biz_range[1]
    holidays = {str(h).strip() for h in (policies.get("holiday_dates") or []) if str(h).strip()}

    clauses: List[str] = []
    params: List[Any] = []
    if not include_seed:
        clauses.append(
            "(COALESCE(e.is_baseline_seed, 0) = 0 AND e.agent_id != 'WIN-SIM-VM01' AND e.evaluation_id NOT LIKE 'SEED-%')"
        )
    if agent_id and agent_id.strip() and agent_id.strip().upper() != "ALL":
        clauses.append("e.agent_id = ?")
        params.append(agent_id.strip())
    if user_id and user_id.strip() and user_id.strip().upper() != "ALL":
        clauses.append("LOWER(e.user_id) = ?")
        params.append(user_id.strip().lower())

    where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""

    with _db_lock, get_connection(db_path) as conn:
        raw_rows = conn.execute(
            f"""
            SELECT e.agent_id,
                   e.user_id,
                   e.window_start,
                   e.severity_level,
                   e.triage_status,
                   e.forensic_evidence_json,
                   e.features_payload_json,
                   COALESCE(u.profile_baseline, '') AS profile_baseline
            FROM telemetry_evaluations e
            LEFT JOIN users_profile u ON e.agent_id = u.agent_id AND e.user_id = u.user_id
            {where_sql}
            ORDER BY e.window_start ASC, e.agent_id ASC, e.user_id ASC;
            """,
            params,
        ).fetchall()

    filtered_events: List[Dict[str, Any]] = []
    for r in raw_rows:
        dt_loc = _parse_local_dt(r["window_start"])
        if dt_loc is None:
            continue
        ev_date = dt_loc.date()
        if ev_date < start_d or ev_date > end_d:
            continue
        try:
            fe = json.loads(r["forensic_evidence_json"] or "{}")
            if not isinstance(fe, dict):
                fe = {}
        except Exception:
            fe = {}
        try:
            feats = json.loads(r["features_payload_json"] or "{}")
            if not isinstance(feats, dict):
                feats = {}
        except Exception:
            feats = {}

        aid = str(r["agent_id"] or "")
        uid = str(r["user_id"] or "")
        div_label = resolve_division_label(aid, uid, str(r["profile_baseline"] or ""))
        bucket_cat = _classify_time_bucket(dt_loc, biz_range, holidays)
        procs = _extract_raw_process_tokens(fe)
        display_apps, all_plumbing = _filter_and_humanize_processes(procs)
        raw_web_doms = fe.get("top_web_domains") or []
        clean_web_doms = filter_display_web_domains(raw_web_doms, limit=8)
        sev = str(r["severity_level"] or "NORMAL").upper()
        triage_lbl = _triage_label_for_event(r["triage_status"], sev)
        total_ev_vol = int(round(float(feats.get("total_events") or 0)))

        filtered_events.append({
            "dt_local": dt_loc,
            "date": ev_date.isoformat(),
            "hour_float": dt_loc.hour + (dt_loc.minute / 60.0),
            "agent_id": aid,
            "user_id": uid,
            "divisi_peran": div_label,
            "bucket_cat": bucket_cat,
            "display_apps": display_apps,
            "all_plumbing": all_plumbing,
            "web_domains": clean_web_doms[:8],
            "severity": sev,
            "triage_label": triage_lbl,
            "volume_events": total_ev_vol,
        })

    # Hitung ringkasan eksekutif (KPI) untuk Halaman 1 & metadata JSON
    distinct_entities = sorted({(ev["agent_id"], ev["user_id"], ev["divisi_peran"]) for ev in filtered_events})
    is_single_user = len(distinct_entities) == 1
    single_user_info: Optional[Dict[str, str]] = None
    if is_single_user:
        ent = distinct_entities[0]
        single_user_info = {
            "user_id": ent[1],
            "agent_id": ent[0],
            "divisi_peran": ent[2],
        }
    elif user_id and user_id.strip() and user_id.strip().upper() != "ALL" and not filtered_events:
        is_single_user = True
        aid_hint = agent_id.strip() if (agent_id and agent_id.strip().upper() != "ALL") else "-"
        single_user_info = {
            "user_id": user_id.strip(),
            "agent_id": aid_hint,
            "divisi_peran": resolve_division_label(aid_hint, user_id.strip(), ""),
        }

    overall_by_day: Dict[str, List[float]] = defaultdict(list)
    overall_cat: Counter[str] = Counter()
    overall_apps: Counter[str] = Counter()
    overall_domains: Counter[str] = Counter()
    overall_hours: Counter[int] = Counter()
    overall_sev: Counter[str] = Counter()
    overall_triage: Counter[str] = Counter()
    for ev in filtered_events:
        overall_by_day[ev["date"]].append(ev["hour_float"])
        overall_cat[ev["bucket_cat"]] += 1
        overall_hours[ev["dt_local"].hour] += 1
        for app_name in ev["display_apps"]:
            overall_apps[app_name] += 1
        for dom_name in ev["web_domains"]:
            overall_domains[dom_name] += 1
        overall_sev[ev["severity"]] += 1
        if ev["severity"] in {"NOTICE", "WARNING", "CRITICAL"} and ev["triage_label"] != "-":
            overall_triage[ev["triage_label"]] += 1

    # Hitung rata-rata jam mulai/selesai per hari-entitas (prioritaskan sesi utama >= 06:00 WITA
    # agar tidak tampak janggal menjadi 00:00 WITA akibat aktivitas dini hari).
    entity_day_hours: Dict[Tuple[str, str, str], List[float]] = defaultdict(list)
    for ev in filtered_events:
        entity_day_hours[(ev["agent_id"], ev["user_id"], ev["date"])].append(ev["hour_float"])
    if entity_day_hours:
        main_starts = []
        all_ends = []
        for h_list in entity_day_hours.values():
            daytime_hrs = [h for h in h_list if h >= 6.0]
            if daytime_hrs:
                main_starts.append(min(daytime_hrs))
                all_ends.append(min(23.98, max(daytime_hrs) + 1.0))
            else:
                main_starts.append(min(h_list))
                all_ends.append(min(23.98, max(h_list) + 1.0))
        avg_start_val = sum(main_starts) / len(main_starts)
        avg_end_val = sum(all_ends) / len(all_ends)
        avg_start_str = f"{_fmt_hhmm(avg_start_val)} WITA"
        avg_end_str = f"{_fmt_hhmm(avg_end_val)} WITA"
    else:
        avg_start_str = "-"
        avg_end_str = "-"

    if overall_hours:
        peak_h, peak_cnt = overall_hours.most_common(1)[0]
        peak_hours_label = f"{peak_h:02d}:00–{(peak_h + 1) % 24:02d}:00 WITA ({peak_cnt} jendela)"
    else:
        peak_hours_label = "-"

    executive_summary: Dict[str, Any] = {
        "total_hari_aktif": len(overall_by_day),
        "total_jendela_aktif": len(filtered_events),
        "rata_rata_jam_mulai": avg_start_str,
        "rata_rata_jam_selesai": avg_end_str,
        "jam_paling_aktif": peak_hours_label,
        "jendela_jam_kerja": int(overall_cat.get("jam_kerja", 0)),
        "jendela_lembur_sore": int(overall_cat.get("lembur_sore", 0)),
        "jendela_dini_hari": int(overall_cat.get("dini_hari", 0)),
        "jendela_akhir_pekan": int(overall_cat.get("akhir_pekan", 0)),
        "top_5_aplikasi": [
            {"name": name, "count": int(cnt)}
            for name, cnt in overall_apps.most_common(5)
        ],
        "top_5_domain_web": [
            {"domain": dom, "count": int(cnt)}
            for dom, cnt in overall_domains.most_common(5)
        ],
        "jumlah_normal": int(overall_sev.get("NORMAL", 0)),
        "jumlah_notice": int(overall_sev.get("NOTICE", 0)),
        "jumlah_warning": int(overall_sev.get("WARNING", 0)),
        "jumlah_critical": int(overall_sev.get("CRITICAL", 0)),
        "triage_menunggu": int(overall_triage.get("Menunggu Tinjauan", 0)),
        "triage_ditinjau": int(overall_triage.get("Sedang Ditinjau", 0)),
        "triage_false_positive": int(overall_triage.get("False Positive", 0)),
        "triage_anomali_wajar": int(overall_triage.get("Anomali Wajar", 0)),
        "triage_terkonfirmasi": int(overall_triage.get("Terkonfirmasi", 0)),
        "biz_hours_label": f"{_fmt_hhmm(biz_range[0])}–{_fmt_hhmm(biz_end_ceil)}",
        "lembur_hours_label": f"{_fmt_hhmm(biz_end_ceil)}–22:00",
        "dini_hari_hours_label": f"22:00–{_fmt_hhmm(biz_range[0])}",
    }

    if eff_mode == "daily":
        cat_display = {
            "jam_kerja": "Jam Kerja",
            "lembur_sore": "Lembur Sore",
            "dini_hari": "Dini Hari / Malam",
            "akhir_pekan": "Akhir Pekan / Libur",
        }
        rows_out: List[Dict[str, Any]] = []
        for ev in filtered_events:
            dt_loc = ev["dt_local"]
            rows_out.append({
                "tanggal": ev["date"],
                "jam_jendela": f"{dt_loc.hour:02d}:00–{(dt_loc.hour + 1) % 24:02d}:00 WITA",
                "kategori_waktu": cat_display.get(ev["bucket_cat"], ev["bucket_cat"]),
                "user_id": ev["user_id"],
                "agent_id": ev["agent_id"],
                "divisi_peran": ev["divisi_peran"],
                "volume_kejadian": ev["volume_events"],
                "daftar_aplikasi_proses": _format_process_list_for_display(
                    ev["display_apps"],
                    ev["all_plumbing"],
                    limit=top_n_apps,
                ),
                "top_web_domains": ", ".join(ev["web_domains"][:8]) if ev["web_domains"] else "-",
                "status_keamanan": ev["severity"],
                "status_verifikasi_soc": ev["triage_label"],
            })
        return {
            "mode": "daily",
            "report_title": report_title,
            "total_days": total_days,
            "range_preset": str(range_preset or "7d").lower(),
            "date_from": start_d.isoformat(),
            "date_to": end_d.isoformat(),
            "periode_laporan": period_label,
            "is_single_user": is_single_user,
            "single_user_info": single_user_info,
            "executive_summary": executive_summary,
            "total_rows": len(rows_out),
            "fields": DAILY_FIELDS,
            "rows": rows_out,
        }

    # Mode summary (Rekap lintas divisi / periode)
    grouped: Dict[Tuple[str, str], List[Dict[str, Any]]] = defaultdict(list)
    for ev in filtered_events:
        grouped[(ev["agent_id"], ev["user_id"])].append(ev)

    summary_rows: List[Dict[str, Any]] = []
    for (aid, uid), evs in sorted(grouped.items(), key=lambda kv: (kv[0][0], kv[0][1])):
        by_day: Dict[str, List[float]] = defaultdict(list)
        cat_counts: Counter[str] = Counter()
        proc_counts: Counter[str] = Counter()
        dom_counts_grp: Counter[str] = Counter()
        sev_counts: Counter[str] = Counter()
        triage_counts: Counter[str] = Counter()
        any_plumbing = False

        for ev in evs:
            by_day[ev["date"]].append(ev["hour_float"])
            cat_counts[ev["bucket_cat"]] += 1
            for app_name in ev["display_apps"]:
                proc_counts[app_name] += 1
            for dom_name in ev["web_domains"]:
                dom_counts_grp[dom_name] += 1
            if ev["all_plumbing"]:
                any_plumbing = True
            sev_counts[ev["severity"]] += 1
            if ev["severity"] in {"NOTICE", "WARNING", "CRITICAL"} and ev["triage_label"] != "-":
                triage_counts[ev["triage_label"]] += 1

        daily_starts = []
        daily_ends = []
        for hrs in by_day.values():
            dt_hrs = [h for h in hrs if h >= 6.0]
            if dt_hrs:
                daily_starts.append(min(dt_hrs))
                daily_ends.append(min(23.98, max(dt_hrs) + 1.0))
            else:
                daily_starts.append(min(hrs))
                daily_ends.append(min(23.98, max(hrs) + 1.0))
        avg_start = sum(daily_starts) / len(daily_starts) if daily_starts else 0.0
        avg_end = sum(daily_ends) / len(daily_ends) if daily_ends else 0.0
        top_names = [p for p, _ in proc_counts.most_common(top_n_apps)]
        top_apps = _format_process_list_for_display(top_names, any_plumbing and not top_names, limit=top_n_apps)
        top_doms_str = ", ".join(d for d, _ in dom_counts_grp.most_common(8)) or "-"

        summary_rows.append({
            "periode_laporan": period_label,
            "user_id": uid,
            "agent_id": aid,
            "divisi_peran": evs[0]["divisi_peran"],
            "total_hari_aktif": len(by_day),
            "rata_rata_jam_mulai": f"{_fmt_hhmm(avg_start)} WITA",
            "rata_rata_jam_selesai": f"{_fmt_hhmm(avg_end)} WITA",
            "jendela_jam_kerja": int(cat_counts.get("jam_kerja", 0)),
            "jendela_lembur_sore": int(cat_counts.get("lembur_sore", 0)),
            "jendela_dini_hari": int(cat_counts.get("dini_hari", 0)),
            "jendela_akhir_pekan": int(cat_counts.get("akhir_pekan", 0)),
            "total_jendela_aktif": len(evs),
            "top_aplikasi_proses": top_apps,
            "top_web_domains": top_doms_str,
            "jumlah_jendela_normal": int(sev_counts.get("NORMAL", 0)),
            "jumlah_alert_notice": int(sev_counts.get("NOTICE", 0)),
            "jumlah_alert_warning": int(sev_counts.get("WARNING", 0)),
            "jumlah_alert_critical": int(sev_counts.get("CRITICAL", 0)),
            "ringkasan_triage_soc": _build_triage_summary_text(triage_counts),
        })

    return {
        "mode": "summary",
        "report_title": report_title,
        "total_days": total_days,
        "range_preset": str(range_preset or "7d").lower(),
        "date_from": start_d.isoformat(),
        "date_to": end_d.isoformat(),
        "periode_laporan": period_label,
        "is_single_user": is_single_user,
        "single_user_info": single_user_info,
        "executive_summary": executive_summary,
        "total_rows": len(summary_rows),
        "fields": SUMMARY_FIELDS,
        "rows": summary_rows,
    }


def render_activity_report_csv(report: Dict[str, Any]) -> bytes:
    """Mengubah hasil report menjadi CSV ber-BOM UTF-8 yang aman untuk Microsoft Excel."""
    buf = io.StringIO()
    fields = report["fields"]
    writer = csv.DictWriter(buf, fieldnames=fields, extrasaction="ignore")
    writer.writeheader()
    for row in report["rows"]:
        writer.writerow(row)
    return ("\ufeff" + buf.getvalue()).encode("utf-8")


def _sev_badge_html(sev: str) -> str:
    s = str(sev or "NORMAL").upper()
    cls = {
        "CRITICAL": "sev-critical",
        "WARNING": "sev-warning",
        "NOTICE": "sev-notice",
    }.get(s, "sev-normal")
    return f"<span class='badge-sev {cls}'>{html_lib.escape(s)}</span>"


def _triage_badge_html(label: str) -> str:
    txt = str(label or "-").strip()
    if not txt or txt == "-":
        return "<span class='triage-muted' title='Otomatis bersih (NORMAL)'>-</span>"
    cls = "triage-pending"
    if "Terkonfirmasi" in txt:
        cls = "triage-confirmed"
    elif "False Positive" in txt or "Anomali Wajar" in txt:
        cls = "triage-fp"
    elif "Ditinjau" in txt:
        cls = "triage-review"
    return f"<span class='badge-triage {cls}'>{html_lib.escape(txt)}</span>"


def render_activity_report_html(report: Dict[str, Any]) -> str:
    """Menyusun laporan HTML siap cetak (Print / Save PDF) ramah pembaca non-teknis/SDM."""
    mode = report["mode"]
    total_days = int(report.get("total_days") or 7)
    raw_title = report.get("report_title") or _compute_dynamic_title(mode, total_days)
    title = html_lib.escape(str(raw_title))
    period = html_lib.escape(str(report["periode_laporan"]))
    gen_at = datetime.now(LOCAL_TZ).strftime("%Y-%m-%d %H:%M WITA")
    is_single = bool(report.get("is_single_user"))
    single_info = report.get("single_user_info") or {}
    ex = report.get("executive_summary") or {}

    if is_single and single_info:
        id_card_html = f"""
  <div class="identity-card">
    <div class="id-item"><span class="id-lbl">Akun Pengguna</span><span class="id-val mono">{html_lib.escape(str(single_info.get('user_id', '-')))}</span></div>
    <div class="id-item"><span class="id-lbl">Host / Perangkat</span><span class="id-val mono">{html_lib.escape(str(single_info.get('agent_id', '-')))}</span></div>
    <div class="id-item"><span class="id-lbl">Divisi / Peran</span><span class="id-val">{html_lib.escape(str(single_info.get('divisi_peran', '-')))}</span></div>
    <div class="id-item"><span class="id-lbl">Periode Laporan</span><span class="id-val nowrap">{period}</span></div>
    <div class="id-item"><span class="id-lbl">Hari Aktif</span><span class="id-val tnum">{int(ex.get('total_hari_aktif', 0))} hari</span></div>
  </div>"""
    else:
        id_card_html = ""

    top_5 = ex.get("top_5_aplikasi") or []
    if top_5:
        top5_html = "".join(
            f"<span class='rank-pill app-pill'><span class='rp-name'>{html_lib.escape(str(it['name']))}</span><span class='rp-cnt'>{int(it['count'])}</span></span>"
            for it in top_5
        )
    else:
        top5_html = "<span class='empty-muted'>Tidak ada aplikasi kerja interaktif</span>"

    top_5_dom = ex.get("top_5_domain_web") or []
    if top_5_dom:
        top5_dom_html = "".join(
            f"<span class='rank-pill dom-pill'><span class='rp-name'>{html_lib.escape(str(it['domain']))}</span><span class='rp-cnt'>{int(it['count'])}</span></span>"
            for it in top_5_dom
        )
    else:
        top5_dom_html = "<span class='empty-muted'>Belum ada data DNS browser (aktifkan Sysmon EID 22)</span>"

    exec_html = f"""
  <div class="kpi-grid">
    <div class="kpi-box">
      <div class="kpi-title">Ringkasan Waktu Kerja</div>
      <div class="kpi-main tnum">{int(ex.get('total_hari_aktif', 0))} Hari <span class="kpi-sep">&middot;</span> {int(ex.get('total_jendela_aktif', 0))} Jendela</div>
      <div class="kpi-subrows">
        <div class="kpi-subrow"><span>Rata-rata aktif</span><strong class="tnum">{html_lib.escape(str(ex.get('rata_rata_jam_mulai', '-')))} – {html_lib.escape(str(ex.get('rata_rata_jam_selesai', '-')))}</strong></div>
        <div class="kpi-subrow"><span>Jam paling aktif:</span><strong class="tnum">{html_lib.escape(str(ex.get('jam_paling_aktif', '-')))}</strong></div>
      </div>
      <div class="mini-grid-4">
        <div class="mini-stat"><span class="ms-lbl">Kerja</span><strong class="ms-val tnum">{int(ex.get('jendela_jam_kerja', 0))}</strong></div>
        <div class="mini-stat"><span class="ms-lbl">Lembur</span><strong class="ms-val tnum">{int(ex.get('jendela_lembur_sore', 0))}</strong></div>
        <div class="mini-stat"><span class="ms-lbl">Dini Hari</span><strong class="ms-val tnum">{int(ex.get('jendela_dini_hari', 0))}</strong></div>
        <div class="mini-stat"><span class="ms-lbl">Libur</span><strong class="ms-val tnum">{int(ex.get('jendela_akhir_pekan', 0))}</strong></div>
      </div>
    </div>
    <div class="kpi-box">
      <div class="kpi-title">Top-5 Aplikasi Utama (Level OS)</div>
      <div class="app-pills">{top5_html}</div>
      <div class="kpi-title kpi-title-sub">Top-5 Domain Web Utama (DNS OS)</div>
      <div class="app-pills">{top5_dom_html}</div>
    </div>
    <div class="kpi-box">
      <div class="kpi-title">Ringkasan Kepatuhan &amp; Keamanan</div>
      <div class="sev-grid">
        <div class="sev-tile sev-normal"><span class="st-lbl">Normal</span><strong class="st-val tnum">{int(ex.get('jumlah_normal', 0))}</strong></div>
        <div class="sev-tile sev-notice"><span class="st-lbl">Notice</span><strong class="st-val tnum">{int(ex.get('jumlah_notice', 0))}</strong></div>
        <div class="sev-tile sev-warning"><span class="st-lbl">Warning</span><strong class="st-val tnum">{int(ex.get('jumlah_warning', 0))}</strong></div>
        <div class="sev-tile sev-critical"><span class="st-lbl">Critical</span><strong class="st-val tnum">{int(ex.get('jumlah_critical', 0))}</strong></div>
      </div>
      <div class="triage-summary-strip">
        <div class="ts-item"><span class="ts-lbl">Menunggu</span><strong class="ts-val tnum">{int(ex.get('triage_menunggu', 0))}</strong></div>
        <div class="ts-item"><span class="ts-lbl">False Positive</span><strong class="ts-val tnum">{int(ex.get('triage_false_positive', 0))}</strong></div>
        <div class="ts-item"><span class="ts-lbl">Terkonfirmasi</span><strong class="ts-val tnum">{int(ex.get('triage_terkonfirmasi', 0))}</strong></div>
      </div>
    </div>
  </div>
  <div class="legend-bar">
    <strong>Legenda:</strong>
    <span>Jam Kerja <strong>{html_lib.escape(str(ex.get('biz_hours_label', '08:00–18:00')))}</strong> WITA</span>
    <span class="leg-dot">&middot;</span>
    <span>Lembur Sore <strong>{html_lib.escape(str(ex.get('lembur_hours_label', '18:00–22:00')))}</strong> WITA</span>
    <span class="leg-dot">&middot;</span>
    <span>Dini Hari / Malam <strong>{html_lib.escape(str(ex.get('dini_hari_hours_label', '22:00–08:00')))}</strong> WITA</span>
    <span class="leg-dot">&middot;</span>
    <span>Akhir Pekan / Libur: Sabtu–Minggu &amp; Libur Nasional</span>
    <span class="leg-dot">&middot;</span>
    <span><strong>Vol. Log</strong>: jumlah kejadian telemetri sistem operasi per jendela waktu.</span>
  </div>"""

    if mode == "daily":
        subtitle = (
            f"<span>Periode: <strong>{period}</strong></span> &middot; "
            f"<span>Total Jendela Aktif: <strong>{report['total_rows']}</strong></span>"
        )
        if is_single:
            colgroup = (
                "<colgroup>"
                "<col style='width:88px'>"
                "<col style='width:124px'>"
                "<col style='width:120px'>"
                "<col style='width:68px'>"
                "<col>"
                "<col style='width:96px'>"
                "<col style='width:126px'>"
                "</colgroup>"
            )
            headers = [
                ("Tanggal", ""),
                ("Jam (WITA)", ""),
                ("Kategori Waktu", ""),
                ("Vol. Log", "text-align:right"),
                ("Aplikasi / Proses Utama (Level OS)", ""),
                ("Status Keamanan", "text-align:center"),
                ("SOC Verifikasi", "text-align:center"),
            ]
            tr_html = "\n".join(
                "<tr>"
                f"<td class='nowrap tnum muted-dt'>{html_lib.escape(str(r['tanggal']))}</td>"
                f"<td class='nowrap tnum'>{html_lib.escape(str(r['jam_jendela']))}</td>"
                f"<td><span class='cat-label'>{html_lib.escape(str(r['kategori_waktu']))}</span></td>"
                f"<td class='nowrap tnum vol-cell' style='text-align:right'>{int(r['volume_kejadian'])}</td>"
                f"<td class='app-col'><div class='app-line'>{html_lib.escape(str(r['daftar_aplikasi_proses']))}</div>"
                + (
                    f"<div class='web-sub'>Web (DNS OS): {html_lib.escape(str(r['top_web_domains']))}</div>"
                    if r.get("top_web_domains") and r["top_web_domains"] != "-"
                    else ""
                )
                + "</td>"
                f"<td style='text-align:center;vertical-align:middle'>{_sev_badge_html(r['status_keamanan'])}</td>"
                f"<td style='text-align:center;vertical-align:middle'>{_triage_badge_html(r['status_verifikasi_soc'])}</td>"
                "</tr>"
                for r in report["rows"]
            )
        else:
            colgroup = (
                "<colgroup>"
                "<col style='width:82px'>"
                "<col style='width:118px'>"
                "<col style='width:100px'>"
                "<col style='width:76px'>"
                "<col style='width:84px'>"
                "<col style='width:120px'>"
                "<col style='width:58px'>"
                "<col>"
                "<col style='width:86px'>"
                "<col style='width:112px'>"
                "</colgroup>"
            )
            headers = [
                ("Tanggal", ""),
                ("Jam (WITA)", ""),
                ("Kategori Waktu", ""),
                ("Akun", ""),
                ("Host", ""),
                ("Divisi / Peran", ""),
                ("Vol. Log", "text-align:right"),
                ("Aplikasi / Proses Utama", ""),
                ("Status Keamanan", "text-align:center"),
                ("SOC Verifikasi", "text-align:center"),
            ]
            tr_html = "\n".join(
                "<tr>"
                f"<td class='nowrap tnum muted-dt'>{html_lib.escape(str(r['tanggal']))}</td>"
                f"<td class='nowrap tnum'>{html_lib.escape(str(r['jam_jendela']))}</td>"
                f"<td><span class='cat-label'>{html_lib.escape(str(r['kategori_waktu']))}</span></td>"
                f"<td class='mono'><strong>{html_lib.escape(str(r['user_id']))}</strong></td>"
                f"<td class='nowrap mono'>{html_lib.escape(str(r['agent_id']))}</td>"
                f"<td>{html_lib.escape(str(r['divisi_peran']))}</td>"
                f"<td class='nowrap tnum vol-cell' style='text-align:right'>{int(r['volume_kejadian'])}</td>"
                f"<td class='app-col'><div class='app-line'>{html_lib.escape(str(r['daftar_aplikasi_proses']))}</div>"
                + (
                    f"<div class='web-sub'>Web (DNS OS): {html_lib.escape(str(r['top_web_domains']))}</div>"
                    if r.get("top_web_domains") and r["top_web_domains"] != "-"
                    else ""
                )
                + "</td>"
                f"<td style='text-align:center;vertical-align:middle'>{_sev_badge_html(r['status_keamanan'])}</td>"
                f"<td style='text-align:center;vertical-align:middle'>{_triage_badge_html(r['status_verifikasi_soc'])}</td>"
                "</tr>"
                for r in report["rows"]
            )
    else:
        subtitle = (
            f"<span>Periode: <strong>{period}</strong></span> &middot; "
            f"<span>Total Akun: <strong>{report['total_rows']}</strong></span>"
        )
        colgroup = (
            "<colgroup>"
            "<col style='width:68px'>"
            "<col style='width:78px'>"
            "<col style='width:114px'>"
            "<col style='width:42px'>"
            "<col style='width:68px'>"
            "<col style='width:68px'>"
            "<col style='width:46px'>"
            "<col style='width:54px'>"
            "<col style='width:42px'>"
            "<col style='width:46px'>"
            "<col style='width:44px'>"
            "<col>"
            "<col style='width:42px'>"
            "<col style='width:42px'>"
            "<col style='width:42px'>"
            "<col style='width:42px'>"
            "<col style='width:118px'>"
            "</colgroup>"
        )
        headers = [
            ("Akun", ""),
            ("Host", ""),
            ("Divisi / Peran", ""),
            ("Hari", "text-align:right;white-space:nowrap"),
            ("Mulai", "white-space:nowrap"),
            ("Selesai", "white-space:nowrap"),
            ("Kerja", "text-align:right;white-space:nowrap"),
            ("Lembur", "text-align:right;white-space:nowrap"),
            ("Dini", "text-align:right;white-space:nowrap"),
            ("Libur", "text-align:right;white-space:nowrap"),
            ("Total", "text-align:right;white-space:nowrap"),
            ("Top Aplikasi / Proses (Level OS)", ""),
            ("NRM", "text-align:right;white-space:nowrap"),
            ("NTC", "text-align:right;white-space:nowrap"),
            ("WRN", "text-align:right;white-space:nowrap"),
            ("CRT", "text-align:right;white-space:nowrap"),
            ("Ringkasan Verifikasi SOC", ""),
        ]
        tr_html = "\n".join(
            "<tr>"
            f"<td class='mono'><strong>{html_lib.escape(str(r['user_id']))}</strong></td>"
            f"<td class='nowrap mono'>{html_lib.escape(str(r['agent_id']))}</td>"
            f"<td>{html_lib.escape(str(r['divisi_peran']))}</td>"
            f"<td class='tnum' style='text-align:right'>{int(r['total_hari_aktif'])}</td>"
            f"<td class='nowrap tnum'>{html_lib.escape(str(r['rata_rata_jam_mulai']))}</td>"
            f"<td class='nowrap tnum'>{html_lib.escape(str(r['rata_rata_jam_selesai']))}</td>"
            f"<td class='tnum' style='text-align:right'>{int(r['jendela_jam_kerja'])}</td>"
            f"<td class='tnum' style='text-align:right'>{int(r['jendela_lembur_sore'])}</td>"
            f"<td class='tnum' style='text-align:right'>{int(r['jendela_dini_hari'])}</td>"
            f"<td class='tnum' style='text-align:right'>{int(r['jendela_akhir_pekan'])}</td>"
            f"<td class='tnum' style='text-align:right'><strong>{int(r['total_jendela_aktif'])}</strong></td>"
            f"<td class='app-col'><div class='app-line'>{html_lib.escape(str(r['top_aplikasi_proses']))}</div>"
            + (
                f"<div class='web-sub'>Web (DNS OS): {html_lib.escape(str(r['top_web_domains']))}</div>"
                if r.get("top_web_domains") and r["top_web_domains"] != "-"
                else ""
            )
            + "</td>"
            f"<td class='tnum' style='text-align:right'>{int(r['jumlah_jendela_normal'])}</td>"
            f"<td class='tnum' style='text-align:right'>{int(r['jumlah_alert_notice'])}</td>"
            f"<td class='tnum' style='text-align:right'>{int(r['jumlah_alert_warning'])}</td>"
            f"<td class='tnum' style='text-align:right'>{int(r['jumlah_alert_critical'])}</td>"
            f"<td style='font-size:9.5px'>{html_lib.escape(str(r['ringkasan_triage_soc']))}</td>"
            "</tr>"
            for r in report["rows"]
        )

    if not tr_html:
        tr_html = (
            f"<tr><td colspan='{len(headers)}' style='text-align:center;color:#64748b;padding:24px'>"
            "Tidak ada aktivitas pengguna pada rentang tanggal ini.</td></tr>"
        )
    th_html = "".join(
        f"<th style='{style}'>{html_lib.escape(label)}</th>" if style else f"<th>{html_lib.escape(label)}</th>"
        for label, style in headers
    )

    return f"""<!DOCTYPE html>
<html lang="id">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{title}</title>
<style>
  * {{ box-sizing: border-box; }}
  body {{ font-family: 'Segoe UI', system-ui, -apple-system, Arial, sans-serif; margin: 0; background: #eef2f6; color: #0f172a; font-size: 11px; line-height: 1.42; -webkit-font-smoothing: antialiased; }}
  .toolbar {{ position: sticky; top: 0; z-index: 10; display: flex; align-items: center; justify-content: space-between; gap: 12px; padding: 10px 24px; background: #0f172a; color: #f8fafc; box-shadow: 0 2px 10px rgba(15,23,42,.18); }}
  .tb-left {{ display: flex; align-items: center; gap: 10px; font-size: 12px; }}
  .tb-brand {{ font-weight: 700; letter-spacing: .01em; color: #fff; }}
  .tb-sep {{ color: #475569; }}
  .tb-sub {{ color: #94a3b8; font-size: 11.5px; }}
  .tb-btn {{ padding: 7px 14px; border: none; border-radius: 6px; background: #2563eb; color: #fff; font-size: 12px; font-weight: 600; cursor: pointer; font-family: inherit; transition: background .15s; }}
  .tb-btn:hover {{ background: #1d4ed8; }}
  .sheet {{ max-width: 1180px; margin: 20px auto 32px auto; padding: 24px 28px; background: #ffffff; border: 1px solid #dbe2ea; border-radius: 10px; box-shadow: 0 8px 28px rgba(15,23,42,.06); }}
  .mono {{ font-family: 'Cascadia Mono', 'SFMono-Regular', Consolas, monospace; }}
  .tnum {{ font-variant-numeric: tabular-nums; }}
  .nowrap {{ white-space: nowrap; }}
  .hdr {{ display: flex; justify-content: space-between; align-items: flex-end; gap: 16px; border-bottom: 2px solid #0f172a; padding-bottom: 10px; }}
  .eyebrow {{ display: inline-flex; align-items: center; gap: 6px; font-size: 9.2px; font-weight: 700; letter-spacing: .08em; text-transform: uppercase; color: #1d4ed8; margin-bottom: 4px; }}
  h1 {{ font-size: 18px; font-weight: 750; letter-spacing: -.015em; margin: 0 0 3px 0; color: #0f172a; }}
  .sub {{ color: #475569; font-size: 10.5px; margin: 0; }}
  .hdr-right {{ text-align: right; font-size: 9.5px; color: #64748b; line-height: 1.5; white-space: nowrap; }}
  .hdr-right strong {{ color: #334155; font-weight: 600; }}
  .identity-card {{ display: grid; grid-template-columns: 1fr 1fr 1.15fr 1.4fr .6fr; margin-top: 12px; padding: 10px 0; background: #f8fafc; border: 1px solid #e2e8f0; border-radius: 8px; break-inside: avoid; page-break-inside: avoid; }}
  .id-item {{ display: flex; flex-direction: column; min-width: 0; padding: 0 14px; border-left: 1px solid #e2e8f0; }}
  .id-item:first-child {{ border-left: none; }}
  .id-lbl {{ font-size: 8.6px; font-weight: 700; text-transform: uppercase; letter-spacing: .06em; color: #64748b; }}
  .id-val {{ font-size: 11.5px; font-weight: 700; color: #0f172a; margin-top: 2px; overflow: hidden; text-overflow: ellipsis; }}
  .kpi-grid {{ display: grid; grid-template-columns: 1.05fr 1.15fr 1fr; gap: 12px; margin-top: 12px; break-inside: avoid; page-break-inside: avoid; }}
  .kpi-box {{ background: #ffffff; border: 1px solid #e2e8f0; border-radius: 8px; padding: 11px 13px; min-width: 0; display: flex; flex-direction: column; }}
  .kpi-title {{ font-size: 8.8px; font-weight: 700; text-transform: uppercase; letter-spacing: .06em; color: #475569; margin-bottom: 5px; }}
  .kpi-title-sub {{ margin-top: 9px; padding-top: 7px; border-top: 1px dashed #e2e8f0; }}
  .kpi-main {{ font-size: 15px; font-weight: 750; color: #0f172a; letter-spacing: -.01em; }}
  .kpi-sep {{ color: #94a3b8; font-weight: 400; margin: 0 2px; }}
  .kpi-subrows {{ margin-top: 5px; display: flex; flex-direction: column; gap: 2px; }}
  .kpi-subrow {{ display: flex; justify-content: space-between; align-items: baseline; gap: 8px; font-size: 9.4px; color: #64748b; }}
  .kpi-subrow strong {{ color: #1e293b; font-weight: 600; }}
  .mini-grid-4 {{ display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 5px; margin-top: auto; padding-top: 8px; }}
  .mini-stat {{ background: #f8fafc; border: 1px solid #e2e8f0; border-radius: 5px; padding: 4px 5px; text-align: center; }}
  .ms-lbl {{ display: block; font-size: 8px; font-weight: 600; text-transform: uppercase; color: #64748b; letter-spacing: .03em; }}
  .ms-val {{ display: block; font-size: 11.5px; font-weight: 700; color: #0f172a; margin-top: 1px; }}
  .app-pills {{ display: flex; flex-wrap: wrap; gap: 4px; }}
  .rank-pill {{ display: inline-flex; align-items: center; gap: 5px; padding: 2.5px 7px; border-radius: 5px; font-size: 9.2px; border: 1px solid transparent; line-height: 1.25; }}
  .rp-cnt {{ display: inline-block; padding: 0 4px; border-radius: 3px; font-weight: 700; font-size: 8.6px; font-variant-numeric: tabular-nums; background: rgba(255,255,255,.78); }}
  .app-pill {{ background: #eff6ff; border-color: #dbeafe; color: #1e3a8a; }}
  .dom-pill {{ background: #f0fdfa; border-color: #ccfbf1; color: #115e59; }}
  .empty-muted {{ font-size: 9.4px; color: #94a3b8; font-style: italic; }}
  .sev-grid {{ display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 5px; margin-top: 2px; }}
  .sev-tile {{ border: 1px solid transparent; border-radius: 6px; padding: 6px 4px; text-align: center; }}
  .st-lbl {{ display: block; font-size: 8px; font-weight: 700; text-transform: uppercase; letter-spacing: .04em; opacity: .88; }}
  .st-val {{ display: block; font-size: 14px; font-weight: 750; line-height: 1.2; margin-top: 2px; }}
  .triage-summary-strip {{ display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 6px; margin-top: auto; padding-top: 9px; border-top: 1px dashed #e2e8f0; }}
  .ts-item {{ background: #f8fafc; border: 1px solid #e2e8f0; border-radius: 5px; padding: 5px 6px; text-align: center; }}
  .ts-lbl {{ display: block; font-size: 8px; font-weight: 600; color: #64748b; text-transform: uppercase; letter-spacing: .03em; }}
  .ts-val {{ display: block; font-size: 12px; font-weight: 700; color: #0f172a; margin-top: 1px; }}
  .legend-bar {{ margin-top: 10px; padding: 6px 11px; background: #f8fafc; border: 1px solid #e2e8f0; border-radius: 6px; font-size: 9px; color: #475569; display: flex; flex-wrap: wrap; align-items: center; gap: 3px 6px; break-inside: avoid; page-break-inside: avoid; }}
  .leg-dot {{ color: #cbd5e1; }}
  table {{ border-collapse: collapse; width: 100%; table-layout: fixed; font-size: 10px; margin-top: 12px; border-top: 1px solid #cbd5e1; border-bottom: 1.5px solid #0f172a; }}
  thead {{ display: table-header-group; }}
  tr {{ break-inside: avoid; page-break-inside: avoid; }}
  th, td {{ border-bottom: 1px solid #e2e8f0; padding: 7px 8px; text-align: left; vertical-align: top; word-wrap: break-word; overflow-wrap: break-word; break-inside: avoid; page-break-inside: avoid; }}
  th {{ background: #f1f5f9; border-bottom: 1.5px solid #0f172a; font-weight: 700; color: #1e293b; font-size: 8.8px; text-transform: uppercase; letter-spacing: .04em; padding-top: 8px; padding-bottom: 8px; }}
  tbody tr:nth-child(even) td {{ background: #f8fafc; }}
  tbody tr:last-child td {{ border-bottom: none; }}
  .muted-dt {{ color: #475569; }}
  .vol-cell {{ font-weight: 600; color: #0f172a; }}
  .cat-label {{ font-size: 9.4px; color: #334155; }}
  .app-col {{ font-size: 9.6px; line-height: 1.38; color: #0f172a; }}
  .app-line {{ color: #0f172a; }}
  .web-sub {{ margin-top: 3px; font-size: 8.8px; color: #0f766e; line-height: 1.32; }}
  .badge-sev {{ display: inline-block; padding: 2px 8px; border-radius: 999px; font-size: 8.5px; font-weight: 700; letter-spacing: .03em; white-space: nowrap; border: 1px solid transparent; }}
  .sev-normal {{ background: #ecfdf5; color: #166534; border-color: #a7f3d0; }}
  .sev-notice {{ background: #fef9c3; color: #854d0e; border-color: #fde047; }}
  .sev-warning {{ background: #ffedd5; color: #9a3412; border-color: #fdba74; }}
  .sev-critical {{ background: #fee2e2; color: #991b1b; border-color: #fca5a5; }}
  .badge-triage {{ display: inline-block; padding: 2px 7px; border-radius: 4px; font-size: 8.6px; font-weight: 600; white-space: nowrap; border: 1px solid transparent; }}
  .triage-pending {{ background: #eff6ff; color: #1d4ed8; border-color: #bfdbfe; }}
  .triage-review {{ background: #f5f3ff; color: #6d28d9; border-color: #ddd6fe; }}
  .triage-confirmed {{ background: #fef2f2; color: #b91c1c; border-color: #fecaca; }}
  .triage-fp {{ background: #f1f5f9; color: #475569; border-color: #cbd5e1; }}
  .triage-muted {{ display: inline-block; color: #64748b; font-weight: 700; font-size: 11px; line-height: 1.2; text-align: center; min-width: 12px; }}
  .foot {{ margin-top: 14px; padding: 9px 13px; background: #f8fafc; border: 1px solid #e2e8f0; border-left: 3px solid #334155; border-radius: 6px; font-size: 9.2px; color: #334155; line-height: 1.45; break-inside: avoid; page-break-inside: avoid; }}
  @page {{
    size: A4 landscape;
    margin: 10mm 10mm 13mm 10mm;
    @bottom-left {{
      content: "UEBA Sentinel v3.0 · Laporan Audit & SDM (Non-ML / Least Privilege)";
      font-family: 'Segoe UI', Arial, sans-serif;
      font-size: 8px;
      color: #64748b;
    }}
    @bottom-right {{
      content: "Halaman " counter(page) " dari " counter(pages);
      font-family: 'Segoe UI', Arial, sans-serif;
      font-size: 8px;
      font-weight: 600;
      color: #334155;
    }}
  }}
  @media print {{
    .no-print {{ display: none !important; }}
    body {{ background: #ffffff; margin: 0; -webkit-print-color-adjust: exact; print-color-adjust: exact; }}
    .sheet {{ max-width: none; margin: 0; padding: 0; border: none; border-radius: 0; box-shadow: none; }}
  }}
</style>
</head>
<body>
  <div class="toolbar no-print">
    <div class="tb-left">
      <span class="tb-brand">UEBA Sentinel v3.0</span>
      <span class="tb-sep">|</span>
      <span class="tb-sub">Pratinjau Laporan Audit &amp; SDM (A4 Landscape &middot; Non-ML)</span>
    </div>
    <button class="tb-btn" onclick="window.print()">Print / Save PDF</button>
  </div>
  <main class="sheet">
    <header class="hdr">
      <div>
        <div class="eyebrow">Jalur Ekspor Audit &amp; SDM (Non-ML)</div>
        <h1>{title}</h1>
        <p class="sub">{subtitle}</p>
      </div>
      <div class="hdr-right">
        <div>Dibuat: <strong>{gen_at}</strong></div>
        <div>Kepatuhan: <strong>Least Privilege · Tanpa Skor ML</strong></div>
      </div>
    </header>
    {id_card_html}
    {exec_html}
    <table>
      {colgroup}
      <thead><tr>{th_html}</tr></thead>
      <tbody>{tr_html}</tbody>
    </table>
    <footer class="foot">
      <strong>Catatan Privasi &amp; Kepatuhan (Least Privilege):</strong> Laporan ini disusun dari telemetri tingkat sistem operasi (nama aplikasi/proses, waktu aktif, nama domain utama tingkat DNS OS tanpa URL lengkap maupun isi halaman, serta ringkasan status keamanan). Laporan ini <em>tidak</em> merekam isi ketikan (<em>keylogger</em>), tangkapan layar, argumen baris perintah sensitif, kredensial, maupun skor internal model Machine Learning.
    </footer>
  </main>
</body>
</html>"""
