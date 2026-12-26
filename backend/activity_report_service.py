"""
Layanan Ekspor Laporan Aktivitas & Audit User (SDM / Kepatuhan Operasional).
Terpisah tegas dari jalur ekspor Dataset Pelatihan ML (`export-ml`) dan Audit Forensik SOC.

Prinsip keamanan (Least Privilege):
- 100% read-only terhadap SQLite (`telemetry_evaluations`, `users_profile`).
- Tidak mengekspos argumen CLI sensitif, kredensial, skor mentah ML (IF/XGB/Ensemble),
  detection_source, maupun rincian teknis MITRE ATT&CK / aturan Wazuh.
- Berbasis telemetri tingkat OS (tanpa keylogger atau screen capture).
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

LOCAL_TZ = timezone(timedelta(hours=8))  # WITA (UTC+08:00)

_EXE_EXTRACT_RE = re.compile(r'^\s*"?([^"\s|;&]+)')
_IGNORE_PROC_TOKENS = {
    "", "-", "unknown", "none", "null", "n/a", "eid", "sysmon", "audit",
    "objectaccess", "persistence/accountmod", "suspicious",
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
    "status_keamanan",
    "status_verifikasi_soc",
]

_SAFE_TRIAGE_LABELS: Dict[str, str] = {
    "AUTO_CLEARED": "Normal",
    "UNREVIEWED": "Menunggu Tinjauan",
    "OPEN": "Menunggu Tinjauan",
    "INVESTIGATING": "Sedang Ditinjau",
    "CONFIRMED_TRUE": "Insiden Terkonfirmasi",
    "CONFIRMED_COMPROMISE": "Insiden Terkonfirmasi",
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
        return start_d, end_d, f"{start_d.isoformat()} s/d {end_d.isoformat()} (7 Hari)"
    if preset == "14d":
        end_d = date.fromisoformat(date_to.strip()) if date_to else ref_today
        start_d = end_d - timedelta(days=13)
        return start_d, end_d, f"{start_d.isoformat()} s/d {end_d.isoformat()} (14 Hari)"
    if preset == "custom":
        if not date_from or not date_to:
            raise ValueError("Rentang custom wajib menyertakan date_from dan date_to (YYYY-MM-DD).")
        start_d = date.fromisoformat(date_from.strip())
        end_d = date.fromisoformat(date_to.strip())
        if start_d > end_d:
            raise ValueError("Tanggal mulai (date_from) tidak boleh melebihi tanggal akhir (date_to).")
        if (end_d - start_d).days > 92:
            raise ValueError("Rentang custom dibatasi maksimal 93 hari per laporan.")
        return start_d, end_d, f"{start_d.isoformat()} s/d {end_d.isoformat()} (Custom)"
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


def _extract_safe_process_names(forensic: Dict[str, Any]) -> List[str]:
    """
    Hanya mengembalikan nama biner/aplikasi (tanpa argumen CLI, path sensitif, atau kredensial).
    Prioritas: `observed_processes` -> fallback basename aman dari `sample_command_lines`.
    """
    clean_names: List[str] = []
    seen = set()

    for raw_p in (forensic.get("observed_processes") or []):
        tok = str(raw_p or "").replace("\\", "/").rsplit("/", 1)[-1].strip().lower()
        if not tok or tok in _IGNORE_PROC_TOKENS or len(tok) > 64:
            continue
        if any(ch in tok for ch in (" ", "=", "?", "&", ";")):
            continue
        if tok not in seen:
            seen.add(tok)
            clean_names.append(tok)

    if clean_names:
        return clean_names

    # Fallback legacy/seed: hanya ambil basename executable pertama tanpa argumen apa pun
    for raw_cmd in (forensic.get("sample_command_lines") or []):
        m = _EXE_EXTRACT_RE.match(str(raw_cmd or ""))
        if not m:
            continue
        tok = m.group(1).replace("\\", "/").rsplit("/", 1)[-1].strip().lower()
        if not tok or tok in _IGNORE_PROC_TOKENS or len(tok) > 64:
            continue
        if any(ch in tok for ch in (":", "=", "?", "&")):
            continue
        if tok not in seen:
            seen.add(tok)
            clean_names.append(tok)
    return clean_names


def _triage_label(raw_status: Optional[str]) -> str:
    key = str(raw_status or "AUTO_CLEARED").strip().upper()
    return _SAFE_TRIAGE_LABELS.get(key, "Menunggu Tinjauan")


def _build_triage_summary_text(triage_counts: Counter[str]) -> str:
    parts: List[str] = []
    for label in ("Insiden Terkonfirmasi", "Sedang Ditinjau", "Menunggu Tinjauan", "Anomali Wajar", "False Positive"):
        cnt = int(triage_counts.get(label, 0))
        if cnt > 0:
            parts.append(f"{label}: {cnt}")
    return "; ".join(parts) if parts else "Tidak ada alert eskalasi"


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
    policies = rules_registry.get_policies()
    raw_biz = policies.get("business_hours_range") or [8.0, 17.5]
    biz_range = (float(raw_biz[0]), float(raw_biz[1]))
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
        procs = _extract_safe_process_names(fe)
        sev = str(r["severity_level"] or "NORMAL").upper()
        triage_lbl = _triage_label(r["triage_status"])
        total_ev_vol = int(round(float(feats.get("total_events") or 0)))

        filtered_events.append({
            "dt_local": dt_loc,
            "date": ev_date.isoformat(),
            "hour_float": dt_loc.hour + (dt_loc.minute / 60.0),
            "agent_id": aid,
            "user_id": uid,
            "divisi_peran": div_label,
            "bucket_cat": bucket_cat,
            "procs": procs,
            "severity": sev,
            "triage_label": triage_lbl,
            "volume_events": total_ev_vol,
        })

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
                "daftar_aplikasi_proses": ", ".join(ev["procs"][:top_n_apps]) or "-",
                "status_keamanan": ev["severity"],
                "status_verifikasi_soc": ev["triage_label"],
            })
        return {
            "mode": "daily",
            "range_preset": str(range_preset or "7d").lower(),
            "date_from": start_d.isoformat(),
            "date_to": end_d.isoformat(),
            "periode_laporan": period_label,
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
        sev_counts: Counter[str] = Counter()
        triage_counts: Counter[str] = Counter()

        for ev in evs:
            by_day[ev["date"]].append(ev["hour_float"])
            cat_counts[ev["bucket_cat"]] += 1
            for p in ev["procs"]:
                proc_counts[p] += 1
            sev_counts[ev["severity"]] += 1
            if ev["severity"] in {"NOTICE", "WARNING", "CRITICAL"}:
                triage_counts[ev["triage_label"]] += 1

        daily_starts = [min(hrs) for hrs in by_day.values()]
        daily_ends = [min(23.98, max(hrs) + 1.0) for hrs in by_day.values()]
        avg_start = sum(daily_starts) / len(daily_starts) if daily_starts else 0.0
        avg_end = sum(daily_ends) / len(daily_ends) if daily_ends else 0.0
        top_apps = ", ".join(p for p, _ in proc_counts.most_common(top_n_apps)) or "-"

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
            "jumlah_jendela_normal": int(sev_counts.get("NORMAL", 0)),
            "jumlah_alert_notice": int(sev_counts.get("NOTICE", 0)),
            "jumlah_alert_warning": int(sev_counts.get("WARNING", 0)),
            "jumlah_alert_critical": int(sev_counts.get("CRITICAL", 0)),
            "ringkasan_triage_soc": _build_triage_summary_text(triage_counts),
        })

    return {
        "mode": "summary",
        "range_preset": str(range_preset or "7d").lower(),
        "date_from": start_d.isoformat(),
        "date_to": end_d.isoformat(),
        "periode_laporan": period_label,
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


def render_activity_report_html(report: Dict[str, Any]) -> str:
    """Menyusun laporan HTML siap cetak (Print / Save PDF) ramah pembaca non-teknis/SDM."""
    mode = report["mode"]
    period = html_lib.escape(str(report["periode_laporan"]))
    gen_at = datetime.now(LOCAL_TZ).strftime("%Y-%m-%d %H:%M WITA")

    if mode == "daily":
        title = "Laporan Detail Aktivitas Harian Pengguna (Audit / SDM)"
        subtitle = f"Periode: {period} · Total Jendela Aktif: {report['total_rows']} · Dibuat: {gen_at}"
        headers = [
            "Tanggal", "Jam (WITA)", "Kategori Waktu", "Akun", "Host",
            "Divisi / Peran", "Vol. Log", "Aplikasi / Proses Utama (Level OS)",
            "Status Keamanan", "Verifikasi SOC",
        ]
        tr_html = "\n".join(
            "<tr>"
            f"<td>{html_lib.escape(str(r['tanggal']))}</td>"
            f"<td style='white-space:nowrap'>{html_lib.escape(str(r['jam_jendela']))}</td>"
            f"<td>{html_lib.escape(str(r['kategori_waktu']))}</td>"
            f"<td><strong>{html_lib.escape(str(r['user_id']))}</strong></td>"
            f"<td>{html_lib.escape(str(r['agent_id']))}</td>"
            f"<td>{html_lib.escape(str(r['divisi_peran']))}</td>"
            f"<td style='text-align:right'>{int(r['volume_kejadian'])}</td>"
            f"<td style='font-size:11px'>{html_lib.escape(str(r['daftar_aplikasi_proses']))}</td>"
            f"<td>{html_lib.escape(str(r['status_keamanan']))}</td>"
            f"<td>{html_lib.escape(str(r['status_verifikasi_soc']))}</td>"
            "</tr>"
            for r in report["rows"]
        )
    else:
        title = "Laporan Rekap Aktivitas &amp; Kepatuhan Pengguna (Audit / SDM)"
        subtitle = f"Periode: {period} · Total Akun: {report['total_rows']} · Dibuat: {gen_at}"
        headers = [
            "Akun", "Host", "Divisi / Peran", "Hari Aktif",
            "Rata2 Mulai", "Rata2 Selesai", "Jam Kerja", "Lembur Sore",
            "Dini Hari", "Akhir Pekan", "Total", "Top Aplikasi / Proses (Level OS)",
            "Normal", "Notice", "Warning", "Critical", "Ringkasan Verifikasi SOC",
        ]
        tr_html = "\n".join(
            "<tr>"
            f"<td><strong>{html_lib.escape(str(r['user_id']))}</strong></td>"
            f"<td>{html_lib.escape(str(r['agent_id']))}</td>"
            f"<td>{html_lib.escape(str(r['divisi_peran']))}</td>"
            f"<td style='text-align:right'>{int(r['total_hari_aktif'])}</td>"
            f"<td style='white-space:nowrap'>{html_lib.escape(str(r['rata_rata_jam_mulai']))}</td>"
            f"<td style='white-space:nowrap'>{html_lib.escape(str(r['rata_rata_jam_selesai']))}</td>"
            f"<td style='text-align:right'>{int(r['jendela_jam_kerja'])}</td>"
            f"<td style='text-align:right'>{int(r['jendela_lembur_sore'])}</td>"
            f"<td style='text-align:right'>{int(r['jendela_dini_hari'])}</td>"
            f"<td style='text-align:right'>{int(r['jendela_akhir_pekan'])}</td>"
            f"<td style='text-align:right'><strong>{int(r['total_jendela_aktif'])}</strong></td>"
            f"<td style='font-size:10.5px'>{html_lib.escape(str(r['top_aplikasi_proses']))}</td>"
            f"<td style='text-align:right'>{int(r['jumlah_jendela_normal'])}</td>"
            f"<td style='text-align:right'>{int(r['jumlah_alert_notice'])}</td>"
            f"<td style='text-align:right'>{int(r['jumlah_alert_warning'])}</td>"
            f"<td style='text-align:right'>{int(r['jumlah_alert_critical'])}</td>"
            f"<td style='font-size:10.5px'>{html_lib.escape(str(r['ringkasan_triage_soc']))}</td>"
            "</tr>"
            for r in report["rows"]
        )

    if not tr_html:
        tr_html = f"<tr><td colspan='{len(headers)}' style='text-align:center;color:#666;padding:18px'>Tidak ada aktivitas pengguna pada rentang tanggal ini.</td></tr>"
    th_html = "".join(f"<th>{h}</th>" for h in headers)

    return f"""<!DOCTYPE html>
<html lang="id">
<head>
<meta charset="UTF-8">
<title>{title}</title>
<style>
  body {{ font-family: 'Segoe UI', Arial, sans-serif; margin: 24px; color: #0f172a; font-size: 12px; }}
  .hdr {{ display: flex; justify-content: space-between; align-items: flex-start; gap: 16px; border-bottom: 2px solid #1e3a8a; padding-bottom: 10px; }}
  h1 {{ font-size: 18px; margin: 0 0 4px 0; color: #0f172a; }}
  .sub {{ color: #475569; font-size: 12px; margin: 0; }}
  .badge {{ display: inline-block; font-size: 10px; font-weight: 700; color: #1e40af; background: #dbeafe; padding: 3px 8px; border-radius: 999px; margin-bottom: 6px; }}
  table {{ border-collapse: collapse; width: 100%; font-size: 11px; margin-top: 14px; }}
  th, td {{ border: 1px solid #cbd5e1; padding: 5px 7px; text-align: left; vertical-align: top; }}
  th {{ background: #f1f5f9; font-weight: 600; color: #1e293b; }}
  tr:nth-child(even) td {{ background: #f8fafc; }}
  .foot {{ margin-top: 14px; padding: 10px 12px; background: #f8fafc; border: 1px solid #e2e8f0; border-radius: 6px; font-size: 11px; color: #475569; }}
  @media print {{
    @page {{ size: landscape; margin: 12mm; }}
    .no-print {{ display: none !important; }}
    body {{ margin: 0; }}
  }}
</style>
</head>
<body>
  <button class="no-print" onclick="window.print()" style="padding:8px 14px;margin-bottom:14px;cursor:pointer;background:#2563eb;color:#fff;border:none;border-radius:6px;font-weight:600">Print / Save PDF</button>
  <div class="hdr">
    <div>
      <span class="badge">JALUR EKSPOR AUDIT &amp; SDM (NON-ML)</span>
      <h1>{title}</h1>
      <p class="sub">{subtitle}</p>
    </div>
  </div>
  <table>
    <thead><tr>{th_html}</tr></thead>
    <tbody>{tr_html}</tbody>
  </table>
  <div class="foot">
    <strong>Catatan Privasi &amp; Kepatuhan (Least Privilege):</strong> Laporan ini disusun dari telemetri tingkat sistem operasi (nama aplikasi/proses, waktu aktif, dan ringkasan status keamanan). Laporan ini <em>tidak</em> merekam isi ketikan (<em>keylogger</em>), tangkapan layar, argumen baris perintah sensitif, kredensial, maupun skor internal model Machine Learning.
  </div>
</body>
</html>"""
