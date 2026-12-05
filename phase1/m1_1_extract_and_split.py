"""
FASE 1 - SUB-MILESTONE 1.1 (M1.1):
Ekstraksi Log Wazuh v2.5 (user_01 - user_05), Proyeksi Konteks Temporal,
Pemisahan Skenario A/B/C/D (Hold-out Zero-Day), & Checksum SHA-256.
"""

import hashlib
import json
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path
import numpy as np
import pandas as pd

# =============================================================================
# KONFIGURASI JALUR & PROFIL PENGGUNA V2.5
# =============================================================================
WORKSPACE_ROOT = Path(__file__).resolve().parents[2]
ARCHIVE_INPUT = WORKSPACE_ROOT / "uji_telemetri" / "archivesss.json"
METADATA_INPUT = WORKSPACE_ROOT / "scripts" / "session_history.jsonl"

SYSTEM_ROOT = Path(__file__).resolve().parents[1]
DATASETS_DIR = SYSTEM_ROOT / "datasets"
ARTIFACTS_DIR = SYSTEM_ROOT / "artifacts"

TARGET_USERS = ["user_01", "user_02", "user_03", "user_04", "user_05"]

USER_PROFILE_MAPPING = {
    "user_01": "General_Staff",
    "user_02": "General_Staff",
    "user_03": "Privileged_Staff",
    "user_04": "General_Staff",
    "user_05": "General_Staff",
}

FEATURE_COLUMNS = [
    "total_events",
    "logon_count",
    "privileged_logon_count",
    "failed_count",
    "off_hours_events",
    "is_weekend",
    "avg_hour",
    "unique_targets",
    "unique_processes",
    "process_diversity",
    "admin_action_count",
    "doc_action_count",
    "calc_count",
    "creative_count",
    "admin_ratio",
    "doc_ratio",
]

# Pemetaan 5 Skenario Serangan di Sesi 6 ke Skenario Penelitian A, B, C, D
# Catatan: Skenario D (user_05) akan diisolasi 100% dari pelatihan XGBoost (Hold-out Zero-Day)
THREAT_SCENARIO_MAPPING = {
    "user_01": "Scenario_A_Privilege_Recon_ACL",
    "user_02": "Scenario_B_Snooping_Archive_Staging",
    "user_03": "Scenario_A_Privilege_Abuse_Scan",
    "user_04": "Scenario_C_Credential_Network_Recon",
    "user_05": "Scenario_D_Novel_TaskRecon_Exfil",
}


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def parse_iso_datetime(dt_str):
    if not dt_str:
        return None
    try:
        s = str(dt_str).strip().replace("Z", "+00:00")
        s = re.sub(r"([+-]\d{2})(\d{2})$", r"\1:\2", s)
        dt = datetime.fromisoformat(s)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except Exception:
        return None


def clean_string(val):
    if val is None or (isinstance(val, float) and np.isnan(val)):
        return ""
    return str(val).strip()


def extract_process_name(raw_path):
    s = clean_string(raw_path).lower().replace("/", "\\")
    if not s:
        return ""
    return s.split("\\")[-1]


def normalize_status(status_raw, default="success"):
    s = clean_string(status_raw).lower()
    if s in {"failed", "failure", "gagal", "denied", "error", "0xc000006d", "0xc000006a", "0xc0000022"}:
        return "failed"
    return default


def extract_target_from_command_line(cmdline):
    s = clean_string(cmdline)
    if not s:
        return ""
    m_path = re.findall(r'[A-Za-z]:\\[^\s"\'<>|]+', s)
    if m_path:
        return m_path[-1].strip('"\' ')
    m_url = re.findall(r'https?://[^\s"\']+', s)
    if m_url:
        return m_url[0].strip('"\' ')
    m_ip = re.findall(r'\b(?:\d{1,3}\.){3}\d{1,3}\b', s)
    if m_ip:
        return m_ip[0]
    return ""


def resolve_event_user(ev, target_set):
    data = ev.get("data", {})
    win = data.get("win", {})
    edata = win.get("eventdata", {})
    system = win.get("system", {})
    eid = str(system.get("eventID", "")).strip()

    actor = None
    if eid in {"1", "3", "11"}:
        raw_u = edata.get("user") or edata.get("User")
        if raw_u:
            cu = str(raw_u).split("\\")[-1].strip().lower()
            if cu not in {"system", "local service", "network service", "-"}:
                actor = cu
    elif eid in {"4624", "4625"}:
        raw_t = edata.get("targetUserName") or edata.get("TargetUserName")
        if raw_t:
            ct = str(raw_t).split("\\")[-1].strip().lower()
            if ct not in {"system", "local service", "network service", "anonymous logon", "-"}:
                actor = ct
    elif eid == "4688":
        tgt = edata.get("targetUserName") or edata.get("TargetUserName")
        subj = edata.get("subjectUserName") or edata.get("SubjectUserName")
        if tgt and str(tgt).strip().lower() not in {"-", "", "system", "anonymous logon", "local service"}:
            actor = str(tgt).split("\\")[-1].strip().lower()
        elif subj and str(subj).strip().lower() not in {"system", "local service", "network service", "-"}:
            actor = str(subj).split("\\")[-1].strip().lower()
    elif eid == "4672":
        subj = edata.get("subjectUserName") or edata.get("SubjectUserName")
        if subj:
            cs = str(subj).split("\\")[-1].strip().lower()
            if cs not in {"system", "local service", "network service", "-"}:
                actor = cs
    else:
        subj = edata.get("subjectUserName") or edata.get("SubjectUserName") or edata.get("user")
        if subj and str(subj).strip().lower() not in {"system", "local service", "network service", "-"}:
            actor = str(subj).split("\\")[-1].strip().lower()

    if actor and actor in target_set:
        return actor
    return None


def load_v25_sessions(metadata_path: Path, date_prefix="2026-11-17"):
    raw_records = []
    with open(metadata_path, "r", encoding="utf-8-sig") as f:
        for line in f:
            s = line.strip()
            if s:
                raw_records.append(json.loads(s))

    invalidated = {
        r.get("batch_id") for r in raw_records
        if r.get("record_type") == "integrity_correction" and r.get("batch_id")
    }

    sessions = []
    excluded = 0
    for rec in raw_records:
        if rec.get("record_type") != "session":
            continue
        if rec.get("batch_id") in invalidated:
            continue
        if not str(rec.get("start_time_utc", "")).startswith(date_prefix):
            continue

        phase = rec.get("phase", "Fase1_Fixed")
        time_ctx = rec.get("time_context", "business_hours")
        session_num = int(rec.get("session_number", 1))
        is_anom = 1 if phase == "Fase3_Anomaly" else 0
        rec_valid = bool(rec.get("is_research_valid", True)) and not bool(rec.get("bypass_mode_active", False))

        for u_name, u_meta in rec.get("user_sessions", {}).items():
            u_clean = u_name.strip().lower()
            if u_clean not in USER_PROFILE_MAPPING:
                continue

            if is_anom:
                eligible = rec_valid and bool(u_meta.get("anomaly_test_eligible", False))
            else:
                eligible = rec_valid and bool(u_meta.get("baseline_dataset_eligible", False))

            if not eligible:
                excluded += 1
                continue

            s_dt = parse_iso_datetime(u_meta.get("start_time_utc") or rec.get("start_time_utc"))
            e_dt = parse_iso_datetime(u_meta.get("end_time_utc") or rec.get("end_time_utc"))
            if not s_dt or not e_dt:
                continue

            threat_cat = THREAT_SCENARIO_MAPPING[u_clean] if is_anom else "normal"
            sessions.append({
                "session_id": u_meta["session_id"],
                "batch_id": rec.get("batch_id"),
                "session_number": session_num,
                "phase": phase,
                "time_context": time_ctx,
                "username": u_clean,
                "profile": USER_PROFILE_MAPPING[u_clean],
                "start_time": s_dt,
                "end_time": e_dt,
                "is_anomaly": is_anom,
                "threat_category": threat_cat,
            })

    print(f"[+] Sesi v2.5 dimuat ({date_prefix}): {len(sessions)} sesi eligible ({excluded} non-eligible dibuang).")
    return sessions


def match_session(ev_dt, user, sessions, tolerance_seconds=3):
    """Mencocokkan event ke sesi paling tepat (±3 detik) berdasarkan kedekatan titik tengah sesi."""
    if ev_dt is None:
        return None
    tol = timedelta(seconds=tolerance_seconds)
    candidates = []
    for s in sessions:
        if s["username"] == user and (s["start_time"] - tol) <= ev_dt <= (s["end_time"] + tol):
            mid = s["start_time"] + (s["end_time"] - s["start_time"]) / 2
            candidates.append((abs((ev_dt - mid).total_seconds()), s))
    if candidates:
        candidates.sort(key=lambda x: x[0])
        return candidates[0][1]
    return None


def project_temporal_window(time_context: str, session_number: int, is_anomaly: int, round_idx: int):
    """
    Proyeksi Konteks Temporal Deterministik (WIB UTC+07:00):
    Memetakan jendela sesi ke konteks waktu yang dituju (jam kerja, lembur, akhir pekan)
    tanpa memanipulasi jam OS VM saat akuisisi.
    """
    wib_tz = timezone(timedelta(hours=7))
    if time_context == "business_hours":
        # Senin 2026-11-16 s/d Jumat 2026-11-20 (hari kerja)
        day = 16 + (round_idx % 5)
        hour = 9 + ((session_number - 1 + round_idx) % 7)  # 09:00 - 15:00 WIB
        is_wk = 0
    elif time_context == "after_hours":
        day = 16 + (round_idx % 5)
        hour = 19 + ((session_number - 1 + round_idx) % 4)  # 19:00 - 22:00 WIB
        is_wk = 0
    else:  # weekend
        day = 14 + (round_idx % 2)  # Sabtu 14 Nov / Minggu 15 Nov 2026
        hour = 10 + ((session_number - 1 + round_idx) % 5)  # 10:00 - 14:00 WIB
        is_wk = 1

    win_start = datetime(2026, 11, day, hour, 0, 0, tzinfo=wib_tz)
    win_end = win_start + timedelta(hours=1)
    is_off = 1 if (is_wk == 1 or hour < 8 or hour >= 17) else 0
    return win_start, win_end, float(hour), is_wk, is_off


def main():
    DATASETS_DIR.mkdir(parents=True, exist_ok=True)
    ARTIFACTS_DIR.mkdir(parents=True, exist_ok=True)

    sessions = load_v25_sessions(METADATA_INPUT, date_prefix="2026-11-17")
    target_set = set(TARGET_USERS)

    # Beri nomor putaran deterministik per (username, phase, time_context)
    round_counter = {}
    for s in sorted(sessions, key=lambda x: x["start_time"]):
        key = (s["username"], s["phase"], s["time_context"])
        round_counter[key] = round_counter.get(key, 0) + 1
        s["round_idx"] = round_counter[key] - 1

    matched_raw_lines = []
    parsed_events = []

    print(f"[*] Memindai arsip Wazuh: {ARCHIVE_INPUT}")
    with open(ARCHIVE_INPUT, "r", encoding="utf-8-sig", errors="replace") as f:
        for line in f:
            line_s = line.strip()
            if not line_s:
                continue
            try:
                ev = json.loads(line_s)
            except Exception:
                continue

            actor = resolve_event_user(ev, target_set)
            if not actor:
                continue

            win_data = ev.get("data", {}).get("win", {})
            system = win_data.get("system", {})
            edata = win_data.get("eventdata", {})
            ts_str = system.get("systemTime") or ev.get("timestamp")
            ev_dt = parse_iso_datetime(ts_str)

            sess = match_session(ev_dt, actor, sessions, tolerance_seconds=3)
            if not sess:
                continue

            matched_raw_lines.append(line_s)

            eid = str(system.get("eventID", "")).strip()
            rule_id = str(ev.get("rule", {}).get("id", "")).strip()
            raw_proc = (
                edata.get("NewProcessName") or edata.get("newProcessName") or
                edata.get("Image") or edata.get("image") or
                edata.get("ProcessName") or edata.get("processName") or ""
            )
            proc_name = extract_process_name(raw_proc)
            cmdline = clean_string(edata.get("CommandLine") or edata.get("commandLine") or "")
            target = clean_string(edata.get("targetFilename") or edata.get("destinationIp") or edata.get("path") or "")
            if not target and cmdline:
                target = extract_target_from_command_line(cmdline)

            status = "success"
            if eid == "4624":
                activity = "user_logon"
            elif eid == "4625":
                activity = "user_logon_failed"
                status = "failed"
            elif eid == "4672":
                activity = "admin_privileged_logon"
            elif eid in {"4688", "1"}:
                activity = "process_creation"
            elif eid == "3":
                activity = "network_connection"
            elif eid == "11":
                activity = "file_create"
            else:
                activity = f"event_id_{eid}" if eid else "unknown_event"

            raw_st = edata.get("status") or edata.get("subStatus")
            if raw_st:
                status = normalize_status(raw_st, default=status)

            parsed_events.append({
                "session_id": sess["session_id"],
                "batch_id": sess["batch_id"],
                "session_number": sess["session_number"],
                "round_idx": sess["round_idx"],
                "phase": sess["phase"],
                "time_context": sess["time_context"],
                "username": actor,
                "profile_baseline": sess["profile"],
                "is_anomaly": sess["is_anomaly"],
                "threat_category": sess["threat_category"],
                "timestamp_utc": ev_dt,
                "event_id": eid,
                "rule_id": rule_id,
                "activity": activity,
                "process_name": proc_name,
                "command_line": cmdline,
                "target_item": target,
                "status": status,
            })

    # Simpan potongan raw archives yang relevan ke datasets/wazuh_archives_raw.jsonl
    raw_out_path = DATASETS_DIR / "wazuh_archives_raw.jsonl"
    with open(raw_out_path, "w", encoding="utf-8") as out_f:
        for rl in matched_raw_lines:
            out_f.write(rl + "\n")

    df = pd.DataFrame(parsed_events)
    print(f"[+] Event Wazuh cocok sesi: {len(df)} event dari {df['session_id'].nunique()} sesi unik.")

    # Deduplikasi kembar Sysmon EID 1 vs Security 4688 (rentang 1 detik, pertahankan command_line terlengkap)
    df["_cmd_len"] = df["command_line"].astype(str).str.len()
    df["_ts_sec"] = df["timestamp_utc"].dt.floor("1s")
    df = df.sort_values(by=["timestamp_utc", "_cmd_len"], ascending=[True, False])
    before_dedup = len(df)
    is_proc = df["activity"] == "process_creation"
    df_proc = df[is_proc].drop_duplicates(subset=["session_id", "_ts_sec", "username", "process_name"], keep="first")
    df_other = df[~is_proc].drop_duplicates(subset=["session_id", "_ts_sec", "username", "activity", "target_item"], keep="first")
    df = pd.concat([df_proc, df_other], ignore_index=True).sort_values("timestamp_utc").copy()
    df.drop(columns=["_cmd_len", "_ts_sec"], inplace=True)
    print(f"[+] Deduplikasi Sysmon EID 1 vs Sec EID 4688: {before_dedup} -> {len(df)} event.")

    # Indikator per-baris untuk agregasi 16 fitur
    admin_procs = {
        "powershell.exe", "cmd.exe", "mmc.exe", "ping.exe", "whoami.exe",
        "net.exe", "net1.exe", "tasklist.exe", "ipconfig.exe", "findstr.exe",
        "schtasks.exe", "arp.exe", "netstat.exe"
    }
    admin_keywords = [
        "audit", "service", "disk", "ping", "maintenance", "privileged",
        "localgroup", "whoami", "netstat", "schtasks", "arp", "ipconfig", "net user", "net share"
    ]
    doc_keywords = [
        "document", "record", "laporan", "notulen", "rencana", "prosedur", "invoice",
        "transaksi", "inventaris", "catatan", "draft", "anggaran", "cashflow", "gaji",
        ".txt", ".csv", ".xlsx", ".docx", ".pdf", ".zip"
    ]

    df["is_admin_action"] = df.apply(
        lambda r: 1 if (
            r["process_name"] in admin_procs
            or any(kw in r["command_line"].lower() for kw in admin_keywords)
            or any(kw in r["target_item"].lower() for kw in admin_keywords)
        ) else 0,
        axis=1,
    )
    df["is_doc_action"] = df.apply(
        lambda r: 1 if (
            any(kw in r["target_item"].lower() for kw in doc_keywords)
            or any(kw in r["command_line"].lower() for kw in doc_keywords)
        ) else 0,
        axis=1,
    )
    df["is_calc_action"] = (df["process_name"] == "calc.exe").astype(int)
    df["is_creative_action"] = (
        df["process_name"].isin(["mspaint.exe", "canva.exe", "photoshop.exe"])
        | df["command_line"].str.lower().str.contains(r"canva|\.bmp", na=False, regex=True)
        | df["target_item"].str.lower().str.contains(r"canva|\.bmp", na=False, regex=True)
    ).astype(int)
    df["is_logon"] = (df["event_id"] == "4624").astype(int)
    df["is_priv_logon"] = (df["event_id"] == "4672").astype(int)
    df["is_failed"] = ((df["status"] == "failed") | (df["event_id"].isin(["4625", "4663"]))).astype(int)

    # Agregasi per session_id & username
    rows = []
    for (sid, uname), grp in df.groupby(["session_id", "username"]):
        first = grp.iloc[0]
        total_ev = int(len(grp))
        win_start, win_end, avg_hr, is_wk, is_off_flag = project_temporal_window(
            first["time_context"], int(first["session_number"]), int(first["is_anomaly"]), int(first["round_idx"])
        )
        off_hrs = total_ev if is_off_flag == 1 else 0

        u_targets = len({t for t in grp["target_item"] if t})
        u_procs = len({p for p in grp["process_name"] if p})
        admin_cnt = int(grp["is_admin_action"].sum())
        doc_cnt = int(grp["is_doc_action"].sum())

        cmds = []
        for _, r in grp.iterrows():
            c = r["command_line"]
            if c and c not in cmds:
                cmds.append(c)
        rules = sorted({r for r in grp["rule_id"] if r})

        rows.append({
            "session_id": sid,
            "batch_id": first["batch_id"],
            "session_number": int(first["session_number"]),
            "round_idx": int(first["round_idx"]),
            "phase": first["phase"],
            "time_context": first["time_context"],
            "window_start": win_start.isoformat(),
            "window_end": win_end.isoformat(),
            "raw_timestamp_utc": grp["timestamp_utc"].min().isoformat(),
            "user_id": uname,
            "profile_baseline": first["profile_baseline"],
            "host": "WIN-SIM-VM01",
            "is_anomaly": int(first["is_anomaly"]),
            "threat_category": first["threat_category"],
            "total_events": total_ev,
            "logon_count": int(grp["is_logon"].sum()),
            "privileged_logon_count": int(grp["is_priv_logon"].sum()),
            "failed_count": int(grp["is_failed"].sum()),
            "off_hours_events": off_hrs,
            "is_weekend": is_wk,
            "avg_hour": avg_hr,
            "unique_targets": u_targets,
            "unique_processes": u_procs,
            "process_diversity": round(u_procs / total_ev, 4) if total_ev > 0 else 0.0,
            "admin_action_count": admin_cnt,
            "doc_action_count": doc_cnt,
            "calc_count": int(grp["is_calc_action"].sum()),
            "creative_count": int(grp["is_creative_action"].sum()),
            "admin_ratio": round(admin_cnt / total_ev, 4) if total_ev > 0 else 0.0,
            "doc_ratio": round(doc_cnt / total_ev, 4) if total_ev > 0 else 0.0,
            "sample_command_lines": json.dumps(cmds[:8], ensure_ascii=False),
            "triggered_wazuh_rules": json.dumps(rules, ensure_ascii=False),
        })

    df_feat = pd.DataFrame(rows).sort_values(["is_anomaly", "window_start", "user_id"]).reset_index(drop=True)

    # Re-index round_idx secara deterministik pada sesi yang benar-benar cocok di arsip Wazuh
    df_feat = df_feat.sort_values(["is_anomaly", "user_id", "phase", "time_context", "raw_timestamp_utc"]).reset_index(drop=True)
    df_feat["matched_round_idx"] = df_feat.groupby(["user_id", "phase", "time_context"]).cumcount()

    # Pisahkan Normal Baseline vs Skenario Uji (Session-Group Stratified Split + Isolasi 100% Skenario D)
    df_normal = df_feat[df_feat["is_anomaly"] == 0].copy().reset_index(drop=True)
    df_anom = df_feat[df_feat["is_anomaly"] == 1].copy().reset_index(drop=True)

    # Penetapan split bebas data leakage:
    # - Normal: 60% (45 sesi: Sesi 1,2,3) untuk train/kalibrasi IF + XGBoost, 40% (30 sesi: Sesi 4,5) untuk Test Set Gabungan
    df_normal["split_role"] = df_normal["session_number"].apply(lambda sn: "train" if sn <= 3 else "test")

    # - Anomali:
    #   Skenario D (user_05) -> 100% test_zero_day (Hold-out Zero-Day, TIDAK PERNAH dilihat XGBoost)
    #   Skenario A, B, C -> 1 putaran per time_context (matched_round_idx == 0) ke XGBoost train, sisanya ke Test Set Gabungan
    def assign_anom_split(r):
        if "Scenario_D" in str(r["threat_category"]):
            return "test_zero_day"
        return "train" if int(r["matched_round_idx"]) == 0 else "test"

    df_anom["split_role"] = df_anom.apply(assign_anom_split, axis=1)

    baseline_path = DATASETS_DIR / "baseline_normal_windows.csv"
    test_path = DATASETS_DIR / "test_scenarios_labeled.csv"
    all_path = DATASETS_DIR / "all_windows_v25.csv"

    df_normal.to_csv(baseline_path, index=False)
    df_anom.to_csv(test_path, index=False)
    pd.concat([df_normal, df_anom], ignore_index=True).to_csv(all_path, index=False)

    # Simpan metadata & checksum SHA-256 ke poc_session_metadata.json
    meta_out = {
        "pipeline_version": "v2.5_activity_centric",
        "source_archive": str(ARCHIVE_INPUT.name),
        "source_session_history": str(METADATA_INPUT.name),
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "counts": {
            "total_matched_wazuh_events": int(len(df)),
            "total_windows": int(len(df_feat)),
            "normal_baseline_windows": int(len(df_normal)),
            "normal_train_windows": int((df_normal["split_role"] == "train").sum()),
            "normal_test_windows": int((df_normal["split_role"] == "test").sum()),
            "anomaly_windows": int(len(df_anom)),
            "anomaly_xgb_train_windows": int((df_anom["split_role"] == "train").sum()),
            "anomaly_test_known_windows": int((df_anom["split_role"] == "test").sum()),
            "anomaly_test_zero_day_windows": int((df_anom["split_role"] == "test_zero_day").sum()),
        },
        "threat_category_breakdown": df_anom.groupby(["threat_category", "split_role"]).size().to_dict() if not df_anom.empty else {},
        "sha256_checksums": {
            "wazuh_archives_raw.jsonl": sha256_file(raw_out_path),
            "baseline_normal_windows.csv": sha256_file(baseline_path),
            "test_scenarios_labeled.csv": sha256_file(test_path),
            "all_windows_v25.csv": sha256_file(all_path),
        },
    }
    # Convert tuple keys in threat_category_breakdown to string for JSON serialization
    meta_out["threat_category_breakdown"] = {
        f"{k[0]}__{k[1]}": int(v) for k, v in meta_out["threat_category_breakdown"].items()
    }

    meta_out_path = DATASETS_DIR / "poc_session_metadata.json"
    with open(meta_out_path, "w", encoding="utf-8") as mf:
        json.dump(meta_out, mf, indent=2)

    print("\n=== RINGKASAN M1.1 ===")
    print(json.dumps(meta_out["counts"], indent=2))
    print("Threat split:", json.dumps(meta_out["threat_category_breakdown"], indent=2))
    print("Checksums saved to:", meta_out_path)


if __name__ == "__main__":
    main()
