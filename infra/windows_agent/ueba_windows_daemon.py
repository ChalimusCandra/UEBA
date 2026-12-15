#!/usr/bin/env python3
"""
Simulator Aktivitas Normal Windows v3.0 (Opsi W-1 · VirtualBox On-Demand & VPS 24/7 Ready)
Berbasis CMU SEI GHOSTS, Daily Stochastic Planner (Mid-Day Aware), & OpenSSH Loopback Session.

Fitur utama:
  - 5 akun Windows konsisten untuk benchmark v2.5 vs v3.0:
      * user_01, user_02, user_04, user_05 -> General_Staff
      * user_03                            -> Privileged_Staff
  - 100% selaras 18 fitur Windows v3.0 (bebas noise calc.exe/mspaint.exe, bebas kontaminasi).
  - Session-Based OpenSSH Loopback (127.0.0.1) — aman dari Session 0 Isolation & logon_count alami.
  - 3 Mode eksekusi + dry-run:
      * --run-session-now --user user_01 [--fast]
      * --run-batch [--users all|user_01,user_03] [--parallel|--sequential] [--fast]
      * --daemon  (Mid-Day Aware Stochastic Planner, replan harian 00:05 lokal)
      * --dry-run-plan [--days 14] [--start-time 14:00]
"""

from __future__ import annotations

import argparse
import csv
from dataclasses import dataclass
from datetime import date, datetime, time as dtime, timedelta, timezone
import json
import os
from pathlib import Path
import random
import shutil
import signal
import socket
import subprocess
import sys
import threading
import time
import urllib.request
import uuid
from typing import Any, Dict, List, Optional, Tuple

try:
    from zoneinfo import ZoneInfo
except ImportError:
    ZoneInfo = None


DEFAULT_EXPERIMENT_ID = "ueba_v3_windows_baseline_14d"
LAB_BASE_DIR = Path(os.getenv("UEBA_LAB_BASE", r"C:\UEBA-Lab"))
SIM_DATA_DIR = Path(os.getenv("UEBA_SIM_DATA", r"C:\ProgramData\UEBA-Sim"))
GROUND_TRUTH_PATH = SIM_DATA_DIR / "normal_sessions.jsonl"
LOCAL_TZ_NAME = os.getenv("TZ", "Asia/Makassar")
HEALTH_URL = "http://127.0.0.1:8085/health"

USER_PROFILES: Dict[str, str] = {
    "user_01": "General_Staff",
    "user_02": "General_Staff",
    "user_03": "Privileged_Staff",
    "user_04": "General_Staff",
    "user_05": "General_Staff",
}

# Kalender libur nasional (mengikuti pola penjadwalan weekend minimal)
HOLIDAY_DATES = {"2026-12-25"}

# Konfigurasi persona & bobot stokastik per akun (Bagian 4 Dokumen Arsitektur WIN-VPS-01)
USER_SCHEDULING_PROFILES: Dict[str, Dict[str, Any]] = {
    "user_01": {
        "profile": "General_Staff",
        "persona": "Early Bird (Administrasi Pagi)",
        "weekday_session_range": (3, 4),
        "morning_wave_prob": 0.94,
        "early_bird_window": (5, 45),  # 08:05–08:45
        "block_weights": {"morning_early": 1.35, "morning_late": 1.20, "afternoon": 1.05, "evening_close": 0.95},
        "evening_overtime_prob": 0.42,  # ~6–8% dari total sesi
        "late_night_prob": 0.03,        # ~0–1%
        "late_night_max_14d": 1,
        "weekend_prob": 0.16,           # ~2–3%
    },
    "user_02": {
        "profile": "General_Staff",
        "persona": "Reporting & Rekap",
        "weekday_session_range": (3, 5),
        "morning_wave_prob": 0.90,
        "early_bird_window": (5, 70),  # 08:05–09:10
        "block_weights": {"morning_early": 1.05, "morning_late": 1.15, "afternoon": 1.25, "evening_close": 1.30},
        "evening_overtime_prob": 0.92,  # ~18–22% dari total sesi
        "late_night_prob": 0.16,        # ~2–3% (kontrol uji benign late overtime)
        "late_night_max_14d": 2,
        "weekend_prob": 0.22,           # ~3–5%
    },
    "user_03": {
        "profile": "Privileged_Staff",
        "persona": "IT Admin / Server Operator",
        "weekday_session_range": (4, 5),
        "morning_wave_prob": 0.96,
        "early_bird_window": (0, 35),  # 08:00–08:35
        "block_weights": {"morning_early": 1.40, "morning_late": 1.20, "afternoon": 1.15, "evening_close": 1.10},
        "evening_overtime_prob": 0.72,  # ~12–15% dari total sesi
        "late_night_prob": 0.48,        # ~8–12% dari total sesi (utama maintenance)
        "late_night_max_14d": 5,
        "weekend_prob": 0.86,           # pemegang porsi utama weekend/libur
    },
    "user_04": {
        "profile": "General_Staff",
        "persona": "Operasional Siang-Sore",
        "weekday_session_range": (3, 4),
        "morning_wave_prob": 0.85,
        "early_bird_window": (15, 70), # 08:15–09:10
        "block_weights": {"morning_early": 0.85, "morning_late": 1.25, "afternoon": 1.35, "evening_close": 1.30},
        "evening_overtime_prob": 0.56,  # ~10–12% dari total sesi
        "late_night_prob": 0.03,        # ~0–1%
        "late_night_max_14d": 1,
        "weekend_prob": 0.16,           # ~2–3%
    },
    "user_05": {
        "profile": "General_Staff",
        "persona": "Operasional Umum",
        "weekday_session_range": (3, 4),
        "morning_wave_prob": 0.88,      # ~12% mulai > 09:30 (simulasi rapat pagi)
        "early_bird_window": (10, 70), # 08:10–09:10
        "block_weights": {"morning_early": 1.00, "morning_late": 1.15, "afternoon": 1.20, "evening_close": 1.15},
        "evening_overtime_prob": 0.56,  # ~10–12% dari total sesi
        "late_night_prob": 0.03,        # ~0–1%
        "late_night_max_14d": 1,
        "weekend_prob": 0.16,           # ~2–3%
    },
}

WEEKEND_PROB_BY_USER: Dict[str, float] = {
    u: float(cfg["weekend_prob"]) for u, cfg in USER_SCHEDULING_PROFILES.items()
}

_LOG_WRITE_LOCK = threading.Lock()
_STOP_EVENT = threading.Event()


@dataclass
class PlannedSession:
    session_id: str
    username: str
    profile: str
    scheduled_local: datetime
    time_context: str
    workflows: List[str]
    target_duration_min: int


def get_local_tz():
    if ZoneInfo is not None:
        try:
            return ZoneInfo(LOCAL_TZ_NAME)
        except Exception:
            pass
    return timezone(timedelta(hours=8))


def get_agent_id() -> str:
    env_name = os.getenv("UEBA_AGENT_NAME", "").strip()
    if env_name:
        return env_name
    for cfg in (
        Path(r"C:\Program Files (x86)\ossec-agent\client.keys"),
        Path(r"C:\Program Files\ossec-agent\client.keys"),
    ):
        try:
            if cfg.exists():
                lines = [ln.strip() for ln in cfg.read_text(encoding="utf-8", errors="ignore").splitlines() if ln.strip()]
                if lines:
                    parts = lines[0].split()
                    if len(parts) >= 2:
                        return parts[1]
        except Exception:
            pass
    return socket.gethostname()


# ==============================================================================
# 1. KATALOG LOGICAL WORKFLOW CHAINS (CMU GHOSTS · ZERO CONTAMINATION)
# ==============================================================================

def select_workflows_for_session(
    user_profile: str,
    time_context: str,
    rng: random.Random,
) -> List[str]:
    """Memilih rantai workflow kontekstual & bebas duplikasi beruntun (next_wf != prev_wf)."""
    if time_context == "late_night_maintenance":
        if user_profile == "Privileged_Staff":
            pool = ["WF-1", "WF-3"]
        else:
            pool = ["WF-1", "WF-3"]
        count = rng.randint(1, 2)
    elif time_context == "evening_overtime":
        pool = ["WF-1", "WF-2"]
        count = rng.randint(1, 2)
    elif time_context == "weekend":
        pool = ["WF-1", "WF-3"] if user_profile == "Privileged_Staff" else ["WF-1", "WF-2", "WF-3"]
        count = rng.randint(1, 2)
    else:
        pool = ["WF-1", "WF-2", "WF-3"]
        count = rng.randint(2, 4)

    chosen: List[str] = []
    prev_wf: Optional[str] = None
    for idx in range(count):
        if idx == 0 and time_context == "late_night_maintenance" and user_profile == "Privileged_Staff":
            next_wf = "WF-1"
        else:
            candidates = [wf for wf in pool if wf != prev_wf] or pool
            next_wf = rng.choice(candidates)
        chosen.append(next_wf)
        prev_wf = next_wf
    return chosen


def _choose_workflows_for_context(
    time_context: str,
    rng: random.Random,
    user_profile: str = "General_Staff",
) -> List[str]:
    return select_workflows_for_session(user_profile, time_context, rng)


def _resolve_worker_script_path() -> str:
    deployed = LAB_BASE_DIR / "Scripts" / "ueba_windows_daemon.py"
    if deployed.exists():
        return str(deployed)
    return str(Path(__file__).resolve())


def _resolve_ssh_python_cmd() -> str:
    exe_lower = sys.executable.lower()
    if "\\users\\" not in exe_lower and "\\appdata\\" not in exe_lower:
        return f'"{sys.executable}"'
    return "python"


def _build_workflow_steps(username: str, profile: str, wf_name: str) -> List[Dict[str, Any]]:
    """
    Menyusun langkah kausal steril untuk dieksekusi di dalam 1 sesi SSH loopback.
    General_Staff : file .txt/.csv/.log di Personal\\<user> & Shared\\, fc, sort, find, robocopy, health loopback.
    Privileged_Staff (user_03): audit layanan Get-Service (priv_ops_audit.ps1), sc query, staging OpsLogs.
    """
    personal_dir = LAB_BASE_DIR / "Personal" / username
    shared_dir = LAB_BASE_DIR / "Shared"
    scripts_dir = LAB_BASE_DIR / "Scripts"

    if profile == "Privileged_Staff":
        if wf_name == "WF-1":
            return [
                {
                    "label": "priv_ps_audit",
                    "argv": ["powershell.exe", "-NoProfile", "-File", str(scripts_dir / "priv_ops_audit.ps1")],
                    "ok_codes": [0],
                },
                {
                    "label": "sc_query_wazuh",
                    "argv": ["sc.exe", "query", "WazuhSvc"],
                    "ok_codes": [0, 1060],
                },
            ]
        if wf_name == "WF-2":
            src_report = personal_dir / f"ops_report_{username}.txt"
            return [
                {"label": "ops_csv_summary", "internal": "ops_summary"},
                {
                    "label": "robocopy_ops",
                    "argv": [
                        "robocopy.exe",
                        str(personal_dir),
                        str(shared_dir / "OpsLogs"),
                        src_report.name,
                        "/R:1",
                        "/W:1",
                    ],
                    "ok_codes": [0, 1, 2, 3, 4, 5, 6, 7],
                },
                {
                    "label": "fc_baseline_notes",
                    "argv": [
                        "fc.exe",
                        str(personal_dir / "work_notes.txt"),
                        str(personal_dir / "baseline_ref.txt"),
                    ],
                    "ok_codes": [0, 1],
                },
            ]
        return [
            {
                "label": "ping_loopback",
                "argv": ["ping.exe", "-n", "2", "127.0.0.1"],
                "ok_codes": [0],
            },
            {"label": "rotate_ops_log", "internal": "rotate_ops_log"},
        ]

    # General_Staff (user_01, user_02, user_04, user_05)
    if wf_name == "WF-1":
        return [
            {"label": "csv_reconcile", "internal": "csv_summary"},
            {
                "label": "sort_metrics",
                "argv": [
                    "sort.exe",
                    str(personal_dir / "work_metrics.csv"),
                    "/O",
                    str(personal_dir / f"sorted_{username}.csv"),
                ],
                "ok_codes": [0],
            },
            {
                "label": "fc_notes",
                "argv": [
                    "fc.exe",
                    str(personal_dir / "work_notes.txt"),
                    str(personal_dir / "baseline_ref.txt"),
                ],
                "ok_codes": [0, 1],
            },
            {
                "label": "find_verified",
                "argv": [
                    "find.exe",
                    "VERIFIED",
                    str(personal_dir / "work_notes.txt"),
                ],
                "ok_codes": [0, 1],
            },
        ]
    if wf_name == "WF-2":
        draft_name = f"draft_{username}.txt"
        return [
            {"label": "append_revision", "internal": "append_revision"},
            {
                "label": "robocopy_report",
                "argv": [
                    "robocopy.exe",
                    str(personal_dir),
                    str(shared_dir / "Reports"),
                    draft_name,
                    "/R:1",
                    "/W:1",
                ],
                "ok_codes": [0, 1, 2, 3, 4, 5, 6, 7],
            },
            {
                "label": "where_python",
                "argv": ["where.exe", "python"],
                "ok_codes": [0, 1],
            },
        ]
    return [
        {"label": "health_ping", "internal": "health_ping"},
        {
            "label": "ping_loopback",
            "argv": ["ping.exe", "-n", "2", "127.0.0.1"],
            "ok_codes": [0],
        },
        {"label": "rotate_user_log", "internal": "rotate_user_log"},
    ]


# ==============================================================================
# 2. MID-DAY AWARE DAILY STOCHASTIC PLANNER (LONG-TAIL 24/7 & VIRTUALBOX READY)
# ==============================================================================

def _random_dt_between(target_day: date, start_hm: Tuple[int, int], end_hm: Tuple[int, int], tz, rng: random.Random) -> datetime:
    start_dt = datetime.combine(target_day, dtime(start_hm[0], start_hm[1]), tzinfo=tz)
    end_dt = datetime.combine(target_day, dtime(end_hm[0], end_hm[1]), tzinfo=tz)
    span_sec = max(60, int((end_dt - start_dt).total_seconds()))
    return start_dt + timedelta(seconds=rng.randint(0, span_sec))


def _ensure_min_spacing(candidates: List[Tuple[datetime, str, int]], min_gap_min: int = 35) -> List[Tuple[datetime, str, int]]:
    candidates.sort(key=lambda x: x[0])
    accepted: List[Tuple[datetime, str, int]] = []
    for dt_start, ctx, dur in candidates:
        if not accepted:
            accepted.append((dt_start, ctx, dur))
            continue
        prev_dt, _, prev_dur = accepted[-1]
        prev_end = prev_dt + timedelta(minutes=prev_dur)
        # Jaga jarak minimal antar-sesi pada akun yang sama agar tidak bertumpuk
        min_next = prev_end + timedelta(minutes=min_gap_min)
        if dt_start >= min_next:
            accepted.append((dt_start, ctx, dur))
        elif ctx == "business_hours":
            # Jika bergeser sedikit, tetap pertahankan sesi asal tidak menabrak istirahat siang/Jumat atau lewat 17:10
            is_fri = dt_start.weekday() == 4
            morning_cutoff = dtime(11, 45)
            lunch_end = dtime(13, 30) if is_fri else dtime(13, 5)
            min_end = (min_next + timedelta(minutes=dur)).time()
            if dt_start.hour < 12 and min_next.hour < 12 and min_next.time() <= morning_cutoff:
                accepted.append((min_next, ctx, dur))
            elif dt_start.hour >= 13 and min_next.time() >= lunch_end and min_next.time() <= dtime(16, 45) and min_end <= dtime(17, 12):
                accepted.append((min_next, ctx, dur))
        elif ctx == "evening_overtime" and min_next.time() <= dtime(21, 15):
            accepted.append((min_next, ctx, dur))
    return accepted


def is_holiday_or_weekend(target_day: date) -> bool:
    return target_day.weekday() >= 5 or target_day.isoformat() in HOLIDAY_DATES


def _draw_midday_catchup_slot(
    username: str,
    target_day: date,
    now_local: datetime,
    tz,
    rng: random.Random,
) -> Optional[Tuple[datetime, str, int]]:
    """
    Mid-Day Aware Catch-Up: saat --daemon baru dinyalakan siang/sore hari (mis. pukul 14:00)
    di VirtualBox atau VPS, tetap jadwalkan sesi tersisa di hari yang sama tanpa menunggu 00:05 esok.
    """
    hr = now_local.hour + now_local.minute / 60.0
    if is_holiday_or_weekend(target_day):
        if hr >= 15.5:
            return None
        prob = 0.70 if username == "user_03" else 0.20
        if rng.random() > prob:
            return None
        end_dt = min(
            datetime.combine(target_day, dtime(15, 30), tzinfo=tz),
            now_local + timedelta(minutes=75),
        )
        span = max(90, int((end_dt - (now_local + timedelta(seconds=45))).total_seconds()))
        dt_start = now_local + timedelta(seconds=rng.randint(45, span))
        return (dt_start, "weekend", rng.randint(10, 15))

    if hr < 16.75:
        biz_end = datetime.combine(target_day, dtime(16, 45), tzinfo=tz)
        window_end = min(biz_end, now_local + timedelta(minutes=95))
        span = max(90, int((window_end - (now_local + timedelta(seconds=45))).total_seconds()))
        dt_start = now_local + timedelta(seconds=rng.randint(45, span))
        return (dt_start, "business_hours", rng.randint(18, 35))

    if hr < 21.25 and rng.random() < 0.65:
        ev_end = min(
            datetime.combine(target_day, dtime(21, 15), tzinfo=tz),
            now_local + timedelta(minutes=75),
        )
        span = max(90, int((ev_end - (now_local + timedelta(seconds=45))).total_seconds()))
        dt_start = now_local + timedelta(seconds=rng.randint(45, span))
        return (dt_start, "evening_overtime", rng.randint(15, 25))

    return None


def schedule_overtime_slots(
    target_day: date,
    username: str,
    cfg: Dict[str, Any],
    has_afternoon_activity: bool,
    tz,
    rng: random.Random,
) -> Optional[Tuple[datetime, str, int]]:
    """Menjadwalkan lembur sore bersambung: 70% (17:15-19:30) & 30% remote singkat (19:45-21:15)."""
    if rng.random() >= float(cfg["evening_overtime_prob"]):
        return None
    is_friday = target_day.weekday() == 4
    # Pada Jumat lembur sore jarang terjadi
    if is_friday and rng.random() < 0.25:
        return None
    use_early_overtime = rng.random() < 0.70
    if use_early_overtime and (cfg["profile"] == "Privileged_Staff" or has_afternoon_activity):
        dt_ev = _random_dt_between(target_day, (17, 15), (19, 30), tz, rng)
    else:
        dt_ev = _random_dt_between(target_day, (19, 45), (21, 15), tz, rng)
    return (dt_ev, "evening_overtime", rng.randint(15, 25))


def _pick_weekday_session_count(target_day: date, cfg: Dict[str, Any], rng: random.Random) -> int:
    lo, hi = cfg["weekday_session_range"]
    wd = target_day.weekday()
    if wd in {1, 2, 3}:  # Selasa-Kamis paling padat (4-5 sesi/akun)
        return rng.choices([4, 5], weights=[0.28, 0.72], k=1)[0]
    if wd == 4:  # Jumat sedikit lebih ringan (3-4 sesi/akun)
        if hi <= 4:
            return rng.choices([3, 4], weights=[0.35, 0.65], k=1)[0]
        return rng.choices([3, 4, 5], weights=[0.20, 0.55, 0.25], k=1)[0]
    # Senin (3-4 sesi/akun, mayoritas 4)
    if hi <= 4:
        return rng.choices([3, 4], weights=[0.18, 0.82], k=1)[0]
    return rng.choices([4, 5], weights=[0.55, 0.45], k=1)[0]


def _pick_block_slot_for_day(
    target_day: date,
    block_name: str,
    cfg: Dict[str, Any],
    tz,
    rng: random.Random,
) -> datetime:
    is_friday = target_day.weekday() == 4
    if block_name == "morning_early":
        lo_m, hi_m = cfg.get("early_bird_window", (5, 70))
        s_h, s_m = 8 + (lo_m // 60), lo_m % 60
        e_h, e_m = 8 + (hi_m // 60), hi_m % 60
        return _random_dt_between(target_day, (s_h, s_m), (e_h, e_m), tz, rng)
    if block_name == "morning_late":
        end_hm = (11, 35) if is_friday else (11, 45)
        return _random_dt_between(target_day, (9, 30), end_hm, tz, rng)
    if block_name == "afternoon":
        start_hm = (13, 30) if is_friday else (13, 5)
        return _random_dt_between(target_day, start_hm, (15, 0), tz, rng)
    # evening_close
    end_hm = (16, 15) if is_friday else (16, 45)
    return _random_dt_between(target_day, (15, 15), end_hm, tz, rng)


def generate_daily_schedule(
    target_day: date,
    now_local: Optional[datetime] = None,
    seed: Optional[int] = None,
    late_night_tracker: Optional[Dict[str, int]] = None,
) -> List[PlannedSession]:
    """
    Daily Stochastic Planner Berbasis Persona & 4 Blok Kerja (Bagian 4 v3.0):
      - Senin-Jumat (non-libur): 3-5 sesi/akun tersebar di 4 blok kerja (istirahat 12:00-13:00
        kosong; Jumat istirahat 11:45-13:30 dan turun setelah 15:30; Selasa-Kamis paling padat).
      - Target 14 hari (5 akun): 210-260 sesi (~42-52 sesi/akun, ~55-75 jendela 1 jam/akun).
      - Proporsi Long-Tail: business_hours ~80-84%, evening_overtime ~10-13%,
        late_night_maintenance ~2-3%, weekend ~2-4%.
      - Akhir pekan & Hari Libur Nasional (mis. 2026-12-25): pola weekend minimal.
    """
    tz = get_local_tz()
    day_seed = seed if seed is not None else int(target_day.strftime("%Y%m%d")) ^ random.SystemRandom().randint(1, 10**6)
    rng = random.Random(day_seed)
    holiday_mode = is_holiday_or_weekend(target_day)
    is_friday = target_day.weekday() == 4
    is_midday_today = now_local is not None and target_day == now_local.date() and now_local.hour >= 8
    planned: List[PlannedSession] = []

    for username, cfg in USER_SCHEDULING_PROFILES.items():
        profile = str(cfg["profile"])
        slots: List[Tuple[datetime, str, int]] = []

        if holiday_mode:
            if rng.random() < float(cfg["weekend_prob"]):
                # Hindari jam makan siang 12:00-13:00 meski akhir pekan
                if rng.random() < 0.55:
                    dt_wk = _random_dt_between(target_day, (9, 0), (11, 45), tz, rng)
                else:
                    dt_wk = _random_dt_between(target_day, (13, 0), (15, 30), tz, rng)
                slots.append((dt_wk, "weekend", rng.randint(10, 15)))
        else:
            n_biz = _pick_weekday_session_count(target_day, cfg, rng)
            has_morning_wave = rng.random() < float(cfg["morning_wave_prob"])
            chosen_blocks: List[str] = []

            if has_morning_wave:
                chosen_blocks.append("morning_early")

            rem_blocks = ["morning_late", "afternoon", "evening_close"]
            if not has_morning_wave and "morning_late" not in chosen_blocks:
                chosen_blocks.append("morning_late")

            b_weights = dict(cfg["block_weights"])
            if is_friday:
                b_weights["evening_close"] = float(b_weights.get("evening_close", 1.0)) * 0.45

            while len(chosen_blocks) < n_biz:
                unused = [b for b in rem_blocks if b not in chosen_blocks]
                if unused:
                    w_list = [float(b_weights.get(b, 1.0)) for b in unused]
                    chosen_blocks.append(rng.choices(unused, weights=w_list, k=1)[0])
                else:
                    # Sesi tambahan ke-5 diletakkan terutama di morning_late (09:30-11:45) agar muat 2 sesi berjarak >= 35m
                    extra_blk = "morning_late" if chosen_blocks.count("morning_late") == 1 else rng.choice(["morning_late", "afternoon"])
                    chosen_blocks.append(extra_blk)

            block_counts: Dict[str, int] = {}
            for blk in chosen_blocks:
                block_counts[blk] = block_counts.get(blk, 0) + 1

            for blk, cnt in block_counts.items():
                if cnt == 1:
                    dt_b = _pick_block_slot_for_day(target_day, blk, cfg, tz, rng)
                    slots.append((dt_b, "business_hours", rng.randint(24, 35)))
                else:
                    # Dua sesi dalam blok lebar (mis. morning_late 09:30-11:45): tempatkan terpisah di awal & akhir blok
                    if blk == "morning_late":
                        slots.append((_random_dt_between(target_day, (9, 30), (10, 10), tz, rng), "business_hours", rng.randint(22, 30)))
                        slots.append((_random_dt_between(target_day, (10, 48), (11, 45), tz, rng), "business_hours", rng.randint(24, 35)))
                    elif blk == "afternoon":
                        s_aft = (13, 30) if is_friday else (13, 5)
                        slots.append((_random_dt_between(target_day, s_aft, (13, 50), tz, rng), "business_hours", rng.randint(20, 26)))
                        slots.append((_random_dt_between(target_day, (14, 30), (15, 5), tz, rng), "business_hours", rng.randint(24, 34)))
                    else:
                        slots.append((_pick_block_slot_for_day(target_day, blk, cfg, tz, rng), "business_hours", rng.randint(24, 35)))

            has_afternoon = any(b in {"afternoon", "evening_close"} for b in chosen_blocks)
            ot_slot = schedule_overtime_slots(target_day, username, cfg, has_afternoon, tz, rng)
            if ot_slot is not None:
                slots.append(ot_slot)

            # Maintenance dini hari / larut malam (dibatasi kuota 14 hari agar General_Staff maks 1-2x)
            ln_count = int((late_night_tracker or {}).get(username, 0))
            ln_max = int(cfg.get("late_night_max_14d", 1))
            if ln_count < ln_max and rng.random() < float(cfg["late_night_prob"]):
                if rng.random() < 0.55:
                    dt_ln = _random_dt_between(target_day, (22, 30), (23, 50), tz, rng)
                else:
                    dt_ln = _random_dt_between(target_day, (0, 20), (2, 0), tz, rng)
                slots.append((dt_ln, "late_night_maintenance", rng.randint(10, 20)))
                if late_night_tracker is not None:
                    late_night_tracker[username] = ln_count + 1

        spaced = _ensure_min_spacing(slots, min_gap_min=35)
        if now_local is not None:
            spaced = [s for s in spaced if s[0] > now_local + timedelta(seconds=20)]

        if is_midday_today and not spaced:
            catchup = _draw_midday_catchup_slot(username, target_day, now_local, tz, rng)
            if catchup is not None:
                spaced.append(catchup)

        for dt_start, ctx, dur_min in spaced:
            wfs = select_workflows_for_session(profile, ctx, rng)
            planned.append(
                PlannedSession(
                    session_id=f"win-sess-{target_day.strftime('%Y%m%d')}-{username}-{uuid.uuid4().hex[:6]}",
                    username=username,
                    profile=profile,
                    scheduled_local=dt_start,
                    time_context=ctx,
                    workflows=wfs,
                    target_duration_min=dur_min,
                )
            )

    planned.sort(key=lambda s: s.scheduled_local)
    return planned


# ==============================================================================
# 3. INTERNAL WORKER STEPS & SESSION-BASED OPENSSH LOOPBACK EXECUTOR
# ==============================================================================

def _run_internal_step(action: str, username: str) -> None:
    personal_dir = LAB_BASE_DIR / "Personal" / username
    shared_dir = LAB_BASE_DIR / "Shared"
    now_str = datetime.now(get_local_tz()).strftime("%Y-%m-%d %H:%M:%S")
    personal_dir.mkdir(parents=True, exist_ok=True)

    if action == "csv_summary":
        metrics_csv = shared_dir / "Datasets" / "daily_metrics.csv"
        rows = 0
        total_items = 0
        if metrics_csv.exists():
            with metrics_csv.open("r", encoding="utf-8", errors="replace", newline="") as f:
                for row in csv.DictReader(f):
                    rows += 1
                    total_items += int(float(row.get("processed_items") or 0))
        draft = personal_dir / f"draft_{username}.txt"
        draft.write_text(
            f"Reconciliation Summary ({username})\nTimestamp: {now_str}\nRows: {rows}\nProcessedTotal: {total_items}\nStatus: VERIFIED\n",
            encoding="utf-8",
        )
        return

    if action == "append_revision":
        draft = personal_dir / f"draft_{username}.txt"
        existing = draft.read_text(encoding="utf-8", errors="replace") if draft.exists() else f"Draft ({username})\n"
        lines = existing.splitlines()[-15:]
        lines.append(f"{now_str} [REVIEWED] Validated metrics consistency by {username}")
        draft.write_text("\n".join(lines) + "\n", encoding="utf-8")
        return

    if action == "health_ping":
        status_note = "unreachable_local_health_skipped"
        try:
            with urllib.request.urlopen(HEALTH_URL, timeout=2) as resp:
                status_note = f"http_{resp.status}"
        except Exception:
            status_note = "health_listener_idle"
        (personal_dir / "activity_notes.log").open("a", encoding="utf-8").write(
            f"{now_str} [HEALTH] endpoint_check={status_note}\n"
        )
        return

    if action == "rotate_user_log":
        log_f = personal_dir / "activity_notes.log"
        lines = log_f.read_text(encoding="utf-8", errors="replace").splitlines() if log_f.exists() else []
        lines.append(f"{now_str} [OK] Routine workflow completed for {username}")
        log_f.write_text("\n".join(lines[-200:]) + "\n", encoding="utf-8")
        return

    if action == "ops_summary":
        metrics_csv = shared_dir / "Datasets" / "daily_metrics.csv"
        ok_rows = 0
        if metrics_csv.exists():
            with metrics_csv.open("r", encoding="utf-8", errors="replace", newline="") as f:
                for row in csv.DictReader(f):
                    if str(row.get("status") or "").upper() == "OK":
                        ok_rows += 1
        out_f = personal_dir / f"ops_report_{username}.txt"
        out_f.write_text(
            f"Operations Health Summary\nGeneratedAt: {now_str}\nVerifiedDatasets: {ok_rows}\nStatus: HEALTHY\n",
            encoding="utf-8",
        )
        return

    if action == "rotate_ops_log":
        ops_log = shared_dir / "OpsLogs" / "ops_history.log"
        if ops_log.exists():
            lines = ops_log.read_text(encoding="utf-8", errors="replace").splitlines()
            ops_log.write_text("\n".join(lines[-300:]) + "\n", encoding="utf-8")
        user_log = personal_dir / "activity_notes.log"
        ulines = user_log.read_text(encoding="utf-8", errors="replace").splitlines() if user_log.exists() else []
        ulines.append(f"{now_str} [OPS] Service & log retention verified by {username}")
        user_log.write_text("\n".join(ulines[-200:]) + "\n", encoding="utf-8")


def run_session_worker_from_stdin() -> int:
    """Dijalankan di dalam koneksi SSH loopback oleh akun target (user_01..user_05)."""
    raw_spec = sys.stdin.read().strip()
    if not raw_spec:
        print("[WORKER ERROR] Tidak ada spesifikasi sesi pada stdin.", file=sys.stderr)
        return 2
    spec = json.loads(raw_spec)
    username = str(spec["username"])
    steps = list(spec["steps"])

    failures = 0
    for step in steps:
        kind = step.get("kind")
        if kind == "sleep":
            time.sleep(max(0.1, float(step.get("seconds", 1))))
            continue
        if "internal" in step:
            _run_internal_step(str(step["internal"]), username)
            continue
        argv = list(step["argv"])
        ok_codes = set(int(c) for c in step.get("ok_codes", [0]))
        try:
            proc = subprocess.run(argv, capture_output=True, text=True, timeout=120)
            if proc.returncode not in ok_codes:
                failures += 1
                print(
                    f"[STEP WARN] {step.get('label')} rc={proc.returncode}: {(proc.stderr or proc.stdout)[:160]}",
                    file=sys.stderr,
                )
        except Exception as exc:
            failures += 1
            print(f"[STEP ERR] {step.get('label')}: {exc}", file=sys.stderr)

    return 0 if failures == 0 else 1


def build_session_plan_payload(
    session: PlannedSession,
    fast_mode: bool = False,
    rng: Optional[random.Random] = None,
) -> Tuple[Dict[str, Any], int]:
    """Merangkai urutan langkah + Two-Scale Human Think-Time yang sesuai target durasi sesi."""
    r = rng or random.Random()
    intra_range = (1, 2) if fast_mode else (10, 45)
    inter_range = (2, 4) if fast_mode else (120, 360)

    worker_steps: List[Dict[str, Any]] = []
    cmd_count = 0
    total_sleep_sec = 0

    for wf_idx, wf_name in enumerate(session.workflows):
        steps = _build_workflow_steps(session.username, session.profile, wf_name)
        for st_idx, st in enumerate(steps):
            worker_steps.append(st)
            cmd_count += 1
            if st_idx < len(steps) - 1:
                g = r.randint(*intra_range)
                worker_steps.append({"kind": "sleep", "seconds": g})
                total_sleep_sec += g
        if wf_idx < len(session.workflows) - 1:
            g = r.randint(*inter_range)
            worker_steps.append({"kind": "sleep", "seconds": g})
            total_sleep_sec += g

    # Selaraskan jeda nyata dengan target_duration_min (mis. 18-35m) agar sesi aktif lintas jendela jam
    if not fast_mode and session.target_duration_min > 0:
        target_sec = max(total_sleep_sec, int(session.target_duration_min * 60))
        deficit = target_sec - total_sleep_sec
        if deficit > 30:
            sleep_indices = [i for i, item in enumerate(worker_steps) if item.get("kind") == "sleep"]
            if sleep_indices:
                per_gap = deficit // len(sleep_indices)
                rem = deficit % len(sleep_indices)
                for pos, idx in enumerate(sleep_indices):
                    worker_steps[idx]["seconds"] = int(worker_steps[idx]["seconds"]) + per_gap + (1 if pos < rem else 0)

    payload = {
        "session_id": session.session_id,
        "username": session.username,
        "profile": session.profile,
        "steps": worker_steps,
    }
    return payload, cmd_count


def _append_ground_truth(record: Dict[str, Any]) -> None:
    with _LOG_WRITE_LOCK:
        try:
            GROUND_TRUTH_PATH.parent.mkdir(parents=True, exist_ok=True)
            with GROUND_TRUTH_PATH.open("a", encoding="utf-8") as f:
                f.write(json.dumps(record, ensure_ascii=False) + "\n")
        except Exception as exc:
            print(f"[WARN] Gagal mencatat ground truth: {exc}", file=sys.stderr, flush=True)


def execute_ssh_session(session: PlannedSession, fast_mode: bool = False) -> Dict[str, Any]:
    """Membuka tepat 1 koneksi OpenSSH loopback (<user>@127.0.0.1) untuk keseluruhan sesi."""
    key_path = SIM_DATA_DIR / "keys" / session.username / "sim_key"
    plan_payload, cmd_count = build_session_plan_payload(session, fast_mode=fast_mode)
    plan_json = json.dumps(plan_payload, ensure_ascii=False)
    start_utc = datetime.now(timezone.utc).replace(microsecond=0).isoformat()

    worker_script = _resolve_worker_script_path()
    py_cmd = _resolve_ssh_python_cmd()
    remote_cmd = f'{py_cmd} "{worker_script}" --session-worker'
    ssh_exe = shutil.which("ssh") or (
        r"C:\Windows\System32\OpenSSH\ssh.exe" if Path(r"C:\Windows\System32\OpenSSH\ssh.exe").exists() else "ssh"
    )

    ssh_cmd = [
        ssh_exe,
        "-i", str(key_path),
        "-o", "IdentitiesOnly=yes",
        "-o", "BatchMode=yes",
        "-o", "StrictHostKeyChecking=no",
        "-o", f"UserKnownHostsFile={os.devnull}",
        "-o", "ConnectTimeout=10",
        "-T",
        f"{session.username}@127.0.0.1",
        remote_cmd,
    ]

    status_label = "completed"
    rc = 0
    stderr_snippet = ""
    try:
        proc = subprocess.run(
            ssh_cmd,
            input=plan_json,
            text=True,
            capture_output=True,
            timeout=3600,
        )
        rc = int(proc.returncode)
        if rc != 0:
            status_label = "partial_error"
            stderr_snippet = (proc.stderr or proc.stdout or "").strip().replace("\n", " ")[:240]
    except Exception as exc:
        rc = -1
        status_label = "exception"
        stderr_snippet = str(exc).strip()[:240]

    end_utc = datetime.now(timezone.utc).replace(microsecond=0).isoformat()
    record = {
        "experiment_id": DEFAULT_EXPERIMENT_ID,
        "agent_id": get_agent_id(),
        "username": session.username,
        "profile": session.profile,
        "session_id": session.session_id,
        "time_context": session.time_context,
        "workflows_executed": session.workflows,
        "start_utc": start_utc,
        "end_utc": end_utc,
        "commands_executed": cmd_count,
        "return_code": rc,
        "status": status_label,
        "label": "normal",
    }
    if stderr_snippet:
        record["error_note"] = stderr_snippet
    _append_ground_truth(record)
    return record


# ==============================================================================
# 4. EXECUTION MODES: --run-session-now, --run-batch, --daemon, --dry-run-plan
# ==============================================================================

def infer_time_context(dt_local: datetime) -> str:
    if dt_local.weekday() >= 5:
        return "weekend"
    hr = dt_local.hour + dt_local.minute / 60.0
    if 8.0 <= hr < 17.5:
        return "business_hours"
    if 17.5 <= hr < 22.0:
        return "evening_overtime"
    return "late_night_maintenance"


def _make_immediate_session(username: str, now_local: datetime, fast_mode: bool) -> PlannedSession:
    ctx = infer_time_context(now_local)
    prof = USER_PROFILES[username]
    wfs = select_workflows_for_session(prof, ctx, random.Random())
    return PlannedSession(
        session_id=f"win-now-{now_local.strftime('%Y%m%d%H%M%S')}-{username}-{uuid.uuid4().hex[:4]}",
        username=username,
        profile=prof,
        scheduled_local=now_local,
        time_context=ctx,
        workflows=wfs,
        target_duration_min=2 if fast_mode else 20,
    )


def run_batch_sessions(users_arg: str, parallel: bool, fast_mode: bool) -> int:
    """Mode On-Demand VirtualBox: jalankan 1 blok sesi realistis lalu berhenti agar VM bisa dimatikan."""
    if users_arg.strip().lower() == "all":
        target_users = sorted(USER_PROFILES.keys())
    else:
        target_users = [u.strip().lower() for u in users_arg.split(",") if u.strip()]
        invalid = [u for u in target_users if u not in USER_PROFILES]
        if invalid:
            raise ValueError(f"Akun tidak dikenal: {', '.join(invalid)}")

    now_local = datetime.now(get_local_tz())
    results: List[Dict[str, Any]] = []
    res_lock = threading.Lock()

    if not parallel:
        for idx, u in enumerate(target_users):
            if idx > 0:
                gap = random.randint(2, 5) if fast_mode else random.randint(15, 60)
                time.sleep(gap)
            sess = _make_immediate_session(u, datetime.now(get_local_tz()), fast_mode)
            print(f"[BATCH-SEQ] Menjalankan {u} ({sess.profile}, wfs={sess.workflows}, fast={fast_mode})...", flush=True)
            res = execute_ssh_session(sess, fast_mode=fast_mode)
            results.append(res)
    else:
        threads: List[threading.Thread] = []

        def _worker(uname: str) -> None:
            jitter = random.uniform(0.5, 6.0) if fast_mode else random.uniform(5.0, 90.0)
            time.sleep(jitter)
            sess = _make_immediate_session(uname, datetime.now(get_local_tz()), fast_mode)
            print(
                f"[BATCH-PAR] Mulai {uname} setelah jitter {jitter:.1f}s (wfs={sess.workflows}, fast={fast_mode})...",
                flush=True,
            )
            res = execute_ssh_session(sess, fast_mode=fast_mode)
            with res_lock:
                results.append(res)

        for u in target_users:
            t = threading.Thread(target=_worker, args=(u,), name=f"batch-{u}")
            t.start()
            threads.append(t)
        for t in threads:
            t.join()

    results.sort(key=lambda r: r["username"])
    print(json.dumps({"mode": "run-batch", "parallel": parallel, "results": results}, indent=2, ensure_ascii=False), flush=True)
    return 0 if all(r.get("return_code", 1) == 0 for r in results) else 1


def _run_daemon_loop() -> None:
    tz = get_local_tz()
    planned_date: Optional[date] = None
    day_queue: List[PlannedSession] = []
    active_threads: List[threading.Thread] = []
    late_night_tracker: Dict[str, int] = {u: 0 for u in USER_SCHEDULING_PROFILES}
    cycle_start_day: Optional[date] = None

    def _handle_sig(_signum, _frame):
        _STOP_EVENT.set()

    signal.signal(signal.SIGTERM, _handle_sig)
    signal.signal(signal.SIGINT, _handle_sig)

    while not _STOP_EVENT.is_set():
        now_local = datetime.now(tz)
        today = now_local.date()

        if cycle_start_day is None or (today - cycle_start_day).days >= 14:
            cycle_start_day = today
            late_night_tracker = {u: 0 for u in USER_SCHEDULING_PROFILES}

        if planned_date != today and (planned_date is None or now_local.time() >= dtime(0, 5)):
            day_queue = generate_daily_schedule(
                today,
                now_local=now_local,
                late_night_tracker=late_night_tracker,
            )
            planned_date = today
            print(
                f"[PLANNER {now_local.strftime('%F %T')}] Jadwal {today.isoformat()} siap (Mid-Day Aware): {len(day_queue)} sesi.",
                flush=True,
            )
            for s in day_queue:
                print(
                    f"   -> {s.scheduled_local.strftime('%H:%M:%S')} | {s.username:8s} | {s.time_context:22s} | wfs={','.join(s.workflows)}",
                    flush=True,
                )

        while day_queue and day_queue[0].scheduled_local <= datetime.now(tz) and not _STOP_EVENT.is_set():
            due = day_queue.pop(0)
            print(
                f"[START {datetime.now(tz).strftime('%F %T')}] {due.username} ({due.time_context}, wfs={due.workflows})",
                flush=True,
            )
            th = threading.Thread(
                target=execute_ssh_session,
                args=(due, False),
                name=f"win-sim-{due.username}",
                daemon=True,
            )
            th.start()
            active_threads.append(th)

        active_threads = [t for t in active_threads if t.is_alive()]

        now_local = datetime.now(tz)
        if day_queue:
            next_wake = day_queue[0].scheduled_local
        else:
            next_day = today + timedelta(days=1)
            next_wake = datetime.combine(next_day, dtime(0, 5), tzinfo=tz)

        wait_sec = max(5.0, min(300.0, (next_wake - now_local).total_seconds()))
        _STOP_EVENT.wait(wait_sec)


def _estimate_hourly_windows(sessions: List[PlannedSession]) -> int:
    """Menghitung estimasi jumlah jendela 1 jam unik yang disentuh langkah sesi aktif."""
    buckets = set()
    for s in sessions:
        start_dt = s.scheduled_local
        end_dt = start_dt + timedelta(minutes=max(1, int(s.target_duration_min)))
        cur_hr = start_dt.replace(minute=0, second=0, microsecond=0)
        while cur_hr <= end_dt:
            next_hr = cur_hr + timedelta(hours=1)
            overlap_sec = (min(end_dt, next_hr) - max(start_dt, cur_hr)).total_seconds()
            # Hitung jam bila langkah aktif berada >= 2 menit dalam jam tersebut
            if overlap_sec >= 120:
                buckets.add(cur_hr.isoformat())
            cur_hr = next_hr
    return len(buckets)


def print_dry_run_plan(days: int = 1, seed: Optional[int] = None, start_time: Optional[str] = None) -> None:
    tz = get_local_tz()
    start_day = datetime.now(tz).date()
    ctx_counts: Dict[str, int] = {
        "business_hours": 0,
        "evening_overtime": 0,
        "late_night_maintenance": 0,
        "weekend": 0,
    }
    per_user_sessions: Dict[str, List[PlannedSession]] = {u: [] for u in USER_SCHEDULING_PROFILES}
    late_night_tracker: Dict[str, int] = {u: 0 for u in USER_SCHEDULING_PROFILES}
    total_sessions = 0
    base_seed = seed if seed is not None else 20261215

    sim_now_first_day: Optional[datetime] = None
    if start_time:
        hh, mm = [int(p) for p in start_time.strip().split(":", 1)]
        sim_now_first_day = datetime.combine(start_day, dtime(hh, mm), tzinfo=tz)

    for d_off in range(max(1, days)):
        day = start_day + timedelta(days=d_off)
        now_arg = sim_now_first_day if d_off == 0 else None
        sched = generate_daily_schedule(
            day,
            now_local=now_arg,
            seed=base_seed + d_off,
            late_night_tracker=late_night_tracker,
        )
        total_sessions += len(sched)
        if days == 1 or d_off < 3:
            hol_tag = " [HOLIDAY/WEEKEND]" if day.isoformat() in HOLIDAY_DATES else ""
            note = f" [Mid-Day start={sim_now_first_day.strftime('%H:%M')}]" if now_arg else ""
            print(f"\n=== Rencana Jadwal Windows {day.isoformat()} ({day.strftime('%A')}{hol_tag}{note}) · {len(sched)} sesi ===")
            for s in sched:
                print(
                    f"  {s.scheduled_local.strftime('%H:%M:%S')} | {s.username:8s} ({s.profile:16s}) | "
                    f"{s.time_context:22s} | wfs={','.join(s.workflows):11s} | est={s.target_duration_min}m"
                )
        for s in sched:
            ctx_counts[s.time_context] = ctx_counts.get(s.time_context, 0) + 1
            per_user_sessions[s.username].append(s)

    print(f"\n=== Ringkasan Distribusi Long-Tail Windows ({days} Hari · Total {total_sessions} Sesi) ===")
    for k, cnt in ctx_counts.items():
        pct = (cnt / total_sessions * 100.0) if total_sessions else 0.0
        print(f"  - {k:24s}: {cnt:3d} sesi ({pct:5.1f}%)")

    print("\n=== Ringkasan Proyeksi per Akun (Target MATURE >= 50 jendela bersih) ===")
    for uname in sorted(per_user_sessions.keys()):
        ulist = per_user_sessions[uname]
        est_win = _estimate_hourly_windows(ulist)
        u_biz = sum(1 for s in ulist if s.time_context == "business_hours")
        u_ot = sum(1 for s in ulist if s.time_context == "evening_overtime")
        u_ln = sum(1 for s in ulist if s.time_context == "late_night_maintenance")
        u_wk = sum(1 for s in ulist if s.time_context == "weekend")
        mature_tag = "MATURE READY >=50" if est_win >= 50 else f"PROJECTION (<50: {est_win})"
        print(
            f"  - {uname:8s} ({USER_PROFILES[uname]:16s}): {len(ulist):2d} sesi "
            f"[biz={u_biz:2d}, ot={u_ot:2d}, late={u_ln:2d}, wknd={u_wk:2d}] | "
            f"est_1h_windows={est_win:2d} [{mature_tag}]"
        )


def main() -> int:
    parser = argparse.ArgumentParser(description="UEBA Windows v3.0 Normal Activity Daemon (VirtualBox On-Demand & VPS 24/7)")
    parser.add_argument("--dry-run-plan", action="store_true", help="Pratinjau jadwal stokastik tanpa eksekusi SSH")
    parser.add_argument("--days", type=int, default=1, help="Jumlah hari simulasi --dry-run-plan (mis. 14)")
    parser.add_argument("--seed", type=int, default=None, help="Seed acak opsional untuk reproduktifitas")
    parser.add_argument("--start-time", type=str, default=None, help="Simulasi jam mulai HH:MM untuk menguji Mid-Day Aware planner (mis. 14:00)")
    parser.add_argument("--run-session-now", action="store_true", help="Jalankan 1 sesi instan via OpenSSH loopback lalu keluar")
    parser.add_argument("--user", choices=sorted(USER_PROFILES.keys()), default="user_01", help="Target user untuk --run-session-now")
    parser.add_argument("--run-batch", action="store_true", help="Jalankan 1 blok sesi untuk semua/sebagian user (ideal untuk VirtualBox) lalu berhenti")
    parser.add_argument("--users", type=str, default="all", help="Daftar user untuk --run-batch (all atau user_01,user_03)")
    mode_grp = parser.add_mutually_exclusive_group()
    mode_grp.add_argument("--parallel", action="store_true", help="Eksekusi --run-batch paralel dengan random jitter")
    mode_grp.add_argument("--sequential", action="store_true", help="Eksekusi --run-batch berurutan satu per satu")
    parser.add_argument("--daemon", action="store_true", help="Mode kontinu Mid-Day Aware 24/7")
    parser.add_argument("--fast", action="store_true", help="Percepat jeda think-time (1-4 dtk) untuk verifikasi/demo")
    parser.add_argument("--session-worker", action="store_true", help=argparse.SUPPRESS)
    args = parser.parse_args()

    if args.session_worker:
        return run_session_worker_from_stdin()

    if args.dry_run_plan:
        print_dry_run_plan(days=args.days, seed=args.seed, start_time=args.start_time)
        return 0

    if args.run_session_now:
        now_local = datetime.now(get_local_tz())
        sess = _make_immediate_session(args.user, now_local, fast_mode=args.fast)
        print(f"[RUN-NOW] Menjalankan {sess.session_id} ({sess.username}/{sess.profile}, wfs={sess.workflows}, fast={args.fast})...", flush=True)
        res = execute_ssh_session(sess, fast_mode=args.fast)
        print(json.dumps(res, indent=2, ensure_ascii=False), flush=True)
        return 0 if res.get("return_code", 1) == 0 else 1

    if args.run_batch:
        parallel = True if args.parallel or not args.sequential else False
        return run_batch_sessions(users_arg=args.users, parallel=parallel, fast_mode=args.fast)

    if args.daemon:
        _run_daemon_loop()
        return 0

    parser.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
