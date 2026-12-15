#!/usr/bin/env python3
"""
Simulator Aktivitas Normal 24/7 Berbasis CMU SEI GHOSTS & Daily Stochastic Planner (Opsi 1).
Target Endpoint : LIN-AZURE-01 (1 GB RAM) & LIN-NEW-02 (Mode --run-session-now)
Karakteristik   :
  - Hanya menggunakan Python Standard Library (RAM residen ~10-13 MB, nol tight loop).
  - Session-Based SSH Loopback (1 koneksi SSH publickey per sesi -> auid>=1000 & ssh_logon_count=1).
  - Logical Workflow Chains kontekstual (WF-1..WF-3 per persona, bebas duplikasi beruntun).
  - Two-Scale Human Think-Time (10-45s intra-workflow, 120-360s antar-workflow + penyelarasan durasi target).
  - Persona-Driven 4-Block Planner + Morning Login Wave + Kalender Libur + Mid-Day Aware Catch-Up.
  - Distribusi Long-Tail 24/7 (80-84% jam kerja, 10-13% lembur sore, 2-3% dini hari sah, 2-4% akhir pekan/libur).
  - Zero Contamination & Zero Textual Label Leakage pada argumen dan berkas kerja user.
"""

from __future__ import annotations

import argparse
import json
import os
import random
import shlex
import signal
import socket
import subprocess
import sys
import threading
import time
import uuid
from dataclasses import dataclass
from datetime import datetime, date, time as dtime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

try:
    from zoneinfo import ZoneInfo
except ImportError:  # Fallback aman bila Python < 3.9
    ZoneInfo = None


DEFAULT_EXPERIMENT_ID = "ueba_v3_linux_baseline_14d"
GROUND_TRUTH_PATH = Path("/var/log/ueba_sim/normal_sessions.jsonl")
APT_MARKER_PATH = Path("/var/log/ueba_sim/.apt_update_day")
LOCAL_TZ_NAME = os.getenv("TZ", "Asia/Makassar")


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
    ossec_name_candidates = [Path("/var/ossec/etc/client.keys")]
    for ck in ossec_name_candidates:
        try:
            if ck.exists():
                first = ck.read_text(encoding="utf-8", errors="ignore").splitlines()[0].strip()
                parts = first.split()
                if len(parts) >= 2:
                    return parts[1]
        except Exception:
            pass
    return socket.gethostname()


# Kalender libur nasional (mengikuti pola penjadwalan weekend minimal)
HOLIDAY_DATES = {"2026-12-25"}

# Parameter persona & bobot stokastik per akun LIN-AZURE-01 (Spesifikasi Opsi 1 Bab 4.2)
USER_SCHEDULING_PROFILES: Dict[str, Dict[str, Any]] = {
    "lin_user01": {
        "profile": "Linux_Standard_User",
        "persona": "Backend / App Developer",
        "weekday_session_range": (3, 4),
        "morning_wave_prob": 0.90,
        "early_bird_window": (10, 65),  # 08:10-09:05 WITA
        "block_weights": {"morning_early": 1.05, "morning_late": 1.25, "afternoon": 1.25, "evening_close": 1.10},
        "evening_overtime_prob": 0.45,
        "late_night_prob": 0.14,
        "late_night_max_14d": 2,
        "weekend_prob": 0.10,
    },
    "lin_user02": {
        "profile": "Linux_Sudoer_Admin",
        "persona": "SysAdmin / DevOps",
        "weekday_session_range": (4, 5),
        "morning_wave_prob": 0.95,
        "early_bird_window": (0, 35),   # 08:00-08:35 WITA
        "block_weights": {"morning_early": 1.40, "morning_late": 1.15, "afternoon": 1.15, "evening_close": 1.10},
        "evening_overtime_prob": 0.60,
        "late_night_prob": 0.35,
        "late_night_max_14d": 3,
        "weekend_prob": 0.45,
    },
    "lin_user03": {
        "profile": "Linux_Standard_User",
        "persona": "QA / Deployment Operator",
        "weekday_session_range": (3, 4),
        "morning_wave_prob": 0.88,
        "early_bird_window": (15, 70),  # 08:15-09:10 WITA
        "block_weights": {"morning_early": 0.90, "morning_late": 1.15, "afternoon": 1.30, "evening_close": 1.30},
        "evening_overtime_prob": 0.55,
        "late_night_prob": 0.04,
        "late_night_max_14d": 1,
        "weekend_prob": 0.15,
    },
}

USER_PROFILES: Dict[str, str] = {
    u: str(cfg["profile"]) for u, cfg in USER_SCHEDULING_PROFILES.items()
}

WEEKEND_PROB_BY_USER: Dict[str, float] = {
    u: float(cfg["weekend_prob"]) for u, cfg in USER_SCHEDULING_PROFILES.items()
}


@dataclass
class PlannedSession:
    session_id: str
    username: str
    profile: str
    scheduled_local: datetime
    time_context: str
    workflows: List[str]
    target_duration_min: int


# ==============================================================================
# 1. KATALOG LOGICAL WORKFLOW CHAINS (CMU GHOSTS · ZERO CONTAMINATION / LEAKAGE)
# ==============================================================================

def _build_workflow_steps(username: str, wf_name: str, allow_apt_update: bool) -> List[str]:
    """Menyusun rantai perintah kausal yang steril tanpa menyentuh direktori/perintah terlarang."""
    if username == "lin_user01":
        ws = "/home/lin_user01/workspace/billing-api"
        if wf_name == "WF-1":
            return [
                f"cd {ws} && git status -sb",
                f"cd {ws} && grep -rn 'validate' src/",
                f"cd {ws} && cat src/handler.py",
            ]
        if wf_name == "WF-2":
            py_bump = (
                "python3 -c \"from pathlib import Path; import re; "
                "p=Path('src/handler.py'); t=p.read_text(); "
                "m=re.search(r'SCHEMA_REVISION = (\\d+)', t); "
                "n=(int(m.group(1))+1) if m else 2; "
                "p.write_text(re.sub(r'SCHEMA_REVISION = \\d+', f'SCHEMA_REVISION = {n}', t))\""
            )
            return [
                f"cd {ws} && {py_bump}",
                f"cd {ws} && python3 -m unittest discover -s tests",
                f"cd {ws} && git diff --stat",
                f"cd {ws} && git add -A",
                f"cd {ws} && git commit -q -m 'fix: refine input validation' || true",
            ]
        # WF-3: Docs & History Check
        return [
            f"cd {ws} && head -n 25 README.md",
            f"cd {ws} && git log -n 5 --oneline",
            (
                f"cd {ws} && printf '%s - verified handler validation checks\\n' \"$(date '+%F %T')\" >> docs/changelog.md "
                "&& tail -n 200 docs/changelog.md > docs/.changelog.tmp && mv docs/.changelog.tmp docs/changelog.md"
            ),
        ]

    if username == "lin_user02":
        if wf_name == "WF-1":
            return [
                "uptime",
                "free -m",
                "df -h",
                "ps -eo pid,user,%mem,comm --sort=-%mem | head -n 10",
            ]
        if wf_name == "WF-2":
            return [
                "sudo systemctl status ssh --no-pager",
                "sudo systemctl status wazuh-agent --no-pager || true",
                "sudo journalctl -u wazuh-agent -n 15 --no-pager || true",
                (
                    "printf '%s [OK] Checked ssh & wazuh-agent service health\\n' \"$(date '+%F %T')\" "
                    ">> ~/ops/notes/daily_check.log && tail -n 300 ~/ops/notes/daily_check.log > ~/ops/notes/.check.tmp "
                    "&& mv ~/ops/notes/.check.tmp ~/ops/notes/daily_check.log"
                ),
            ]
        # WF-3: Routine Ops Backup & Package Check
        steps = ["apt-cache policy wazuh-agent"]
        if allow_apt_update:
            steps.append("sudo apt-get update -qq")
        steps.extend([
            "tar -czf ~/backups/ops_$(date +%F).tar.gz -C ~/ops notes/",
            "find ~/backups -name '*.tar.gz' -mtime +3 -delete",
        ])
        return steps

    # lin_user03 (QA / Deployment)
    if wf_name == "WF-1":
        return [
            "curl -sI http://127.0.0.1:8080/health",
            "tail -n 20 ~/qa_logs/service.log",
            "wc -l ~/qa_logs/service.log",
        ]
    if wf_name == "WF-2":
        return [
            "sha256sum ~/releases/app_build.tar.gz",
            "cp -f ~/releases/app_build.tar.gz ~/releases/staging/",
            "rsync -a ~/releases/staging/ ~/releases/current/",
        ]
    # WF-3: QA Report Update
    return [
        "tail -n 10 ~/qa_logs/service.log",
        (
            "printf '%s [PASS] Smoke healthcheck & staging checksum verified\\n' \"$(date '+%F %T')\" "
            ">> ~/qa_logs/qa_summary.txt && tail -n 200 ~/qa_logs/qa_summary.txt > ~/qa_logs/.sum.tmp "
            "&& mv ~/qa_logs/.sum.tmp ~/qa_logs/qa_summary.txt"
        ),
    ]


def select_workflows_for_session(
    username: str,
    user_profile: str,
    time_context: str,
    rng: random.Random,
) -> List[str]:
    """Memilih rantai workflow kontekstual sesuai Bab 4.3 & bebas duplikasi beruntun (next_wf != prev_wf)."""
    is_admin = username == "lin_user02" or user_profile == "Linux_Sudoer_Admin"
    if time_context == "late_night_maintenance":
        if is_admin:
            pool = ["WF-2", "WF-1"]
        elif username == "lin_user03":
            pool = ["WF-1", "WF-3"]
        else:
            pool = ["WF-1", "WF-2"]
        count = rng.randint(1, 2)
    elif time_context == "evening_overtime":
        pool = ["WF-1", "WF-2"]
        count = rng.randint(1, 2)
    elif time_context == "weekend":
        pool = ["WF-1", "WF-2"] if is_admin else ["WF-1", "WF-3"]
        count = rng.randint(1, 2)
    else:
        pool = ["WF-1", "WF-2", "WF-3"]
        count = rng.randint(2, 4)

    chosen: List[str] = []
    prev_wf: Optional[str] = None
    for idx in range(count):
        if idx == 0 and time_context == "late_night_maintenance" and is_admin:
            next_wf = "WF-2"
        else:
            candidates = [wf for wf in pool if wf != prev_wf] or pool
            next_wf = rng.choice(candidates)
        chosen.append(next_wf)
        prev_wf = next_wf
    return chosen


def _choose_workflows_for_context(
    time_context: str,
    rng: random.Random,
    username: str = "lin_user01",
    user_profile: str = "Linux_Standard_User",
) -> List[str]:
    return select_workflows_for_session(username, user_profile, time_context, rng)


# ==============================================================================
# 2. DAILY STOCHASTIC PLANNER (PERSONA + 4 BLOK KERJA + MID-DAY AWARE)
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
        min_next = prev_end + timedelta(minutes=min_gap_min)
        if dt_start >= min_next:
            accepted.append((dt_start, ctx, dur))
        elif ctx == "business_hours":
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
    Mid-Day Aware Catch-Up: saat systemd service di-restart siang/sore hari, tetap jadwalkan
    sesi tersisa pada hari yang sama tanpa menunggu 00:05 esok hari.
    """
    hr = now_local.hour + now_local.minute / 60.0
    if is_holiday_or_weekend(target_day):
        if hr >= 15.5:
            return None
        prob = 0.70 if username == "lin_user02" else 0.20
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
        return (dt_start, "business_hours", rng.randint(22, 35))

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
    cfg: Dict[str, Any],
    has_afternoon_activity: bool,
    tz,
    rng: random.Random,
) -> Optional[Tuple[datetime, str, int]]:
    """Menjadwalkan lembur sore bersambung: 70% (17:15-19:30) & 30% remote singkat (19:45-21:15)."""
    if rng.random() >= float(cfg["evening_overtime_prob"]):
        return None
    is_friday = target_day.weekday() == 4
    if is_friday and rng.random() < 0.25:
        return None
    use_early_overtime = rng.random() < 0.70
    if use_early_overtime and (cfg["profile"] == "Linux_Sudoer_Admin" or has_afternoon_activity):
        dt_ev = _random_dt_between(target_day, (17, 15), (19, 30), tz, rng)
    else:
        dt_ev = _random_dt_between(target_day, (19, 45), (21, 15), tz, rng)
    return (dt_ev, "evening_overtime", rng.randint(15, 25))


def _pick_weekday_session_count(target_day: date, cfg: Dict[str, Any], rng: random.Random) -> int:
    _, hi = cfg["weekday_session_range"]
    wd = target_day.weekday()
    if wd in {1, 2, 3}:  # Selasa-Kamis paling padat (4-5 sesi/akun)
        if hi <= 4:
            return rng.choices([4, 5], weights=[0.65, 0.35], k=1)[0]
        return rng.choices([4, 5], weights=[0.28, 0.72], k=1)[0]
    if wd == 4:  # Jumat sedikit lebih ringan
        if hi <= 4:
            return rng.choices([3, 4], weights=[0.40, 0.60], k=1)[0]
        return rng.choices([3, 4, 5], weights=[0.20, 0.55, 0.25], k=1)[0]
    # Senin
    if hi <= 4:
        return rng.choices([3, 4], weights=[0.25, 0.75], k=1)[0]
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
    # evening_close (bobot Jumat sudah diturunkan 0.45x setelah 15:30)
    end_hm = (16, 15) if is_friday else (16, 45)
    return _random_dt_between(target_day, (15, 15), end_hm, tz, rng)


def generate_daily_schedule(
    target_day: date,
    now_local: Optional[datetime] = None,
    seed: Optional[int] = None,
    late_night_tracker: Optional[Dict[str, int]] = None,
) -> List[PlannedSession]:
    """
    Daily Stochastic Planner Berbasis Persona & 4 Blok Kerja (Opsi 1 LIN-AZURE-01):
      - Senin-Jumat (non-libur): 3-5 sesi/akun di 4 blok kerja (istirahat 12:00-13:00 kosong;
        Jumat istirahat 11:45-13:30 dan bobot sore 0.45x; Selasa-Kamis paling padat).
      - Target 14 hari penuh (3 akun): ~125-155 sesi (~42-52 sesi/akun, ~55-72 jendela 1 jam/akun).
      - Proporsi Long-Tail: business_hours 80-84%, evening_overtime 10-13%,
        late_night_maintenance 2-3%, weekend 2-4%.
      - Akhir pekan & Hari Libur Nasional (2026-12-25): pola weekend minimal.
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
                    extra_blk = "morning_late" if chosen_blocks.count("morning_late") == 1 else rng.choice(["morning_late", "afternoon"])
                    chosen_blocks.append(extra_blk)

            block_counts: Dict[str, int] = {}
            for blk in chosen_blocks:
                block_counts[blk] = block_counts.get(blk, 0) + 1

            for blk, cnt in block_counts.items():
                if cnt == 1:
                    dt_b = _pick_block_slot_for_day(target_day, blk, cfg, tz, rng)
                    slots.append((dt_b, "business_hours", rng.randint(22, 35)))
                else:
                    if blk == "morning_late":
                        slots.append((_random_dt_between(target_day, (9, 30), (10, 10), tz, rng), "business_hours", rng.randint(22, 30)))
                        slots.append((_random_dt_between(target_day, (10, 48), (11, 45), tz, rng), "business_hours", rng.randint(24, 35)))
                    elif blk == "afternoon":
                        s_aft = (13, 30) if is_friday else (13, 5)
                        slots.append((_random_dt_between(target_day, s_aft, (13, 50), tz, rng), "business_hours", rng.randint(22, 28)))
                        slots.append((_random_dt_between(target_day, (14, 30), (15, 5), tz, rng), "business_hours", rng.randint(24, 35)))
                    else:
                        slots.append((_pick_block_slot_for_day(target_day, blk, cfg, tz, rng), "business_hours", rng.randint(22, 35)))

            has_afternoon = any(b in {"afternoon", "evening_close"} for b in chosen_blocks)
            ot_slot = schedule_overtime_slots(target_day, cfg, has_afternoon, tz, rng)
            if ot_slot is not None:
                slots.append(ot_slot)

            ln_count = int((late_night_tracker or {}).get(username, 0))
            ln_max = int(cfg.get("late_night_max_14d", 1))
            if ln_count < ln_max and rng.random() < float(cfg["late_night_prob"]):
                if rng.random() < 0.55:
                    dt_ln = _random_dt_between(target_day, (22, 30), (23, 50), tz, rng)
                else:
                    dt_ln = _random_dt_between(target_day, (0, 20), (2, 0), tz, rng)
                slots.append((dt_ln, "late_night_maintenance", rng.randint(10, 20)))

        spaced = _ensure_min_spacing(slots, min_gap_min=35)
        if now_local is not None:
            spaced = [s for s in spaced if s[0] > now_local + timedelta(seconds=20)]

        if is_midday_today and not spaced:
            catchup = _draw_midday_catchup_slot(username, target_day, now_local, tz, rng)
            if catchup is not None:
                spaced.append(catchup)

        if late_night_tracker is not None and any(ctx == "late_night_maintenance" for _, ctx, _ in spaced):
            late_night_tracker[username] = int(late_night_tracker.get(username, 0)) + 1

        for dt_start, ctx, dur_min in spaced:
            wfs = select_workflows_for_session(username, profile, ctx, rng)
            planned.append(
                PlannedSession(
                    session_id=f"sess-{target_day.strftime('%Y%m%d')}-{username}-{uuid.uuid4().hex[:6]}",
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
# 3. SESSION-BASED SSH LOOPBACK EXECUTOR + TWO-SCALE HUMAN THINK-TIME
# ==============================================================================

_APT_DAY_LOCK = threading.Lock()
_LOG_WRITE_LOCK = threading.Lock()


def _claim_daily_apt_update(local_day: date) -> bool:
    day_str = local_day.isoformat()
    with _APT_DAY_LOCK:
        try:
            if APT_MARKER_PATH.exists() and APT_MARKER_PATH.read_text(encoding="utf-8").strip() == day_str:
                return False
            APT_MARKER_PATH.parent.mkdir(parents=True, exist_ok=True)
            APT_MARKER_PATH.write_text(day_str, encoding="utf-8")
            return True
        except Exception:
            return False


def build_session_shell_script(
    session: PlannedSession,
    fast_mode: bool = False,
    rng: Optional[random.Random] = None,
) -> Tuple[str, List[str]]:
    """
    Merangkai satu skrip bash berurutan untuk dijalankan di dalam 1 koneksi SSH tunggal,
    menerapkan Two-Scale Human Think-Time yang diselaraskan ke target_duration_min:
      - Intra-workflow : 10-45 detik (fast mode: 1-2 detik)
      - Antar-workflow : 120-360 detik (fast mode: 2-4 detik)
    """
    r = rng or random.Random()
    local_day = session.scheduled_local.date()
    entries: List[Tuple[str, Any]] = []
    executed_cmds: List[str] = []
    total_sleep_sec = 0

    intra_range = (1, 2) if fast_mode else (10, 45)
    inter_range = (2, 4) if fast_mode else (120, 360)

    for wf_idx, wf_name in enumerate(session.workflows):
        allow_apt = (
            session.username == "lin_user02"
            and wf_name == "WF-3"
            and _claim_daily_apt_update(local_day)
        )
        steps = _build_workflow_steps(session.username, wf_name, allow_apt_update=allow_apt)
        for st_idx, cmd in enumerate(steps):
            entries.append(("cmd", cmd))
            executed_cmds.append(cmd)
            if st_idx < len(steps) - 1:
                delay_s = r.randint(*intra_range)
                entries.append(("sleep", delay_s))
                total_sleep_sec += delay_s
        if wf_idx < len(session.workflows) - 1:
            gap_s = r.randint(*inter_range)
            entries.append(("sleep", gap_s))
            total_sleep_sec += gap_s

    if not fast_mode and session.target_duration_min > 0:
        target_sec = max(total_sleep_sec, int(session.target_duration_min * 60))
        deficit = target_sec - total_sleep_sec
        if deficit > 30:
            sleep_indices = [idx for idx, item in enumerate(entries) if item[0] == "sleep"]
            if sleep_indices:
                per_gap = deficit // len(sleep_indices)
                rem = deficit % len(sleep_indices)
                for pos, idx in enumerate(sleep_indices):
                    new_sec = int(entries[idx][1]) + per_gap + (1 if pos < rem else 0)
                    entries[idx] = ("sleep", new_sec)

    lines: List[str] = ["set -e"]
    for kind, val in entries:
        lines.append(f"sleep {int(val)}" if kind == "sleep" else str(val))
    lines.append("exit 0")
    return "\n".join(lines) + "\n", executed_cmds


def _append_ground_truth(record: Dict[str, Any]) -> None:
    with _LOG_WRITE_LOCK:
        try:
            GROUND_TRUTH_PATH.parent.mkdir(parents=True, exist_ok=True)
            with GROUND_TRUTH_PATH.open("a", encoding="utf-8") as f:
                f.write(json.dumps(record, ensure_ascii=False) + "\n")
        except Exception as exc:
            print(f"[WARN] Gagal mencatat ground truth: {exc}", file=sys.stderr, flush=True)


def execute_ssh_session(session: PlannedSession, fast_mode: bool = False) -> Dict[str, Any]:
    """Membuka 1 sesi SSH loopback (<user>@127.0.0.1) dan mengeksekusi rantai workflow."""
    key_path = Path(f"/home/{session.username}/.ssh/sim_key")
    script_text, cmd_list = build_session_shell_script(session, fast_mode=fast_mode)
    start_utc = datetime.now(timezone.utc).replace(microsecond=0).isoformat()

    ssh_cmd = [
        "ssh",
        "-i", str(key_path),
        "-o", "IdentitiesOnly=yes",
        "-o", "BatchMode=yes",
        "-o", "StrictHostKeyChecking=no",
        "-o", "UserKnownHostsFile=/dev/null",
        "-o", "ConnectTimeout=10",
        "-T",
        f"{session.username}@127.0.0.1",
        "bash -s",
    ]

    status_label = "completed"
    rc = 0
    stderr_snippet = ""
    try:
        proc = subprocess.run(
            ssh_cmd,
            input=script_text,
            text=True,
            capture_output=True,
            timeout=3600,
        )
        rc = int(proc.returncode)
        if rc != 0:
            status_label = "partial_error"
            stderr_snippet = (proc.stderr or "").strip().replace("\n", " ")[:240]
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
        "commands_executed": len(cmd_list),
        "return_code": rc,
        "status": status_label,
        "label": "normal",
    }
    if stderr_snippet:
        record["error_note"] = stderr_snippet
    _append_ground_truth(record)
    return record


# ==============================================================================
# 4. DAEMON LOOP & CLI ENTRYPOINT (--dry-run-plan, --run-session-now)
# ==============================================================================

_STOP_EVENT = threading.Event()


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

        # Susun jadwal baru saat startup (Mid-Day Aware) atau setiap lewat pukul 00:05 lokal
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
                    f"   -> {s.scheduled_local.strftime('%H:%M:%S')} | {s.username:10s} | "
                    f"{s.time_context:22s} | wfs={','.join(s.workflows)} | est={s.target_duration_min}m",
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
                name=f"sim-{due.username}",
                daemon=True,
            )
            th.start()
            active_threads.append(th)

        active_threads = [t for t in active_threads if t.is_alive()]

        # Hitung waktu tidur hemat CPU sampai event berikutnya atau pergantian hari pukul 00:05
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
    base_seed = seed if seed is not None else 20261216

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
            print(f"\n=== Rencana Jadwal Linux {day.isoformat()} ({day.strftime('%A')}{hol_tag}{note}) · {len(sched)} sesi ===")
            for s in sched:
                print(
                    f"  {s.scheduled_local.strftime('%H:%M:%S')} | {s.username:10s} ({s.profile:19s}) | "
                    f"{s.time_context:22s} | wfs={','.join(s.workflows):11s} | est={s.target_duration_min}m"
                )
        for s in sched:
            ctx_counts[s.time_context] = ctx_counts.get(s.time_context, 0) + 1
            per_user_sessions[s.username].append(s)

    print(f"\n=== Ringkasan Distribusi Long-Tail Linux ({days} Hari · Total {total_sessions} Sesi) ===")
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
            f"  - {uname:10s} ({USER_PROFILES[uname]:19s}): {len(ulist):2d} sesi "
            f"[biz={u_biz:2d}, ot={u_ot:2d}, late={u_ln:2d}, wknd={u_wk:2d}] | "
            f"est_1h_windows={est_win:2d} [{mature_tag}]"
        )


def infer_time_context(dt_local: datetime) -> str:
    if is_holiday_or_weekend(dt_local.date()):
        return "weekend"
    hr = dt_local.hour + dt_local.minute / 60.0
    if 8.0 <= hr < 17.5:
        return "business_hours"
    if 17.5 <= hr < 22.0:
        return "evening_overtime"
    return "late_night_maintenance"


def main() -> int:
    parser = argparse.ArgumentParser(description="UEBA Linux Normal Activity Daemon Opsi 1 (CMU GHOSTS 24/7)")
    parser.add_argument("--dry-run-plan", action="store_true", help="Cetak simulasi jadwal harian tanpa mengeksekusi SSH")
    parser.add_argument("--days", type=int, default=1, help="Jumlah hari untuk simulasi --dry-run-plan (mis. 14)")
    parser.add_argument("--seed", type=int, default=None, help="Random seed opsional untuk reproduktifitas --dry-run-plan")
    parser.add_argument("--start-time", type=str, default=None, help="Simulasi jam mulai HH:MM untuk menguji Mid-Day Aware planner (mis. 14:00)")
    parser.add_argument("--run-session-now", action="store_true", help="Jalankan 1 sesi instan via SSH loopback")
    parser.add_argument("--user", choices=sorted(USER_PROFILES.keys()), default="lin_user01", help="Akun target --run-session-now")
    parser.add_argument("--daemon", action="store_true", help="Jalankan mode daemon kontinu 24/7 (perilaku default layanan systemd)")
    parser.add_argument("--fast", action="store_true", help="Mode cepat untuk pengujian sensor (jeda 1-4 detik)")
    args = parser.parse_args()

    if args.dry_run_plan:
        print_dry_run_plan(days=args.days, seed=args.seed, start_time=args.start_time)
        return 0

    if args.run_session_now:
        now_local = datetime.now(get_local_tz())
        ctx = infer_time_context(now_local)
        prof = USER_PROFILES[args.user]
        wfs = select_workflows_for_session(args.user, prof, ctx, random.Random())
        sess = PlannedSession(
            session_id=f"sess-manual-{now_local.strftime('%Y%m%d%H%M%S')}-{args.user}",
            username=args.user,
            profile=prof,
            scheduled_local=now_local,
            time_context=ctx,
            workflows=wfs,
            target_duration_min=2 if args.fast else 20,
        )
        print(f"[RUN-NOW] Menjalankan sesi {sess.session_id} ({sess.username}, workflows={sess.workflows}, fast={args.fast})...", flush=True)
        res = execute_ssh_session(sess, fast_mode=args.fast)
        print(json.dumps(res, indent=2, ensure_ascii=False), flush=True)
        return 0 if res.get("return_code", 1) == 0 else 1

    _run_daemon_loop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
