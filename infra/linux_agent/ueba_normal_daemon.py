#!/usr/bin/env python3
"""
Simulator Aktivitas Normal 24/7 Berbasis CMU SEI GHOSTS & Daily Stochastic Planner.
Target Endpoint : LIN-AZURE-01 (1 GB RAM) & LIN-NEW-02 (Mode --run-session-now)
Karakteristik   :
  - Hanya menggunakan Python Standard Library (RAM residen ~10-13 MB, nol tight loop).
  - Session-Based SSH Loopback (1 koneksi SSH publickey per sesi -> auid>=1000 & ssh_logon_count=1).
  - Logical Workflow Chains (WF-1..WF-3 per persona, bukan acak perintah lepas).
  - Two-Scale Human Think-Time (10-45s intra-workflow, 120-360s antar-workflow).
  - Distribusi Long-Tail 24/7 (~75-85% jam kerja, ~10-15% sore, ~3-5% lembur dini hari sah, ~3-5% akhir pekan).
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


USER_PROFILES: Dict[str, str] = {
    "lin_user01": "Linux_Standard_User",
    "lin_user02": "Linux_Sudoer_Admin",
    "lin_user03": "Linux_Standard_User",
}

WEEKEND_PROB_BY_USER: Dict[str, float] = {
    "lin_user01": 0.05,
    "lin_user02": 0.20,
    "lin_user03": 0.10,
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


def _choose_workflows_for_context(time_context: str, rng: random.Random) -> List[str]:
    pool = ["WF-1", "WF-2", "WF-3"]
    if time_context in ("weekend", "late_night_maintenance"):
        count = rng.randint(1, 2)
    elif time_context == "evening_overtime":
        count = rng.randint(2, 3)
    else:
        count = rng.randint(2, 4)

    chosen: List[str] = []
    for i in range(count):
        if i < len(pool) and i == 0:
            chosen = list(rng.sample(pool, min(count, len(pool))))
        elif len(chosen) < count:
            chosen.append(rng.choice(pool))
    return chosen[:count]


# ==============================================================================
# 2. DAILY STOCHASTIC PLANNER (DISTRIBUSI LONG-TAIL 24/7 REALISTIS)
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
        prev_end = prev_dt + timedelta(minutes=prev_dur + 10)
        if dt_start >= prev_end and (dt_start - prev_dt).total_seconds() >= min_gap_min * 60:
            accepted.append((dt_start, ctx, dur))
    return accepted


def generate_daily_schedule(
    target_day: date,
    now_local: Optional[datetime] = None,
    seed: Optional[int] = None,
) -> List[PlannedSession]:
    """
    Menghasilkan jadwal stokastik untuk 1 hari (independen per user, long-tail distribution):
    - Senin-Jumat:
        * Jam kerja utama (08:05-11:25 & 13:05-16:25) : ~75-85% total sesi (jam makan siang 12:00-13:00 sepi)
        * Lembur sore/malam (17:30-21:00)            : ~15% per user/hari
        * Larut malam / dini hari sah (00:20-02:05 / 22:30-23:45) : ~4% per user/hari (~1-2 kali per 14 hari)
    - Sabtu-Minggu:
        * Probabilitas per user (lin_user02=20%, lin_user03=10%, lin_user01=5%), maksimal 1 sesi cek 10-15 menit.
    """
    tz = get_local_tz()
    rng = random.Random(seed if seed is not None else int(target_day.strftime("%Y%m%d")) ^ random.SystemRandom().randint(1, 10**6))
    is_weekend = target_day.weekday() >= 5
    planned: List[PlannedSession] = []

    for username, profile in USER_PROFILES.items():
        slots: List[Tuple[datetime, str, int]] = []

        if is_weekend:
            if rng.random() < WEEKEND_PROB_BY_USER[username]:
                dt_wk = _random_dt_between(target_day, (9, 30), (15, 45), tz, rng)
                slots.append((dt_wk, "weekend", rng.randint(10, 15)))
        else:
            # 1. Jam kerja utama: santai (1-2 sesi: 30%), normal (2 sesi: 45%), sibuk (3 sesi: 25%)
            roll = rng.random()
            if roll < 0.30:
                n_biz = rng.choice([1, 2])
            elif roll < 0.75:
                n_biz = 2
            else:
                n_biz = rng.choice([3, 4])

            morning_slots = [(8, 5), (11, 15)]
            afternoon_slots = [(13, 5), (16, 15)]
            for idx in range(n_biz):
                # Sebar seimbang antara sesi pagi & sesi sore (hindari jam makan siang 12:00-13:00)
                if idx == 0:
                    dt_b = _random_dt_between(target_day, morning_slots[0], morning_slots[1], tz, rng)
                elif idx == 1:
                    dt_b = _random_dt_between(target_day, afternoon_slots[0], afternoon_slots[1], tz, rng)
                elif rng.random() < 0.45:
                    dt_b = _random_dt_between(target_day, morning_slots[0], morning_slots[1], tz, rng)
                else:
                    dt_b = _random_dt_between(target_day, afternoon_slots[0], afternoon_slots[1], tz, rng)
                slots.append((dt_b, "business_hours", rng.randint(18, 36)))

            # 2. Lembur sore / malam (17:30-21:00) ~10-15% dari total sesi (~20-22% peluang/user/hari kerja)
            if rng.random() < 0.22:
                dt_ev = _random_dt_between(target_day, (17, 30), (20, 50), tz, rng)
                slots.append((dt_ev, "evening_overtime", rng.randint(15, 28)))

            # 3. Larut malam / maintenance dini hari sah ~4.5% per user/hari (~1-2x per 14 hari)
            if rng.random() < 0.045:
                if rng.random() < 0.55:
                    dt_ln = _random_dt_between(target_day, (22, 30), (23, 45), tz, rng)
                else:
                    dt_ln = _random_dt_between(target_day, (0, 20), (2, 10), tz, rng)
                slots.append((dt_ln, "late_night_maintenance", rng.randint(12, 22)))

        spaced = _ensure_min_spacing(slots)
        for dt_start, ctx, dur_min in spaced:
            if now_local is not None and dt_start <= now_local:
                continue
            wfs = _choose_workflows_for_context(ctx, rng)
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
    menerapkan Two-Scale Human Think-Time:
      - Intra-workflow : 10-45 detik (fast mode: 1-2 detik)
      - Antar-workflow : 120-360 detik (fast mode: 2-4 detik)
    """
    r = rng or random.Random()
    local_day = session.scheduled_local.date()
    lines: List[str] = ["set -e"]
    executed_cmds: List[str] = []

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
            lines.append(cmd)
            executed_cmds.append(cmd)
            if st_idx < len(steps) - 1:
                delay_s = r.randint(*intra_range)
                lines.append(f"sleep {delay_s}")
        if wf_idx < len(session.workflows) - 1:
            gap_s = r.randint(*inter_range)
            lines.append(f"sleep {gap_s}")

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

    def _handle_sig(_signum, _frame):
        _STOP_EVENT.set()

    signal.signal(signal.SIGTERM, _handle_sig)
    signal.signal(signal.SIGINT, _handle_sig)

    while not _STOP_EVENT.is_set():
        now_local = datetime.now(tz)
        today = now_local.date()

        # Susun jadwal baru saat startup atau setiap lewat pukul 00:05 lokal
        if planned_date != today and (planned_date is None or now_local.time() >= dtime(0, 5)):
            day_queue = generate_daily_schedule(today, now_local=now_local)
            planned_date = today
            print(
                f"[PLANNER {now_local.strftime('%F %T')}] Jadwal {today.isoformat()} siap: {len(day_queue)} sesi.",
                flush=True,
            )

        while day_queue and day_queue[0].scheduled_local <= datetime.now(tz) and not _STOP_EVENT.is_set():
            due = day_queue.pop(0)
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


def print_dry_run_plan(days: int = 1, seed: Optional[int] = None) -> None:
    tz = get_local_tz()
    start_day = datetime.now(tz).date()
    ctx_counts: Dict[str, int] = {
        "business_hours": 0,
        "evening_overtime": 0,
        "late_night_maintenance": 0,
        "weekend": 0,
    }
    total_sessions = 0
    base_seed = seed if seed is not None else 20261206

    for d_off in range(max(1, days)):
        day = start_day + timedelta(days=d_off)
        sched = generate_daily_schedule(day, now_local=None, seed=base_seed + d_off)
        total_sessions += len(sched)
        if days == 1 or d_off < 3:
            print(f"\n=== Rencana Jadwal {day.isoformat()} ({day.strftime('%A')}) · {len(sched)} sesi ===")
            for s in sched:
                print(
                    f"  {s.scheduled_local.strftime('%H:%M:%S')} | {s.username:10s} | "
                    f"{s.time_context:22s} | wfs={','.join(s.workflows)} | est={s.target_duration_min}m"
                )
        for s in sched:
            ctx_counts[s.time_context] = ctx_counts.get(s.time_context, 0) + 1

    print(f"\n=== Ringkasan Distribusi Long-Tail ({days} Hari · Total {total_sessions} Sesi) ===")
    for k, cnt in ctx_counts.items():
        pct = (cnt / total_sessions * 100.0) if total_sessions else 0.0
        print(f"  - {k:24s}: {cnt:3d} sesi ({pct:5.1f}%)")


def infer_time_context(dt_local: datetime) -> str:
    if dt_local.weekday() >= 5:
        return "weekend"
    hr = dt_local.hour + dt_local.minute / 60.0
    if 8.0 <= hr < 17.5:
        return "business_hours"
    if 17.5 <= hr < 22.0:
        return "evening_overtime"
    return "late_night_maintenance"


def main() -> int:
    parser = argparse.ArgumentParser(description="UEBA Linux Normal Activity Daemon (CMU GHOSTS 24/7)")
    parser.add_argument("--dry-run-plan", action="store_true", help="Cetak simulasi jadwal harian tanpa mengeksekusi SSH")
    parser.add_argument("--days", type=int, default=1, help="Jumlah hari untuk simulasi --dry-run-plan (mis. 14)")
    parser.add_argument("--seed", type=int, default=None, help="Random seed opsional untuk reproduktifitas --dry-run-plan")
    parser.add_argument("--run-session-now", action="store_true", help="Jalankan 1 sesi instan via SSH loopback")
    parser.add_argument("--user", choices=sorted(USER_PROFILES.keys()), default="lin_user01", help="Akun target --run-session-now")
    parser.add_argument("--fast", action="store_true", help="Mode cepat untuk pengujian sensor (jeda 1-4 detik)")
    args = parser.parse_args()

    if args.dry_run_plan:
        print_dry_run_plan(days=args.days, seed=args.seed)
        return 0

    if args.run_session_now:
        now_local = datetime.now(get_local_tz())
        ctx = infer_time_context(now_local)
        wfs = _choose_workflows_for_context(ctx, random.Random())
        sess = PlannedSession(
            session_id=f"sess-manual-{now_local.strftime('%Y%m%d%H%M%S')}-{args.user}",
            username=args.user,
            profile=USER_PROFILES[args.user],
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
