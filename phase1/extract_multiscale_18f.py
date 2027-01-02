"""
PRIORITAS 1 (v3.0): Ekstraktor Offline Multi-Scale Time Window (15m, 30m, 60m)
=============================================================================
Membaca arsip mentah Wazuh (`*.json.gz` / `*.json`) secara read-only tanpa mengubah
checksum SHA-256 sumber, menggunakan ulang parser & filter anti-false-positive milik
`collector.collector_wazuh.CrossOSCollector` (0 training-serving skew), lalu
menghasilkan dataset kontrak tepat 18 fitur per OS (`LinuxFeaturesInput` &
`WindowsV3FeaturesInput`) lengkap dengan pelabelan otomatis `normal_sessions.jsonl*`
dan `attack_sessions.jsonl*`.
"""

from __future__ import annotations

import argparse
from datetime import datetime, timedelta, timezone
import gzip
import hashlib
import json
import re
import sys
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple

import pandas as pd

SYSTEM_ROOT = Path(__file__).resolve().parents[1]
if str(SYSTEM_ROOT) not in sys.path:
    sys.path.insert(0, str(SYSTEM_ROOT))

from backend.schemas import LinuxFeaturesInput, WindowsV3FeaturesInput
from collector.collector_wazuh import (
    CrossOSCollector,
    DEFAULT_RULES_PATH,
    LOCAL_TZ,
    UNAUTHENTICATED_USER,
    UNAUTHENTICATED_WIN_USER,
    WindowBucket,
)

DEFAULT_RAW_DIR = SYSTEM_ROOT / "datasets" / "offline_v3" / "raw_manager" / "wazuh_archives"
DEFAULT_GT_DIR = SYSTEM_ROOT / "datasets" / "offline_v3" / "ground_truth"
DEFAULT_OUT_DIR = SYSTEM_ROOT / "datasets" / "offline_v3" / "extracted"
DEFAULT_EXCLUDE_USERS = {"lin-azure-01", "uid_1000", "azureuser", "vboxuser", "winadmin"}

MONTH_MAP = {
    "jan": 1, "feb": 2, "mar": 3, "apr": 4, "may": 5, "jun": 6,
    "jul": 7, "aug": 8, "sep": 9, "oct": 10, "nov": 11, "dec": 12,
}

LINUX_18F_COLUMNS = [k for k, fld in LinuxFeaturesInput.model_fields.items() if not fld.exclude]
WINDOWS_V3_18F_COLUMNS = [k for k, fld in WindowsV3FeaturesInput.model_fields.items() if not fld.exclude]
assert len(LINUX_18F_COLUMNS) == 18 and len(WINDOWS_V3_18F_COLUMNS) == 18


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def parse_iso_utc(raw: Any) -> Optional[datetime]:
    if not raw:
        return None
    try:
        s = str(raw).strip().replace("Z", "+00:00")
        s = re.sub(r"([+-]\d{2})(\d{2})$", r"\1:\2", s)
        dt = datetime.fromisoformat(s)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except Exception:
        return None


def _archive_sort_key(path: Path) -> Tuple[int, int, int, str]:
    parts = [p.lower() for p in path.parts]
    year = 0
    month = 0
    for p in parts:
        if re.fullmatch(r"20\d{2}", p):
            year = int(p)
        elif p in MONTH_MAP:
            month = MONTH_MAP[p]
    m_day = re.search(r"-(\d{1,2})\.json", path.name.lower())
    day = int(m_day.group(1)) if m_day else 0
    return (year, month, day, path.name.lower())


def discover_archive_files(raw_dir: Path) -> List[Path]:
    if raw_dir.is_file():
        return [raw_dir]
    files = [
        p for p in raw_dir.rglob("*")
        if p.is_file() and (p.name.endswith(".json.gz") or p.name.endswith(".json"))
    ]
    return sorted(files, key=_archive_sort_key)


def _iter_text_lines(path: Path) -> Iterable[str]:
    if path.name.endswith(".gz"):
        with gzip.open(path, "rt", encoding="utf-8", errors="replace") as gf:
            for line in gf:
                yield line
    else:
        with open(path, "rt", encoding="utf-8", errors="replace") as tf:
            for line in tf:
                yield line


def load_ground_truth_sessions(gt_dir: Optional[Path]) -> Dict[str, List[Dict[str, Any]]]:
    normal_sessions: List[Dict[str, Any]] = []
    attack_sessions: List[Dict[str, Any]] = []
    if gt_dir is None or not gt_dir.exists():
        return {"normal": normal_sessions, "attack": attack_sessions}

    for pattern, target in [("normal_sessions.jsonl*", normal_sessions), ("attack_sessions.jsonl*", attack_sessions)]:
        files = sorted(gt_dir.glob(pattern)) if gt_dir.is_dir() else []
        for fp in files:
            if not fp.is_file():
                continue
            for line in _iter_text_lines(fp):
                s = line.strip()
                if not s:
                    continue
                try:
                    rec = json.loads(s)
                except json.JSONDecodeError:
                    continue
                if target is normal_sessions:
                    status = str(rec.get("status") or "").strip().lower()
                    if status in {"partial_error", "failed", "error"}:
                        continue
                start_dt = parse_iso_utc(rec.get("start_utc"))
                end_dt = parse_iso_utc(rec.get("end_utc")) or start_dt
                if start_dt is None or end_dt is None:
                    continue
                user_val = str(rec.get("user_id") or rec.get("username") or "").strip().lower()
                agent_val = str(rec.get("agent_id") or "").strip()
                if not user_val or not agent_val:
                    continue
                target.append({
                    "agent_id": agent_val,
                    "user_id": user_val,
                    "session_id": str(rec.get("session_id") or ""),
                    "time_context": str(rec.get("time_context") or ""),
                    "scenario_id": str(rec.get("scenario_id") or ""),
                    "split_role": str(rec.get("split_role") or ""),
                    "is_zero_day": bool(rec.get("is_zero_day", False)),
                    "start_utc": start_dt,
                    # Toleransi 90 detik agar event auditd/syslog yang terlambat flush tetap tertaut
                    "end_utc": end_dt + timedelta(seconds=90),
                })
    return {"normal": normal_sessions, "attack": attack_sessions}


def match_ground_truth(
    agent_id: str,
    user_id: str,
    win_start_local: str,
    win_end_local: str,
    gt_sessions: Dict[str, List[Dict[str, Any]]],
) -> Dict[str, Any]:
    w_start = parse_iso_utc(win_start_local)
    w_end = parse_iso_utc(win_end_local)
    if w_start is None or w_end is None:
        return {
            "ground_truth_status": "invalid_window",
            "is_anomaly": 0,
            "scenario_id": "",
            "split_role": "unmatched",
            "is_zero_day": False,
            "matched_session_ids": [],
            "matched_time_context": "",
        }

    if user_id in {UNAUTHENTICATED_USER, UNAUTHENTICATED_WIN_USER}:
        return {
            "ground_truth_status": "unauthenticated_noise",
            "is_anomaly": 0,
            "scenario_id": "",
            "split_role": "noise",
            "is_zero_day": False,
            "matched_session_ids": [],
            "matched_time_context": "",
        }

    def _find_overlaps(items: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        hits = []
        for it in items:
            if it["agent_id"] != agent_id or it["user_id"] != user_id:
                continue
            if it["start_utc"] < w_end and it["end_utc"] >= w_start:
                hits.append(it)
        return hits

    atk_hits = _find_overlaps(gt_sessions["attack"])
    if atk_hits:
        def _is_benign_control(hit: Dict[str, Any]) -> bool:
            sc_low = str(hit.get("scenario_id") or "").strip().lower()
            sr_low = str(hit.get("split_role") or "").strip().lower()
            return ("benign" in sc_low) or (sr_low == "normal_test")

        real_atk_hits = [h for h in atk_hits if not _is_benign_control(h)]
        if not real_atk_hits:
            # Kontrol negatif (mis. Scenario_C-benign / split_role=normal_test): WAJIB is_anomaly=0
            scenarios = sorted({h["scenario_id"] for h in atk_hits if h["scenario_id"]})
            return {
                "ground_truth_status": "normal_matched",
                "is_anomaly": 0,
                "scenario_id": "|".join(scenarios) if scenarios else "benign_control",
                "split_role": "normal_test",
                "is_zero_day": False,
                "matched_session_ids": [h["session_id"] for h in atk_hits if h["session_id"]],
                "matched_time_context": atk_hits[0]["time_context"],
            }

        scenarios = sorted({h["scenario_id"] for h in real_atk_hits if h["scenario_id"]})
        is_zd = any(h["is_zero_day"] for h in real_atk_hits) or any("Scenario_D" in s or "D_" in s for s in scenarios)
        roles = [h["split_role"] for h in real_atk_hits if h["split_role"]]
        if is_zd:
            split_role = "test_zero_day"
        elif "xgb_train" in roles:
            split_role = "train"
        else:
            split_role = roles[0] if roles else "test_known"
        return {
            "ground_truth_status": "attack_matched",
            "is_anomaly": 1,
            "scenario_id": "|".join(scenarios) if scenarios else "attack",
            "split_role": split_role,
            "is_zero_day": is_zd,
            "matched_session_ids": [h["session_id"] for h in real_atk_hits if h["session_id"]],
            "matched_time_context": real_atk_hits[0]["time_context"],
        }

    norm_hits = _find_overlaps(gt_sessions["normal"])
    if norm_hits:
        contexts = sorted({h["time_context"] for h in norm_hits if h["time_context"]})
        return {
            "ground_truth_status": "normal_matched",
            "is_anomaly": 0,
            "scenario_id": "",
            "split_role": "normal",
            "is_zero_day": False,
            "matched_session_ids": [h["session_id"] for h in norm_hits if h["session_id"]],
            "matched_time_context": "|".join(contexts),
        }

    return {
        "ground_truth_status": "unmatched_background",
        "is_anomaly": 0,
        "scenario_id": "",
        "split_role": "background",
        "is_zero_day": False,
        "matched_session_ids": [],
        "matched_time_context": "",
    }


class OfflineMultiScaleCollector(CrossOSCollector):
    """Subkelas read-only untuk agregasi offline berjendela 15m/30m/60m tanpa mengubah state produksi."""

    def __init__(
        self,
        window_minutes: int,
        gt_sessions: Dict[str, List[Dict[str, Any]]],
        agent_filter: Optional[Set[str]] = None,
        exclude_users: Optional[Set[str]] = None,
        rules_path: Path = DEFAULT_RULES_PATH,
    ) -> None:
        if window_minutes not in {15, 30, 60}:
            raise ValueError(f"window_minutes harus 15, 30, atau 60 (diterima: {window_minutes})")
        self.window_minutes = int(window_minutes)
        self.gt_sessions = gt_sessions
        self.agent_filter = set(agent_filter) if agent_filter else None
        self._max_slot_start: Optional[datetime] = None
        self.finalized_rows: Dict[str, List[Dict[str, Any]]] = {"linux": [], "windows": []}

        super().__init__(
            state_path=SYSTEM_ROOT / "datasets" / "offline_v3" / ".unused_state.json",
            exclude_users=exclude_users if exclude_users is not None else DEFAULT_EXCLUDE_USERS,
            rules_path=rules_path,
        )

    def _load_state(self) -> Dict[str, Any]:
        return self._default_state()

    def save_state(self) -> None:
        return None

    def _get_bucket(self, agent_id: str, os_type: str, user_id: str, dt_local: datetime) -> WindowBucket:
        floored_min = (dt_local.minute // self.window_minutes) * self.window_minutes
        slot_start = dt_local.replace(minute=floored_min, second=0, microsecond=0)
        slot_end = slot_start + timedelta(minutes=self.window_minutes)

        if self._max_slot_start is None or slot_start > self._max_slot_start:
            self._max_slot_start = slot_start
            self.flush_closed_buckets(cutoff_dt=slot_start - timedelta(minutes=3))

        win_start = slot_start.isoformat()
        win_end = slot_end.isoformat()
        bkey = f"{agent_id}::{os_type}::{user_id}::{win_start}"
        if bkey not in self.open_buckets:
            from collector.collector_wazuh import resolve_entity_profile

            prof_name, prof_src = resolve_entity_profile(
                os_type, user_id, agent_id=agent_id, entity_roles=self.entity_roles
            )
            self.open_buckets[bkey] = WindowBucket(
                agent_id=agent_id,
                os_type=os_type,
                user_id=user_id,
                window_start=win_start,
                window_end=win_end,
                profile_baseline=prof_name,
                profile_source=prof_src,
            )
        return self.open_buckets[bkey]

    def ingest_line(self, raw_line: str) -> bool:
        if self.agent_filter is not None:
            # Cek filter agent ringan sebelum parsing penuh bila perlu, tetap aman lewat parent
            pass
        return super().ingest_line(raw_line)

    def flush_closed_buckets(self, cutoff_dt: Optional[datetime] = None) -> int:
        ready: List[str] = []
        for bkey, bucket in sorted(self.open_buckets.items(), key=lambda kv: kv[1].window_start):
            if cutoff_dt is None:
                ready.append(bkey)
            else:
                win_end_dt = datetime.fromisoformat(bucket.window_end)
                if win_end_dt <= cutoff_dt:
                    ready.append(bkey)

        count = 0
        for bkey in ready:
            bucket = self.open_buckets.pop(bkey)
            if self.agent_filter and bucket.agent_id not in self.agent_filter:
                self.state.get("open_bucket_meta", {}).pop(self._bucket_meta_key(bucket), None)
                continue

            payload, new_vocab = self.build_evaluate_payload(bucket)
            gt_info = match_ground_truth(
                bucket.agent_id,
                bucket.user_id,
                bucket.window_start,
                bucket.window_end,
                self.gt_sessions,
            )

            model_cls = LinuxFeaturesInput if bucket.os_type == "linux" else WindowsV3FeaturesInput
            validated = model_cls.model_validate(payload["features"])
            feats_clean = validated.model_dump()

            is_clean = (
                gt_info["is_anomaly"] == 0
                and bucket.user_id not in {UNAUTHENTICATED_USER, UNAUTHENTICATED_WIN_USER}
            )
            self._update_entity_profile_after_finalize(bucket, new_vocab, is_clean=is_clean)
            self.state.get("open_bucket_meta", {}).pop(self._bucket_meta_key(bucket), None)

            forensic = payload["forensic_evidence"]
            row: Dict[str, Any] = {
                "window_start": bucket.window_start,
                "window_end": bucket.window_end,
                "window_minutes": self.window_minutes,
                "agent_id": bucket.agent_id,
                "os_type": bucket.os_type,
                "user_id": bucket.user_id,
                "profile_baseline": bucket.profile_baseline,
                "profile_source": payload["profile_source"],
                "ground_truth_status": gt_info["ground_truth_status"],
                "is_anomaly": gt_info["is_anomaly"],
                "scenario_id": gt_info["scenario_id"],
                "split_role": gt_info["split_role"],
                "is_zero_day": gt_info["is_zero_day"],
                "matched_session_ids": json.dumps(gt_info["matched_session_ids"], ensure_ascii=False),
                "matched_time_context": gt_info["matched_time_context"],
            }
            row.update(feats_clean)
            row["sample_command_lines"] = json.dumps(forensic["sample_command_lines"], ensure_ascii=False)
            row["triggered_wazuh_rules"] = json.dumps(forensic["triggered_wazuh_rules"], ensure_ascii=False)
            self.finalized_rows[bucket.os_type].append(row)
            count += 1
        return count


def extract_scale(
    archive_files: Sequence[Path],
    gt_sessions: Dict[str, List[Dict[str, Any]]],
    window_minutes: int,
    out_dir: Path,
    agent_filter: Optional[Set[str]] = None,
    exclude_users: Optional[Set[str]] = None,
) -> Dict[str, Any]:
    collector = OfflineMultiScaleCollector(
        window_minutes=window_minutes,
        gt_sessions=gt_sessions,
        agent_filter=agent_filter,
        exclude_users=exclude_users,
    )

    lines_read = 0
    events_ingested = 0
    for fp in archive_files:
        for line in _iter_text_lines(fp):
            lines_read += 1
            if collector.ingest_line(line):
                events_ingested += 1
    collector.flush_closed_buckets(cutoff_dt=None)

    out_dir.mkdir(parents=True, exist_ok=True)
    summary: Dict[str, Any] = {
        "window_minutes": window_minutes,
        "lines_read": lines_read,
        "events_ingested": events_ingested,
        "outputs": {},
    }

    for os_key, fname, feat_cols in [
        ("linux", f"linux_18f_{window_minutes}m.csv", LINUX_18F_COLUMNS),
        ("windows", f"windows_v3_18f_{window_minutes}m.csv", WINDOWS_V3_18F_COLUMNS),
    ]:
        rows = collector.finalized_rows[os_key]
        out_path = out_dir / fname
        meta_cols = [
            "window_start", "window_end", "window_minutes", "agent_id", "os_type", "user_id",
            "profile_baseline", "profile_source", "ground_truth_status", "is_anomaly",
            "scenario_id", "split_role", "is_zero_day", "matched_session_ids", "matched_time_context",
        ]
        all_cols = meta_cols + feat_cols + ["sample_command_lines", "triggered_wazuh_rules"]
        df = pd.DataFrame(rows, columns=all_cols) if rows else pd.DataFrame(columns=all_cols)
        if not df.empty:
            df = df.sort_values(["agent_id", "window_start", "user_id"]).reset_index(drop=True)
        df.to_csv(out_path, index=False)

        gt_counts = df["ground_truth_status"].value_counts().to_dict() if not df.empty else {}
        agent_counts = df["agent_id"].value_counts().to_dict() if not df.empty else {}
        summary["outputs"][os_key] = {
            "csv_path": str(out_path),
            "rows": int(len(df)),
            "sha256": sha256_file(out_path),
            "ground_truth_breakdown": {str(k): int(v) for k, v in gt_counts.items()},
            "agent_breakdown": {str(k): int(v) for k, v in agent_counts.items()},
        }
    return summary


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Ekstraktor Offline Multi-Scale 18F (15m / 30m / 60m) UEBA Sentinel v3.0"
    )
    parser.add_argument("--archives-dir", type=Path, default=DEFAULT_RAW_DIR, help="Direktori/berkas *.json.gz Wazuh.")
    parser.add_argument("--ground-truth-dir", type=Path, default=DEFAULT_GT_DIR, help="Direktori normal/attack_sessions.jsonl*.")
    parser.add_argument("--out-dir", type=Path, default=DEFAULT_OUT_DIR, help="Direktori keluaran CSV multi-scale.")
    parser.add_argument("--window-minutes", type=int, choices=[15, 30, 60], default=60, help="Ukuran jendela bila tidak --all-scales.")
    parser.add_argument("--all-scales", action="store_true", help="Ekstrak sekaligus ketiga skala: 15m, 30m, dan 60m.")
    parser.add_argument("--agents", type=str, default="", help="Opsional: filter nama agent dipisah koma (mis. LIN-AZURE-01).")
    parser.add_argument(
        "--exclude-users",
        type=str,
        default=",".join(sorted(DEFAULT_EXCLUDE_USERS)),
        help="Daftar akun yang diabaikan dipisah koma.",
    )
    args = parser.parse_args()

    archive_files = discover_archive_files(args.archives_dir)
    if not archive_files:
        print(f"[ERROR] Tidak ditemukan berkas .json/.json.gz di {args.archives_dir}", file=sys.stderr)
        return 1

    gt_sessions = load_ground_truth_sessions(args.ground_truth_dir)
    agent_filter = {a.strip() for a in args.agents.split(",") if a.strip()} or None
    exclude_users = {u.strip().lower() for u in args.exclude_users.split(",") if u.strip()}
    scales = [15, 30, 60] if args.all_scales else [args.window_minutes]

    source_hashes = {fp.name: sha256_file(fp) for fp in archive_files}
    print(f"[INIT] Arsip ditemukan: {len(archive_files)} file | Ground Truth: normal={len(gt_sessions['normal'])}, attack={len(gt_sessions['attack'])}")

    manifest: Dict[str, Any] = {
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "archives_dir": str(args.archives_dir),
        "ground_truth_dir": str(args.ground_truth_dir),
        "ground_truth_sessions": {
            "normal_sessions": len(gt_sessions["normal"]),
            "attack_sessions": len(gt_sessions["attack"]),
        },
        "source_archives_sha256": source_hashes,
        "scales": {},
    }

    for sc in scales:
        print(f"[RUN] Mengekstrak skala {sc} menit...")
        res = extract_scale(
            archive_files=archive_files,
            gt_sessions=gt_sessions,
            window_minutes=sc,
            out_dir=args.out_dir,
            agent_filter=agent_filter,
            exclude_users=exclude_users,
        )
        manifest["scales"][f"{sc}m"] = res
        print(
            f"  -> {sc}m selesai: lines={res['lines_read']}, events={res['events_ingested']}, "
            f"linux_rows={res['outputs']['linux']['rows']}, windows_rows={res['outputs']['windows']['rows']}"
        )

    manifest_path = args.out_dir / "extraction_manifest.json"
    manifest_path.write_text(json.dumps(manifest, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"[DONE] Manifest disimpan ke {manifest_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
