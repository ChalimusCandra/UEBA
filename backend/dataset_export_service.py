"""
Pipeline Ekspor Dataset ML ke Google Colab (Jalur B & C — Zero-RAM Streaming).
- Memisahkan skema 18F (`linux`, `windows_v3`) vs legacy 16F (`windows`) secara ketat.
- Menghitung split kronologis 70/30 bebas temporal leakage lewat pre-query COUNT(*) + cutoff_ts.
- Menyediakan `ml_ott_store` terisolasi dari `deploy_token_store` untuk unduhan native & Colab !curl.
"""

from __future__ import annotations

import asyncio
import csv
from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import io
import json
import math
import os
from pathlib import Path
import secrets
import sqlite3
import tempfile
import threading
import time
from typing import Any, Dict, Iterator, List, Literal, Optional, Sequence, Tuple
import zipfile

from backend.rules_registry import rules_registry
from backend.schemas import LinuxFeaturesInput, WindowsFeaturesInput, WindowsV3FeaturesInput

SYSTEM_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_BACKUP_DIR = Path(os.getenv("UEBA_BACKUP_DIR", "/var/backups/ueba-dataset"))
DEFAULT_BACKUP_LOG = Path(os.getenv("UEBA_BACKUP_LOG", "/var/log/ueba_archives_backup.log"))
ALLOWED_BACKUP_SUFFIXES = frozenset({".gz", ".sum", ".txt"})

DatasetOsType = Literal["linux", "windows_v3", "windows"]
ExportFormatType = Literal["csv", "zip"]

LINUX_18F_COLUMNS: List[str] = [k for k, f in LinuxFeaturesInput.model_fields.items() if not f.exclude]
WINDOWS_V3_18F_COLUMNS: List[str] = [k for k, f in WindowsV3FeaturesInput.model_fields.items() if not f.exclude]
WINDOWS_16F_COLUMNS: List[str] = [k for k, f in WindowsFeaturesInput.model_fields.items() if not f.exclude]

_SCHEMA_SPECS: Dict[str, Dict[str, Any]] = {
    "linux": {
        "db_os": "linux",
        "feature_schema": "v3.0_18f",
        "columns": LINUX_18F_COLUMNS,
        "required_keys": frozenset({"unseen_command_count", "exec_from_temp_or_obfuscated_count"}),
    },
    "windows_v3": {
        "db_os": "windows",
        "feature_schema": "v3.0_18f",
        "columns": WINDOWS_V3_18F_COLUMNS,
        "required_keys": frozenset({"encoded_or_lolbin_count", "unseen_process_count"}),
    },
    "windows": {
        "db_os": "windows",
        "feature_schema": "v2.5_16f",
        "columns": WINDOWS_16F_COLUMNS,
        "required_keys": frozenset({"calc_count", "creative_count"}),
    },
}

METADATA_COLUMNS: List[str] = [
    "evaluation_id",
    "agent_id",
    "os_type",
    "feature_schema",
    "user_id",
    "profile_baseline",
    "window_start",
    "window_end",
    "is_quarantined",
    "triage_status",
]
LABEL_SPLIT_COLUMNS: List[str] = [
    "label_hint",
    "is_verified_by_analyst",
    "suggested_split_role",
]
AUDIT_SCORE_COLUMNS: List[str] = [
    "prod_ensemble_score",
    "prod_severity_level",
    "prod_detection_source",
]

RAW_DOWNLOAD_LOCK = asyncio.Lock()


@dataclass(frozen=True)
class ExportFilterSpec:
    os_type: DatasetOsType = "linux"
    agent_id: Optional[str] = None
    only_clean: bool = False
    include_quarantined: bool = True
    include_seed: bool = False
    include_unauthenticated: bool = False
    include_raw_cli: bool = False
    start_date: Optional[str] = None
    end_date: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "os_type": self.os_type,
            "agent_id": self.agent_id,
            "only_clean": self.only_clean,
            "include_quarantined": self.include_quarantined,
            "include_seed": self.include_seed,
            "include_unauthenticated": self.include_unauthenticated,
            "include_raw_cli": self.include_raw_cli,
            "start_date": self.start_date,
            "end_date": self.end_date,
        }


class ExportTokenError(Exception):
    """Error validasi token OTT ML ekspor (menyertakan status_code HTTP yang sesuai)."""

    def __init__(self, status_code: int, detail: str):
        super().__init__(detail)
        self.status_code = status_code
        self.detail = detail


class OneTimeMLDownloadTokenStore:
    """Penyimpanan terisolasi untuk tiket OTT ekspor ML & raw backup (disimpan sebagai hash SHA-256)."""

    def __init__(self):
        self._lock = threading.RLock()
        self._tokens: Dict[str, Dict[str, Any]] = {}

    @staticmethod
    def _hash_token(raw_token: str) -> str:
        return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()

    def _cleanup_expired(self) -> None:
        now_ts = time.time()
        expired = [
            th
            for th, rec in self._tokens.items()
            if (now_ts > float(rec["expires_at_ts"]) and (rec["consumed"] or now_ts - float(rec["expires_at_ts"]) > 3600))
        ]
        for th in expired:
            self._tokens.pop(th, None)

    def create_token(
        self,
        *,
        purpose: Literal["ml_export", "raw_backup"],
        created_by: str,
        ttl_seconds: int,
        bound_params: Dict[str, Any],
    ) -> Dict[str, Any]:
        raw_token = f"ott_ml_{secrets.token_urlsafe(24)}"
        tok_hash = self._hash_token(raw_token)
        now_ts = time.time()
        exp_ts = now_ts + max(30, int(ttl_seconds))
        exp_iso = datetime.fromtimestamp(exp_ts, tz=timezone.utc).isoformat()
        record = {
            "token_hash": tok_hash,
            "purpose": purpose,
            "created_by": created_by,
            "bound_params": dict(bound_params),
            "created_at_ts": now_ts,
            "expires_at_ts": exp_ts,
            "expires_at_utc": exp_iso,
            "consumed": False,
            "consumed_at_utc": None,
        }
        with self._lock:
            self._cleanup_expired()
            self._tokens[tok_hash] = record
        return {
            "token": raw_token,
            "purpose": purpose,
            "expires_at_utc": exp_iso,
            "ttl_seconds": max(30, int(ttl_seconds)),
            "single_use": True,
            "bound_params": dict(bound_params),
        }

    def verify_and_consume(
        self,
        raw_token: str,
        *,
        expected_purpose: Literal["ml_export", "raw_backup"],
    ) -> Dict[str, Any]:
        clean = str(raw_token or "").strip()
        if not clean or not clean.startswith("ott_ml_"):
            raise ExportTokenError(401, "Unauthorized: Format token OTT ML tidak valid.")
        tok_hash = self._hash_token(clean)
        with self._lock:
            rec = self._tokens.get(tok_hash)
            if not rec:
                raise ExportTokenError(401, "Unauthorized: Token OTT ML tidak ditemukan atau telah kedaluwarsa.")
            if rec["purpose"] != expected_purpose:
                raise ExportTokenError(403, f"Forbidden: Token OTT ber-purpose '{rec['purpose']}' tidak diizinkan untuk endpoint ini.")
            if rec["consumed"]:
                raise ExportTokenError(410, "Gone: Token OTT ML bersifat sekali pakai dan sudah digunakan.")
            if time.time() > float(rec["expires_at_ts"]):
                raise ExportTokenError(401, "Unauthorized: Token OTT ML telah kedaluwarsa.")
            rec["consumed"] = True
            rec["consumed_at_utc"] = datetime.now(timezone.utc).isoformat()
            return dict(rec)


ml_ott_store = OneTimeMLDownloadTokenStore()


def get_schema_spec(os_type: str) -> Dict[str, Any]:
    key = str(os_type or "linux").strip().lower()
    if key not in _SCHEMA_SPECS:
        raise ValueError(f"os_type tidak didukung: {os_type!r}")
    return _SCHEMA_SPECS[key]


def build_export_csv_columns(os_type: str, include_raw_cli: bool = False) -> List[str]:
    spec = get_schema_spec(os_type)
    cols = list(METADATA_COLUMNS) + list(LABEL_SPLIT_COLUMNS) + list(spec["columns"]) + list(AUDIT_SCORE_COLUMNS)
    if include_raw_cli:
        cols.append("raw_cli_redacted")
    return cols


def classify_label_and_cleanliness(
    triage_status: Any,
    severity_level: Any,
    ensemble_score: Any,
    is_quarantined: Any,
) -> Tuple[Any, int, bool]:
    """Mengembalikan `(label_hint, is_verified_by_analyst, is_clean_row)` sesuai Subbab 4.2."""
    st = str(triage_status or "").strip().upper()
    sev = str(severity_level or "NORMAL").strip().upper()
    q = int(is_quarantined or 0)
    score = float(ensemble_score or 0.0)

    is_verified = 1 if st in {"CONFIRMED_TRUE", "CONFIRMED_COMPROMISE", "FALSE_POSITIVE", "BENIGN_ANOMALY"} else 0

    if st in {"CONFIRMED_TRUE", "CONFIRMED_COMPROMISE"}:
        return 1, is_verified, False

    if st in {"FALSE_POSITIVE", "BENIGN_ANOMALY", "AUTO_CLEARED"} or (sev == "NORMAL" and q == 0):
        # Baris berstatus NORMAL bersih atau dikonfirmasi FP/BENIGN aman dipakai pada split normal (bila tidak terkarantina)
        is_clean = (q == 0) or st in {"FALSE_POSITIVE", "BENIGN_ANOMALY"}
        return 0, is_verified, is_clean

    if score >= 65.0 or sev in {"NOTICE", "WARNING", "CRITICAL"} or q == 1:
        return "UNLABELED", is_verified, False

    return 0, is_verified, (q == 0)


def _open_readonly_db(db_path: Path) -> sqlite3.Connection:
    conn = sqlite3.connect(str(db_path), check_same_thread=False, timeout=15.0)
    conn.row_factory = sqlite3.Row
    return conn


def _row_matches_schema(features_json: str, spec: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    try:
        parsed = json.loads(features_json or "{}")
    except Exception:
        return None
    if not isinstance(parsed, dict):
        return None
    if not spec["required_keys"].issubset(parsed.keys()):
        return None
    return parsed


def _build_base_sql_where(filters: ExportFilterSpec) -> Tuple[str, List[Any]]:
    spec = get_schema_spec(filters.os_type)
    clauses: List[str] = ["e.os_type = ?"]
    params: List[Any] = [spec["db_os"]]

    if filters.agent_id and filters.agent_id.strip():
        clauses.append("e.agent_id = ?")
        params.append(filters.agent_id.strip())

    if not filters.include_seed:
        clauses.append("COALESCE(e.is_baseline_seed, 0) = 0")

    if not filters.include_quarantined:
        clauses.append("COALESCE(e.is_quarantined, 0) = 0")

    if filters.start_date and filters.start_date.strip():
        sd = filters.start_date.strip()
        if len(sd) == 10:
            clauses.append("substr(e.window_start, 1, 10) >= ?")
        else:
            clauses.append("e.window_start >= ?")
        params.append(sd)

    if filters.end_date and filters.end_date.strip():
        ed = filters.end_date.strip()
        if len(ed) == 10:
            clauses.append("substr(e.window_start, 1, 10) <= ?")
        else:
            clauses.append("e.window_start <= ?")
        params.append(ed)

    return " AND ".join(clauses), params


def _iter_filtered_rows(
    conn: sqlite3.Connection,
    filters: ExportFilterSpec,
    batch_size: int = 200,
) -> Iterator[sqlite3.Row]:
    where_sql, params = _build_base_sql_where(filters)
    cur = conn.execute(
        f"""
        SELECT
            e.evaluation_id,
            e.agent_id,
            e.os_type,
            e.user_id,
            COALESCE(u.profile_baseline, CASE WHEN e.os_type = 'linux' THEN 'Linux_Standard_User' ELSE 'General_Staff' END) AS profile_baseline,
            e.window_start,
            e.window_end,
            e.is_quarantined,
            e.triage_status,
            e.severity_level,
            e.ensemble_risk_score,
            e.detection_source,
            e.features_payload_json,
            e.forensic_evidence_json
        FROM telemetry_evaluations e
        LEFT JOIN users_profile u ON e.agent_id = u.agent_id AND e.user_id = u.user_id
        WHERE {where_sql}
        ORDER BY e.window_start ASC, e.agent_id ASC, e.user_id ASC;
        """,
        tuple(params),
    )
    try:
        while True:
            batch = cur.fetchmany(batch_size)
            if not batch:
                break
            for row in batch:
                yield row
    finally:
        cur.close()


def _precompute_manifest_and_cutoff(
    conn: sqlite3.Connection,
    filters: ExportFilterSpec,
) -> Dict[str, Any]:
    """Pre-pass streaming ringan (cursor.fetchmany(200)) untuk menghitung manifest & cutoff 70/30 tanpa Pandas."""
    spec = get_schema_spec(filters.os_type)
    skipped_schema_mismatch = 0
    excluded_unauthenticated = 0
    clean_timestamps: List[str] = []
    rows_total = 0
    quarantined_count = 0
    rows_per_user: Dict[str, int] = {}
    triage_counts: Dict[str, int] = {}
    label_counts: Dict[str, int] = {"0": 0, "1": 0, "UNLABELED": 0}
    min_ts: Optional[str] = None
    max_ts: Optional[str] = None

    for r in _iter_filtered_rows(conn, filters, batch_size=200):
        uid = str(r["user_id"] or "").strip()
        if not filters.include_unauthenticated and uid.lower().startswith("__unauthenticated_"):
            excluded_unauthenticated += 1
            continue

        feats = _row_matches_schema(str(r["features_payload_json"] or ""), spec)
        if feats is None:
            skipped_schema_mismatch += 1
            continue

        label_hint, _, is_clean = classify_label_and_cleanliness(
            r["triage_status"],
            r["severity_level"],
            r["ensemble_risk_score"],
            r["is_quarantined"],
        )
        if filters.only_clean and not is_clean:
            continue

        rows_total += 1
        ws = str(r["window_start"] or "")
        if min_ts is None or ws < min_ts:
            min_ts = ws
        if max_ts is None or ws > max_ts:
            max_ts = ws

        if int(r["is_quarantined"] or 0) == 1:
            quarantined_count += 1

        ent_key = f"{r['agent_id']}/{uid}"
        rows_per_user[ent_key] = rows_per_user.get(ent_key, 0) + 1

        st_key = str(r["triage_status"] or "UNREVIEWED").upper()
        triage_counts[st_key] = triage_counts.get(st_key, 0) + 1
        lbl_key = str(label_hint)
        label_counts[lbl_key] = label_counts.get(lbl_key, 0) + 1

        if is_clean:
            clean_timestamps.append(ws)

    n_clean = len(clean_timestamps)
    cutoff_ts: Optional[str] = None
    if n_clean >= 2:
        cutoff_idx = min(n_clean - 1, max(1, int(math.floor(n_clean * 0.70))))
        cutoff_ts = clean_timestamps[cutoff_idx]
    elif n_clean == 1:
        # Satu jendela bersih tetap diarahkan ke normal_train
        cutoff_ts = None

    est_bytes = max(256, rows_total * (360 if filters.include_raw_cli else 260))
    return {
        "os_type": filters.os_type,
        "feature_schema": spec["feature_schema"],
        "filters_applied": filters.to_dict(),
        "row_count_total": rows_total,
        "clean_row_count": n_clean,
        "quarantined_count": quarantined_count,
        "skipped_schema_mismatch_count": skipped_schema_mismatch,
        "excluded_unauthenticated_count": excluded_unauthenticated,
        "rows_per_user": rows_per_user,
        "triage_breakdown": triage_counts,
        "label_breakdown": label_counts,
        "date_range": {"min_window_start": min_ts, "max_window_start": max_ts},
        "cutoff_timestamp_70_30": cutoff_ts,
        "estimated_csv_bytes": est_bytes,
        "feature_columns": list(spec["columns"]),
    }


def compute_export_manifest(db_path: Path, filters: ExportFilterSpec) -> Dict[str, Any]:
    with _open_readonly_db(db_path) as conn:
        return _precompute_manifest_and_cutoff(conn, filters)


def _format_scrubbed_cli(forensic_json: str) -> str:
    try:
        parsed = json.loads(forensic_json or "{}")
    except Exception:
        parsed = {}
    if not isinstance(parsed, dict):
        parsed = {}
    scrubbed, _ = rules_registry.scrub_forensic_evidence(parsed)
    cmds = [str(c) for c in (scrubbed.get("sample_command_lines") or [])]
    return " | ".join(cmds)[:1500]


def _resolve_split_role(label_hint: Any, is_clean: bool, window_start: str, cutoff_ts: Optional[str]) -> str:
    if not is_clean or label_hint == 1 or label_hint == "UNLABELED":
        return "review_attack_split"
    if cutoff_ts is None or window_start < cutoff_ts:
        return "normal_train"
    return "normal_test"


def _build_csv_row(
    r: sqlite3.Row,
    feats: Dict[str, Any],
    spec: Dict[str, Any],
    filters: ExportFilterSpec,
    cutoff_ts: Optional[str],
) -> Optional[List[Any]]:
    label_hint, is_verified, is_clean = classify_label_and_cleanliness(
        r["triage_status"],
        r["severity_level"],
        r["ensemble_risk_score"],
        r["is_quarantined"],
    )
    if filters.only_clean and not is_clean:
        return None

    split_role = _resolve_split_role(label_hint, is_clean, str(r["window_start"] or ""), cutoff_ts)
    row_vals: List[Any] = [
        r["evaluation_id"],
        r["agent_id"],
        r["os_type"],
        spec["feature_schema"],
        r["user_id"],
        r["profile_baseline"],
        r["window_start"],
        r["window_end"],
        int(r["is_quarantined"] or 0),
        r["triage_status"],
        label_hint,
        is_verified,
        split_role,
    ]
    for col in spec["columns"]:
        row_vals.append(feats[col])
    row_vals.extend([
        round(float(r["ensemble_risk_score"] or 0.0), 4),
        r["severity_level"],
        r["detection_source"],
    ])
    if filters.include_raw_cli:
        row_vals.append(_format_scrubbed_cli(str(r["forensic_evidence_json"] or "")))
    return row_vals


def build_export_filenames(filters: ExportFilterSpec) -> Tuple[str, str]:
    date_tag = datetime.now(timezone.utc).strftime("%Y%m%d")
    ag_slug = (filters.agent_id or "all").strip().lower().replace(" ", "_") or "all"
    base = f"dataset_{filters.os_type}_{ag_slug}_{date_tag}"
    return f"{base}.csv", f"{base}.zip"


def stream_csv_export(
    db_path: Path,
    filters: ExportFilterSpec,
    on_complete: Optional[Any] = None,
) -> Iterator[bytes]:
    """Generator sinkron (berjalan di threadpool FastAPI) yang mengalirkan CSV dengan konsumsi RAM < 2 MB."""
    spec = get_schema_spec(filters.os_type)
    headers = build_export_csv_columns(filters.os_type, include_raw_cli=filters.include_raw_cli)
    sha = hashlib.sha256()
    emitted_rows = 0

    conn = _open_readonly_db(db_path)
    try:
        manifest_pre = _precompute_manifest_and_cutoff(conn, filters)
        cutoff_ts = manifest_pre["cutoff_timestamp_70_30"]

        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow(headers)
        head_bytes = ("\ufeff" + buf.getvalue()).encode("utf-8")
        sha.update(head_bytes)
        yield head_bytes

        buf.seek(0)
        buf.truncate(0)
        batch_counter = 0

        for r in _iter_filtered_rows(conn, filters, batch_size=200):
            uid = str(r["user_id"] or "").strip()
            if not filters.include_unauthenticated and uid.lower().startswith("__unauthenticated_"):
                continue
            feats = _row_matches_schema(str(r["features_payload_json"] or ""), spec)
            if feats is None:
                continue
            row_vals = _build_csv_row(r, feats, spec, filters, cutoff_ts)
            if row_vals is None:
                continue
            writer.writerow(row_vals)
            emitted_rows += 1
            batch_counter += 1
            if batch_counter >= 200:
                chunk_bytes = buf.getvalue().encode("utf-8")
                sha.update(chunk_bytes)
                yield chunk_bytes
                buf.seek(0)
                buf.truncate(0)
                batch_counter = 0

        tail_text = buf.getvalue()
        if tail_text:
            tail_bytes = tail_text.encode("utf-8")
            sha.update(tail_bytes)
            yield tail_bytes
    finally:
        conn.close()
        if callable(on_complete):
            try:
                on_complete(emitted_rows, sha.hexdigest())
            except Exception:
                pass


def build_colab_quickstart_text(csv_filename: str, feature_columns: Sequence[str], os_type: str) -> str:
    cols_repr = json.dumps(list(feature_columns))
    return (
        f"# UEBA Sentinel v3.0 — Google Colab Quickstart ({os_type})\n"
        f"import pandas as pd\n"
        f"df = pd.read_csv('{csv_filename}')\n"
        f"FEATURE_COLS = {cols_repr}\n"
        f"df_train = df[df['suggested_split_role'] == 'normal_train'].copy()\n"
        f"df_test_norm = df[df['suggested_split_role'] == 'normal_test'].copy()\n"
        f"X_train = df_train[FEATURE_COLS].astype(float)\n"
        f"print('Rows:', len(df), '| Train normal:', len(df_train), '| Test normal:', len(df_test_norm))\n"
    )


def create_spooled_zip_export(
    db_path: Path,
    filters: ExportFilterSpec,
    exported_by: str,
) -> Tuple[tempfile.SpooledTemporaryFile, str, Dict[str, Any]]:
    """Menulis paket ZIP ke SpooledTemporaryFile (maks 2 MB di RAM, tumpah ke disk jika lebih besar)."""
    csv_name, zip_name = build_export_filenames(filters)
    spec = get_schema_spec(filters.os_type)
    headers = build_export_csv_columns(filters.os_type, include_raw_cli=filters.include_raw_cli)

    conn = _open_readonly_db(db_path)
    try:
        manifest = _precompute_manifest_and_cutoff(conn, filters)
        cutoff_ts = manifest["cutoff_timestamp_70_30"]

        csv_sha = hashlib.sha256()
        spool_zip = tempfile.SpooledTemporaryFile(max_size=2 * 1024 * 1024, mode="w+b")

        with zipfile.ZipFile(spool_zip, mode="w", compression=zipfile.ZIP_STORED) as zf:
            with zf.open(csv_name, mode="w") as member_fp:
                str_buf = io.StringIO()
                writer = csv.writer(str_buf)
                writer.writerow(headers)
                head_b = ("\ufeff" + str_buf.getvalue()).encode("utf-8")
                csv_sha.update(head_b)
                member_fp.write(head_b)
                str_buf.seek(0)
                str_buf.truncate(0)

                batch_cnt = 0
                for r in _iter_filtered_rows(conn, filters, batch_size=200):
                    uid = str(r["user_id"] or "").strip()
                    if not filters.include_unauthenticated and uid.lower().startswith("__unauthenticated_"):
                        continue
                    feats = _row_matches_schema(str(r["features_payload_json"] or ""), spec)
                    if feats is None:
                        continue
                    row_vals = _build_csv_row(r, feats, spec, filters, cutoff_ts)
                    if row_vals is None:
                        continue
                    writer.writerow(row_vals)
                    batch_cnt += 1
                    if batch_cnt >= 200:
                        chunk_b = str_buf.getvalue().encode("utf-8")
                        csv_sha.update(chunk_b)
                        member_fp.write(chunk_b)
                        str_buf.seek(0)
                        str_buf.truncate(0)
                        batch_cnt = 0

                tail_txt = str_buf.getvalue()
                if tail_txt:
                    tail_b = tail_txt.encode("utf-8")
                    csv_sha.update(tail_b)
                    member_fp.write(tail_b)

            manifest_out = {
                "generated_at_utc": datetime.now(timezone.utc).isoformat(),
                "exported_by": exported_by,
                "csv_filename": csv_name,
                "csv_sha256": csv_sha.hexdigest(),
                **manifest,
            }
            zf.writestr("dataset_manifest.json", json.dumps(manifest_out, indent=2, ensure_ascii=False).encode("utf-8"))
            zf.writestr(
                "COLAB_QUICKSTART.txt",
                build_colab_quickstart_text(csv_name, spec["columns"], filters.os_type).encode("utf-8"),
            )

        spool_zip.seek(0)
        return spool_zip, zip_name, manifest_out
    finally:
        conn.close()


def stream_and_close_spooled_file(spool_fp: tempfile.SpooledTemporaryFile, chunk_size: int = 65536) -> Iterator[bytes]:
    try:
        while True:
            chunk = spool_fp.read(chunk_size)
            if not chunk:
                break
            yield chunk
    finally:
        try:
            spool_fp.close()
        except Exception:
            pass


def get_backup_dir(override_dir: Optional[Path] = None) -> Path:
    if override_dir is not None:
        return Path(override_dir)
    env_dir = os.getenv("UEBA_BACKUP_DIR", "").strip()
    return Path(env_dir) if env_dir else DEFAULT_BACKUP_DIR


def resolve_safe_backup_file(rel_path: str, backup_dir: Optional[Path] = None) -> Path:
    """Validasi anti path-traversal + whitelist ekstensi (`.gz`, `.sum`, `.txt`)."""
    raw = str(rel_path or "").strip()
    if not raw or "\x00" in raw or "\\" in raw or ":" in raw or raw.startswith("/") or Path(raw).is_absolute():
        raise ValueError("Parameter rel_path tidak valid.")
    parts = Path(raw).parts
    if any(p in {"", ".", ".."} for p in parts):
        raise ValueError("Path traversal terdeteksi pada rel_path.")

    root_resolved = get_backup_dir(backup_dir).resolve()
    target = (root_resolved / raw).resolve()
    if not target.is_relative_to(root_resolved) or target == root_resolved:
        raise PermissionError("Akses ditolak: target berada di luar direktori backup terotorisasi.")
    if target.suffix.lower() not in ALLOWED_BACKUP_SUFFIXES:
        raise PermissionError(f"Ekstensi file tidak diizinkan: {target.suffix!r}.")
    if not target.exists() or not target.is_file():
        raise FileNotFoundError(f"Berkas backup tidak ditemukan: {raw}")
    if not os.access(target, os.R_OK):
        raise PermissionError(f"Izin baca tidak tersedia untuk berkas: {raw}")
    return target


def _read_recent_rclone_status(log_path: Optional[Path] = None) -> Dict[str, Any]:
    target_log = log_path or Path(os.getenv("UEBA_BACKUP_LOG", str(DEFAULT_BACKUP_LOG)))
    info: Dict[str, Any] = {"log_available": False, "last_sync_status": "unknown", "last_sync_line": None}
    if not target_log.exists() or not os.access(target_log, os.R_OK):
        return info
    try:
        info["log_available"] = True
        with open(target_log, "rb") as fp:
            fp.seek(0, os.SEEK_END)
            sz = fp.tell()
            fp.seek(max(0, sz - 8192))
            tail_lines = fp.read().decode("utf-8", errors="replace").splitlines()[-40:]
        for line in reversed(tail_lines):
            if "Sinkronisasi Google Drive selesai" in line:
                info["last_sync_status"] = "ok"
                info["last_sync_line"] = line[:240]
                break
            if "Sinkronisasi Google Drive gagal" in line or "RATE_LIMIT_EXCEEDED" in line:
                info["last_sync_status"] = "warn"
                info["last_sync_line"] = line[:240]
                break
    except Exception:
        pass
    return info


def list_raw_backup_files(backup_dir: Optional[Path] = None, log_path: Optional[Path] = None) -> Dict[str, Any]:
    root = get_backup_dir(backup_dir)
    if not root.exists() or not root.is_dir():
        return {
            "backup_dir": str(root),
            "exists": False,
            "total_files": 0,
            "total_size_bytes": 0,
            "files": [],
            "rclone_status": _read_recent_rclone_status(log_path),
        }

    root_resolved = root.resolve()
    files: List[Dict[str, Any]] = []
    total_size = 0

    def _scan_dir(current_dir: Path) -> None:
        nonlocal total_size
        try:
            with os.scandir(current_dir) as it:
                for entry in it:
                    p = Path(entry.path)
                    if entry.is_dir(follow_symlinks=False):
                        _scan_dir(p)
                    elif entry.is_file(follow_symlinks=False) and p.suffix.lower() in ALLOWED_BACKUP_SUFFIXES:
                        try:
                            resolved = p.resolve()
                            if not resolved.is_relative_to(root_resolved):
                                continue
                            st = entry.stat(follow_symlinks=False)
                            rel = p.relative_to(root).as_posix()
                            cat = rel.split("/", 1)[0] if "/" in rel else "manifest"
                            size_b = int(st.st_size)
                            total_size += size_b
                            files.append({
                                "rel_path": rel,
                                "name": entry.name,
                                "category": cat,
                                "size_bytes": size_b,
                                "modified_at_utc": datetime.fromtimestamp(st.st_mtime, tz=timezone.utc).isoformat(),
                                "readable": bool(os.access(resolved, os.R_OK)),
                            })
                        except OSError:
                            continue
        except PermissionError:
            return

    _scan_dir(root)
    files.sort(key=lambda x: (x["category"], x["rel_path"]))
    return {
        "backup_dir": str(root),
        "exists": True,
        "total_files": len(files),
        "total_size_bytes": total_size,
        "files": files,
        "rclone_status": _read_recent_rclone_status(log_path),
    }
