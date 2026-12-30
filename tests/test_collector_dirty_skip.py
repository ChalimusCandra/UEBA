"""
Unit Test: Dirty-bucket skip & conditional save_state() pada CrossOSCollector.
Memastikan polling lebih rapat (30 detik) tidak mengirim ulang POST UPSERT identik
maupun menulis ulang collector_state.json saat idle, namun tetap POST ulang bila:
  - ada event baru masuk,
  - POST sebelumnya gagal,
  - sync_learned_profiles() mengembalikan status 'synced', atau
  - window sudah ditutup (is_closed=True).
"""

from __future__ import annotations

from datetime import datetime, timedelta
import json
import sys
import tempfile
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parents[1]
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from collector.collector_wazuh import CrossOSCollector, LOCAL_TZ


def _make_linux_rec(ts_dt: datetime, aid: str, cmd: str) -> str:
    return json.dumps({
        "timestamp": ts_dt.isoformat(timespec="milliseconds"),
        "agent": {"id": "011", "name": "LIN-TEST-30S"},
        "rule": {"id": "80700", "level": 3},
        "data": {
            "audit": {
                "id": aid,
                "auid": "1000",
                "key": "ueba_exec",
                "exe": f"/usr/bin/{cmd}",
                "cwd": "/home/budi",
                "execve": {"a0": cmd},
            }
        },
        "location": "/var/log/audit/audit.log",
    })


def test_dirty_bucket_skip_and_idle_save() -> None:
    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        arch = tmp / "archives.json"
        state_path = tmp / "state.json"
        now_dt = datetime.now(LOCAL_TZ)
        arch.write_text(_make_linux_rec(now_dt, "1", "ls") + "\n", encoding="utf-8")

        col = CrossOSCollector(
            state_path=state_path,
            exclude_users={"uid_1000"},
            rules_path=ROOT_DIR / "config" / "ueba_rules.json",
        )
        posted: list[dict] = []
        saves: list[int] = []
        fail_next = False
        sync_status = "not_modified"

        orig_save = col.save_state
        col.save_state = lambda: (saves.append(1), orig_save())[1]
        col._apply_reset_signal_if_needed = lambda **_kw: None
        col.sync_learned_profiles = lambda **_kw: {"status": sync_status}

        def fake_post(payload: dict) -> dict:
            if fail_next:
                raise RuntimeError("transient_error")
            posted.append(payload)
            return {
                "model_predictions": {"hybrid_ensemble": {"severity": "NORMAL", "combined_risk_score": 12.0}},
                "baseline_lifecycle": {"quarantined_this_window": False},
            }

        col._post_payload = fake_post

        # 1. Siklus pertama: 1 event baru -> POST=1, save=1
        r1 = col.collect_once(local_file=arch, include_current_hour=True)
        assert len(posted) == 1 and len(saves) == 1 and len(r1["evaluated"]) == 1, (len(posted), len(saves), r1)

        # 2. Siklus idle (tidak ada baris baru & bucket tidak berubah) -> POST tetap 1, save tetap 1
        r2 = col.collect_once(local_file=arch, include_current_hour=True)
        assert len(posted) == 1 and len(saves) == 1 and len(r2["evaluated"]) == 0, (len(posted), len(saves), r2)

        # 3. Event baru masuk -> hash berubah -> POST=2, save=2; gagal POST lalu retry sukses -> POST=3
        fail_next = True
        with arch.open("a", encoding="utf-8") as fh:
            fh.write(_make_linux_rec(now_dt + timedelta(seconds=1), "2", "cat") + "\n")
        r3 = col.collect_once(local_file=arch, include_current_hour=True)
        assert r3["evaluated"][0]["mode"] == "retry_pending" and len(posted) == 1, r3
        fail_next = False
        r4 = col.collect_once(local_file=arch, include_current_hour=True)
        assert len(posted) == 2 and r4["evaluated"][0]["mode"] == "posted", (len(posted), r4)

        # 4. Kebijakan allowlist/profil baru 'synced' -> cache hash dibersihkan -> POST ulang=3
        sync_status = "synced"
        col.collect_once(local_file=arch, include_current_hour=True)
        assert len(posted) == 3, len(posted)
        sync_status = "not_modified"

        # 5. Window sudah ditutup (is_closed=True) -> selalu POST final meski payload identik.
        #    (Menutup window sebelumnya mengubah has_prior_history 0->1 sehingga bucket aktif boleh ikut re-eval 1x.)
        old_dt = now_dt - timedelta(hours=2)
        with arch.open("a", encoding="utf-8") as fh:
            fh.write(_make_linux_rec(old_dt, "3", "nano") + "\n")
        r_old = col.collect_once(local_file=arch, include_current_hour=True)
        assert any(x.get("closed") is True and x.get("mode") == "posted" for x in r_old["evaluated"]), r_old
        count_after_close = len(posted)
        saves_after_close = len(saves)
        assert count_after_close in (4, 5), count_after_close

        # 6. Idle lagi setelah window lama tutup -> POST=0 dan save_state=0
        r_idle = col.collect_once(local_file=arch, include_current_hour=True)
        assert len(posted) == count_after_close and len(saves) == saves_after_close and len(r_idle["evaluated"]) == 0, r_idle


if __name__ == "__main__":
    test_dirty_bucket_skip_and_idle_save()
    print("[PASS] Dirty-bucket skip, retry, policy-sync invalidation, & idle save_state lulus 100%.")
