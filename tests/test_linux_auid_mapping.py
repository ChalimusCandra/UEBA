"""
Unit Test: Auto-learn mapping auid -> username Linux (unix_chkpwd & cwd=/home/<user>).
Memastikan user baru ber-UID 1000 (mis. LIN-ANDRA/andra) tetap tertangkap walau --exclude-users
memuat 'uid_1000', sementara akun exclude eksplisit (mis. azureuser) tetap tersaring.
"""

from __future__ import annotations

import json
import sys
import tempfile
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parents[1]
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from collector.collector_wazuh import CrossOSCollector
from backend.rules_registry import UEBARulesRegistry


def _aud_rec(agent: str, auid: str, exe: str, args: list[str], *, cwd: str = "", aid: str = "1", sec: int = 10) -> str:
    execve = {f"a{i}": a for i, a in enumerate(args)}
    audit = {"id": aid, "auid": auid, "key": "ueba_exec", "exe": exe, "execve": execve}
    if cwd:
        audit["cwd"] = cwd
    return json.dumps({
        "timestamp": f"2026-12-30T21:05:{sec:02d}.000+0800",
        "agent": {"id": "010", "name": agent},
        "rule": {"id": "80700", "level": 3},
        "data": {"audit": audit},
        "location": "/var/log/audit/audit.log",
    })


def _auth_rec(agent: str, full_log: str, *, aid: str = "9", sec: int = 10) -> str:
    return json.dumps({
        "timestamp": f"2026-12-30T21:05:{sec:02d}.000+0800",
        "agent": {"id": "011", "name": agent},
        "rule": {"id": "5501", "level": 3},
        "decoder": {"name": "pam"},
        "full_log": full_log,
        "location": "/var/log/auth.log",
        "id": aid,
    })


def test_auto_learn_unix_chkpwd_and_home_cwd() -> None:
    with tempfile.TemporaryDirectory() as td:
        col = CrossOSCollector(
            state_path=Path(td) / "s.json",
            exclude_users={"uid_1000", "azureuser", "vboxuser"},
            rules_path=ROOT_DIR / "config" / "ueba_rules.json",
        )
        # 1. LIN-ANDRA: unix_chkpwd memetakan auid=1000 -> andra; perintah non-sudo terekam ke andra
        col.ingest_line(_aud_rec("LIN-ANDRA", "1000", "/usr/sbin/unix_chkpwd", ["/usr/sbin/unix_chkpwd", "andra", "chkexpiry"], aid="100", sec=1))
        col.ingest_line(_aud_rec("LIN-ANDRA", "1000", "/usr/bin/nano", ["nano", "catatan.txt"], aid="101", sec=2))
        col.ingest_line(_aud_rec("LIN-ANDRA", "1000", "/usr/bin/ping", ["ping", "-c", "1", "8.8.8.8"], aid="102", sec=3))
        col.ingest_line(_aud_rec("LIN-ANDRA", "1000", "/usr/bin/touch", ["touch", "tes.txt"], aid="103", sec=4))
        # unix_chkpwd untuk target su lain tidak boleh menimpa mapping 1000 -> andra yang sudah ada
        col.ingest_line(_aud_rec("LIN-ANDRA", "1000", "/usr/sbin/unix_chkpwd", ["/usr/sbin/unix_chkpwd", "bob", "nullok"], aid="104", sec=4))

        assert col.state["uid_maps"]["LIN-ANDRA"]["1000"] == "andra", col.state["uid_maps"]
        b_keys = [k for k in col.open_buckets if k.startswith("LIN-ANDRA::linux::andra::")]
        assert len(b_keys) == 1, col.open_buckets.keys()
        payload, _ = col.build_evaluate_payload(col.open_buckets[b_keys[0]])
        procs = set(payload["forensic_evidence"]["observed_processes"])
        assert {"nano", "ping", "touch"}.issubset(procs), procs
        assert payload["profile_baseline"] == "Linux_Sudoer_Admin", payload["profile_baseline"]
        assert payload["profile_source"] == "config_rule", payload["profile_source"]

        # 2. LIN-NEW-99: cwd=/home/siti memetakan 1000 -> siti; cd /home/other tidak menimpa siti
        col.ingest_line(_aud_rec("LIN-NEW-99", "1000", "/usr/bin/nano", ["nano", "a.txt"], cwd="/home/siti", aid="201", sec=5))
        col.ingest_line(_aud_rec("LIN-NEW-99", "1000", "/usr/bin/ls", ["ls"], cwd="/home/other", aid="202", sec=6))
        assert col.state["uid_maps"]["LIN-NEW-99"]["1000"] == "siti", col.state["uid_maps"]
        assert any(k.startswith("LIN-NEW-99::linux::siti::") for k in col.open_buckets)

        # 3. LIN-AZURE-01: azureuser tetap terblokir 100% meski cwd=/home/azureuser memetakan 1000 -> azureuser
        col.ingest_line(_aud_rec("LIN-AZURE-01", "1000", "/usr/bin/ls", ["ls"], cwd="/home/azureuser", aid="301", sec=7))
        assert not any(k.startswith("LIN-AZURE-01::") for k in col.open_buckets), col.open_buckets.keys()

        # 4. Agent Linux baru: pam_unix(sudo:session) "by <user>(uid=1000)" memetakan meski cwd di luar /home
        col.ingest_line(_auth_rec("LIN-DEPLOY-01", "pam_unix(sudo:session): session opened for user root(uid=0) by budi(uid=1000)", aid="401", sec=8))
        col.ingest_line(_aud_rec("LIN-DEPLOY-01", "1000", "/usr/bin/nano", ["nano", "app.conf"], cwd="/opt/app", aid="402", sec=9))
        assert col.state["uid_maps"]["LIN-DEPLOY-01"]["1000"] == "budi", col.state["uid_maps"]
        assert any(k.startswith("LIN-DEPLOY-01::linux::budi::") for k in col.open_buckets)

        # Variasi pam_unix tanpa (uid=0) pada root
        col.ingest_line(_auth_rec("LIN-DEPLOY-02", "pam_unix(sudo:session): session opened for user root by dewi(uid=1000)", aid="501", sec=10))
        assert col.state["uid_maps"]["LIN-DEPLOY-02"]["1000"] == "dewi", col.state["uid_maps"]

    reg = UEBARulesRegistry(ROOT_DIR / "config" / "ueba_rules.json")
    prof, src = reg.resolve_default_profile("linux", "andra", "LIN-ANDRA")
    assert (prof, src) == ("Linux_Sudoer_Admin", "config_rule"), (prof, src)
    prof_std, src_std = reg.resolve_default_profile("linux", "budi", "LIN-DEPLOY-01")
    assert (prof_std, src_std) == ("Linux_Standard_User", "auto_default"), (prof_std, src_std)


if __name__ == "__main__":
    test_auto_learn_unix_chkpwd_and_home_cwd()
    print("[PASS] Auto-learn Linux auid -> username (PAM for/by, unix_chkpwd, cwd=/home/<user>) & override LIN-ANDRA lulus 100%.")
