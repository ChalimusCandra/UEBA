"""
Unit & Integration Test: Ekstraksi Domain Web Utama (Sysmon EID 22 / DNS OS) — Non-ML.
Memverifikasi:
1. Filter CDN/iklan/login/telemetri menghasilkan tepat ["youtube.com", "bing.com"] dari sampel WINDOWS-UJI.
2. Isolasi penuh 18 fitur numerik ML (100% identik sebelum vs. sesudah 20 event EID 22 browser).
3. Ekspor Audit/SDM PDF/HTML & CSV menampilkan domain web, plumbing baru tersaring, & rata-rata jam mulai wajar.
4. Parser path Windows berspasi tak berkutip di frontend/app.js menghasilkan msedge.exe (bukan 'Program').
5. Validasi XML sysmon_ueba_v3.xml (EID 22 + EID 13 RunNotification) & DoH policy pada Windows Deployer.
"""

from __future__ import annotations

import json
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET
from datetime import date
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parents[1]
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from backend.activity_report_service import (
    build_activity_audit_report,
    render_activity_report_csv,
    render_activity_report_html,
)
from backend.database import init_db
from backend.deploy_generator import render_windows_bootstrap_script
from backend.rules_registry import rules_registry
from backend.schemas import ForensicEvidence
from backend.web_domain_filter import TRACKER_CONSENT_DOMAINS, sanitize_forensic_web_domains
from collector.collector_wazuh import CrossOSCollector, normalize_and_filter_web_domain


def _eid22_rec(query_name: str, image: str = r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe", user: str = r"WINDOWS-UJI\budi", ts_sec: int = 10) -> str:
    return json.dumps({
        "timestamp": f"2026-12-27T10:{ts_sec // 60:02d}:{ts_sec % 60:02d}.000+0800",
        "agent": {"id": "010", "name": "WINDOWS-UJI"},
        "rule": {"id": "61650", "level": 3},
        "data": {"win": {
            "system": {"eventID": "22", "channel": "Microsoft-Windows-Sysmon/Operational"},
            "eventdata": {
                "user": user,
                "image": image,
                "queryName": query_name,
            },
        }},
    })


def test_domain_normalization_and_isolation() -> None:
    sample_queries = [
        "www.youtube.com",
        "www.bing.com",
        "rr2---sn-xmjxajvh-2afe.googlevideo.com",
        "googleads.g.doubleclick.net",
        "pagead2.googlesyndication.com",
        "i.ytimg.com",
        "yt3.ggpht.com",
        "encrypted-tbn1.gstatic.com",
        "accounts.youtube.com",
        "login.live.com",
    ]
    assert normalize_and_filter_web_domain("docs.google.com.") == "docs.google.com"
    assert normalize_and_filter_web_domain("web.whatsapp.com") == "web.whatsapp.com"
    assert normalize_and_filter_web_domain("teams.microsoft.com") == "teams.microsoft.com"
    assert normalize_and_filter_web_domain("chat.openai.com") == "chat.openai.com"
    assert normalize_and_filter_web_domain("8.8.8.8") is None
    assert normalize_and_filter_web_domain("localhost") is None
    assert normalize_and_filter_web_domain("intranet.local") is None

    with tempfile.TemporaryDirectory() as td:
        col = CrossOSCollector(state_path=Path(td) / "s.json", rules_path=ROOT_DIR / "config" / "ueba_rules.json")
        # Baseline 2 event nyata dulu agar bucket terbentuk
        col.ingest_line(json.dumps({
            "timestamp": "2026-12-27T10:00:01.000+0800",
            "agent": {"id": "010", "name": "WINDOWS-UJI"},
            "rule": {"id": "60118", "level": 3},
            "data": {"win": {
                "system": {"eventID": "4624", "channel": "Security"},
                "eventdata": {"targetUserName": "budi", "logonType": "2", "ipAddress": "127.0.0.1"},
            }},
        }))
        col.ingest_line(json.dumps({
            "timestamp": "2026-12-27T10:00:05.000+0800",
            "agent": {"id": "010", "name": "WINDOWS-UJI"},
            "rule": {"id": "67027", "level": 3},
            "data": {"win": {
                "system": {"eventID": "1", "channel": "Microsoft-Windows-Sysmon/Operational"},
                "eventdata": {
                    "user": r"WINDOWS-UJI\budi",
                    "image": r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
                    "parentImage": r"C:\Windows\explorer.exe",
                    "commandLine": r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
                },
            }},
        }))
        bkey = next(iter(col.open_buckets.keys()))
        before_payload, _ = col.build_evaluate_payload(col.open_buckets[bkey])
        before_feats = dict(before_payload["features"])

        # Masukkan 20 event EID 22 browser (2x 10 sampel) + 1 akun SYSTEM (harus diabaikan)
        for i in range(20):
            col.ingest_line(_eid22_rec(sample_queries[i % len(sample_queries)], ts_sec=15 + i))
        col.ingest_line(_eid22_rec("secret-admin.example.com", user=r"NT AUTHORITY\SYSTEM", ts_sec=99))

        after_payload, _ = col.build_evaluate_payload(col.open_buckets[bkey])
        after_feats = dict(after_payload["features"])
        fe = after_payload["forensic_evidence"]

        assert before_feats == after_feats, f"ML features changed!\nBefore={before_feats}\nAfter={after_feats}"
        assert len(after_feats) == 18, len(after_feats)
        assert sorted(fe["top_web_domains"]) == ["bing.com", "youtube.com"], fe["top_web_domains"]
        assert fe["top_web_domains"] == ["bing.com", "youtube.com"], fe["top_web_domains"]
        assert fe["web_domains_by_browser"].get("msedge.exe") == ["bing.com", "youtube.com"], fe["web_domains_by_browser"]
        # Validasi skema Pydantic
        parsed_fe = ForensicEvidence(**fe)
        assert parsed_fe.top_web_domains == ["bing.com", "youtube.com"]

        # Pastikan bucket hanya EID 22 (total_events == 0) tidak menghasilkan evaluasi hantu
        col2 = CrossOSCollector(state_path=Path(td) / "s2.json", rules_path=ROOT_DIR / "config" / "ueba_rules.json")
        fake_log = Path(td) / "only_dns.jsonl"
        fake_log.write_text(_eid22_rec("www.youtube.com", ts_sec=5) + "\n", encoding="utf-8")
        res_empty = col2.collect_once(local_file=fake_log, include_current_hour=True, dry_run=True, from_beginning=True)
        assert res_empty["evaluated"] == [], f"Phantom bucket emitted: {res_empty}"
    print("[PASS] 1 & 2: Domain filtering + 100% 18F ML isolation + no phantom bucket")


def test_tracker_consent_filter_and_50_eid22_delta_zero() -> None:
    # 1. Verifikasi seluruh 27 domain tracker/consent tersaring di collector
    for dom in TRACKER_CONSENT_DOMAINS:
        assert normalize_and_filter_web_domain(dom) is None, f"Tracker lolos: {dom}"
        assert normalize_and_filter_web_domain(f"sub.{dom}") is None, f"Subdomain tracker lolos: sub.{dom}"

    # 2. Verifikasi sampel situs kerja + tracker/consent
    mixed_sites = [
        "bing.com",
        "canva.com",
        "google.com",
        "youtube.com",
        "clarity.ms",
        "figma.com",
        "cookieyes.com",
        "dribbble.com",
    ]
    cleaned_sites = [d for d in (normalize_and_filter_web_domain(s) for s in mixed_sites) if d]
    assert cleaned_sites == ["bing.com", "canva.com", "google.com", "youtube.com", "figma.com", "dribbble.com"], cleaned_sites
    assert "clarity.ms" not in cleaned_sites and "cookieyes.com" not in cleaned_sites

    # 3. Verifikasi delta = 0 untuk 50 event Sysmon EID 22 msedge.exe (termasuk off-hours 02:00 WITA & key 'Image' kapital)
    with tempfile.TemporaryDirectory() as td:
        col = CrossOSCollector(state_path=Path(td) / "s50.json", rules_path=ROOT_DIR / "config" / "ueba_rules.json")
        col.ingest_line(json.dumps({
            "timestamp": "2026-12-27T02:00:01.000+0800",
            "agent": {"id": "010", "name": "WINDOWS-UJI"},
            "rule": {"id": "60118", "level": 3},
            "data": {"win": {
                "system": {"eventID": "4624", "channel": "Security"},
                "eventdata": {"targetUserName": "budi", "logonType": "2", "ipAddress": "127.0.0.1"},
            }},
        }))
        bkey = next(iter(col.open_buckets.keys()))
        before_payload, _ = col.build_evaluate_payload(col.open_buckets[bkey])
        before_feats = dict(before_payload["features"])
        assert before_feats["total_events"] == 1
        assert before_feats["off_hours_events"] == 1

        for i in range(50):
            dom = mixed_sites[i % len(mixed_sites)]
            img_key = "Image" if (i % 2 == 1) else "image"
            col.ingest_line(json.dumps({
                "timestamp": f"2026-12-27T02:{(i // 2) % 60:02d}:{i % 60:02d}.000+0800",
                "agent": {"id": "010", "name": "WINDOWS-UJI"},
                "rule": {"id": "61650", "level": 3},
                "data": {"win": {
                    "system": {"eventID": "22", "channel": "Microsoft-Windows-Sysmon/Operational"},
                    "eventdata": {
                        "user": r"WINDOWS-UJI\budi",
                        img_key: r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
                        "queryName": dom,
                    },
                }},
            }))

        after_payload, _ = col.build_evaluate_payload(col.open_buckets[bkey])
        after_feats = dict(after_payload["features"])
        fe = after_payload["forensic_evidence"]
        assert after_feats == before_feats, f"50 EID22 changed ML features!\nBefore={before_feats}\nAfter={after_feats}"
        assert after_feats["total_events"] - before_feats["total_events"] == 0
        assert after_feats["off_hours_events"] - before_feats["off_hours_events"] == 0
        assert after_feats["unique_processes"] - before_feats["unique_processes"] == 0
        assert after_feats["archive_or_nonbrowser_net_count"] - before_feats["archive_or_nonbrowser_net_count"] == 0
        assert "clarity.ms" not in fe["top_web_domains"] and "cookieyes.com" not in fe["top_web_domains"]
        assert set(fe["top_web_domains"]) == {"bing.com", "canva.com", "google.com", "youtube.com", "figma.com", "dribbble.com"}, fe["top_web_domains"]

    # 4. Verifikasi sanitasi endpoint detail Dashboard (sanitize_forensic_web_domains) untuk row DB lama
    dirty_fe = {
        "top_web_domains": ["bing.com", "clarity.ms", "canva.com", "cookieyes.com", "figma.com"],
        "web_domains_by_browser": {"msedge.exe": ["clarity.ms", "figma.com", "cookieyes.com", "dribbble.com"]},
    }
    clean_fe = sanitize_forensic_web_domains(dirty_fe)
    assert clean_fe["top_web_domains"] == ["bing.com", "canva.com", "figma.com"], clean_fe
    assert clean_fe["web_domains_by_browser"]["msedge.exe"] == ["figma.com", "dribbble.com"], clean_fe
    print("[PASS] 2b: 27 tracker/consent domains filtered + 50 EID22 msedge.exe delta=0 + Dashboard FE sanitizer")


def test_audit_report_web_domains_and_polish() -> None:
    rules_registry.load(force=True)
    td = tempfile.mkdtemp()
    dbp = Path(td) / "audit_dns.db"
    init_db(dbp)
    conn = sqlite3.connect(dbp)
    try:
        conn.execute(
            "INSERT INTO users_profile (agent_id, user_id, profile_baseline, host_assigned, os_type, updated_at) "
            "VALUES ('WINDOWS-UJI','budi','General_Staff','WINDOWS-UJI','windows','2026-12-27T00:00:00Z')"
        )
        fe_with_dns = json.dumps({
            "observed_processes": [
                "msedge.exe", "accuserps.exe", "accnvmedst.exe", "codemetercc.exe",
                "geminicrashpadhandler.exe", "runonce.exe",
            ],
            "top_web_domains": ["youtube.com", "clarity.ms", "bing.com", "cookieyes.com"],
            "web_domains_by_browser": {"msedge.exe": ["youtube.com", "clarity.ms", "bing.com"]},
        })
        fe_no_dns = json.dumps({"observed_processes": ["msedge.exe"]})
        rows = [
            # Dini hari 00:00 tidak boleh membuat rata-rata jam mulai jadi 00:00 WITA bila ada sesi 09:00
            ("e0", "WINDOWS-UJI", "budi", "windows", "2026-12-27T00:00:00+08:00", "2026-12-27T01:00:00+08:00", 0.1, 12.0, 12.0, 12.0, "NORMAL", "TEST", "PROFILING", 0, "[]", fe_with_dns, '{"total_events": 12}', 0, "AUTO_CLEARED", "2026-12-27T00:00:00Z"),
            ("e1", "WINDOWS-UJI", "budi", "windows", "2026-12-27T09:00:00+08:00", "2026-12-27T10:00:00+08:00", 0.1, 12.0, 12.0, 12.0, "NORMAL", "TEST", "PROFILING", 0, "[]", fe_with_dns, '{"total_events": 25}', 0, "AUTO_CLEARED", "2026-12-27T09:00:00Z"),
            ("e2", "WINDOWS-UJI", "budi", "windows", "2026-12-27T10:00:00+08:00", "2026-12-27T11:00:00+08:00", 0.1, 12.0, 12.0, 12.0, "NORMAL", "TEST", "PROFILING", 0, "[]", fe_no_dns, '{"total_events": 30}', 0, "AUTO_CLEARED", "2026-12-27T10:00:00Z"),
        ]
        conn.executemany(
            "INSERT INTO telemetry_evaluations (evaluation_id, agent_id, user_id, os_type, window_start, window_end, if_raw_score, if_risk_score, xgb_risk_score, ensemble_risk_score, severity_level, detection_source, baseline_state_at_eval, is_quarantined, explainability_json, forensic_evidence_json, features_payload_json, is_baseline_seed, triage_status, created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            rows,
        )
        conn.commit()
    finally:
        conn.close()

    rep = build_activity_audit_report(mode="daily", range_preset="1d", date_from="2026-12-27", agent_id="WINDOWS-UJI", user_id="budi", db_path=dbp, today_local=date(2026, 12, 27))
    html_out = render_activity_report_html(rep)
    csv_out = render_activity_report_csv(rep).decode("utf-8")
    assert "Top-5 Domain Web Utama (DNS OS)" in html_out
    assert "Web (DNS OS): youtube.com, bing.com" in html_out
    assert "nama domain utama tingkat DNS OS tanpa URL lengkap maupun isi halaman" in html_out
    assert "Jam paling aktif:" in html_out
    assert rep["executive_summary"]["rata_rata_jam_mulai"] == "09:00 WITA", rep["executive_summary"]
    assert "top_web_domains" in csv_out and "youtube.com, bing.com" in csv_out
    assert "clarity.ms" not in html_out and "cookieyes.com" not in html_out
    assert "clarity.ms" not in csv_out and "cookieyes.com" not in csv_out
    assert "<span class='triage-muted' title='Otomatis bersih (NORMAL)'>-</span>" in html_out
    for row in rep["rows"]:
        if row["status_keamanan"] == "NORMAL":
            assert row["status_verifikasi_soc"] == "-", row
    for csv_line in csv_out.splitlines()[1:]:
        if ",NORMAL," in csv_line:
            assert csv_line.endswith(",-"), csv_line
    for plumb in ("accuserps.exe", "accnvmedst.exe", "codemetercc.exe", "geminicrashpadhandler.exe", "runonce.exe"):
        assert plumb not in html_out.lower() and plumb not in csv_out.lower(), plumb

    # Test empty DNS fallback text
    rep_empty = build_activity_audit_report(mode="daily", range_preset="1d", date_from="2026-12-26", agent_id="WINDOWS-UJI", user_id="budi", db_path=dbp, today_local=date(2026, 12, 27))
    html_empty = render_activity_report_html(rep_empty)
    assert "Belum ada data DNS browser (aktifkan Sysmon EID 22)" in html_empty
    shutil.rmtree(td, ignore_errors=True)
    print("[PASS] 3: Audit/SDM PDF-HTML & CSV web domains, new plumbing filter, and main-session start hour")


def test_ui_windows_path_parser() -> None:
    js_src = (ROOT_DIR / "frontend" / "app.js").read_text(encoding="utf-8")
    # Extract tokenizeCliLine & extractBinaryAndDir functions directly
    start = js_src.index("function tokenizeCliLine(")
    end = js_src.index("function shortenPathHint(")
    snippet = js_src[start:end]
    runner = snippet + r"""
const tokens = tokenizeCliLine('C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe --headless --dump-dom http://127.0.0.1');
const parsed = extractBinaryAndDir(tokens[0]);
console.log(JSON.stringify({ first: tokens[0], parsed, argCount: tokens.length - 1 }));
"""
    r = subprocess.run(["node", "-e", runner], capture_output=True, text=True, check=True)
    res = json.loads(r.stdout.strip())
    assert res["parsed"]["binName"] == "msedge.exe", res
    assert res["parsed"]["dirPath"] == r"C:\Program Files (x86)\Microsoft\Edge\Application", res
    assert res["argCount"] == 3, res
    print("[PASS] 4: UI path parser extracts msedge.exe & full Program Files (x86) directory")


def test_sysmon_xml_and_deployer_doh() -> None:
    xml_path = ROOT_DIR / "infra" / "windows_agent" / "sysmon_ueba_v3.xml"
    xml_txt = xml_path.read_text(encoding="utf-8")
    ET.fromstring(xml_txt)
    for sfx in (".googlevideo.com", ".ytimg.com", ".ggpht.com", ".gstatic.com", ".googlesyndication.com", ".doubleclick.net", ".googleapis.com", ".googleusercontent.com", ".akamaized.net", ".cloudfront.net", ".cloudflare.net", ".fbcdn.net", ".twimg.com", ".msn.com", ".bing.net", ".live.com", ".office.net", ".msedge.net", ".trafficmanager.net", ".digicert.com", ".pki.goog"):
        assert f'<QueryName condition="end with">{sfx}</QueryName>' in xml_txt, sfx
    for proc in ("tailscaled.exe", "tailscale-ipn.exe", "OneDrive.exe", "OneDrive.Sync.Service.exe", "MicrosoftEdgeUpdate.exe", "SearchHost.exe", "Widgets.exe"):
        assert f'<Image condition="end with">\\{proc}</Image>' in xml_txt, proc
    assert r"\Microsoft\Windows\CurrentVersion\Run\</TargetObject>" in xml_txt
    assert r"\CurrentVersion\RunNotification\</TargetObject>" in xml_txt

    ps_txt = render_windows_bootstrap_script(
        agent_name="WINDOWS-UJI",
        manager_ip="100.124.135.118",
        include_sysmon=True,
    )
    assert r"HKLM:\SOFTWARE\Policies\Microsoft\Edge" in ps_txt
    assert r"HKLM:\SOFTWARE\Policies\Google\Chrome" in ps_txt
    assert '"DnsOverHttpsMode"' in ps_txt and '"off"' in ps_txt
    print("[PASS] 5: Sysmon XML (EID 22 + EID 13 RunNotification) & Deployer Edge/Chrome DoH=off")


if __name__ == "__main__":
    test_domain_normalization_and_isolation()
    test_tracker_consent_filter_and_50_eid22_delta_zero()
    test_audit_report_web_domains_and_polish()
    test_ui_windows_path_parser()
    test_sysmon_xml_and_deployer_doh()
    print("ALL_WEB_DOMAIN_TESTS PASS!")
