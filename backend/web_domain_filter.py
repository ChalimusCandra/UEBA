"""
Filter domain tracker, analitik, dan cookie-consent pihak ketiga untuk lapisan
presentasi Dashboard & Ekspor Laporan Audit/SDM (`export-audit`).

Menyaring domain sampah dari jendela lama yang sudah terlanjur tersimpan di SQLite
(mis. `clarity.ms`, `cookieyes.com`) tanpa menghapus atau mengubah data mentah DB maupun ML.
"""

from __future__ import annotations

from typing import Any, Dict, Iterable, List

TRACKER_CONSENT_DOMAINS = (
    "clarity.ms",
    "cookieyes.com",
    "cdn-cookieyes.com",
    "onetrust.com",
    "cookielaw.org",
    "cookiebot.com",
    "trustarc.com",
    "hotjar.com",
    "google-analytics.com",
    "googletagmanager.com",
    "sentry.io",
    "segment.io",
    "segment.com",
    "mixpanel.com",
    "amplitude.com",
    "intercom.io",
    "intercomcdn.com",
    "hs-scripts.com",
    "hs-analytics.net",
    "datadoghq.com",
    "newrelic.com",
    "fullstory.com",
    "optimizely.com",
    "criteo.com",
    "taboola.com",
    "outbrain.com",
    "adservice.google.com",
    "gvt2.com",
    "nelreports.net",
    "scorecardresearch.com",
    "azureedge.net",
)


def is_tracker_or_consent_domain(domain: str) -> bool:
    """Mengembalikan True bila domain termasuk tracker/analitik/cookie-consent pihak ketiga."""
    dom = str(domain or "").strip().lower().rstrip(".")
    if not dom:
        return True
    for base in TRACKER_CONSENT_DOMAINS:
        if dom == base or dom.endswith("." + base):
            return True
    return False


def filter_display_web_domains(raw_domains: Iterable[Any], limit: int = 8) -> List[str]:
    """Menyaring & menormalkan daftar domain web untuk tampilan Audit/SDM & Dashboard."""
    cleaned: List[str] = []
    seen = set()
    for wd in (raw_domains or []):
        d_tok = str(wd or "").strip().lower().rstrip(".")
        if not d_tok or "." not in d_tok or " " in d_tok:
            continue
        if is_tracker_or_consent_domain(d_tok):
            continue
        if d_tok not in seen:
            seen.add(d_tok)
            cleaned.append(d_tok)
            if len(cleaned) >= limit:
                break
    return cleaned


def sanitize_forensic_web_domains(forensic_evidence: Any) -> Any:
    """
    Membersihkan field non-ML `top_web_domains` & `web_domains_by_browser` saat pembacaan
    untuk endpoint detail Dashboard (tidak mengubah SQLite maupun 18 fitur ML).
    """
    if not isinstance(forensic_evidence, dict):
        return forensic_evidence
    if "top_web_domains" in forensic_evidence and isinstance(forensic_evidence["top_web_domains"], list):
        forensic_evidence["top_web_domains"] = filter_display_web_domains(
            forensic_evidence["top_web_domains"], limit=8
        )
    if "web_domains_by_browser" in forensic_evidence and isinstance(forensic_evidence["web_domains_by_browser"], dict):
        cleaned_map: Dict[str, List[str]] = {}
        for br, doms in forensic_evidence["web_domains_by_browser"].items():
            if not isinstance(doms, list):
                continue
            filtered = filter_display_web_domains(doms, limit=5)
            if filtered:
                cleaned_map[str(br)] = filtered
        forensic_evidence["web_domains_by_browser"] = cleaned_map
    return forensic_evidence
