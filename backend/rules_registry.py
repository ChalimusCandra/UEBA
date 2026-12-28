"""
TAHAP 0 - Dynamic Rules Registry & Credential Scrubber (v3.0 Foundation).
Memuat dan melakukan hot-reload aturan operasional, klasifikasi dampak fitur (Windows & Linux),
kamus MITRE ATT&CK kontekstual lintas OS, serta penyensoran kredensial pada command line.
"""

import hashlib
import json
import re
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

SYSTEM_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_RULES_PATH = SYSTEM_ROOT / "config" / "ueba_rules.json"


class UEBARulesRegistry:
    """Thread-safe dynamic registry untuk config/ueba_rules.json dengan dukungan hot-reload."""

    def __init__(self, rules_path: Path = DEFAULT_RULES_PATH):
        self.rules_path = Path(rules_path)
        self._lock = threading.RLock()
        self._data: Dict[str, Any] = {}
        self._compiled_scrubber: List[Tuple[str, re.Pattern, str]] = []
        self.loaded_at_utc: Optional[str] = None
        self.rules_sha256: Optional[str] = None
        self.reload_count: int = 0
        self.loaded: bool = False

    def _validate_structure(self, raw: Dict[str, Any]) -> None:
        required_top = {"version", "operational_policies", "feature_impact_tiers", "mitre_rules", "credential_scrubber"}
        missing = required_top - set(raw.keys())
        if missing:
            raise ValueError(f"Struktur ueba_rules.json tidak lengkap; kunci hilang: {sorted(missing)}")
        for os_key in ("windows", "linux"):
            if os_key not in raw["feature_impact_tiers"]:
                raise ValueError(f"feature_impact_tiers wajib memiliki konfigurasi '{os_key}'.")
            if os_key not in raw["mitre_rules"] or not isinstance(raw["mitre_rules"][os_key], list):
                raise ValueError(f"mitre_rules wajib memiliki daftar aturan untuk '{os_key}'.")

    def _compile_scrubber(self, scrubber_cfg: Dict[str, Any]) -> List[Tuple[str, re.Pattern, str]]:
        compiled: List[Tuple[str, re.Pattern, str]] = []
        if not scrubber_cfg.get("enabled", True):
            return compiled
        for item in scrubber_cfg.get("patterns", []):
            name = str(item.get("name", "unnamed"))
            pat = re.compile(str(item["regex"]))
            repl = str(item.get("replacement", "[REDACTED]"))
            compiled.append((name, pat, repl))
        return compiled

    def load(self, force: bool = False) -> Dict[str, Any]:
        with self._lock:
            if self.loaded and not force:
                return self.get_metadata()
            if not self.rules_path.exists():
                raise FileNotFoundError(f"Berkas aturan tidak ditemukan: {self.rules_path}")

            raw_bytes = self.rules_path.read_bytes()
            parsed = json.loads(raw_bytes.decode("utf-8"))
            self._validate_structure(parsed)
            compiled = self._compile_scrubber(parsed.get("credential_scrubber", {}))

            self._data = parsed
            self._compiled_scrubber = compiled
            self.rules_sha256 = hashlib.sha256(raw_bytes).hexdigest()
            self.loaded_at_utc = datetime.now(timezone.utc).isoformat()
            if force and self.loaded:
                self.reload_count += 1
            self.loaded = True
            return self.get_metadata()

    def reload(self) -> Dict[str, Any]:
        return self.load(force=True)

    def ensure_loaded(self) -> None:
        if not self.loaded:
            self.load(force=False)

    def get_snapshot(self) -> Dict[str, Any]:
        self.ensure_loaded()
        with self._lock:
            return json.loads(json.dumps(self._data))

    def get_metadata(self) -> Dict[str, Any]:
        self.ensure_loaded()
        with self._lock:
            mitre_cfg = self._data.get("mitre_rules", {})
            playbooks_cfg = self._data.get("response_playbooks", {})
            return {
                "version": self._data.get("version", "unknown"),
                "rules_path": str(self.rules_path.relative_to(SYSTEM_ROOT)).replace("\\", "/"),
                "rules_sha256": self.rules_sha256,
                "loaded_at_utc": self.loaded_at_utc,
                "reload_count": self.reload_count,
                "counts": {
                    "windows_mitre_rules": len(mitre_cfg.get("windows", [])),
                    "linux_mitre_rules": len(mitre_cfg.get("linux", [])),
                    "windows_playbooks": len(playbooks_cfg.get("windows", [])),
                    "linux_playbooks": len(playbooks_cfg.get("linux", [])),
                    "scrubber_patterns": len(self._compiled_scrubber),
                },
            }

    def get_policies(self) -> Dict[str, Any]:
        self.ensure_loaded()
        with self._lock:
            return dict(self._data.get("operational_policies", {}))

    def get_approve_and_learn_policy(self) -> Dict[str, Any]:
        self.ensure_loaded()
        with self._lock:
            raw = self._data.get("approve_and_learn_policy") or {}
            return {
                "non_bypassable_mitre": [str(x).strip().upper() for x in raw.get("non_bypassable_mitre", [
                    "T1003", "T1110", "T1059.001", "T1027", "T1548", "T1053",
                    "T1098", "T1543.003", "T1547.001", "T1083", "T1560", "T1041",
                    "T1105", "T1566.001", "T1204.002", "T1052.001",
                ])],
                "forbidden_temp_exec_markers": [str(x).lower() for x in raw.get("forbidden_temp_exec_markers", [
                    "/tmp/", "/var/tmp/", "/dev/shm/", "\\temp\\", "\\users\\public\\",
                ])],
                "forbidden_lolbins": [str(x).lower() for x in raw.get("forbidden_lolbins", [
                    "certutil", "mshta", "bitsadmin", "regsvr32",
                ])],
                "max_ttl_days_soc_analyst": int(raw.get("max_ttl_days_soc_analyst", 30)),
                "max_ttl_days_super_admin": int(raw.get("max_ttl_days_super_admin", 90)),
                "min_criteria_attributes": int(raw.get("min_criteria_attributes", 3)),
                "min_reason_length": int(raw.get("min_reason_length", 10)),
                "drift_fp_threshold_14d": int(raw.get("drift_fp_threshold_14d", 5)),
                "jsd_drift_threshold": float(raw.get("jsd_drift_threshold", 0.25)),
                "enable_drift_detected_state": bool(raw.get("enable_drift_detected_state", True)),
            }

    def get_mitre_escalation_policy(self) -> Dict[str, Any]:
        self.ensure_loaded()
        with self._lock:
            raw = self._data.get("mitre_escalation_policy") or {}
            return {
                "high_severity_tactics": [
                    str(x).strip() for x in raw.get("high_severity_tactics", [
                        "Credential Access", "Persistence", "Privilege Escalation",
                        "Defense Evasion", "Lateral Movement", "Exfiltration",
                        "Impact", "Initial Access",
                    ]) if str(x).strip()
                ],
                "discovery_only_tactics": [
                    str(x).strip() for x in raw.get("discovery_only_tactics", ["Discovery"])
                    if str(x).strip()
                ],
                "single_discovery_score_floor": float(raw.get("single_discovery_score_floor", 68.5)),
                "single_discovery_score_cap": float(raw.get("single_discovery_score_cap", 78.4)),
                "single_high_severity_score_floor": float(raw.get("single_high_severity_score_floor", 79.5)),
                "multi_tactic_warning_floor": float(raw.get("multi_tactic_warning_floor", 85.0)),
                "multi_tactic_critical_floor": float(raw.get("multi_tactic_critical_floor", 91.5)),
            }

    def get_os_feature_tiers(self, os_type: str = "windows") -> Dict[str, Any]:
        self.ensure_loaded()
        norm = str(os_type or "windows").strip().lower()
        with self._lock:
            tiers_map = self._data["feature_impact_tiers"]
            if norm in tiers_map:
                os_key = norm
            elif norm == "linux":
                os_key = "linux"
            else:
                os_key = "windows"
            tiers = tiers_map[os_key]
            return {
                "high_impact": set(tiers.get("high_impact", [])),
                "contextual_amplifier": set(tiers.get("contextual_amplifier", [])),
                "low_impact": set(tiers.get("low_impact", [])),
                "categories": dict(tiers.get("categories", {})),
            }

    def get_mitre_rules(self, os_type: str = "windows") -> List[Dict[str, Any]]:
        self.ensure_loaded()
        os_key = "linux" if str(os_type or "windows").strip().lower() == "linux" else "windows"
        with self._lock:
            return list(self._data.get("mitre_rules", {}).get(os_key, []))

    def get_response_playbooks(self, os_type: str = "windows") -> List[Dict[str, Any]]:
        self.ensure_loaded()
        os_key = "linux" if str(os_type or "windows").strip().lower() == "linux" else "windows"
        with self._lock:
            return json.loads(json.dumps(self._data.get("response_playbooks", {}).get(os_key, [])))

    def get_entity_roles(self) -> Dict[str, Any]:
        """Mengembalikan metadata pemetaan peran entitas dan daftar host fallback lab."""
        self.ensure_loaded()
        with self._lock:
            raw = self._data.get("entity_roles", {})
            priv = raw.get("privileged_profiles", {})
            return {
                "privileged_profiles": {
                    "linux": {str(u).strip().lower() for u in priv.get("linux", ["root", "sysadmin", "ubuntu", "lin_user02"])},
                    "windows": {str(u).strip().lower() for u in priv.get("windows", ["administrator", "admin", "user_03"])},
                },
                "user_profile_overrides": {
                    str(k).strip().lower(): str(v).strip()
                    for k, v in (raw.get("user_profile_overrides") or {}).items()
                    if str(k).strip() and str(v).strip()
                },
                "user_division_labels": {
                    str(k).strip().lower(): str(v).strip()
                    for k, v in (raw.get("user_division_labels") or {}).items()
                    if str(k).strip() and str(v).strip()
                },
                "lab_uid_fallback_hosts": {
                    str(h).strip() for h in raw.get("lab_uid_fallback_hosts", ["LIN-AZURE-01"]) if str(h).strip()
                },
                "lab_win_user_fallback_hosts": {
                    str(h).strip() for h in raw.get("lab_win_user_fallback_hosts", ["WIN-VPS-01", "WIN-NEW-02", "WIN-NEW-03"]) if str(h).strip()
                },
            }

    def resolve_default_profile(
        self,
        os_type: str,
        user_id: str,
        agent_id: Optional[str] = None,
    ) -> Tuple[str, str]:
        """
        Menyelesaikan profil baseline dari metadata `entity_roles` di config/ueba_rules.json.
        Mengembalikan `(profile_baseline, source)` di mana `source` bernilai `'config_rule'` atau `'auto_default'`.
        """
        roles = self.get_entity_roles()
        os_key = "linux" if str(os_type or "windows").strip().lower() == "linux" else "windows"
        uid = str(user_id or "").strip().lower()
        aid = str(agent_id or "").strip().lower()
        overrides = roles["user_profile_overrides"]
        valid_profiles = (
            {"Linux_Standard_User", "Linux_Sudoer_Admin"}
            if os_key == "linux"
            else {"General_Staff", "Privileged_Staff"}
        )

        for key in (f"{aid}::{uid}" if aid else "", uid):
            if key and key in overrides and overrides[key] in valid_profiles:
                return overrides[key], "config_rule"

        priv_users = roles["privileged_profiles"].get(os_key, set())
        if uid in priv_users:
            return ("Linux_Sudoer_Admin" if os_key == "linux" else "Privileged_Staff"), "config_rule"

        return ("Linux_Standard_User" if os_key == "linux" else "General_Staff"), "auto_default"

    def scrub_command_line(self, command_line: str) -> Tuple[str, bool]:
        """Menyensor token/password/API key dan memotong panjang maksimum baris perintah."""
        self.ensure_loaded()
        text = str(command_line or "")
        redacted = False
        with self._lock:
            max_len = int(self._data.get("operational_policies", {}).get("max_command_line_length", 500))
            patterns = list(self._compiled_scrubber)

        for _, pat, repl in patterns:
            new_text, n_subs = pat.subn(repl, text)
            if n_subs > 0:
                redacted = True
                text = new_text

        if len(text) > max_len:
            text = text[:max_len] + "...[TRUNCATED]"
        return text, redacted

    def scrub_forensic_evidence(self, forensic_dict: Optional[Dict[str, Any]]) -> Tuple[Dict[str, Any], bool]:
        """Menyensor seluruh sample_command_lines di dalam objek forensic_evidence."""
        fe = dict(forensic_dict or {})
        raw_cmds = fe.get("sample_command_lines") or []
        clean_cmds: List[str] = []
        any_redacted = False
        for cmd in raw_cmds:
            scrubbed, was_redacted = self.scrub_command_line(str(cmd))
            clean_cmds.append(scrubbed)
            if was_redacted:
                any_redacted = True
        fe["sample_command_lines"] = clean_cmds
        fe["triggered_wazuh_rules"] = [str(r) for r in (fe.get("triggered_wazuh_rules") or [])]
        if any_redacted:
            fe["credentials_redacted"] = True
        return fe, any_redacted


rules_registry = UEBARulesRegistry()
