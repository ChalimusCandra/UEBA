"""
FASE 2 - M2.2 & TAHAP 0 (v3.0): Mesin Inferensi Multi-Model UEBA
(Isolation Forest + XGBoost + 5-Condition Adaptive Gate + Impact-Aware Benign Guard)
yang terintegrasi dengan Dynamic Rules Registry (config/ueba_rules.json).
"""

import json
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
import joblib
import numpy as np
import pandas as pd
from xgboost import XGBClassifier

from backend.rules_registry import rules_registry

SYSTEM_ROOT = Path(__file__).resolve().parents[1]
ARTIFACTS_DIR = SYSTEM_ROOT / "artifacts"


def get_feature_impact_tier(feature_name: str, os_type: str = "windows") -> str:
    tiers = rules_registry.get_os_feature_tiers(os_type)
    if feature_name in tiers["high_impact"]:
        return "High-Impact"
    if feature_name in tiers["contextual_amplifier"]:
        return "Contextual Amplifier"
    return "Low-Impact (Benign)"


def get_feature_category(feature_name: str, os_type: str = "windows") -> str:
    tiers = rules_registry.get_os_feature_tiers(os_type)
    return tiers["categories"].get(feature_name, "General")


def build_context_flags(
    features_dict: Optional[Dict[str, Any]],
    mitre_techniques: Optional[List[Dict[str, Any]]],
    severity_level: str,
    ensemble_score: float,
) -> Dict[str, Any]:
    """Menyusun penanda konteks analitis untuk UI (Statistical Deviation & Low-Volume Ratio Context)."""
    policies = rules_registry.get_policies()
    low_vol_th = int(policies.get("low_volume_event_threshold", 10))
    feats = features_dict or {}
    total_ev = int(float(feats.get("total_events", 0) or 0))
    mitre_empty = len(mitre_techniques or []) == 0
    sev = str(severity_level or "NORMAL").upper()
    is_elevated = float(ensemble_score or 0.0) >= 65.0 or sev in {"NOTICE", "WARNING", "CRITICAL"}

    return {
        "statistical_deviation_only": bool(is_elevated and mitre_empty),
        "mitre_signature_empty": mitre_empty,
        "low_volume_ratio_context": bool(0 < total_ev <= low_vol_th),
        "low_volume_threshold": low_vol_th,
        "total_events": total_ev,
    }


_HIGH_SEVERITY_DISCOVERY_MARKERS = (
    "4663",
    "60109",
    "object access denied",
    "snooping",
    "whoami /all",
    "whoami /priv",
    "whoami /groups",
    "whoami /user",
    "net user",
    "net localgroup",
    "net group",
    "nltest",
    "dsquery",
    "4798",
    "4799",
    "get-acl",
    "cat /etc/passwd",
    "getent passwd",
    "sudo -l",
    "compgen -u",
    "-perm -4000",
    "-perm /4000",
    "-perm -u=s",
    "/etc/shadow",
    "/etc/sudoers",
)


class UEBAInferenceEngine:
    """Singleton engine yang memuat artefak terkalibrasi v2.5 ke memori dan membaca aturan dinamis."""

    def __init__(self, artifacts_dir: Path = ARTIFACTS_DIR):
        self.artifacts_dir = Path(artifacts_dir)
        self.if_model = None
        self.xgb_model = None
        self.frozen_params: Dict[str, Any] = {}
        self.evaluation_metrics: Dict[str, Any] = {}
        self.feature_columns: List[str] = []
        self.xp_anchors: List[float] = []
        self.target_anchors: List[float] = [0.0, 65.0, 78.5, 91.2, 100.0]
        self.weights: Dict[str, float] = {}
        self.mad_stats: Dict[str, Any] = {}
        self.loaded = False

    def load(self) -> None:
        rules_registry.ensure_loaded()
        if_path = self.artifacts_dir / "isolation_forest.pkl"
        xgb_path = self.artifacts_dir / "xgboost_model.json"
        frozen_path = self.artifacts_dir / "frozen_params.json"
        eval_path = self.artifacts_dir / "evaluation_metrics.json"

        with open(frozen_path, "r", encoding="utf-8") as f:
            self.frozen_params = json.load(f)

        if eval_path.exists():
            with open(eval_path, "r", encoding="utf-8") as f:
                self.evaluation_metrics = json.load(f)

        self.if_model = joblib.load(if_path)
        # Single-thread inference pada single-row REST request agar latensi < 15 ms (bebas overhead thread pool)
        if hasattr(self.if_model, "n_jobs"):
            self.if_model.n_jobs = 1

        self.xgb_model = XGBClassifier()
        self.xgb_model.load_model(str(xgb_path))
        if hasattr(self.xgb_model, "n_jobs"):
            self.xgb_model.set_params(n_jobs=1)

        self.feature_columns = self.frozen_params["feature_columns"]
        if_cal = self.frozen_params["if_calibration"]
        self.xp_anchors = if_cal["raw_anchors_min_p90_p95_p99_max"]
        self.target_anchors = if_cal["target_risk_anchors"]
        self.weights = self.frozen_params["ensemble_weights"]
        self.mad_stats = self.frozen_params["profile_mad_stats"]
        self.loaded = True

    @staticmethod
    def classify_severity(score: float) -> str:
        if score >= 91.2:
            return "CRITICAL"
        if score >= 78.5:
            return "WARNING"
        if score >= 65.0:
            return "NOTICE"
        return "NORMAL"

    @staticmethod
    def classify_if_threshold(score: float) -> str:
        if score >= 91.2:
            return "P99"
        if score >= 78.5:
            return "P95"
        if score >= 65.0:
            return "P90"
        return "NONE"

    @staticmethod
    def classify_xgb_boundary(score: float) -> str:
        if score >= 80.0:
            return "PROB_80_CRITICAL"
        if score >= 50.0:
            return "PROB_50_WARNING"
        return "NORMAL"

    def has_high_impact_deviation(
        self,
        features_dict: Dict[str, Any],
        profile_baseline: str,
        z_threshold: Optional[float] = None,
        os_type: str = "windows",
    ) -> Tuple[bool, List[str]]:
        """
        Memeriksa apakah terdapat minimal 1 fitur High-Impact yang mengalami
        deviasi positif signifikan (X_i > Median_{p,i} dan Z_{robust} > z_threshold).
        """
        policies = rules_registry.get_policies()
        active_z = float(z_threshold if z_threshold is not None else policies.get("high_impact_z_threshold", 3.0))
        high_impact_cols = rules_registry.get_os_feature_tiers(os_type)["high_impact"]

        prof_stats = (
            self.mad_stats.get(profile_baseline)
            or self.mad_stats.get("General_Staff")
            or next(iter(self.mad_stats.values()))
        )
        triggered: List[str] = []
        for col in self.feature_columns:
            if col not in high_impact_cols or col not in features_dict or col not in prof_stats:
                continue
            obs = float(features_dict[col])
            st = prof_stats[col]
            med = float(st["median"])
            denom = float(st["safe_denominator"])
            z_val = abs(obs - med) / denom
            if obs > med and z_val > active_z:
                triggered.append(col)
        return len(triggered) > 0, triggered

    def _compute_adaptive_gate(
        self,
        s_if: float,
        s_xgb: float,
        has_high_impact: bool = True,
        has_mitre_threat: bool = False,
    ) -> Tuple[float, str, bool]:
        policies = rules_registry.get_policies()
        damped_cap = float(policies.get("benign_guard_max_score", 55.0))

        w_conv_max = float(self.weights.get("w_convergent_max", 0.75))
        w_conv_min = float(self.weights.get("w_convergent_min", 0.25))
        w1 = float(self.weights.get("w1_known_xgb", 0.85))
        w2 = float(self.weights.get("w2_novel_if", 0.65))
        w3 = float(self.weights.get("w3_notice_if", 0.65))
        w4 = float(self.weights.get("w4_normal_if", 0.50))
        benign_guard_active = False

        if s_xgb >= 50.0 and s_if >= 78.5:
            # Kondisi 1: Convergent Threat Reinforcement (Max-Anchored Fusion)
            s_ens = w_conv_max * max(s_xgb, s_if) + w_conv_min * min(s_xgb, s_if)
            src = "CONVERGENT_THREAT (Both Models Agree)"
        elif s_xgb >= 50.0:
            # Kondisi 2: Known Attack Signature Domination (S_XGB >= 50 dan S_IF < 78.5)
            s_ens = w1 * s_xgb + (1.0 - w1) * s_if
            src = "KNOWN_SIGNATURE (XGBoost Dominant)"
        elif s_if >= 78.5:
            # Kondisi 3: Novel / Zero-Day Anomaly Fallback (S_XGB < 50 dan S_IF >= 78.5)
            s_ens = w2 * s_if + (1.0 - w2) * s_xgb
            if not has_high_impact and not has_mitre_threat:
                # Opsi 1: Impact-Aware Benign Guard (Benign Drift Dampening)
                s_ens = min(s_ens, damped_cap)
                src = "BENIGN_BEHAVIOR_DRIFT (Low Security Impact)"
                benign_guard_active = True
            else:
                src = "NOVEL_BEHAVIOR_ANOMALY (Isolation Forest Dominant)"
        elif s_if >= 65.0:
            # Kondisi 4: Transitional / Early Notice Zone (S_XGB < 50 dan 65.0 <= S_IF < 78.5)
            s_ens = w3 * s_if + (1.0 - w3) * s_xgb
            if not has_high_impact and not has_mitre_threat:
                # Opsi 1: Impact-Aware Benign Guard (Benign Drift Dampening)
                s_ens = min(s_ens, damped_cap)
                src = "BENIGN_BEHAVIOR_DRIFT (Low Security Impact)"
                benign_guard_active = True
            else:
                src = "EARLY_BEHAVIOR_DRIFT (Notice Zone)"
        else:
            # Kondisi 5: Normal Baseline Zone (S_XGB < 50 dan S_IF < 65.0)
            s_ens = w4 * s_if + (1.0 - w4) * s_xgb
            src = "NORMAL_BASELINE"

        return round(float(np.clip(s_ens, 0.0, 100.0)), 2), src, benign_guard_active

    def _build_reason(self, feature: str, observed: float, median: float, profile: str) -> str:
        if abs(observed - median) < 1e-6 or (feature != "avg_hour" and observed <= median):
            return f"Berada dalam batas wajar baseline profil ({profile}, median={median:g})"
        if feature in {"admin_action_count", "admin_ratio", "sudo_exec_count", "admin_cmd_ratio"} and observed > median:
            if profile in {"General_Staff", "Linux_Standard_User"}:
                return f"Lonjakan eksekusi utilitas administratif di luar profil {profile}"
            return f"Peningkatan intensitas perintah administratif di atas median {profile}"
        if feature == "privileged_logon_count" and observed > median:
            return "Terdeteksi logon hak istimewa (EID 4672) di atas baseline profil"
        if feature in {"failed_count", "failed_auth_count"} and observed > median:
            return "Lonjakan kegagalan autentikasi atau penolakan akses di atas baseline"
        if feature in {"off_hours_events", "avg_hour", "is_weekend"}:
            return "Penguat kontekstual: aktivitas berlangsung di luar jam kerja reguler"
        if feature in {"unique_targets", "unique_processes", "process_diversity", "unique_commands", "command_diversity"} and observed > median:
            return "Eksplorasi target berkas/jaringan atau keragaman proses di atas kebiasaan normal"
        if observed > median:
            return f"Nilai {feature} ({observed:g}) melampaui median baseline profil ({median:g})"
        return f"Berada dalam batas wajar baseline profil ({profile}, median={median:g})"

    def explain_zero_safe_mad(
        self,
        features_dict: Dict[str, float],
        profile_baseline: str,
        top_k: int = 3,
        os_type: str = "windows",
    ) -> List[Dict[str, Any]]:
        policies = rules_registry.get_policies()
        bh_range = policies.get("business_hours_range", [8.0, 17.5])
        bh_start, bh_end = float(bh_range[0]), float(bh_range[1])

        prof_stats = self.mad_stats.get(profile_baseline) or self.mad_stats.get("General_Staff") or next(iter(self.mad_stats.values()))
        items = []
        off_hours_val = float(features_dict.get("off_hours_events", 0.0))
        for col in self.feature_columns:
            obs = float(features_dict[col])
            st = prof_stats[col]
            med = float(st["median"])
            denom = float(st["safe_denominator"])
            if col == "avg_hour":
                # Jam kerja reguler tanpa off_hours_events tidak dianggap menyimpang
                if off_hours_val <= 0 and bh_start <= obs <= bh_end:
                    z_val = 0.0
                else:
                    z_val = abs(obs - med) / denom
            else:
                # Untuk fitur hitung/rasio aktivitas, hanya lonjakan di atas median (obs > med) yang dihitung sebagai deviasi risiko
                z_val = max(0.0, obs - med) / denom
            items.append({
                "feature": col,
                "category": get_feature_category(col, os_type),
                "impact_tier": get_feature_impact_tier(col, os_type),
                "observed_value": round(obs, 4),
                "profile_median": round(med, 4),
                "robust_z_score": round(float(z_val), 2),
                "reason": self._build_reason(col, obs, med, profile_baseline),
            })

        items.sort(key=lambda x: x["robust_z_score"], reverse=True)
        return items[:top_k]

    def evaluate_single(
        self,
        features_dict: Dict[str, Any],
        profile_baseline: str,
        has_mitre_threat: bool = False,
        os_type: str = "windows",
    ) -> Dict[str, Any]:
        if not self.loaded:
            self.load()

        t0 = time.perf_counter()
        X_df = pd.DataFrame([{col: float(features_dict[col]) for col in self.feature_columns}])[self.feature_columns]

        raw_if = float(-self.if_model.score_samples(X_df)[0])
        s_if = round(float(np.clip(np.interp(raw_if, self.xp_anchors, self.target_anchors), 0.0, 100.0)), 2)

        xgb_prob = float(self.xgb_model.predict_proba(X_df)[0, 1])
        s_xgb = round(xgb_prob * 100.0, 2)

        has_hi, hi_cols = self.has_high_impact_deviation(features_dict, profile_baseline, os_type=os_type)
        s_ens, src, guard_active = self._compute_adaptive_gate(
            s_if, s_xgb, has_high_impact=has_hi, has_mitre_threat=has_mitre_threat
        )
        mad_top3 = self.explain_zero_safe_mad(features_dict, profile_baseline, top_k=3, os_type=os_type)
        latency_ms = round((time.perf_counter() - t0) * 1000.0, 2)

        return {
            "latency_ms": latency_ms,
            "isolation_forest": {
                "raw_score": round(raw_if, 4),
                "risk_score": s_if,
                "severity": self.classify_severity(s_if),
                "threshold_crossed": self.classify_if_threshold(s_if),
            },
            "xgboost": {
                "compromise_probability": round(xgb_prob, 4),
                "risk_score": s_xgb,
                "severity": self.classify_severity(s_xgb),
                "decision_boundary": self.classify_xgb_boundary(s_xgb),
            },
            "hybrid_ensemble": {
                "combined_risk_score": s_ens,
                "severity": self.classify_severity(s_ens),
                "detection_source": src,
                "is_compromised": s_ens >= 78.5,
                "benign_guard_active": guard_active,
                "high_impact_features_triggered": hi_cols,
            },
            "explainability_mad": mad_top3,
        }

    def _evaluate_v3_cold_start_profiling(
        self,
        features_dict: Dict[str, Any],
        profile_baseline: str,
        mitre_techniques: Optional[List[Dict[str, Any]]],
        tier_os: str,
        os_label: str,
        is_admin: bool,
        priors: Dict[str, Any],
        signals: Dict[str, str],
        forensic_evidence: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """Mesin Cold-Start Guard & Baseline Profiling bersama untuk skema simetris 18F (Linux & Windows v3.0)."""
        t0 = time.perf_counter()
        mitre_list = mitre_techniques or []
        off_hrs = float(features_dict.get("off_hours_events", 0))

        failed_key = signals["failed"]
        priv_key = signals["priv"]
        sens_key = signals["sens"]
        recon_key = signals["recon"]
        arch_key = signals["arch"]
        novel_ip_key = signals["novel_ip"]
        persist_key = signals["persist"]
        evasion_key = signals["evasion"]
        unseen_key = signals["unseen_tool"]

        failed_val = float(features_dict.get(failed_key, 0))
        priv_val = float(features_dict.get(priv_key, 0))
        sens_val = float(features_dict.get(sens_key, 0))
        recon_val = float(features_dict.get(recon_key, 0))
        arch_val = float(features_dict.get(arch_key, 0))
        novel_ip_val = float(features_dict.get(novel_ip_key, 0))
        persist_val = float(features_dict.get(persist_key, 0))
        evasion_val = float(features_dict.get(evasion_key, 0))
        unseen_val = float(features_dict.get(unseen_key, 0))
        admin_ratio_val = float(features_dict.get("admin_cmd_ratio", 0) or 0)

        policies = rules_registry.get_policies()
        bf_threshold = float(policies.get("failed_count_brute_force_threshold", 3))
        fe = forensic_evidence or {}
        triggered_rules = [str(r) for r in (fe.get("triggered_wazuh_rules") or [])]
        has_critical_rule = False
        if triggered_rules:
            from backend.baseline_lifecycle import extract_critical_wazuh_rules

            has_critical_rule = bool(
                extract_critical_wazuh_rules(
                    triggered_rules,
                    failed_val=failed_val,
                    bf_threshold=bf_threshold,
                    has_failed_context=bool(features_dict),
                )
            )

        is_priv_profile = is_admin and profile_baseline in {"Privileged_Staff", "Linux_Sudoer_Admin"}
        admin_explicit_safe = (
            is_priv_profile
            and not mitre_list
            and not has_critical_rule
            and failed_val < bf_threshold
            and sens_val == 0
            and arch_val == 0
            and novel_ip_val == 0
            and persist_val == 0
            and evasion_val == 0
        )

        risk = 12.0
        triggered_hi: List[str] = []
        if sens_val >= 1:
            risk += 55.0 + min(25.0, (sens_val - 1) * 12.0)
            triggered_hi.append(sens_key)
        if failed_val >= bf_threshold:
            risk += 45.0 + min(30.0, (failed_val - bf_threshold) * 4.0)
            triggered_hi.append(failed_key)

        if not is_priv_profile:
            if priv_val >= 1:
                risk += 68.0 + min(20.0, (priv_val - 1) * 10.0)
                triggered_hi.append(priv_key)
        elif priv_key == "privileged_logon_count":
            # Windows Privileged_Staff: privileged logon rutin (0 sinyal serangan) tidak dianggap anomali High-Impact
            if not admin_explicit_safe and priv_val >= 12:
                risk += 25.0
                triggered_hi.append(priv_key)
        elif priv_val > 6:
            # Linux_Sudoer_Admin: toleransi rutin sudo_exec_count <= 6
            triggered_hi.append(priv_key)
            risk += 25.0 if priv_val >= 12 else (14.0 + (priv_val - 7) * 2.0)

        admin_routine_applied = False
        admin_extreme_recon = is_priv_profile and (
            recon_val >= 10 or (admin_ratio_val > 0.50 and (recon_val >= 3 or priv_val > 6))
        )
        if not is_priv_profile:
            if recon_val >= 2:
                risk += 30.0 + min(20.0, (recon_val - 2) * 8.0)
                triggered_hi.append(recon_key)
        elif admin_extreme_recon:
            risk += 68.0 + min(20.0, max(0.0, recon_val - 10.0) * 3.0 + max(0.0, admin_ratio_val - 0.50) * 20.0)
            triggered_hi.append(recon_key)
        elif admin_explicit_safe and recon_val <= 8 and admin_ratio_val <= 0.40:
            admin_routine_applied = True
            if recon_val > 2:
                risk += min(14.0, (recon_val - 2) * 2.0)
            if admin_ratio_val > 0.20:
                risk += min(8.0, (admin_ratio_val - 0.20) * 30.0)
        elif admin_explicit_safe:
            if recon_val >= 9:
                risk += 38.0
                triggered_hi.append(recon_key)
            elif recon_val > 2:
                risk += min(16.0, (recon_val - 2) * 2.5)
            if admin_ratio_val > 0.40:
                risk += min(14.0, 6.0 + (admin_ratio_val - 0.40) * 80.0)
        elif recon_val >= 2:
            risk += 30.0 + min(20.0, (recon_val - 2) * 8.0)
            triggered_hi.append(recon_key)

        if arch_val >= 1 and (not is_priv_profile or tier_os == "windows_v3"):
            risk += 35.0
            triggered_hi.append(arch_key)
        if novel_ip_val >= 1:
            risk += 28.0 + min(20.0, (novel_ip_val - 1) * 10.0)
            triggered_hi.append(novel_ip_key)
        if persist_val >= 1:
            risk += 45.0 + min(25.0, (persist_val - 1) * 12.0)
            triggered_hi.append(persist_key)
        if evasion_val >= 1:
            risk += 48.0 + min(25.0, (evasion_val - 1) * 12.0)
            triggered_hi.append(evasion_key)
        # Novelty Tier (2D Gating): unseen_process_count / unseen_command_count sendirian
        # tanpa High-Impact atau MITRE dibatasi di bawah 65.0 agar aplikasi GUI baru dipelajari.
        if triggered_hi or mitre_list:
            if unseen_val >= 2:
                risk += min(18.0, max(4.0, (unseen_val - 1) * 4.0))
        elif unseen_val >= 4:
            risk += min(18.0, (unseen_val - 3) * 3.5)

        if off_hrs > 0:
            if triggered_hi or mitre_list:
                risk += 6.0
            elif admin_routine_applied and (recon_val >= 1 or priv_val >= 1):
                risk += 4.0

        unique_tactics = sorted({
            str(m.get("tactic") or "").strip()
            for m in mitre_list
            if isinstance(m, dict) and str(m.get("tactic") or "").strip()
        })
        unique_tactic_count = len(unique_tactics)

        if mitre_list:
            heavy_impact = [f for f in triggered_hi if f != recon_key]
            ind_corpus = " ".join(str(m.get("matched_indicator") or "") for m in mitre_list if isinstance(m, dict)).lower().replace(".exe", "")
            has_high_sev_discovery = (
                bool(heavy_impact)
                or recon_val >= 3
                or any(tok in ind_corpus for tok in _HIGH_SEVERITY_DISCOVERY_MARKERS)
            )
            if unique_tactic_count >= 2:
                # Kill-Chain Reinforcement (Revisi 2): >=2 taktik berbeda dalam 1 jendela
                has_critical_tactic = bool(set(unique_tactics) & {"Exfiltration", "Initial Access", "Credential Access"})
                if unique_tactic_count >= 3 or has_critical_tactic:
                    risk = max(risk, 91.5 + min(7.0, (len(mitre_list) - 2) * 2.0))
                else:
                    risk = max(risk, 85.0 + min(5.5, (len(mitre_list) - 1) * 2.5))
            elif unique_tactics == ["Discovery"] and not has_high_sev_discovery:
                # 1 taktik Discovery ringan tanpa indikator impact berat ditahan di NOTICE (65.0-78.4)
                risk = min(78.4, max(risk, 68.5))
            else:
                risk = max(risk, 79.5 + min(12.0, (len(mitre_list) - 1) * 5.0))

        s_ens = round(float(np.clip(risk, 0.0, 99.5)), 2)
        raw_proxy = round(0.40 + (s_ens / 100.0) * 0.25, 4)
        sev = self.classify_severity(s_ens)
        src = (
            f"COLD_START_GUARD ({os_label} Rule + MITRE Profiling)"
            if s_ens >= 65.0
            else f"PROFILING_BASELINE_INGESTION ({os_label})"
        )

        mad_items = []
        for col, (med, denom) in priors.items():
            if col not in features_dict:
                continue
            obs = float(features_dict[col])
            if col == "avg_hour":
                z_val = 0.0 if (off_hrs <= 0 and 8.0 <= obs <= 17.5) else abs(obs - med) / denom
            else:
                z_val = max(0.0, obs - med) / denom
            mad_items.append({
                "feature": col,
                "category": get_feature_category(col, tier_os),
                "impact_tier": get_feature_impact_tier(col, tier_os),
                "observed_value": round(obs, 4),
                "profile_median": round(med, 4),
                "robust_z_score": round(float(z_val), 2),
                "reason": self._build_reason(col, obs, med, profile_baseline),
            })
        mad_items.sort(key=lambda x: x["robust_z_score"], reverse=True)
        latency_ms = round((time.perf_counter() - t0) * 1000.0, 2)

        return {
            "latency_ms": latency_ms,
            "isolation_forest": {
                "raw_score": raw_proxy,
                "risk_score": s_ens,
                "severity": sev,
                "threshold_crossed": self.classify_if_threshold(s_ens),
                "mode": "COLD_START_PROFILING_PROXY",
            },
            "xgboost": {
                "compromise_probability": round(s_ens / 100.0, 4) if mitre_list else 0.0,
                "risk_score": s_ens if mitre_list else 0.0,
                "severity": sev if mitre_list else "NORMAL",
                "decision_boundary": "COLD_START_GUARD" if mitre_list else "NOT_TRAINED_YET",
            },
            "hybrid_ensemble": {
                "combined_risk_score": s_ens,
                "severity": sev,
                "detection_source": src,
                "is_compromised": s_ens >= 78.5,
                "benign_guard_active": False,
                "high_impact_features_triggered": triggered_hi,
                "unique_tactic_count": unique_tactic_count,
                "mitre_tactics": unique_tactics,
            },
            "explainability_mad": mad_items[:3],
        }

    def evaluate_linux_profiling(
        self,
        features_dict: Dict[str, Any],
        profile_baseline: str,
        mitre_techniques: Optional[List[Dict[str, Any]]] = None,
        forensic_evidence: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """Pipeline Linux 18F (Opsi W-1) — Cold-Start Guard & Baseline Profiling sebelum artefak ML Linux dibekukan."""
        is_admin = profile_baseline == "Linux_Sudoer_Admin"
        priors = {
            "total_events": (14.0 if is_admin else 10.0, 5.0),
            "ssh_logon_count": (1.0, 1.0),
            "sudo_exec_count": (3.0 if is_admin else 0.0, 1.5 if is_admin else 0.1),
            "failed_auth_count": (0.0, 0.1),
            "off_hours_events": (0.0, 2.0),
            "is_weekend": (0.0, 0.35),
            "avg_hour": (12.0, 3.5),
            "unique_commands": (6.0, 2.5),
            "command_diversity": (0.45, 0.15),
            "unique_targets": (3.0, 1.5),
            "shell_recon_count": (0.0, 0.2),
            "sensitive_file_access_count": (0.0, 0.1),
            "archive_transfer_count": (1.0 if is_admin else 0.0, 0.5 if is_admin else 0.1),
            "admin_cmd_ratio": (0.25 if is_admin else 0.0, 0.12 if is_admin else 0.1),
            "unseen_source_ip_count": (0.0, 0.1),
            "persistence_or_account_mod_count": (0.0, 0.1),
            "exec_from_temp_or_obfuscated_count": (0.0, 0.1),
            "unseen_command_count": (0.0, 0.5),
        }
        signals = {
            "failed": "failed_auth_count",
            "priv": "sudo_exec_count",
            "sens": "sensitive_file_access_count",
            "recon": "shell_recon_count",
            "arch": "archive_transfer_count",
            "novel_ip": "unseen_source_ip_count",
            "persist": "persistence_or_account_mod_count",
            "evasion": "exec_from_temp_or_obfuscated_count",
            "unseen_tool": "unseen_command_count",
        }
        return self._evaluate_v3_cold_start_profiling(
            features_dict=features_dict,
            profile_baseline=profile_baseline,
            mitre_techniques=mitre_techniques,
            tier_os="linux",
            os_label="Linux 18F",
            is_admin=is_admin,
            priors=priors,
            signals=signals,
            forensic_evidence=forensic_evidence,
        )

    def evaluate_windows_v3_profiling(
        self,
        features_dict: Dict[str, Any],
        profile_baseline: str,
        mitre_techniques: Optional[List[Dict[str, Any]]] = None,
        forensic_evidence: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """Pipeline Windows v3.0 18F (Opsi W-1) — Cold-Start Guard & Baseline Profiling sebelum re-train 18F."""
        is_admin = profile_baseline == "Privileged_Staff"
        priors = {
            "total_events": (18.0 if is_admin else 12.0, 6.0),
            "logon_count": (2.0, 1.0),
            "privileged_logon_count": (2.0 if is_admin else 0.0, 1.0 if is_admin else 0.1),
            "failed_logon_count": (0.0, 0.1),
            "off_hours_events": (0.0, 2.0),
            "is_weekend": (0.0, 0.35),
            "avg_hour": (12.0, 3.5),
            "unique_processes": (7.0, 2.5),
            "process_diversity": (0.45, 0.15),
            "unique_targets": (3.0, 1.5),
            "recon_or_admin_cmd_count": (2.0 if is_admin else 0.0, 1.0 if is_admin else 0.2),
            "object_access_denied_count": (0.0, 0.1),
            "archive_or_nonbrowser_net_count": (0.0, 0.2),
            "admin_cmd_ratio": (0.20 if is_admin else 0.0, 0.10 if is_admin else 0.1),
            "remote_or_explicit_logon_count": (0.0, 0.1),
            "persistence_or_account_mod_count": (0.0, 0.1),
            "encoded_or_lolbin_count": (0.0, 0.1),
            "unseen_process_count": (0.0, 0.5),
        }
        signals = {
            "failed": "failed_logon_count",
            "priv": "privileged_logon_count",
            "sens": "object_access_denied_count",
            "recon": "recon_or_admin_cmd_count",
            "arch": "archive_or_nonbrowser_net_count",
            "novel_ip": "remote_or_explicit_logon_count",
            "persist": "persistence_or_account_mod_count",
            "evasion": "encoded_or_lolbin_count",
            "unseen_tool": "unseen_process_count",
        }
        return self._evaluate_v3_cold_start_profiling(
            features_dict=features_dict,
            profile_baseline=profile_baseline,
            mitre_techniques=mitre_techniques,
            tier_os="windows_v3",
            os_label="Windows v3.0 18F",
            is_admin=is_admin,
            priors=priors,
            signals=signals,
            forensic_evidence=forensic_evidence,
        )

    def evaluate_batch_dataframe(self, df: pd.DataFrame, os_type: str = "windows") -> List[Dict[str, Any]]:
        if not self.loaded:
            self.load()
        from backend.mitre_mapper import map_forensic_to_mitre

        X_df = df[self.feature_columns].astype(float)
        raw_ifs = -self.if_model.score_samples(X_df)
        s_ifs = np.clip(np.interp(raw_ifs, self.xp_anchors, self.target_anchors), 0.0, 100.0)
        xgb_probs = self.xgb_model.predict_proba(X_df)[:, 1]
        s_xgbs = xgb_probs * 100.0

        results = []
        for idx in range(len(df)):
            row = df.iloc[idx]
            s_if = round(float(s_ifs[idx]), 2)
            s_xgb = round(float(s_xgbs[idx]), 2)
            feat_d = {c: float(row[c]) for c in self.feature_columns}
            prof = str(row.get("profile_baseline", "General_Staff"))
            try:
                cmds = json.loads(row.get("sample_command_lines", "[]"))
            except Exception:
                cmds = []
            try:
                rules = json.loads(row.get("triggered_wazuh_rules", "[]"))
            except Exception:
                rules = []
            has_mitre = len(map_forensic_to_mitre({"sample_command_lines": cmds, "triggered_wazuh_rules": rules}, feat_d, "", os_type=os_type)) > 0
            has_hi, _ = self.has_high_impact_deviation(feat_d, prof, os_type=os_type)
            s_ens, src, _ = self._compute_adaptive_gate(s_if, s_xgb, has_high_impact=has_hi, has_mitre_threat=has_mitre)
            mad_top3 = self.explain_zero_safe_mad(feat_d, prof, top_k=3, os_type=os_type)
            results.append({
                "if_raw_score": round(float(raw_ifs[idx]), 4),
                "if_risk_score": s_if,
                "xgb_risk_score": s_xgb,
                "ensemble_risk_score": s_ens,
                "severity_level": self.classify_severity(s_ens),
                "detection_source": src,
                "explainability_mad": mad_top3,
            })
        return results
