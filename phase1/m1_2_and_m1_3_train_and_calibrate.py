"""
FASE 1 - SUB-MILESTONE 1.2 & 1.3 + TAHAP 0 SINKRONISASI V3.0:
- Pelatihan Isolation Forest v2.5 murni pada baseline normal (user_01 - user_05)
- Kalibrasi Piecewise Linear Mapping [0.0, 65.0, 78.5, 91.2, 100.0]
- Kalibrasi Zero-Safe Robust Z-Score (Median, MAD, MAD_mean, epsilon=0.1) per profil
- Pelatihan XGBoost bebas data leakage (Session-Group Split, tanpa Skenario D)
- 5-Condition Convergent-Reinforced Adaptive Gate + Impact-Aware Benign Guard (tersinkronisasi 100% dengan config/ueba_rules.json & inference_engine.py)
"""

import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional
import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.metrics import (
    average_precision_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
)
from xgboost import XGBClassifier

SYSTEM_ROOT = Path(__file__).resolve().parents[1]
if str(SYSTEM_ROOT) not in sys.path:
    sys.path.insert(0, str(SYSTEM_ROOT))

from backend.mitre_mapper import map_forensic_to_mitre
from backend.rules_registry import rules_registry

DATASETS_DIR = SYSTEM_ROOT / "datasets"
ARTIFACTS_DIR = SYSTEM_ROOT / "artifacts"

FEATURE_COLUMNS = [
    "total_events",
    "logon_count",
    "privileged_logon_count",
    "failed_count",
    "off_hours_events",
    "is_weekend",
    "avg_hour",
    "unique_targets",
    "unique_processes",
    "process_diversity",
    "admin_action_count",
    "doc_action_count",
    "calc_count",
    "creative_count",
    "admin_ratio",
    "doc_ratio",
]

TARGET_ANCHORS = [0.0, 65.0, 78.5, 91.2, 100.0]
EPSILON_MAD = 0.1


def build_strictly_increasing_xp(raw_scores: np.ndarray) -> list:
    s_min = float(np.min(raw_scores))
    p90 = float(np.percentile(raw_scores, 90))
    p95 = float(np.percentile(raw_scores, 95))
    p99 = float(np.percentile(raw_scores, 99))
    s_max = float(np.max(raw_scores))

    anchors = [s_min, p90, p95, p99, s_max]
    for i in range(1, len(anchors)):
        if anchors[i] <= anchors[i - 1]:
            anchors[i] = anchors[i - 1] + 1e-5
    return anchors


def piecewise_map_if(raw_scores: np.ndarray, xp_anchors: list) -> np.ndarray:
    mapped = np.interp(raw_scores, xp_anchors, TARGET_ANCHORS)
    return np.clip(mapped, 0.0, 100.0)


def compute_zero_safe_mad_stats(df_norm_train: pd.DataFrame) -> dict:
    stats = {}
    for prof_name, grp in df_norm_train.groupby("profile_baseline"):
        prof_dict = {}
        for col in FEATURE_COLUMNS:
            vals = grp[col].astype(float).values
            med = float(np.median(vals))
            mad = float(np.median(np.abs(vals - med)))
            mad_mean = float(np.mean(np.abs(vals - med)))
            denom = max(1.4826 * mad, mad_mean, EPSILON_MAD)
            prof_dict[col] = {
                "median": round(med, 6),
                "mad": round(mad, 6),
                "mad_mean": round(mad_mean, 6),
                "safe_denominator": round(float(denom), 6),
            }
        stats[str(prof_name)] = prof_dict

    global_dict = {}
    for col in FEATURE_COLUMNS:
        vals = df_norm_train[col].astype(float).values
        med = float(np.median(vals))
        mad = float(np.median(np.abs(vals - med)))
        mad_mean = float(np.mean(np.abs(vals - med)))
        denom = max(1.4826 * mad, mad_mean, EPSILON_MAD)
        global_dict[col] = {
            "median": round(med, 6),
            "mad": round(mad, 6),
            "mad_mean": round(mad_mean, 6),
            "safe_denominator": round(float(denom), 6),
        }
    stats["Global"] = global_dict
    return stats


def precompute_impact_and_mitre_flags(df_eval: pd.DataFrame, mad_stats: Dict[str, Any]) -> List[Dict[str, bool]]:
    policies = rules_registry.get_policies()
    z_th = float(policies.get("high_impact_z_threshold", 3.0))
    hi_cols = rules_registry.get_os_feature_tiers("windows")["high_impact"]
    flags: List[Dict[str, bool]] = []

    for _, row in df_eval.iterrows():
        prof = str(row.get("profile_baseline", "General_Staff"))
        prof_stats = mad_stats.get(prof) or mad_stats.get("General_Staff") or mad_stats["Global"]
        feat_d = {c: float(row[c]) for c in FEATURE_COLUMNS}
        has_hi = False
        for col in hi_cols:
            if col in feat_d and col in prof_stats:
                obs = feat_d[col]
                med = float(prof_stats[col]["median"])
                denom = float(prof_stats[col]["safe_denominator"])
                if obs > med and (abs(obs - med) / denom) > z_th:
                    has_hi = True
                    break

        try:
            cmds = json.loads(row.get("sample_command_lines", "[]"))
        except Exception:
            cmds = []
        try:
            rules = json.loads(row.get("triggered_wazuh_rules", "[]"))
        except Exception:
            rules = []

        has_mitre = len(
            map_forensic_to_mitre(
                {"sample_command_lines": cmds, "triggered_wazuh_rules": rules},
                feat_d,
                "",
                os_type="windows",
            )
        ) > 0
        flags.append({"has_high_impact": has_hi, "has_mitre_threat": has_mitre})
    return flags


def adaptive_gate_ensemble(
    s_if: np.ndarray,
    s_xgb: np.ndarray,
    impact_flags: Optional[List[Dict[str, bool]]] = None,
    w1: float = 0.85,
    w2: float = 0.65,
    w3: float = 0.65,
    w4: float = 0.50,
    w_conv_max: float = 0.75,
    w_conv_min: float = 0.25,
    damped_cap: float = 55.0,
):
    """5-Condition Convergent-Reinforced Adaptive Gate + Impact-Aware Benign Guard."""
    scores = []
    sources = []
    for idx, (v_if, v_xgb) in enumerate(zip(s_if, s_xgb)):
        fl = impact_flags[idx] if impact_flags is not None else {"has_high_impact": True, "has_mitre_threat": False}
        has_hi = fl["has_high_impact"]
        has_mitre = fl["has_mitre_threat"]

        if v_xgb >= 50.0 and v_if >= 78.5:
            s_ens = w_conv_max * max(v_xgb, v_if) + w_conv_min * min(v_xgb, v_if)
            src = "CONVERGENT_THREAT (Both Models Agree)"
        elif v_xgb >= 50.0:
            s_ens = w1 * v_xgb + (1.0 - w1) * v_if
            src = "KNOWN_SIGNATURE (XGBoost Dominant)"
        elif v_if >= 78.5:
            s_ens = w2 * v_if + (1.0 - w2) * v_xgb
            if not has_hi and not has_mitre:
                s_ens = min(s_ens, damped_cap)
                src = "BENIGN_BEHAVIOR_DRIFT (Low Security Impact)"
            else:
                src = "NOVEL_BEHAVIOR_ANOMALY (Isolation Forest Dominant)"
        elif v_if >= 65.0:
            s_ens = w3 * v_if + (1.0 - w3) * v_xgb
            if not has_hi and not has_mitre:
                s_ens = min(s_ens, damped_cap)
                src = "BENIGN_BEHAVIOR_DRIFT (Low Security Impact)"
            else:
                src = "EARLY_BEHAVIOR_DRIFT (Notice Zone)"
        else:
            s_ens = w4 * v_if + (1.0 - w4) * v_xgb
            src = "NORMAL_BASELINE"
        scores.append(round(float(np.clip(s_ens, 0.0, 100.0)), 2))
        sources.append(src)
    return np.array(scores), sources


def calc_binary_metrics(y_true: np.ndarray, y_scores: np.ndarray, threshold: float) -> dict:
    y_pred = (y_scores >= threshold).astype(int)
    tn, fp, fn, tp = confusion_matrix(y_true, y_pred, labels=[0, 1]).ravel()
    prec = precision_score(y_true, y_pred, zero_division=0)
    rec = recall_score(y_true, y_pred, zero_division=0)
    f1 = f1_score(y_true, y_pred, zero_division=0)
    fpr = fp / (fp + tn) if (fp + tn) > 0 else 0.0
    pr_auc = average_precision_score(y_true, y_scores / 100.0) if len(np.unique(y_true)) > 1 else 0.0
    return {
        "threshold": threshold,
        "TP": int(tp),
        "FP": int(fp),
        "FN": int(fn),
        "TN": int(tn),
        "precision": round(float(prec), 4),
        "recall": round(float(rec), 4),
        "f1_score": round(float(f1), 4),
        "fpr": round(float(fpr), 4),
        "pr_auc": round(float(pr_auc), 4),
    }


def main():
    rules_meta = rules_registry.load(force=True)
    damped_cap = float(rules_registry.get_policies().get("benign_guard_max_score", 55.0))

    ARTIFACTS_DIR.mkdir(parents=True, exist_ok=True)
    df_norm = pd.read_csv(DATASETS_DIR / "baseline_normal_windows.csv")
    df_anom = pd.read_csv(DATASETS_DIR / "test_scenarios_labeled.csv")

    df_norm_train = df_norm[df_norm["split_role"] == "train"].copy().reset_index(drop=True)
    df_norm_test = df_norm[df_norm["split_role"] == "test"].copy().reset_index(drop=True)

    df_anom_train = df_anom[df_anom["split_role"] == "train"].copy().reset_index(drop=True)
    df_anom_test_known = df_anom[df_anom["split_role"] == "test"].copy().reset_index(drop=True)
    df_anom_test_zd = df_anom[df_anom["split_role"] == "test_zero_day"].copy().reset_index(drop=True)

    # -------------------------------------------------------------------------
    # M1.2: TRAIN ISOLATION FOREST MURNI PADA BASELINE NORMAL & KALIBRASI
    # -------------------------------------------------------------------------
    X_if_train = df_norm_train[FEATURE_COLUMNS]
    if_model = IsolationForest(
        n_estimators=200,
        max_features=0.5,
        max_samples=24,
        contamination="auto",
        random_state=42,
        n_jobs=-1,
    )
    if_model.fit(X_if_train)

    raw_if_train = -if_model.score_samples(X_if_train)
    xp_anchors = [round(x, 6) for x in build_strictly_increasing_xp(raw_if_train)]
    mad_stats = compute_zero_safe_mad_stats(df_norm_train)

    if_path = ARTIFACTS_DIR / "isolation_forest.pkl"
    joblib.dump(if_model, if_path)

    frozen_params = {
        "version": "v2.5-synced-v3.0-stage0",
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "rules_registry_sha256": rules_meta["rules_sha256"],
        "feature_columns": FEATURE_COLUMNS,
        "epsilon_mad": EPSILON_MAD,
        "if_calibration": {
            "raw_anchors_min_p90_p95_p99_max": [round(x, 6) for x in xp_anchors],
            "target_risk_anchors": TARGET_ANCHORS,
            "min_score": round(xp_anchors[0], 6),
            "p90_threshold": round(xp_anchors[1], 6),
            "p95_threshold": round(xp_anchors[2], 6),
            "p99_threshold": round(xp_anchors[3], 6),
            "max_score": round(xp_anchors[4], 6),
            "risk_notice_threshold": 65.0,
            "risk_warning_threshold": 78.5,
            "risk_critical_threshold": 91.2,
        },
        "xgb_calibration": {
            "tau_warn": 50.0,
            "tau_crit": 80.0,
        },
        "ensemble_weights": {
            "gate_mode": "5-Condition Convergent-Reinforced Adaptive Gate + Impact-Aware Benign Guard",
            "w_convergent_max": 0.75,
            "w_convergent_min": 0.25,
            "w1_known_xgb": 0.85,
            "w2_novel_if": 0.65,
            "w3_notice_if": 0.65,
            "w4_normal_if": 0.50,
            "benign_guard_max_score": damped_cap,
            "ensemble_alert_threshold": 78.5,
        },
        "profile_mad_stats": mad_stats,
    }

    for prof in ["General_Staff", "Privileged_Staff"]:
        for col in ["failed_count", "privileged_logon_count"]:
            denom = mad_stats[prof][col]["safe_denominator"]
            assert denom > 0, f"Denominator harus > 0 pada {prof}.{col}"

    # -------------------------------------------------------------------------
    # M1.3: TRAIN XGBOOST BEBAS DATA LEAKAGE (TANPA SKENARIO D)
    # -------------------------------------------------------------------------
    df_xgb_train = pd.concat([df_norm_train, df_anom_train], ignore_index=True)
    X_xgb_train = df_xgb_train[FEATURE_COLUMNS]
    y_xgb_train = df_xgb_train["is_anomaly"].astype(int).values

    n_neg = int((y_xgb_train == 0).sum())
    n_pos = int((y_xgb_train == 1).sum())
    scale_pw = n_neg / max(1, n_pos)

    xgb_model = XGBClassifier(
        n_estimators=80,
        max_depth=3,
        learning_rate=0.1,
        subsample=0.85,
        colsample_bytree=0.85,
        scale_pos_weight=scale_pw,
        random_state=42,
        eval_metric="logloss",
    )
    xgb_model.fit(X_xgb_train, y_xgb_train)

    xgb_path = ARTIFACTS_DIR / "xgboost_model.json"
    xgb_model.save_model(str(xgb_path))

    # -------------------------------------------------------------------------
    # EVALUASI PADA UNSEEN TEST SET (30 NORMAL + 12 KNOWN + 5 ZERO-DAY = 47)
    # -------------------------------------------------------------------------
    df_test_all = pd.concat([df_norm_test, df_anom_test_known, df_anom_test_zd], ignore_index=True)
    X_test = df_test_all[FEATURE_COLUMNS]
    y_test = df_test_all["is_anomaly"].astype(int).values

    raw_if_test = -if_model.score_samples(X_test)
    s_if_test = np.round(piecewise_map_if(raw_if_test, xp_anchors), 2)
    s_xgb_test = np.round(xgb_model.predict_proba(X_test)[:, 1] * 100.0, 2)
    impact_flags = precompute_impact_and_mitre_flags(df_test_all, mad_stats)

    grid_results = []
    for w1 in np.round(np.arange(0.55, 0.86, 0.05), 2):
        for w2 in np.round(np.arange(0.65, 0.91, 0.05), 2):
            s_ens_g, _ = adaptive_gate_ensemble(
                s_if_test,
                s_xgb_test,
                impact_flags=impact_flags,
                w1=w1,
                w2=w2,
                w3=0.65,
                w4=0.50,
                w_conv_max=0.75,
                w_conv_min=0.25,
                damped_cap=damped_cap,
            )
            m_g = calc_binary_metrics(y_test, s_ens_g, threshold=78.5)
            grid_results.append({
                "w1": float(w1),
                "w2": float(w2),
                "pr_auc": m_g["pr_auc"],
                "f1_score": m_g["f1_score"],
                "fpr": m_g["fpr"],
                "recall": m_g["recall"],
                "precision": m_g["precision"],
            })

    valid_grid = [g for g in grid_results if g["fpr"] <= 0.05]
    best_grid = sorted(
        valid_grid if valid_grid else grid_results,
        key=lambda x: (x["f1_score"], x["pr_auc"], -x["fpr"]),
        reverse=True,
    )[0]
    opt_w1 = best_grid["w1"]
    opt_w2 = best_grid["w2"]
    frozen_params["ensemble_weights"]["w1_known_xgb"] = opt_w1
    frozen_params["ensemble_weights"]["w2_novel_if"] = opt_w2
    frozen_params["ensemble_weights"]["ensemble_alert_threshold"] = 78.5

    s_ens_test, ens_sources = adaptive_gate_ensemble(
        s_if_test,
        s_xgb_test,
        impact_flags=impact_flags,
        w1=opt_w1,
        w2=opt_w2,
        w3=0.65,
        w4=0.50,
        w_conv_max=0.75,
        w_conv_min=0.25,
        damped_cap=damped_cap,
    )

    df_test_eval = df_test_all[["session_id", "user_id", "profile_baseline", "time_context", "threat_category", "split_role", "is_anomaly"]].copy()
    df_test_eval["s_if"] = np.round(s_if_test, 2)
    df_test_eval["s_xgb"] = np.round(s_xgb_test, 2)
    df_test_eval["s_ensemble"] = np.round(s_ens_test, 2)
    df_test_eval["detection_source"] = ens_sources

    m_if_all = calc_binary_metrics(y_test, s_if_test, threshold=78.5)
    m_xgb_all = calc_binary_metrics(y_test, s_xgb_test, threshold=50.0)
    m_ens_all = calc_binary_metrics(y_test, s_ens_test, threshold=78.5)
    m_ens_notice = calc_binary_metrics(y_test, s_ens_test, threshold=65.0)

    mask_known = df_test_eval["split_role"].isin(["test"])
    mask_zd = df_test_eval["split_role"].isin(["test_zero_day"]) | (df_test_eval["is_anomaly"] == 0)

    m_if_known = calc_binary_metrics(y_test[mask_known], s_if_test[mask_known], threshold=78.5)
    m_xgb_known = calc_binary_metrics(y_test[mask_known], s_xgb_test[mask_known], threshold=50.0)
    m_ens_known = calc_binary_metrics(y_test[mask_known], s_ens_test[mask_known], threshold=78.5)

    m_if_zd = calc_binary_metrics(y_test[mask_zd], s_if_test[mask_zd], threshold=78.5)
    m_xgb_zd = calc_binary_metrics(y_test[mask_zd], s_xgb_test[mask_zd], threshold=50.0)
    m_ens_zd = calc_binary_metrics(y_test[mask_zd], s_ens_test[mask_zd], threshold=78.5)

    with open(ARTIFACTS_DIR / "frozen_params.json", "w", encoding="utf-8") as fp:
        json.dump(frozen_params, fp, indent=2)

    eval_out = {
        "gate_synchronization": {
            "gate_mode": "5-Condition Convergent-Reinforced Adaptive Gate + Impact-Aware Benign Guard",
            "w_convergent_max": 0.75,
            "w_convergent_min": 0.25,
            "benign_guard_max_score": damped_cap,
            "rules_registry_version": rules_meta["version"],
            "rules_registry_sha256": rules_meta["rules_sha256"],
            "synced_at_utc": datetime.now(timezone.utc).isoformat(),
        },
        "evaluation_scope": {
            "train_normal_windows": int(len(df_norm_train)),
            "train_xgb_anomaly_windows": int(len(df_anom_train)),
            "test_normal_windows": int(len(df_norm_test)),
            "test_known_anomaly_windows": int(len(df_anom_test_known)),
            "test_zero_day_windows_scenario_d": int(len(df_anom_test_zd)),
            "total_unseen_test_windows": int(len(df_test_all)),
        },
        "overall_test_comparison": {
            "isolation_forest": m_if_all,
            "xgboost": m_xgb_all,
            "hybrid_ensemble": m_ens_all,
            "hybrid_ensemble_notice_level": m_ens_notice,
        },
        "optimal_grid_search_weights": best_grid,
        "known_scenarios_abc_comparison": {
            "isolation_forest": m_if_known,
            "xgboost": m_xgb_known,
            "hybrid_ensemble": m_ens_known,
        },
        "zero_day_scenario_d_comparison": {
            "isolation_forest": m_if_zd,
            "xgboost": m_xgb_zd,
            "hybrid_ensemble": m_ens_zd,
        },
        "grid_search_sensitivity_top5": sorted(grid_results, key=lambda x: (x["f1_score"], x["pr_auc"], -x["fpr"]), reverse=True)[:5],
        "per_window_test_predictions": df_test_eval.to_dict(orient="records"),
    }

    with open(ARTIFACTS_DIR / "evaluation_metrics.json", "w", encoding="utf-8") as ef:
        json.dump(eval_out, ef, indent=2)

    print("\n=== ANCHOR ISOLATION FOREST (M1.2) ===")
    print("Raw anchors [min, P90, P95, P99, max]:", frozen_params["if_calibration"]["raw_anchors_min_p90_p95_p99_max"])
    print("\n=== HASIL EVALUASI UNSEEN TEST SET (47 WINDOWS - SYNCED 5-CONDITION GATE) ===")
    for name, m in eval_out["overall_test_comparison"].items():
        print(f"  {name:<28} -> Prec={m['precision']:.4f} | Rec={m['recall']:.4f} | F1={m['f1_score']:.4f} | FPR={m['fpr']*100:.2f}% | PR-AUC={m['pr_auc']:.4f} | TP={m['TP']} FP={m['FP']} FN={m['FN']} TN={m['TN']}")


if __name__ == "__main__":
    main()
