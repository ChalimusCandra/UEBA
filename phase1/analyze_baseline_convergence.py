"""
PRIORITAS 1 (v3.0): Skrip Analisis Konvergensi Baseline (Delta P95, KS-Test, JSD)
================================================================================
Menghitung statistik inkremental harian (Median, MAD, P90, P95, P99) dari Hari ke-1
hingga Hari ke-N pada jendela normal bersih, lalu mengukur konvergensi empiris
antar-hari berturut-turut menggunakan 3 metrik objektif:
  1. Perubahan relatif P95 (Delta P95 = |P95(t) - P95(t-1)| / P95(t-1)) < 5%
  2. Kolmogorov-Smirnov Two-Sample Test (KS-Test statistic & p-value)
  3. Jensen-Shannon Divergence (JSD) pada histogram probabilitas ber-bin tetap
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
from scipy.spatial.distance import jensenshannon
from scipy.stats import ks_2samp

SYSTEM_ROOT = Path(__file__).resolve().parents[1]

DEFAULT_CSV_LINUX = SYSTEM_ROOT / "datasets" / "offline_v3" / "extracted" / "linux_18f_60m.csv"
DEFAULT_OUT_DIR = SYSTEM_ROOT / "datasets" / "offline_v3" / "convergence"

KEY_FEATURES_BY_OS: Dict[str, List[str]] = {
    "linux": [
        "total_events",
        "ssh_logon_count",
        "sudo_exec_count",
        "unique_commands",
        "command_diversity",
        "unique_targets",
        "admin_cmd_ratio",
        "avg_hour",
    ],
    "windows": [
        "total_events",
        "logon_count",
        "privileged_logon_count",
        "unique_processes",
        "process_diversity",
        "unique_targets",
        "recon_or_admin_cmd_count",
        "admin_cmd_ratio",
        "avg_hour",
    ],
}


def compute_jsd(vals_prev: np.ndarray, vals_curr: np.ndarray, global_min: float, global_max: float, bins: int = 12) -> Tuple[float, float]:
    """Menghitung jarak JSD (sqrt) dan divergensi JSD = distance^2 dalam basis 2 ([0, 1])."""
    if len(vals_prev) == 0 or len(vals_curr) == 0:
        return 0.0, 0.0
    if global_max <= global_min:
        return 0.0, 0.0
    edges = np.linspace(global_min - 1e-9, global_max + 1e-9, bins + 1)
    h_prev, _ = np.histogram(vals_prev, bins=edges)
    h_curr, _ = np.histogram(vals_curr, bins=edges)
    p = h_prev.astype(float) + 1e-12
    q = h_curr.astype(float) + 1e-12
    p /= p.sum()
    q /= q.sum()
    js_dist = float(jensenshannon(p, q, base=2.0))
    if np.isnan(js_dist):
        return 0.0, 0.0
    js_div = float(js_dist ** 2)
    return round(js_dist, 6), round(js_div, 6)


def analyze_convergence(
    df_in: pd.DataFrame,
    os_type: str,
    agent_id: Optional[str] = None,
    include_background: bool = False,
    features: Optional[Sequence[str]] = None,
) -> pd.DataFrame:
    df = df_in.copy()
    if df.empty:
        return pd.DataFrame()

    if agent_id:
        df = df[df["agent_id"] == agent_id].copy()
    if "is_anomaly" in df.columns:
        df = df[df["is_anomaly"] == 0].copy()
    if "ground_truth_status" in df.columns:
        allowed_gt = {"normal_matched", "unmatched_background"} if include_background else {"normal_matched"}
        df_sub = df[df["ground_truth_status"].isin(allowed_gt)].copy()
        if df_sub.empty and not include_background:
            df_sub = df[df["ground_truth_status"] != "unauthenticated_noise"].copy()
        df = df_sub

    if df.empty:
        return pd.DataFrame()

    df["local_date"] = pd.to_datetime(df["window_start"]).dt.date.astype(str)
    all_days = sorted(df["local_date"].unique())
    feat_list = [f for f in (features or KEY_FEATURES_BY_OS[os_type]) if f in df.columns]
    users = sorted(df["user_id"].unique())
    scopes = [("ALL_USERS", df)] + [(u, df[df["user_id"] == u]) for u in users]

    rows: List[Dict[str, Any]] = []
    for scope_name, df_scope in scopes:
        scope_days = sorted(df_scope["local_date"].unique())
        for feat in feat_list:
            g_min = float(df_scope[feat].astype(float).min())
            g_max = float(df_scope[feat].astype(float).max())
            prev_vals: Optional[np.ndarray] = None
            prev_p95: Optional[float] = None
            streak_p95 = 0
            streak_jsd = 0

            for day_idx, day_str in enumerate(scope_days, start=1):
                cum_df = df_scope[df_scope["local_date"] <= day_str]
                vals = cum_df[feat].astype(float).values
                med = float(np.median(vals))
                mad = float(np.median(np.abs(vals - med)))
                p90 = float(np.percentile(vals, 90))
                p95 = float(np.percentile(vals, 95))
                p99 = float(np.percentile(vals, 99))

                if prev_vals is None or prev_p95 is None:
                    delta_p95 = np.nan
                    ks_stat = np.nan
                    ks_pval = np.nan
                    js_dist = np.nan
                    js_div = np.nan
                    p95_stable = False
                    jsd_stable = False
                else:
                    if abs(prev_p95) < 1e-9 and abs(p95) < 1e-9:
                        delta_p95 = 0.0
                    elif abs(prev_p95) < 1e-6:
                        # Transisi P95 dari 0 menjadi non-nol: dihitung 100% (1.0), bukan ledakan 1/1e-6
                        delta_p95 = 1.0
                    else:
                        delta_p95 = round(abs(p95 - prev_p95) / abs(prev_p95), 6)
                    ks_res = ks_2samp(prev_vals, vals)
                    ks_stat = round(float(ks_res.statistic), 6)
                    ks_pval = round(float(ks_res.pvalue), 6)
                    js_dist, js_div = compute_jsd(prev_vals, vals, g_min, g_max, bins=12)

                    p95_stable = bool(delta_p95 < 0.05)
                    jsd_stable = bool(js_div < 0.05)
                    streak_p95 = streak_p95 + 1 if p95_stable else 0
                    streak_jsd = streak_jsd + 1 if jsd_stable else 0

                rows.append({
                    "os_type": os_type,
                    "agent_id": agent_id or "ALL_AGENTS",
                    "scope": scope_name,
                    "feature": feat,
                    "day_index": day_idx,
                    "calendar_date": day_str,
                    "global_day_span": f"{all_days[0]}..{all_days[-1]}",
                    "cumulative_windows": int(len(vals)),
                    "median": round(med, 4),
                    "mad": round(mad, 4),
                    "p90": round(p90, 4),
                    "p95": round(p95, 4),
                    "p99": round(p99, 4),
                    "delta_p95_rel": delta_p95,
                    "ks_statistic": ks_stat,
                    "ks_pvalue": ks_pval,
                    "jsd_distance": js_dist,
                    "js_divergence": js_div,
                    "delta_p95_below_5pct": p95_stable,
                    "jsd_below_005": jsd_stable,
                    "consecutive_p95_stable_days": streak_p95,
                    "consecutive_jsd_stable_days": streak_jsd,
                })
                prev_vals = vals
                prev_p95 = p95

    return pd.DataFrame(rows)


def build_convergence_summary(df_conv: pd.DataFrame) -> Dict[str, Any]:
    if df_conv.empty:
        return {"scopes": {}, "overall": {}}
    summary: Dict[str, Any] = {"scopes": {}}
    for scope, grp_s in df_conv.groupby("scope"):
        latest_day = int(grp_s["day_index"].max())
        latest = grp_s[grp_s["day_index"] == latest_day]
        # Agregasi lintas fitur utama pada hari terakhir
        dp95_vals = latest["delta_p95_rel"].dropna()
        jsd_vals = latest["js_divergence"].dropna()
        ks_vals = latest["ks_statistic"].dropna()

        # Tentukan hari konvergensi saat rata-rata JSD < 0.05 & median delta_p95 < 0.05
        by_day = (
            grp_s.dropna(subset=["delta_p95_rel", "js_divergence"])
            .groupby("day_index")
            .agg(
                calendar_date=("calendar_date", "first"),
                cumulative_windows=("cumulative_windows", "max"),
                mean_delta_p95=("delta_p95_rel", "mean"),
                max_delta_p95=("delta_p95_rel", "max"),
                mean_jsd=("js_divergence", "mean"),
                mean_ks=("ks_statistic", "mean"),
            )
            .reset_index()
        )
        mature_days = by_day[(by_day["mean_delta_p95"] < 0.05) & (by_day["mean_jsd"] < 0.05)]
        first_stable = None
        if not mature_days.empty:
            r0 = mature_days.iloc[0]
            first_stable = {
                "day_index": int(r0["day_index"]),
                "calendar_date": str(r0["calendar_date"]),
                "cumulative_windows": int(r0["cumulative_windows"]),
                "mean_delta_p95": round(float(r0["mean_delta_p95"]), 4),
                "mean_jsd": round(float(r0["mean_jsd"]), 4),
            }

        summary["scopes"][str(scope)] = {
            "days_observed": latest_day,
            "latest_cumulative_windows": int(latest["cumulative_windows"].max()),
            "latest_mean_delta_p95": round(float(dp95_vals.mean()), 4) if not dp95_vals.empty else None,
            "latest_mean_jsd": round(float(jsd_vals.mean()), 4) if not jsd_vals.empty else None,
            "latest_mean_ks": round(float(ks_vals.mean()), 4) if not ks_vals.empty else None,
            "first_day_mean_converged": first_stable,
        }
    return summary


def plot_convergence_curves(df_conv: pd.DataFrame, out_png: Path, title_prefix: str) -> None:
    if df_conv.empty:
        return
    agg = (
        df_conv.dropna(subset=["delta_p95_rel", "js_divergence", "ks_statistic"])
        .groupby(["scope", "day_index", "calendar_date"], as_index=False)
        .agg(
            mean_delta_p95=("delta_p95_rel", "mean"),
            mean_jsd=("js_divergence", "mean"),
            mean_ks=("ks_statistic", "mean"),
            cum_windows=("cumulative_windows", "max"),
        )
    )
    if agg.empty:
        return

    fig, axes = plt.subplots(3, 1, figsize=(10, 11), sharex=True)
    scopes = ["ALL_USERS"] + sorted(s for s in agg["scope"].unique() if s != "ALL_USERS")

    for sc in scopes:
        sub = agg[agg["scope"] == sc].sort_values("day_index")
        if sub.empty:
            continue
        lw = 2.4 if sc == "ALL_USERS" else 1.6
        ls = "--" if sc == "ALL_USERS" else "-"
        label = f"{sc} (N={int(sub['cum_windows'].max())}w)"
        axes[0].plot(sub["day_index"], sub["mean_delta_p95"] * 100.0, marker="o", linewidth=lw, linestyle=ls, label=label)
        axes[1].plot(sub["day_index"], sub["mean_jsd"], marker="s", linewidth=lw, linestyle=ls, label=label)
        axes[2].plot(sub["day_index"], sub["mean_ks"], marker="^", linewidth=lw, linestyle=ls, label=label)

    axes[0].axhline(5.0, color="#dc2626", linestyle=":", linewidth=1.4, label="Target Konvergen (< 5%)")
    y_max_dp95 = float((agg["mean_delta_p95"] * 100.0).max()) if not agg.empty else 25.0
    axes[0].set_ylim(-2.0, min(max(25.0, y_max_dp95 * 1.12), 115.0))
    axes[0].set_ylabel("Rata-rata Delta P95 (%)")
    axes[0].set_title(f"{title_prefix} — Stabilitas Ekor Atas (Delta P95), JSD, & KS-Test Kumulatif")
    axes[0].grid(True, alpha=0.3)
    axes[0].legend(loc="upper right", fontsize=8)

    axes[1].axhline(0.05, color="#dc2626", linestyle=":", linewidth=1.4, label="Target Konvergen (< 0.05)")
    axes[1].set_ylabel("Rata-rata JSD (bits)")
    axes[1].grid(True, alpha=0.3)
    axes[1].legend(loc="upper right", fontsize=8)

    axes[2].set_ylabel("Rata-rata KS Statistic (D)")
    axes[2].set_xlabel("Hari Observasi Aktif (Indeks Hari Kumulatif)")
    axes[2].grid(True, alpha=0.3)
    axes[2].legend(loc="upper right", fontsize=8)

    plt.tight_layout()
    out_png.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(out_png, dpi=150)
    plt.close(fig)


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Analisis Konvergensi Baseline UEBA v3.0 (Delta P95, KS-Test, JSD)"
    )
    parser.add_argument("--csv", type=Path, default=DEFAULT_CSV_LINUX, help="Path CSV hasil extract_multiscale_18f.py.")
    parser.add_argument("--os-type", type=str, choices=["linux", "windows"], default="linux", help="Target OS dataset.")
    parser.add_argument("--agent-id", type=str, default="", help="Opsional filter agent_id (mis. LIN-AZURE-01).")
    parser.add_argument("--out-dir", type=Path, default=DEFAULT_OUT_DIR, help="Direktori keluaran CSV & grafik PNG.")
    parser.add_argument("--include-background", action="store_true", help="Sertakan window unmatched_background non-noise.")
    args = parser.parse_args()

    if not args.csv.exists():
        print(f"[ERROR] Berkas CSV tidak ditemukan: {args.csv}", file=sys.stderr)
        return 1

    df_in = pd.read_csv(args.csv)
    agent_arg = args.agent_id.strip() or None
    df_conv = analyze_convergence(
        df_in=df_in,
        os_type=args.os_type,
        agent_id=agent_arg,
        include_background=args.include_background,
    )
    if df_conv.empty:
        print("[WARN] Tidak ada baris normal bersih yang memenuhi kriteria konvergensi.", file=sys.stderr)
        return 1

    args.out_dir.mkdir(parents=True, exist_ok=True)
    tag = f"{args.os_type}_{agent_arg.lower()}" if agent_arg else args.os_type
    csv_out = args.out_dir / f"convergence_daily_metrics_{tag}.csv"
    summary_out = args.out_dir / f"convergence_summary_{tag}.json"
    png_out = args.out_dir / f"convergence_curves_{tag}.png"

    df_conv.to_csv(csv_out, index=False)
    summary = build_convergence_summary(df_conv)
    summary["generated_at_utc"] = datetime.now(timezone.utc).isoformat()
    summary["source_csv"] = str(args.csv)
    summary_out.write_text(json.dumps(summary, indent=2, ensure_ascii=False), encoding="utf-8")
    plot_convergence_curves(df_conv, png_out, title_prefix=f"Konvergensi Baseline ({tag.upper()})")

    print(f"[OK] CSV konvergensi : {csv_out} ({len(df_conv)} baris)")
    print(f"[OK] Grafik tren     : {png_out}")
    print(f"[OK] Ringkasan       : {summary_out}")
    print(json.dumps(summary["scopes"], indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
