"""Statistical analysis & publication-quality figure generator for PRAETOR submission closure."""

from __future__ import annotations

import argparse
import csv
import json
import math
from pathlib import Path
from typing import Any, Dict, List

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
from scipy import stats

ROOT = Path(__file__).resolve().parents[1]
OUT_DIR = ROOT / "research_artifacts" / "submission_closure"
FIG_DIR = OUT_DIR / "figures"

POLICIES = ["static", "random", "rule_based", "adaptive_cmarl"]
POLICY_LABELS = {
    "static": "Static",
    "random": "Random",
    "rule_based": "Rule-Based",
    "adaptive_cmarl": "Adaptive (Q-Learning)",
}

METRICS = [
    ("evidence_completeness", "Evidence Completeness", "ratio"),
    ("correlation_completeness", "Correlation Completeness", "ratio"),
    ("reconstruction_f1", "Reconstruction F1", "score"),
    ("client_hash_agreement_rate", "Client Hash Agreement", "ratio"),
    ("mean_latency_ms", "End-to-End Latency (ms)", "ms"),
    ("mean_configured_delay_ms", "Configured Artificial Delay (ms)", "ms"),
    ("throughput_events_per_s", "Throughput (events/s)", "events/s"),
    ("avg_cpu_pct", "Mean Backend CPU (%)", "%"),
    ("avg_rss_mb", "Mean Backend RSS (MB)", "MB"),
]


def _holm_adjust(p_vals: List[float]) -> List[float]:
    m = len(p_vals)
    indexed = sorted(enumerate(p_vals), key=lambda x: x[1])
    adj = [0.0] * m
    running_max = 0.0
    for rank, (orig_idx, p) in enumerate(indexed):
        val = min(1.0, p * (m - rank))
        running_max = max(running_max, val)
        adj[orig_idx] = running_max
    return adj


def _paired_ci_95(diffs: np.ndarray) -> tuple[float, float]:
    n = len(diffs)
    if n < 2:
        m = float(np.mean(diffs))
        return m, m
    m = float(np.mean(diffs))
    se = float(np.std(diffs, ddof=1) / math.sqrt(n))
    if se == 0.0:
        return m, m
    t_crit = float(stats.t.ppf(0.975, df=n - 1))
    return round(m - t_crit * se, 4), round(m + t_crit * se, 4)


def run_analysis() -> None:
    FIG_DIR.mkdir(parents=True, exist_ok=True)
    df = pd.read_csv(OUT_DIR / "17_EXPERIMENTAL_RESULTS.csv")

    summary_rows = []
    pairwise_rows = []
    report_lines = [
        "# Statistical Analysis Report (Submission Closure)",
        "",
        f"- **Experimental unit**: Matched seed block (`N = {df['seed'].nunique()}` seed blocks, `{len(df)}` total isolated trials across 4 configurations).",
        "- **RL terminology**: Shared-reward multi-agent tabular Q-learning (`adaptive_cmarl`).",
        "- **Statistical tests**: Friedman omnibus test across matched seed blocks, followed by paired Wilcoxon signed-rank tests with Holm–Bonferroni multiple-comparison correction.",
        "",
        "## 1. Descriptive Statistics by Policy (Matched Seed Blocks)",
        "",
        "| Metric | Policy | Mean ± SD | Median (IQR) | 95% CI |",
        "|---|---|---:|---:|---:|",
    ]

    for col, label, unit in METRICS:
        piv = df.pivot(index="seed", columns="policy_mode", values=col)[POLICIES].dropna()
        arrays = [piv[p].to_numpy(dtype=float) for p in POLICIES]

        # Friedman test
        if all(np.allclose(a, arrays[0]) for a in arrays[1:]) and np.std(arrays[0]) == 0:
            friedman_stat, friedman_p = 0.0, 1.0
        else:
            try:
                friedman_stat, friedman_p = stats.friedmanchisquare(*arrays)
            except Exception:
                friedman_stat, friedman_p = 0.0, 1.0

        for p in POLICIES:
            vals = piv[p].to_numpy(dtype=float)
            mean_v = float(np.mean(vals))
            sd_v = float(np.std(vals, ddof=1)) if len(vals) > 1 else 0.0
            med_v = float(np.median(vals))
            q25, q75 = np.percentile(vals, [25, 75])
            ci_lo, ci_hi = _paired_ci_95(vals)
            report_lines.append(
                f"| {label} | {POLICY_LABELS[p]} | {mean_v:.4f} ± {sd_v:.4f} | {med_v:.4f} ({q75 - q25:.4f}) | [{ci_lo:.4f}, {ci_hi:.4f}] |"
            )
            summary_rows.append({
                "metric": col,
                "policy": p,
                "n_seeds": len(vals),
                "mean": round(mean_v, 4),
                "sd": round(sd_v, 4),
                "median": round(med_v, 4),
                "iqr": round(float(q75 - q25), 4),
                "ci95_low": ci_lo,
                "ci95_high": ci_hi,
                "friedman_chi2": round(float(friedman_stat), 4),
                "friedman_p": round(float(friedman_p), 6),
            })

        # Pairwise vs adaptive_cmarl
        raw_p = []
        comps = []
        for base_p in ["static", "random", "rule_based"]:
            diff = piv["adaptive_cmarl"].to_numpy(dtype=float) - piv[base_p].to_numpy(dtype=float)
            if np.allclose(diff, 0.0):
                w_stat, p_val = 0.0, 1.0
            else:
                w_stat, p_val = stats.wilcoxon(diff, zero_method="wilcox")
            dz = float(np.mean(diff) / np.std(diff, ddof=1)) if np.std(diff, ddof=1) > 0 else 0.0
            ci_lo, ci_hi = _paired_ci_95(diff)
            raw_p.append(float(p_val))
            comps.append((base_p, float(np.mean(diff)), ci_lo, ci_hi, float(w_stat), float(p_val), dz))

        adj_p = _holm_adjust(raw_p)
        for (base_p, mean_d, ci_lo, ci_hi, w_stat, p_val, dz), p_holm in zip(comps, adj_p):
            pairwise_rows.append({
                "metric": col,
                "comparison": f"adaptive_cmarl_vs_{base_p}",
                "mean_diff": round(mean_d, 4),
                "diff_ci95_low": ci_lo,
                "diff_ci95_high": ci_hi,
                "wilcoxon_stat": round(w_stat, 4),
                "p_raw": round(p_val, 6),
                "p_holm": round(p_holm, 6),
                "cohens_dz": round(dz, 4),
                "friedman_p": round(float(friedman_p), 6),
            })

    report_lines.extend([
        "",
        "## 2. Paired Comparisons (`adaptive_cmarl` vs Baselines, Holm-Corrected)",
        "",
        "| Metric | Comparison | Mean Diff | 95% CI (Diff) | Cohen's $d_z$ | $p_{\\text{raw}}$ | $p_{\\text{Holm}}$ |",
        "|---|---|---:|---:|---:|---:|---:|",
    ])
    for r in pairwise_rows:
        report_lines.append(
            f"| {r['metric']} | {r['comparison']} | {r['mean_diff']:.4f} | [{r['diff_ci95_low']:.4f}, {r['diff_ci95_high']:.4f}] | {r['cohens_dz']:.4f} | {r['p_raw']:.6f} | {r['p_holm']:.6f} |"
        )

    pd.DataFrame(pairwise_rows).to_csv(OUT_DIR / "STATISTICAL_RESULTS.csv", index=False)
    pd.DataFrame(summary_rows).to_csv(OUT_DIR / "STATISTICAL_DESCRIPTIVES.csv", index=False)
    (OUT_DIR / "19_STATISTICAL_ANALYSIS_REPORT.md").write_text("\n".join(report_lines) + "\n", encoding="utf-8")

    # Publication figures (PNG 300 DPI + SVG + PDF)
    def _save_fig(fig, stem: str) -> None:
        for ext in ("png", "svg", "pdf"):
            fig.savefig(FIG_DIR / f"{stem}.{ext}", dpi=300, bbox_inches="tight")
        plt.close(fig)

    # Fig 1: Forensic Integrity & Correlation Completeness
    fig, ax = plt.subplots(figsize=(7.5, 4.2))
    x = np.arange(len(POLICIES))
    w = 0.25
    for idx, (mcol, mlab) in enumerate([
        ("evidence_completeness", "Evidence Completeness"),
        ("correlation_completeness", "Correlation Completeness"),
        ("reconstruction_f1", "Reconstruction F1"),
    ]):
        means = [df[df["policy_mode"] == p][mcol].mean() for p in POLICIES]
        ax.bar(x + (idx - 1) * w, means, width=w, label=mlab)
    ax.set_xticks(x)
    ax.set_xticklabels([POLICY_LABELS[p] for p in POLICIES])
    ax.set_ylim(0, 1.15)
    ax.set_ylabel("Score / Ratio")
    ax.set_title("Forensic Completeness & Reconstruction Accuracy Across Policies")
    ax.legend(frameon=False, loc="lower right")
    _save_fig(fig, "fig1_forensic_completeness")

    # Fig 2: End-to-End Latency vs Configured Artificial Delay
    fig, ax = plt.subplots(figsize=(7.5, 4.2))
    lat_means = [df[df["policy_mode"] == p]["mean_latency_ms"].mean() for p in POLICIES]
    del_means = [df[df["policy_mode"] == p]["mean_configured_delay_ms"].mean() for p in POLICIES]
    ax.bar(x - 0.18, lat_means, width=0.35, label="Measured Client Latency (ms)")
    ax.bar(x + 0.18, del_means, width=0.35, label="Configured Artificial Delay (ms)")
    ax.set_xticks(x)
    ax.set_xticklabels([POLICY_LABELS[p] for p in POLICIES])
    ax.set_ylabel("Milliseconds (ms)")
    ax.set_title("End-to-End Latency vs. Configured Artificial Delay")
    ax.legend(frameon=False)
    _save_fig(fig, "fig2_latency_vs_delay")

    # Fig 3: Backend CPU & Memory Footprint
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(9.5, 4.0))
    cpu_means = [df[df["policy_mode"] == p]["avg_cpu_pct"].mean() for p in POLICIES]
    rss_means = [df[df["policy_mode"] == p]["avg_rss_mb"].mean() for p in POLICIES]
    ax1.bar(x, cpu_means, color="#2563eb")
    ax1.set_xticks(x)
    ax1.set_xticklabels([POLICY_LABELS[p] for p in POLICIES], rotation=15)
    ax1.set_ylabel("CPU Utilization (%)")
    ax1.set_title("Mean Backend CPU (%)")
    ax2.bar(x, rss_means, color="#0d9488")
    ax2.set_xticks(x)
    ax2.set_xticklabels([POLICY_LABELS[p] for p in POLICIES], rotation=15)
    ax2.set_ylabel("RSS Memory (MB)")
    ax2.set_title("Mean Backend RSS (MB)")
    fig.tight_layout()
    _save_fig(fig, "fig3_resource_footprint")

    # Fig 4: Runtime Component Ablation (if present)
    abl_path = OUT_DIR / "18_ABLATION_RESULTS.csv"
    if abl_path.exists():
        adf = pd.read_csv(abl_path)
        fig, ax = plt.subplots(figsize=(8.5, 4.2))
        cfgs = list(adf["ablation_config"].unique())
        ax_x = np.arange(len(cfgs))
        corr = [adf[adf["ablation_config"] == c]["correlation_completeness"].mean() for c in cfgs]
        f1s = [adf[adf["ablation_config"] == c]["reconstruction_f1"].mean() for c in cfgs]
        ax.bar(ax_x - 0.18, corr, width=0.35, label="Correlation Completeness")
        ax.bar(ax_x + 0.18, f1s, width=0.35, label="Reconstruction F1")
        ax.set_xticks(ax_x)
        ax.set_xticklabels(cfgs, rotation=20, ha="right")
        ax.set_ylim(0, 1.15)
        ax.set_ylabel("Score / Ratio")
        ax.set_title("Runtime Component Ablation (Held-Out Seeds 7101–7110)")
        ax.legend(frameon=False)
        _save_fig(fig, "fig4_component_ablation")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--dir", type=Path, default=None)
    args = parser.parse_args()
    if args.dir is not None:
        OUT_DIR = args.dir
        FIG_DIR = OUT_DIR / "figures"
    run_analysis()
