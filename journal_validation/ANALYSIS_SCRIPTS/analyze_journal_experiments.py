"""Phase 8 Statistical Analysis & Publication Figure Generator."""

from __future__ import annotations

import csv
import math
import statistics
from pathlib import Path
from typing import Any, Dict, List

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
from scipy import stats

ROOT = Path(__file__).resolve().parents[2]
JV = ROOT / "journal_validation"


def _t_ci95(vals: List[float]) -> tuple[float, float, float, float]:
    n = len(vals)
    mean = statistics.mean(vals)
    if n < 2:
        return mean, 0.0, mean, mean
    std = statistics.stdev(vals)
    if std == 0.0:
        return mean, 0.0, mean, mean
    lo, hi = stats.t.interval(0.95, df=n - 1, loc=mean, scale=std / math.sqrt(n))
    return mean, std, float(lo), float(hi)


def _holm(pvals: List[float]) -> List[float]:
    order = sorted(range(len(pvals)), key=lambda i: pvals[i])
    adj = [0.0] * len(pvals)
    running = 0.0
    for rank, idx in enumerate(order):
        val = min(1.0, pvals[idx] * (len(pvals) - rank))
        running = max(running, val)
        adj[idx] = running
    return adj


def main() -> int:
    with (JV / "RAW_EXPERIMENTAL_RESULTS.csv").open(encoding="utf-8") as f:
        rows = list(csv.DictReader(f))

    policies = ["static", "random", "rule_based", "adaptive_cmarl"]
    metrics = [
        "correlation_recall",
        "correlation_precision",
        "auth_reconstruction_accuracy",
        "command_reconstruction_accuracy",
        "http_reconstruction_accuracy",
        "investigator_query_accuracy",
        "processing_latency_mean_ms",
        "applied_delay_mean_ms",
        "throughput_interactions_per_sec",
        "rss_mb",
    ]

    stat_rows: List[Dict[str, Any]] = []
    by_pol_metric: Dict[str, Dict[str, List[float]]] = {p: {m: [] for m in metrics} for p in policies}

    for p in policies:
        prows = sorted([r for r in rows if r["policy"] == p], key=lambda x: int(x["seed"]))
        for m in metrics:
            vals = [float(r[m]) for r in prows]
            by_pol_metric[p][m] = vals
            mean, std, lo, hi = _t_ci95(vals)
            stat_rows.append({
                "policy": p,
                "metric": m,
                "n": len(vals),
                "mean": round(mean, 4),
                "std": round(std, 4),
                "median": round(statistics.median(vals), 4),
                "ci95_low": round(lo, 4),
                "ci95_high": round(hi, 4),
            })

    with (JV / "STATISTICAL_RESULTS.csv").open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(stat_rows[0].keys()))
        w.writeheader()
        w.writerows(stat_rows)

    # Paired tests on processing_latency_mean_ms, throughput_interactions_per_sec, rss_mb
    paired_report = {}
    for m in ("processing_latency_mean_ms", "throughput_interactions_per_sec", "rss_mb"):
        f_stat, f_p = stats.friedmanchisquare(*[by_pol_metric[p][m] for p in policies])
        comps = []
        raw_p = []
        for base in ("static", "random", "rule_based"):
            x = by_pol_metric["adaptive_cmarl"][m]
            y = by_pol_metric[base][m]
            diffs = [a - b for a, b in zip(x, y)]
            md = statistics.mean(diffs)
            sd = statistics.stdev(diffs)
            dz = md / sd if sd > 0 else 0.0
            w_stat, w_p = stats.wilcoxon(x, y, zero_method="wilcox")
            comps.append((base, md, sd, dz, float(w_stat), float(w_p)))
            raw_p.append(float(w_p))
        holm_p = _holm(raw_p)
        paired_report[m] = {
            "friedman_chi2": round(float(f_stat), 4),
            "friedman_p": round(float(f_p), 6),
            "pairwise": [
                {
                    "comparison": f"adaptive_cmarl_vs_{b}",
                    "mean_diff": round(md, 4),
                    "std_diff": round(sd, 4),
                    "cohens_dz": round(dz, 4),
                    "wilcoxon_w": ws,
                    "wilcoxon_p": round(wp, 6),
                    "holm_p": round(hp, 6),
                }
                for (b, md, sd, dz, ws, wp), hp in zip(comps, holm_p)
            ],
        }

    # Print summary for log capture
    for m, info in paired_report.items():
        print(f"METRIC {m}: Friedman chi2={info['friedman_chi2']}, p={info['friedman_p']}")
        for c in info["pairwise"]:
            print(f"  {c['comparison']}: diff={c['mean_diff']} dz={c['cohens_dz']} W={c['wilcoxon_w']} p={c['wilcoxon_p']} holm_p={c['holm_p']}")

    for r in stat_rows:
        if r["metric"] in ("processing_latency_mean_ms", "throughput_interactions_per_sec", "rss_mb", "correlation_recall"):
            print(f"SUMMARY {r['policy']} | {r['metric']}: {r['mean']} +/- {r['std']} (95% CI: {r['ci95_low']}, {r['ci95_high']})")

    # Figures
    fig_dir = JV / "PUBLICATION_QUALITY_FIGURES"
    fig_dir.mkdir(parents=True, exist_ok=True)
    x = np.arange(len(policies))

    # Fig 1: Forensic Utility & Correlation
    fig1, ax1 = plt.subplots(figsize=(8.5, 4.0), dpi=300)
    w = 0.2
    for idx, (m, lbl, col) in enumerate([
        ("correlation_recall", "Correlation Recall", "#0284c7"),
        ("auth_reconstruction_accuracy", "Auth Reconstruction", "#0f766e"),
        ("command_reconstruction_accuracy", "Command Reconstruction", "#2563eb"),
        ("http_reconstruction_accuracy", "HTTP Reconstruction", "#475569"),
    ]):
        means = [statistics.mean(by_pol_metric[p][m]) * 100.0 for p in policies]
        ax1.bar(x + (idx - 1.5) * w, means, width=w, label=lbl, color=col)
    ax1.set_xticks(x)
    ax1.set_xticklabels(policies)
    ax1.set_ylim(0, 115)
    ax1.set_ylabel("Accuracy / Completeness (%)")
    ax1.set_title("Forensic Utility & Correlation Across 12 Matched Seeds (48 Loopback Trials)")
    ax1.legend(loc="lower right", fontsize=8)
    ax1.grid(axis="y", linestyle="--", alpha=0.4)
    plt.tight_layout()
    fig1.savefig(fig_dir / "fig1_forensic_utility_and_correlation.png", dpi=300)
    plt.close(fig1)

    # Fig 2: Processing Latency vs Applied Delay & Throughput
    fig2, (a1, a2) = plt.subplots(1, 2, figsize=(10.0, 4.2), dpi=300)
    proc_m = [statistics.mean(by_pol_metric[p]["processing_latency_mean_ms"]) for p in policies]
    proc_e = [statistics.stdev(by_pol_metric[p]["processing_latency_mean_ms"]) for p in policies]
    dly_m = [statistics.mean(by_pol_metric[p]["applied_delay_mean_ms"]) for p in policies]
    a1.bar(x - 0.18, proc_m, yerr=proc_e, capsize=3, width=0.36, label="Processing Latency (ms)", color="#2563eb")
    a1.bar(x + 0.18, dly_m, width=0.36, label="Applied Artificial Delay (ms)", color="#f59e0b")
    a1.set_xticks(x)
    a1.set_xticklabels(policies, rotation=12)
    a1.set_ylabel("Milliseconds (ms)")
    a1.set_title("Processing Latency vs. Artificial Delay (n=12)")
    a1.legend(fontsize=8)
    a1.grid(axis="y", linestyle="--", alpha=0.4)

    thr_m = [statistics.mean(by_pol_metric[p]["throughput_interactions_per_sec"]) for p in policies]
    thr_e = [statistics.stdev(by_pol_metric[p]["throughput_interactions_per_sec"]) for p in policies]
    a2.bar(x, thr_m, yerr=thr_e, capsize=4, color="#0f766e")
    a2.set_xticks(x)
    a2.set_xticklabels(policies, rotation=12)
    a2.set_ylabel("Interactions / sec")
    a2.set_title("Trial Throughput (Mean ± Std, n=12)")
    a2.grid(axis="y", linestyle="--", alpha=0.4)
    plt.tight_layout()
    fig2.savefig(fig_dir / "fig2_latency_and_throughput.png", dpi=300)
    plt.close(fig2)

    # Fig 3: CMARL Ablation Replay
    with (JV / "ABLATION_STUDY.csv").open(encoding="utf-8") as f:
        ab_rows = list(csv.DictReader(f))
    fig3, ax3 = plt.subplots(figsize=(7.5, 4.0), dpi=300)
    ab_p = [r["configuration"] for r in ab_rows]
    ab_m = [float(r["mean_distinct_telemetry"]) for r in ab_rows]
    ab_s = [float(r["std_distinct_telemetry"]) for r in ab_rows]
    ax3.bar(np.arange(len(ab_p)), ab_m, yerr=ab_s, capsize=4, color=["#64748b", "#94a3b8", "#0284c7", "#0f766e"])
    ax3.set_xticks(np.arange(len(ab_p)))
    ax3.set_xticklabels(ab_p)
    ax3.set_ylabel("Mean Distinct Telemetry Items")
    ax3.set_title("Digital-Twin Ablation Study (10 Seeds x 50 Episodes)")
    ax3.grid(axis="y", linestyle="--", alpha=0.4)
    plt.tight_layout()
    fig3.savefig(fig_dir / "fig3_cmarl_ablation_replay.png", dpi=300)
    plt.close(fig3)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
