# Phase 8 Statistical Analysis Report

**Experimental Unit:** Seed-level trial (`n = 12` paired seeds `4001–4012` per policy; `48` trials total).  
**Analysis Script:** [`ANALYSIS_SCRIPTS/analyze_journal_experiments.py`](ANALYSIS_SCRIPTS/analyze_journal_experiments.py)  
**Raw Stats:** [`STATISTICAL_RESULTS.csv`](STATISTICAL_RESULTS.csv) | **Log:** [`EXPERIMENT_EXECUTION_LOGS/phase8_statistics.log`](EXPERIMENT_EXECUTION_LOGS/phase8_statistics.log)

1. **Method Selection:** Non-parametric **Friedman test** for $k=4$ matched configurations, followed by **paired Wilcoxon signed-rank tests** with **Holm–Bonferroni** correction ($m=3$ comparisons) and **Cohen's $d_z$** effect size, avoiding normality assumptions on latency/throughput.
2. **Forensic Utility & Correlation (`12/12` per policy):** Identical `1.0000` (`std = 0.0`); exact two-sided 95% Clopper–Pearson lower bound = `0.7354` (and `0.8575` in Phase 4 `24/24` blocks).
3. **Processing Latency (`processing_latency_mean_ms`):** Friedman $\chi^2 = 2.50, p = 0.4753$ (non-significant; all Holm-adjusted $p = 1.0$).
4. **Throughput (`throughput_interactions_per_sec`):** Friedman $\chi^2 = 21.70, p = 7.5 \times 10^{-5}$. `adaptive_cmarl` is significantly slower than `static` ($\Delta = -0.5085, d_z = -1.4934, p_{\text{Holm}} = 0.00293$) and `random` ($\Delta = -0.1618, d_z = -0.7785, p_{\text{Holm}} = 0.04199$), and indistinguishable from `rule_based` ($p_{\text{Holm}} = 0.4697$).
5. **Memory (`rss_mb`):** Friedman $\chi^2 = 1.00, p = 0.8013$ (non-significant; ~289–300 MB recursive API + decoy footprint).
