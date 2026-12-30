# Statistical Analysis Report (Submission Closure)

- **Experimental unit**: Matched seed block (`N = 30` seed blocks, `120` total isolated trials across 4 configurations).
- **RL terminology**: Shared-reward multi-agent tabular Q-learning (`adaptive_cmarl`).
- **Statistical tests**: Friedman omnibus test across matched seed blocks, followed by paired Wilcoxon signed-rank tests with Holm–Bonferroni multiple-comparison correction.

## 1. Descriptive Statistics by Policy (Matched Seed Blocks)

| Metric | Policy | Mean ± SD | Median (IQR) | 95% CI |
|---|---|---:|---:|---:|
| Evidence Completeness | Static | 1.0000 ± 0.0000 | 1.0000 (0.0000) | [1.0000, 1.0000] |
| Evidence Completeness | Random | 1.0000 ± 0.0000 | 1.0000 (0.0000) | [1.0000, 1.0000] |
| Evidence Completeness | Rule-Based | 1.0000 ± 0.0000 | 1.0000 (0.0000) | [1.0000, 1.0000] |
| Evidence Completeness | Adaptive (Q-Learning) | 1.0000 ± 0.0000 | 1.0000 (0.0000) | [1.0000, 1.0000] |
| Correlation Completeness | Static | 1.0000 ± 0.0000 | 1.0000 (0.0000) | [1.0000, 1.0000] |
| Correlation Completeness | Random | 1.0000 ± 0.0000 | 1.0000 (0.0000) | [1.0000, 1.0000] |
| Correlation Completeness | Rule-Based | 1.0000 ± 0.0000 | 1.0000 (0.0000) | [1.0000, 1.0000] |
| Correlation Completeness | Adaptive (Q-Learning) | 1.0000 ± 0.0000 | 1.0000 (0.0000) | [1.0000, 1.0000] |
| Reconstruction F1 | Static | 1.0000 ± 0.0000 | 1.0000 (0.0000) | [1.0000, 1.0000] |
| Reconstruction F1 | Random | 1.0000 ± 0.0000 | 1.0000 (0.0000) | [1.0000, 1.0000] |
| Reconstruction F1 | Rule-Based | 1.0000 ± 0.0000 | 1.0000 (0.0000) | [1.0000, 1.0000] |
| Reconstruction F1 | Adaptive (Q-Learning) | 1.0000 ± 0.0000 | 1.0000 (0.0000) | [1.0000, 1.0000] |
| Client Hash Agreement | Static | 0.8182 ± 0.0000 | 0.8182 (0.0000) | [0.8182, 0.8182] |
| Client Hash Agreement | Random | 0.8182 ± 0.0000 | 0.8182 (0.0000) | [0.8182, 0.8182] |
| Client Hash Agreement | Rule-Based | 0.8182 ± 0.0000 | 0.8182 (0.0000) | [0.8182, 0.8182] |
| Client Hash Agreement | Adaptive (Q-Learning) | 0.8182 ± 0.0000 | 0.8182 (0.0000) | [0.8182, 0.8182] |
| End-to-End Latency (ms) | Static | 439.6690 ± 34.3631 | 425.5950 (37.5548) | [426.8376, 452.5004] |
| End-to-End Latency (ms) | Random | 728.0235 ± 144.6273 | 723.7140 (157.7595) | [674.0187, 782.0282] |
| End-to-End Latency (ms) | Rule-Based | 741.4312 ± 60.2626 | 718.5005 (15.9695) | [718.9288, 763.9336] |
| End-to-End Latency (ms) | Adaptive (Q-Learning) | 1475.2491 ± 217.6622 | 1528.5310 (213.1367) | [1393.9727, 1556.5255] |
| Configured Artificial Delay (ms) | Static | 0.0000 ± 0.0000 | 0.0000 (0.0000) | [0.0000, 0.0000] |
| Configured Artificial Delay (ms) | Random | 445.2387 ± 223.8687 | 442.8600 (266.0675) | [361.6447, 528.8326] |
| Configured Artificial Delay (ms) | Rule-Based | 457.1400 ± 0.0000 | 457.1400 (0.0000) | [457.1400, 457.1400] |
| Configured Artificial Delay (ms) | Adaptive (Q-Learning) | 1580.7140 ± 335.5133 | 1625.0000 (312.4925) | [1455.4313, 1705.9967] |
| Throughput (events/s) | Static | 1.7882 ± 0.1217 | 1.8425 (0.1410) | [1.7428, 1.8337] |
| Throughput (events/s) | Random | 1.2107 ± 0.2030 | 1.1915 (0.2470) | [1.1349, 1.2865] |
| Throughput (events/s) | Rule-Based | 1.1657 ± 0.0753 | 1.1985 (0.0325) | [1.1376, 1.1939] |
| Throughput (events/s) | Adaptive (Q-Learning) | 0.6352 ± 0.0974 | 0.6075 (0.0893) | [0.5988, 0.6716] |
| Mean Backend CPU (%) | Static | 2.3174 ± 0.2162 | 2.3450 (0.3170) | [2.2367, 2.3981] |
| Mean Backend CPU (%) | Random | 1.6052 ± 0.3033 | 1.5635 (0.3692) | [1.4919, 1.7184] |
| Mean Backend CPU (%) | Rule-Based | 1.5562 ± 0.1308 | 1.5795 (0.1663) | [1.5074, 1.6050] |
| Mean Backend CPU (%) | Adaptive (Q-Learning) | 0.8829 ± 0.1986 | 0.8405 (0.1845) | [0.8088, 0.9571] |
| Mean Backend RSS (MB) | Static | 128.4551 ± 5.3753 | 130.2050 (0.4288) | [126.4479, 130.4623] |
| Mean Backend RSS (MB) | Random | 129.8088 ± 2.2055 | 130.3990 (0.1860) | [128.9852, 130.6323] |
| Mean Backend RSS (MB) | Rule-Based | 129.2012 ± 3.8976 | 130.4520 (0.5170) | [127.7458, 130.6566] |
| Mean Backend RSS (MB) | Adaptive (Q-Learning) | 128.3594 ± 8.0626 | 130.5000 (0.3830) | [125.3488, 131.3700] |

## 2. Paired Comparisons (`adaptive_cmarl` vs Baselines, Holm-Corrected)

| Metric | Comparison | Mean Diff | 95% CI (Diff) | Cohen's $d_z$ | $p_{\text{raw}}$ | $p_{\text{Holm}}$ |
|---|---|---:|---:|---:|---:|---:|
| evidence_completeness | adaptive_cmarl_vs_static | 0.0000 | [0.0000, 0.0000] | 0.0000 | 1.000000 | 1.000000 |
| evidence_completeness | adaptive_cmarl_vs_random | 0.0000 | [0.0000, 0.0000] | 0.0000 | 1.000000 | 1.000000 |
| evidence_completeness | adaptive_cmarl_vs_rule_based | 0.0000 | [0.0000, 0.0000] | 0.0000 | 1.000000 | 1.000000 |
| correlation_completeness | adaptive_cmarl_vs_static | 0.0000 | [0.0000, 0.0000] | 0.0000 | 1.000000 | 1.000000 |
| correlation_completeness | adaptive_cmarl_vs_random | 0.0000 | [0.0000, 0.0000] | 0.0000 | 1.000000 | 1.000000 |
| correlation_completeness | adaptive_cmarl_vs_rule_based | 0.0000 | [0.0000, 0.0000] | 0.0000 | 1.000000 | 1.000000 |
| reconstruction_f1 | adaptive_cmarl_vs_static | 0.0000 | [0.0000, 0.0000] | 0.0000 | 1.000000 | 1.000000 |
| reconstruction_f1 | adaptive_cmarl_vs_random | 0.0000 | [0.0000, 0.0000] | 0.0000 | 1.000000 | 1.000000 |
| reconstruction_f1 | adaptive_cmarl_vs_rule_based | 0.0000 | [0.0000, 0.0000] | 0.0000 | 1.000000 | 1.000000 |
| client_hash_agreement_rate | adaptive_cmarl_vs_static | 0.0000 | [0.0000, 0.0000] | 0.0000 | 1.000000 | 1.000000 |
| client_hash_agreement_rate | adaptive_cmarl_vs_random | 0.0000 | [0.0000, 0.0000] | 0.0000 | 1.000000 | 1.000000 |
| client_hash_agreement_rate | adaptive_cmarl_vs_rule_based | 0.0000 | [0.0000, 0.0000] | 0.0000 | 1.000000 | 1.000000 |
| mean_latency_ms | adaptive_cmarl_vs_static | 1035.5801 | [953.9475, 1117.2127] | 4.7370 | 0.000000 | 0.000000 |
| mean_latency_ms | adaptive_cmarl_vs_random | 747.2256 | [647.8442, 846.6071] | 2.8076 | 0.000000 | 0.000000 |
| mean_latency_ms | adaptive_cmarl_vs_rule_based | 733.8179 | [642.9041, 824.7317] | 3.0140 | 0.000000 | 0.000000 |
| mean_configured_delay_ms | adaptive_cmarl_vs_static | 1580.7140 | [1455.4313, 1705.9967] | 4.7113 | 0.000002 | 0.000005 |
| mean_configured_delay_ms | adaptive_cmarl_vs_random | 1135.4753 | [977.9930, 1292.9577] | 2.6923 | 0.000002 | 0.000005 |
| mean_configured_delay_ms | adaptive_cmarl_vs_rule_based | 1123.5740 | [998.2913, 1248.8567] | 3.3488 | 0.000002 | 0.000005 |
| throughput_events_per_s | adaptive_cmarl_vs_static | -1.1530 | [-1.2059, -1.1002] | -8.1428 | 0.000002 | 0.000003 |
| throughput_events_per_s | adaptive_cmarl_vs_random | -0.5755 | [-0.6610, -0.4899] | -2.5110 | 0.000000 | 0.000000 |
| throughput_events_per_s | adaptive_cmarl_vs_rule_based | -0.5305 | [-0.5829, -0.4782] | -3.7837 | 0.000002 | 0.000003 |
| avg_cpu_pct | adaptive_cmarl_vs_static | -1.4345 | [-1.5414, -1.3275] | -5.0077 | 0.000000 | 0.000000 |
| avg_cpu_pct | adaptive_cmarl_vs_random | -0.7222 | [-0.8506, -0.5939] | -2.1008 | 0.000000 | 0.000000 |
| avg_cpu_pct | adaptive_cmarl_vs_rule_based | -0.6733 | [-0.7508, -0.5957] | -3.2416 | 0.000000 | 0.000000 |
| avg_rss_mb | adaptive_cmarl_vs_static | -0.0957 | [-3.8053, 3.6139] | -0.0096 | 0.080327 | 0.240982 |
| avg_rss_mb | adaptive_cmarl_vs_random | -1.4494 | [-4.6282, 1.7295] | -0.1703 | 0.209575 | 0.419150 |
| avg_rss_mb | adaptive_cmarl_vs_rule_based | -0.8418 | [-4.2948, 2.6111] | -0.0910 | 0.313514 | 0.419150 |
