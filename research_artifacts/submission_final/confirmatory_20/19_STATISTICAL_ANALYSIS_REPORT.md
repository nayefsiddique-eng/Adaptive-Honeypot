# Statistical Analysis Report (Submission Closure)

- **Experimental unit**: Matched seed block (`N = 5` seed blocks, `20` total isolated trials across 4 configurations).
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
| Client Hash Agreement | Static | 1.0000 ± 0.0000 | 1.0000 (0.0000) | [1.0000, 1.0000] |
| Client Hash Agreement | Random | 1.0000 ± 0.0000 | 1.0000 (0.0000) | [1.0000, 1.0000] |
| Client Hash Agreement | Rule-Based | 1.0000 ± 0.0000 | 1.0000 (0.0000) | [1.0000, 1.0000] |
| Client Hash Agreement | Adaptive (Q-Learning) | 1.0000 ± 0.0000 | 1.0000 (0.0000) | [1.0000, 1.0000] |
| End-to-End Latency (ms) | Static | 435.4220 ± 33.7328 | 419.6610 (28.9570) | [393.5372, 477.3068] |
| End-to-End Latency (ms) | Random | 803.7152 ± 183.1422 | 753.3690 (264.9430) | [576.3141, 1031.1163] |
| End-to-End Latency (ms) | Rule-Based | 729.1812 ± 26.1831 | 719.4140 (30.9660) | [696.6706, 761.6918] |
| End-to-End Latency (ms) | Adaptive (Q-Learning) | 1379.2840 ± 195.9718 | 1353.7030 (222.7340) | [1135.9529, 1622.6151] |
| Configured Artificial Delay (ms) | Static | 0.0000 ± 0.0000 | 0.0000 (0.0000) | [0.0000, 0.0000] |
| Configured Artificial Delay (ms) | Random | 437.1440 ± 171.8292 | 457.1400 (78.5700) | [223.7899, 650.4981] |
| Configured Artificial Delay (ms) | Rule-Based | 457.1400 ± 0.0000 | 457.1400 (0.0000) | [457.1400, 457.1400] |
| Configured Artificial Delay (ms) | Adaptive (Q-Learning) | 1428.5720 ± 216.2392 | 1471.4300 (250.0000) | [1160.0755, 1697.0685] |
| Throughput (events/s) | Static | 1.8124 ± 0.1141 | 1.8590 (0.1110) | [1.6707, 1.9541] |
| Throughput (events/s) | Random | 1.1076 ± 0.2458 | 1.1320 (0.3260) | [0.8023, 1.4129] |
| Throughput (events/s) | Rule-Based | 1.1774 ± 0.0410 | 1.1980 (0.0480) | [1.1265, 1.2283] |
| Throughput (events/s) | Adaptive (Q-Learning) | 0.6734 ± 0.0881 | 0.6800 (0.1110) | [0.5640, 0.7828] |
| Mean Backend CPU (%) | Static | 2.2064 ± 0.1904 | 2.1020 (0.1620) | [1.9700, 2.4428] |
| Mean Backend CPU (%) | Random | 1.5472 ± 0.2166 | 1.4190 (0.3390) | [1.2783, 1.8161] |
| Mean Backend CPU (%) | Rule-Based | 1.5016 ± 0.1619 | 1.4670 (0.1220) | [1.3005, 1.7027] |
| Mean Backend CPU (%) | Adaptive (Q-Learning) | 0.8834 ± 0.1062 | 0.8460 (0.0990) | [0.7516, 1.0152] |
| Mean Backend RSS (MB) | Static | 127.9268 ± 4.0448 | 129.5990 (0.3280) | [122.9045, 132.9491] |
| Mean Backend RSS (MB) | Random | 121.9354 ± 7.6955 | 121.3210 (14.3330) | [112.3801, 131.4907] |
| Mean Backend RSS (MB) | Rule-Based | 123.5156 ± 8.9668 | 129.6580 (16.3450) | [112.3819, 134.6493] |
| Mean Backend RSS (MB) | Adaptive (Q-Learning) | 124.6988 ± 8.1005 | 130.2450 (10.2170) | [114.6407, 134.7569] |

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
| mean_latency_ms | adaptive_cmarl_vs_static | 943.8620 | [693.8016, 1193.9224] | 4.6867 | 0.062500 | 0.187500 |
| mean_latency_ms | adaptive_cmarl_vs_random | 575.5688 | [455.9415, 695.1961] | 5.9741 | 0.062500 | 0.187500 |
| mean_latency_ms | adaptive_cmarl_vs_rule_based | 650.1028 | [429.7124, 870.4932] | 3.6626 | 0.062500 | 0.187500 |
| mean_configured_delay_ms | adaptive_cmarl_vs_static | 1428.5720 | [1160.0755, 1697.0685] | 6.6064 | 0.062500 | 0.187500 |
| mean_configured_delay_ms | adaptive_cmarl_vs_random | 991.4280 | [816.9113, 1165.9447] | 7.0539 | 0.062500 | 0.187500 |
| mean_configured_delay_ms | adaptive_cmarl_vs_rule_based | 971.4320 | [702.9355, 1239.9285] | 4.4924 | 0.062500 | 0.187500 |
| throughput_events_per_s | adaptive_cmarl_vs_static | -1.1390 | [-1.3223, -0.9557] | -7.7142 | 0.062500 | 0.187500 |
| throughput_events_per_s | adaptive_cmarl_vs_random | -0.4342 | [-0.6574, -0.2110] | -2.4150 | 0.062500 | 0.187500 |
| throughput_events_per_s | adaptive_cmarl_vs_rule_based | -0.5040 | [-0.5817, -0.4263] | -8.0534 | 0.062500 | 0.187500 |
| avg_cpu_pct | adaptive_cmarl_vs_static | -1.3230 | [-1.6203, -1.0257] | -5.5261 | 0.062500 | 0.187500 |
| avg_cpu_pct | adaptive_cmarl_vs_random | -0.6638 | [-0.9934, -0.3342] | -2.5007 | 0.062500 | 0.187500 |
| avg_cpu_pct | adaptive_cmarl_vs_rule_based | -0.6182 | [-0.9051, -0.3313] | -2.6750 | 0.062500 | 0.187500 |
| avg_rss_mb | adaptive_cmarl_vs_static | -3.2280 | [-15.9222, 9.4662] | -0.3157 | 1.000000 | 1.000000 |
| avg_rss_mb | adaptive_cmarl_vs_random | 2.7634 | [-9.9522, 15.4790] | 0.2698 | 0.812500 | 1.000000 |
| avg_rss_mb | adaptive_cmarl_vs_rule_based | 1.1832 | [-10.8318, 13.1982] | 0.1223 | 1.000000 | 1.000000 |
