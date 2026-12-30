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
| End-to-End Latency (ms) | Static | 473.0028 ± 74.3354 | 438.9160 (70.2908) | [445.2455, 500.7601] |
| End-to-End Latency (ms) | Random | 776.9852 ± 181.2523 | 758.2990 (203.3495) | [709.3045, 844.6659] |
| End-to-End Latency (ms) | Rule-Based | 774.1004 ± 52.8504 | 759.5930 (75.5940) | [754.3658, 793.8351] |
| End-to-End Latency (ms) | Adaptive (Q-Learning) | 1551.2722 ± 169.8580 | 1525.3100 (208.4422) | [1487.8462, 1614.6982] |
| Configured Artificial Delay (ms) | Static | 0.0000 ± 0.0000 | 0.0000 (0.0000) | [0.0000, 0.0000] |
| Configured Artificial Delay (ms) | Random | 445.2387 ± 223.8687 | 442.8600 (266.0675) | [361.6447, 528.8326] |
| Configured Artificial Delay (ms) | Rule-Based | 457.1400 ± 0.0000 | 457.1400 (0.0000) | [457.1400, 457.1400] |
| Configured Artificial Delay (ms) | Adaptive (Q-Learning) | 1648.3327 ± 212.9401 | 1557.1450 (280.3500) | [1568.8195, 1727.8458] |
| Throughput (events/s) | Static | 1.6901 ± 0.1969 | 1.7980 (0.2262) | [1.6166, 1.7637] |
| Throughput (events/s) | Random | 1.1418 ± 0.2200 | 1.1235 (0.3008) | [1.0597, 1.2239] |
| Throughput (events/s) | Rule-Based | 1.1131 ± 0.0767 | 1.1365 (0.1035) | [1.0845, 1.1418] |
| Throughput (events/s) | Adaptive (Q-Learning) | 0.6023 ± 0.0606 | 0.6075 (0.0750) | [0.5797, 0.6249] |
| Mean Backend CPU (%) | Static | 2.2924 ± 0.2279 | 2.2915 (0.2625) | [2.2073, 2.3775] |
| Mean Backend CPU (%) | Random | 1.5928 ± 0.3175 | 1.5610 (0.4012) | [1.4743, 1.7114] |
| Mean Backend CPU (%) | Rule-Based | 1.5032 ± 0.1660 | 1.4775 (0.2190) | [1.4412, 1.5651] |
| Mean Backend CPU (%) | Adaptive (Q-Learning) | 0.8811 ± 0.0924 | 0.8830 (0.1395) | [0.8465, 0.9156] |
| Mean Backend RSS (MB) | Static | 126.6465 ± 8.6444 | 129.6995 (0.1865) | [123.4187, 129.8744] |
| Mean Backend RSS (MB) | Random | 126.0233 ± 7.3163 | 129.8045 (1.6367) | [123.2913, 128.7552] |
| Mean Backend RSS (MB) | Rule-Based | 127.3704 ± 5.6747 | 129.8995 (1.7473) | [125.2514, 129.4894] |
| Mean Backend RSS (MB) | Adaptive (Q-Learning) | 125.9442 ± 6.8863 | 129.9135 (8.5345) | [123.3728, 128.5156] |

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
| mean_latency_ms | adaptive_cmarl_vs_static | 1078.2694 | [1005.3487, 1151.1900] | 5.5215 | 0.000000 | 0.000000 |
| mean_latency_ms | adaptive_cmarl_vs_random | 774.2870 | [689.7347, 858.8393] | 3.4195 | 0.000000 | 0.000000 |
| mean_latency_ms | adaptive_cmarl_vs_rule_based | 777.1718 | [712.3759, 841.9676] | 4.4787 | 0.000000 | 0.000000 |
| mean_configured_delay_ms | adaptive_cmarl_vs_static | 1648.3327 | [1568.8195, 1727.8458] | 7.7408 | 0.000002 | 0.000005 |
| mean_configured_delay_ms | adaptive_cmarl_vs_random | 1203.0940 | [1091.8535, 1314.3345] | 4.0385 | 0.000002 | 0.000005 |
| mean_configured_delay_ms | adaptive_cmarl_vs_rule_based | 1191.1927 | [1111.6795, 1270.7058] | 5.5940 | 0.000002 | 0.000005 |
| throughput_events_per_s | adaptive_cmarl_vs_static | -1.0878 | [-1.1665, -1.0091] | -5.1581 | 0.000002 | 0.000003 |
| throughput_events_per_s | adaptive_cmarl_vs_random | -0.5395 | [-0.6192, -0.4597] | -2.5266 | 0.000000 | 0.000000 |
| throughput_events_per_s | adaptive_cmarl_vs_rule_based | -0.5108 | [-0.5446, -0.4770] | -5.6508 | 0.000002 | 0.000003 |
| avg_cpu_pct | adaptive_cmarl_vs_static | -1.4113 | [-1.5043, -1.3183] | -5.6639 | 0.000002 | 0.000002 |
| avg_cpu_pct | adaptive_cmarl_vs_random | -0.7118 | [-0.8417, -0.5818] | -2.0447 | 0.000000 | 0.000000 |
| avg_cpu_pct | adaptive_cmarl_vs_rule_based | -0.6221 | [-0.6906, -0.5536] | -3.3889 | 0.000000 | 0.000000 |
| avg_rss_mb | adaptive_cmarl_vs_static | -0.7023 | [-4.7436, 3.3390] | -0.0649 | 0.871208 | 1.000000 |
| avg_rss_mb | adaptive_cmarl_vs_random | -0.0790 | [-3.8967, 3.7386] | -0.0077 | 0.855272 | 1.000000 |
| avg_rss_mb | adaptive_cmarl_vs_rule_based | -1.4262 | [-4.6901, 1.8377] | -0.1632 | 0.489846 | 1.000000 |
