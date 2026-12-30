# 11 — Statistical Analysis Report (30 Matched Seed Blocks, n = 30/Policy)

**Experimental Unit:** Independent seed block (`5001–5030`, `n = 30` paired blocks; `120` trials total).  
**Confirmatory Primary Endpoints:** `evidence_completeness`, `reconstruction_f1`, `attribution_accuracy`, `policy_response_agreement`, `evidence_integrity_verified`.  
**Exploratory Secondary Endpoints:** Latency, throughput, CPU%, RSS MB, decoy-surface diversity.

## 1. Descriptive Statistics (Mean ± SD, Median [IQR], 95% t-CI, 95% Bootstrap CI)

| Policy | Metric | Mean ± SD | Median [IQR] | 95% t-CI | 95% Boot CI |
| :--- | :--- | :---: | :---: | :---: | :---: |
| `static` | `reconstruction_f1` | 1.000 ± 0.000 | 1.000 [0.000] | (1.000, 1.000) | (1.000, 1.000) |
| `static` | `processing_latency_mean_ms` | 167.413 ± 55.524 | 142.959 [31.196] | (146.680, 188.146) | (149.719, 188.715) |
| `static` | `end_to_end_latency_mean_ms` | 167.413 ± 55.524 | 142.959 [31.196] | (146.680, 188.146) | (149.719, 188.715) |
| `static` | `steady_state_throughput_inter_per_s` | 2.554 ± 0.229 | 2.633 [0.288] | (2.468, 2.639) | (2.470, 2.627) |
| `static` | `avg_rss_mb` | 294.349 ± 12.428 | 297.340 [1.710] | (289.708, 298.990) | (289.477, 297.085) |
| `static` | `cpu_percent` | 0.000 ± 0.000 | 0.000 [0.000] | (0.000, 0.000) | (0.000, 0.000) |
| `static` | `decoy_surface_diversity` | 5.000 ± 0.000 | 5.000 [0.000] | (5.000, 5.000) | (5.000, 5.000) |
| `random` | `reconstruction_f1` | 1.000 ± 0.000 | 1.000 [0.000] | (1.000, 1.000) | (1.000, 1.000) |
| `random` | `processing_latency_mean_ms` | 169.503 ± 44.684 | 153.982 [23.940] | (152.817, 186.188) | (155.346, 187.001) |
| `random` | `end_to_end_latency_mean_ms` | 266.169 ± 48.773 | 253.982 [25.202] | (247.957, 284.381) | (250.687, 285.230) |
| `random` | `steady_state_throughput_inter_per_s` | 2.275 ± 0.211 | 2.394 [0.313] | (2.196, 2.353) | (2.195, 2.341) |
| `random` | `avg_rss_mb` | 295.022 ± 6.076 | 297.115 [1.062] | (292.753, 297.291) | (292.509, 296.805) |
| `random` | `cpu_percent` | 0.000 ± 0.000 | 0.000 [0.000] | (0.000, 0.000) | (0.000, 0.000) |
| `random` | `decoy_surface_diversity` | 25.133 ± 1.871 | 25.000 [2.000] | (24.435, 25.832) | (24.467, 25.833) |
| `rule_based` | `reconstruction_f1` | 1.000 ± 0.000 | 1.000 [0.000] | (1.000, 1.000) | (1.000, 1.000) |
| `rule_based` | `processing_latency_mean_ms` | 167.920 ± 51.518 | 158.050 [24.960] | (148.683, 187.157) | (153.674, 187.425) |
| `rule_based` | `end_to_end_latency_mean_ms` | 267.920 ± 51.518 | 258.050 [24.961] | (248.683, 287.157) | (253.674, 287.425) |
| `rule_based` | `steady_state_throughput_inter_per_s` | 2.298 ± 0.226 | 2.386 [0.173] | (2.214, 2.382) | (2.215, 2.368) |
| `rule_based` | `avg_rss_mb` | 293.058 ± 15.933 | 297.140 [1.053] | (287.109, 299.008) | (286.481, 296.986) |
| `rule_based` | `cpu_percent` | 0.000 ± 0.000 | 0.000 [0.000] | (0.000, 0.000) | (0.000, 0.000) |
| `rule_based` | `decoy_surface_diversity` | 5.000 ± 0.000 | 5.000 [0.000] | (5.000, 5.000) | (5.000, 5.000) |
| `adaptive_cmarl` | `reconstruction_f1` | 1.000 ± 0.000 | 1.000 [0.000] | (1.000, 1.000) | (1.000, 1.000) |
| `adaptive_cmarl` | `processing_latency_mean_ms` | 176.631 ± 86.726 | 154.279 [24.505] | (144.247, 209.015) | (153.891, 210.363) |
| `adaptive_cmarl` | `end_to_end_latency_mean_ms` | 276.631 ± 86.726 | 254.279 [24.505] | (244.247, 309.015) | (253.891, 310.363) |
| `adaptive_cmarl` | `steady_state_throughput_inter_per_s` | 2.314 ± 0.231 | 2.403 [0.062] | (2.227, 2.400) | (2.221, 2.385) |
| `adaptive_cmarl` | `avg_rss_mb` | 296.486 ± 2.122 | 297.250 [0.672] | (295.693, 297.278) | (295.619, 297.126) |
| `adaptive_cmarl` | `cpu_percent` | 0.000 ± 0.000 | 0.000 [0.000] | (0.000, 0.000) | (0.000, 0.000) |
| `adaptive_cmarl` | `decoy_surface_diversity` | 13.600 ± 3.169 | 13.000 [3.750] | (12.417, 14.783) | (12.533, 14.800) |

## 2. Paired Non-Parametric Comparisons (Friedman + Wilcoxon + Holm–Bonferroni)

| Metric | Friedman $\chi^2$ | Friedman $p$ | Comparison | Mean Diff | Cohen's $d_z$ | Wilcoxon $p$ | Holm $p$ |
| :--- | :---: | :---: | :--- | :---: | :---: | :---: | :---: |
| `processing_latency_mean_ms` | 3.480 | 0.323365 | `cmarl vs static` | +9.2175 | +0.122 | 0.569858 | 1.000000 |
| `processing_latency_mean_ms` | 3.480 | 0.323365 | `cmarl vs random` | +7.1281 | +0.085 | 0.700033 | 1.000000 |
| `processing_latency_mean_ms` | 3.480 | 0.323365 | `cmarl vs rule_based` | +8.7104 | +0.171 | 0.823577 | 1.000000 |
| `steady_state_throughput_inter_per_s` | 31.640 | 0.000001 | `cmarl vs static` | -0.2398 | -1.061 | 0.000012 | 0.000037 |
| `steady_state_throughput_inter_per_s` | 31.640 | 0.000001 | `cmarl vs random` | +0.0391 | +0.219 | 0.198586 | 0.397173 |
| `steady_state_throughput_inter_per_s` | 31.640 | 0.000001 | `cmarl vs rule_based` | +0.0158 | +0.076 | 0.926249 | 0.926249 |
| `avg_rss_mb` | 1.721 | 0.632170 | `cmarl vs static` | +2.1367 | +0.171 | 0.948272 | 0.948272 |
| `avg_rss_mb` | 1.721 | 0.632170 | `cmarl vs random` | +1.4640 | +0.236 | 0.209587 | 0.628761 |
| `avg_rss_mb` | 1.721 | 0.632170 | `cmarl vs rule_based` | +3.4273 | +0.223 | 0.429968 | 0.859935 |
| `decoy_surface_diversity` | 90.000 | 0.000000 | `cmarl vs static` | +8.6000 | +2.714 | 0.000002 | 0.000005 |
| `decoy_surface_diversity` | 90.000 | 0.000000 | `cmarl vs random` | -11.5333 | -2.904 | 0.000002 | 0.000005 |
| `decoy_surface_diversity` | 90.000 | 0.000000 | `cmarl vs rule_based` | +8.6000 | +2.714 | 0.000002 | 0.000005 |

**Binary Endpoints (30/30 per policy):** Exact two-sided 95% Clopper–Pearson lower bound = `0.8843`.
