# Phase 5 Baseline Comparison Report

**Configuration:** [`EXPERIMENT_CONFIGURATION.json`](EXPERIMENT_CONFIGURATION.json) (`12` matched seeds `4001–4012`, randomized policy order per seed, `max_applied_delay_ms = 200`).  
**Raw Data:** [`RAW_EXPERIMENTAL_RESULTS.csv`](RAW_EXPERIMENTAL_RESULTS.csv), [`RAW_CLIENT_OBSERVATIONS.jsonl`](RAW_CLIENT_OBSERVATIONS.jsonl)

| Policy | Forensic Utility / Corr. Recall | Processing Latency (ms) | Applied Delay (ms) | Throughput (inter/s) | Recursive RSS (MB) |
| :--- | :---: | :---: | :---: | :---: | :---: |
| `static` | 1.000 ± 0.000 | 168.91 ± 32.37 | 0.00 ± 0.00 | 2.769 ± 0.370 | 289.12 ± 23.16 |
| `random` | 1.000 ± 0.000 | 166.43 ± 25.65 | ~116.7 | 2.422 ± 0.170 | 297.50 ± 6.65 |
| `rule_based` | 1.000 ± 0.000 | 189.87 ± 74.23 | 200.00 ± 0.00 | 2.140 ± 0.335 | 299.84 ± 0.46 |
| `adaptive_cmarl` | 1.000 ± 0.000 | 166.79 ± 21.76 | 200.00 ± 0.00 | 2.261 ± 0.162 | 299.87 ± 0.42 |
| `cowrie_3.1.14` | *Unavailable locally on Windows without Docker/WSL; supplied reference (`raw/cowrie_matched`, 24 blocks) verified `96/96` auth & `144/144` commands separately.* |

**Key Finding:** All 4 PRAETOR configurations achieve identical `100%` forensic utility and correlation completeness under matched benign workloads; `adaptive_cmarl` adds no forensic utility advantage over `static` or `rule_based` while reducing throughput relative to `static` (`p = 0.00293`) due to applied artificial delay (`200 ms` vs `0 ms`).
