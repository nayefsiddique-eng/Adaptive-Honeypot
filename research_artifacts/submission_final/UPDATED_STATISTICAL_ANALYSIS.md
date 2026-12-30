# Updated Statistical Analysis (`research/submission-final`)

## 1. Separately Versioned Batches (No Pooling)
- **Batch A (Prior 30-Seed Comparative Experiment, `N = 30` seed blocks = `120` trials)**: Preserved in `research_artifacts/final_integrity_closure/`. Established `1.0000` evidence completeness, `1.0000` correlation completeness, `1.0000` reconstruction F1 across all 4 policies, and significantly higher latency (`1551.27 ms` Adaptive vs. `473.00 ms` Static, `p_Holm < 0.00001`) driven by configured `response_delay_ms`.
- **Batch B (Post-Fix 5-Seed Confirmatory Experiment, `N = 5` seed blocks = `20` trials, `confirmatory_20/`)**:
  - `evidence_completeness`: `1.0000 ± 0.0000` across all 4 policies.
  - `correlation_completeness`: `1.0000 ± 0.0000` across all 4 policies.
  - `reconstruction_f1`: `1.0000 ± 0.0000` across all 4 policies.
  - `client_hash_agreement_rate`: `1.0000 ± 0.0000` across all 4 policies (`220/220` observations).
  - `end_to_end_latency`: Static `435.42 ± 33.73 ms` (`0.00 ms` delay), Random `803.72 ± 183.14 ms` (`437.14 ms` delay), Rule-Based `729.18 ± 26.18 ms` (`457.14 ms` delay), Adaptive Q-Learning `1379.28 ± 195.97 ms` (`1428.57 ms` delay) (`p_raw = 0.0625`, `p_Holm = 0.1875` at `N = 5`).
  - `throughput_events_per_s`: Static `1.8124`, Random `1.1076`, Rule-Based `1.1774`, Adaptive Q-Learning `0.6734`.
  - `avg_cpu_pct`: `0.8834%–2.2064%`; `avg_rss_mb`: `121.94–127.93 MB`.

## 2. Preserved Negative Findings
- Adaptive policy does **not** outperform static, random, or rule-based policies on input evidence completeness or reconstruction F1 (`1.0000` parity).
- Adaptive policy incurs higher response latency and lower throughput due to configured `response_delay_ms`.
- Canonical hash agreement (`1.0000`) does **not** imply raw network wire-byte equality (`raw_wire_hash` retains PTY echo, `ONLCR` `\r\r\n`, and prompts).
