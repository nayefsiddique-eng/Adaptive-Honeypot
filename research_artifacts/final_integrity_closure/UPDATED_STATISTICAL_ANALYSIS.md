# Updated Statistical Analysis (`research/final-integrity-closure`)

## 1. Main 30-Seed Controlled Experiment (`N = 30` Matched Seed Blocks, `120` Trials)
- **Evidence Completeness**: `1.0000 ± 0.0000` across all 4 policies (`p_Holm = 1.0000`).
- **Correlation Completeness**: `1.0000 ± 0.0000` across all 4 policies (`p_Holm = 1.0000`).
- **Per-Connection Reconstruction F1**: `1.0000 ± 0.0000` across all 4 policies (`p_Holm = 1.0000`).
- **Pre-Fix Raw-vs-LF SSH Client Hash Agreement (120-trial batch)**: `0.8182 ± 0.0000` (`1,080 / 1,320`), where all `240` SSH command hashes differed solely due to `ssh_server.py` hashing `\r\n` (`CRLF`) vs. client canonical `\n` (`LF`).
- **Post-Fix Canonical SSH Validation Pilot (`N = 5` seeds, `20` Trials, `220` Observations)**: **`1.0000`** (`220 / 220` observations matched; **`20/20`** passed strict `verify_exported_evidence.py`).
- **End-to-End Latency & Configured Delay**:
  - Static: `473.00 ± 74.34 ms` (`0.00 ms` delay)
  - Random: `776.99 ± 181.25 ms` (`445.24 ms` delay)
  - Rule-Based: `774.10 ± 52.85 ms` (`457.14 ms` delay)
  - Adaptive (Shared-Reward Tabular Q-Learning): `1551.27 ± 169.86 ms` (`1648.33 ms` delay, `p_Holm < 0.00001`, Cohen's `d_z = 3.42–5.52`)
- **Backend Resource Usage**:
  - Mean CPU: `0.8811%` (Adaptive), `1.5032%` (Rule-Based), `1.5928%` (Random), `2.2924%` (Static).
  - Mean RSS Memory: `125.94–127.37 MB` across all 4 policies (`p_Holm = 1.0000`, no statistically significant difference).

## 2. Negative & Non-Superiority Findings
- Adaptive Q-learning does **not** outperform static, random, or rule-based policies on evidence completeness, correlation completeness, or reconstruction F1 (`1.0000` across all 4).
- Adaptive Q-learning incurs significantly higher client latency and lower event throughput (`0.6023` vs. `1.6901` events/s static, `p_Holm = 0.000003`) due to its configured artificial `response_delay_ms`.
