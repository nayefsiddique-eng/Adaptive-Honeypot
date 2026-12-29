# Phase 3 Statistical Analysis & Controlled Loopback Evaluation Report

**Experiment ID:** `praetor_phase3_controlled_loopback_v1`  
**Phase 2 Frozen Commit:** `5f480f441add3677873ad629b3977582c5288b89`  
**Config:** [`phase3_experiment_config.json`](phase3_experiment_config.json)  
**Raw Data:** [`phase3_seed_metrics.csv`](phase3_seed_metrics.csv), [`phase3_session_metrics.csv`](phase3_session_metrics.csv), [`phase3_summary.json`](phase3_summary.json), [`phase3_raw_transcripts.jsonl`](phase3_raw_transcripts.jsonl)  
**Figures:** [`figures/fig1_telemetry_and_delivery.png`](figures/fig1_telemetry_and_delivery.png), [`figures/fig2_latency_and_resources.png`](figures/fig2_latency_and_resources.png)

---

## 1. Experimental Design & Unit of Analysis
- **Configurations Evaluated (4):** `static`, `random`, `rule_based`, `adaptive_cmarl`. Upstream Cowrie was **unavailable** (neither Docker nor `cowrie` is installed on this Windows host) and is omitted rather than simulated.
- **Sample Size & Independence:** `6` independent seeded trials (`seeds = [201..206]`) per policy × `3` multi-protocol loopback sessions per seed (`72` total multi-protocol sessions across `216` protocol interactions). Seed-level aggregates (`n = 6` per policy) are the unit of statistical analysis to avoid pseudoreplication across requests within a session.

---

## 2. Primary & Secondary Endpoints (Mean ± Std, 95% t-CI, n = 6 Seeds)

| Policy | Policy Delivery Success | HTTP Banner Match | Evidence Correlation | Unique Telemetry Yield | Processing Latency (ms) | Applied Delay (ms) | Throughput (sess/s) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `static` | 1.000 ± 0.000 | 1.000 ± 0.000 | 0.780 ± 0.015 | 3.00 ± 0.00 | 336.25 ± 56.23 | 0.00 ± 0.00 | 0.511 ± 0.074 |
| `random` | 1.000 ± 0.000 | 1.000 ± 0.000 | 0.786 ± 0.000 | 32.17 ± 2.64 | 347.68 ± 61.69 | 219.70 ± 22.30 | 0.370 ± 0.019 |
| `rule_based` | 1.000 ± 0.000 | 1.000 ± 0.000 | 0.786 ± 0.000 | 3.00 ± 0.00 | 314.77 ± 61.56 | 500.00 ± 0.00 | 0.285 ± 0.019 |
| `adaptive_cmarl` | 1.000 ± 0.000 | 1.000 ± 0.000 | 0.786 ± 0.000 | 18.50 ± 3.94 | 284.74 ± 13.68 | 435.23 ± 40.88 | 0.307 ± 0.015 |

- **Timeout / Error Rate:** `0.000` across all 72 sessions.
- **Evidence Integrity Verification:** `True` across all 24 seed-level databases (`all_chains_verified = true`).
- **Fallback Frequency (Normal Operation):** `0.000` (all negative controls verified separately below).

---

## 3. Non-Parametric Statistical Tests (`unique_telemetry_yield`, n = 6 vs. 6)

| Comparison | Mann–Whitney U | Two-Sided p-value | Cliff's Delta | Interpretation |
| :--- | :---: | :---: | :---: | :--- |
| `adaptive_cmarl` vs. `static` | 36.0 | 0.002778 | +1.0000 | `adaptive_cmarl` > `static` |
| `adaptive_cmarl` vs. `rule_based` | 36.0 | 0.002778 | +1.0000 | `adaptive_cmarl` > `rule_based` |
| `adaptive_cmarl` vs. `random` | 0.0 | 0.002165 | -1.0000 | `random` > `adaptive_cmarl` |

**Critical Interpretation Note:** In this benign scripted-client loopback experiment, `unique_telemetry_yield` measures the diversity of decoy profiles and `decoy_files` served by the honeypot. `random` (32.17) outperformed `adaptive_cmarl` (18.50) because uniform random selection cycles across all profiles, whereas `adaptive_cmarl` explores via epsilon-greedy and `rule_based`/`static` converge on a single profile for identical benign probes. This does **not** demonstrate superior real-world attacker engagement.

---

## 4. Negative Controls & Forensic Integrity Validation

- **Negative Controls (`4/4` passed):** `missing_response`, `malformed_response`, `stale_epoch_response`, and `expired_ttl_response` all triggered `fallback_used=True` with explicit `fallback_reason`.
- **Forensic Chain Validation (`7/7` passed, [`forensic_validation_results.csv`](forensic_validation_results.csv)):** Concurrent multi-threaded appends, modification, deletion, duplication, reordering, tail truncation, and complete chain replacement (detected against [`exported_checkpoint.json`](exported_checkpoint.json)) all passed.
