# PRAETOR Reproducible Benchmark & Evaluation Report

All metrics in this report are generated directly from versioned scripts and saved JSON artifacts on isolated SQLite databases and synthetic workloads. **No results in this report represent live Internet traffic or production deployment validation.**

---

## 1. Isolated Replay Deception Comparison (10 Seeds × 100 Episodes)

**Command:** `python scripts/run_research_evaluation.py`  
**Config:** [`validation/research_eval_config.json`](../validation/research_eval_config.json)  
**Raw Output:** [`validation/research_evaluation_results.json`](../validation/research_evaluation_results.json)

Under identical per-seed persona workloads in `DeceptionDigitalTwin`, active interaction time is separated from injected `response_delay_ms`:

| Policy | Distinct Telemetry Items (Mean ± Std) | 95% CI | Distinct Attack Stages | Active Interaction (s) | Artificial Delay (s) |
| :--- | :---: | :---: | :---: | :---: | :---: |
| `static` (`unknown:low`) | 2.738 ± 0.108 | (2.671, 2.805) | 1.944 ± 0.060 | 1.833 | 0.000 |
| `random` | 4.619 ± 0.330 | (4.415, 4.824) | 2.013 ± 0.083 | 1.865 | 1.212 |
| `rule_based` | 5.235 ± 0.356 | (5.015, 5.456) | 2.023 ± 0.090 | 1.873 | 0.890 |
| `adaptive_cmarl` | 5.180 ± 0.324 | (4.979, 5.381) | 2.029 ± 0.084 | 1.881 | 2.726 |

**Observed Conclusion:** In this isolated synthetic replay model, both `rule_based` and `adaptive_cmarl` collect more distinct telemetry items than `static` and `random`. However, `adaptive_cmarl` does **not** statistically outperform the simple `rule_based` baseline (overlapping 95% CIs) while introducing higher artificial response delay.

---

## 2. RL Decision & Step Throughput Benchmark

**Command:** `python scripts/run_benchmarks.py --sessions 100`  
**Raw Output:** [`validation/benchmark_decision_results.json`](../validation/benchmark_decision_results.json)

Measured against a fresh, isolated file-backed SQLite database with verified `rl_policies` and `deception_transitions` tables (`policy_rows: 1 -> 42`):

| Metric | Observed Value | Scope |
| :--- | :---: | :--- |
| Sessions Processed | 100 | Isolated SQLite benchmark |
| Mean Decision Latency (RL only) | 9.7209 ms | `choose_rl_action(...)` only |
| Max Decision Latency (RL only) | 26.4785 ms | `choose_rl_action(...)` only |
| Mean End-to-End Step Latency | 47.3390 ms | Decision + SQLite Q-table commit |
| Max End-to-End Step Latency | 211.9336 ms | Decision + SQLite Q-table commit |
| Decision Throughput | 102.87 decisions/sec | Pure decision time |
| Session Step Throughput | 21.12 sessions/sec | Full decision + persistence loop |
| Total Execution Duration | 4.7343 s | 100 steps |

---

## 3. ML Classifier Evaluation (Synthetic Data Only)

1. **Deployed Runtime Classifier (`praetor-runtime-v1`, 23 features, 8 classes):**
   - **Commands:** `python ml/train_classifier.py` and `python ml/evaluate_models.py`
   - **Artifacts:** `ml/models/model_metadata.json`, `ml/models/runtime_evaluation_results.json`
   - **Result:** Train `N=5,647` / Test `N=1,412` (seed 42) and disjoint evaluation `N=3,095` (seed 100) both yield `1.0` macro-F1 for Random Forest and XGBoost because the synthetic rules are linearly/trivially separable by construction. **This does not demonstrate real-world detection accuracy.**
2. **Experimental Session-Level Benchmark (`praetor-experimental-session-v1`, 15 features, 9 classes):**
   - **Commands:** `python ml/generate_benchmark_dataset.py` and `python ml/evaluate_realistic_benchmark.py`
   - **Artifacts:** [`ml/models/evaluation_results.json`](../ml/models/evaluation_results.json)
   - **Note:** Uses 15 session-aggregate features and 9 classes (`compatible_with_runtime_classifier: false`). It is an experimental benchmark and does **not** validate the deployed 23-feature per-event runtime classifier.
