# Forensic Query Benchmark Report (`research/comparative-validation`)

## Design
`scripts/run_forensic_query_benchmark.py` evaluated **20** matched trials from `research_artifacts/submission_final/confirmatory_20` (`220` interactions) comparing:
1. **Conventional Flat Logs**: `AttackLog` payloads without `connection_id`, `connection_seq`, `PolicyAcknowledgement`, or `EvidenceRecord`.
2. **Correlated PRAETOR Evidence**: Full `v2_strict` correlated tables (`07_`–`12_`).
3. **Upstream Cowrie Native Logs**: `PENDING_LINUX_DOCKER`.

## Results (Universal vs. PRAETOR-Specific Questions)

| Metric | Conventional Flat Logs | Correlated PRAETOR | Scope |
|---|---:|---:|---|
| Q1: Connection Attribution | `0.3636` | **`1.0000`** | Universal |
| Q2: Auth Outcome | `0.0000` | **`1.0000`** | Universal |
| Q3: Command Order | `0.5000` | **`1.0000`** | Universal |
| Q4: Client Response Hash | `0.0000` | **`1.0000`** | Universal |
| Universal Precision / Recall / F1 | `1.0000` / `0.2159` / `0.3551` | **`1.0000` / `1.0000` / `1.0000`** | Universal |
| Universal Query Answerability | `0.5000` | **`1.0000`** | Universal |
| Q5: Tamper Detection | `0.0000` | **`1.0000`** | PRAETOR-Specific |
| Q6: Policy-Response Correspondence | `0.0000` | **`1.0000`** | PRAETOR-Specific |
| Missing Evidence Rate | `0.5000` | **`0.0000`** | Universal |
| Reconstruction Time (ms) | `0.0436 ms` | `0.1082 ms` | Overhead (`+0.0646 ms`) |

Paired Wilcoxon signed-rank test on `universal_f1`: `W = 0.0`, **`p = 7.74e-06`** (gain `+0.6449`).
