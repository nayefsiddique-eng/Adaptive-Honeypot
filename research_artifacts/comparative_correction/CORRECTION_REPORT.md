# Comparative Correction Report (`research/comparative-correction`)

## 1. Provenance
- **Branch**: `research/comparative-correction` (branched from `research/comparative-validation` at `be00f9519f5f5b288d3753f66664eb2c251e501b`).
- **Preserved History**: `main` and all prior research branches/datasets remain untouched.

## 2. Methodological Corrections Completed
1. **Task 1 — Corrected Forensic Query Benchmark (`scripts/run_forensic_query_benchmark.py`)**:
   - Removed all hard-coded precision, recall, answerability, and missing-evidence values; every metric is computed from actual `TP`, `FP`, and `FN` counts against independent ground truth (`06_GROUND_TRUTH_WORKLOAD_MANIFEST.json` + `12_SANITIZED_CLIENT_OBSERVATIONS.jsonl`).
   - Relabeled the reduced flat-log condition accurately as **`flat_logs_ablation`** (an ablation of PRAETOR logs, not a conventional honeypot baseline).
   - Added 3 negative-control corrupted datasets (`forensic_query_negative_controls.csv`): `corrupted_wrong_auth_outcome` (`TP=28, FP=2, FN=2, F1=0.9333`), `corrupted_missing_records` (`TP=21, FP=0, FN=9, F1=0.8235, missing=0.30`), and `corrupted_substituted_response` (`TP=28, FP=2, FN=2, F1=0.9333`).
   - Aggregated to independent **seed blocks (`N = 5`)** for paired Wilcoxon inference (`flat_logs_ablation = 0.3333` vs. `correlated_praetor = 1.0000`, `W = 0.0`, `p = 0.0625`).
2. **Task 2 — Closed All 8 Verifier Weaknesses (`scripts/verify_exported_evidence.py`, `tests/test_strict_verifier.py`)**:
   - Rejected: (1) swapped HTTP observations with renumbered steps, (2) contradictory `auth_outcome`, (3) modified `command` labels, (4) replaced `canonical_response_text` + self-hash, (5) replaced `client_wire_b64` + self-hash, (6) incorrect ack `canonical_response_hash`, (7) responses relabelled as `auth_attempt`, and (8) arbitrary `conn_group` substitutions.
   - All **33** negative controls (**25** prior + **8** new on real `confirmatory_20` evidence) detected (`6/6` tests passed in `test_strict_verifier.py`); `20/20` real `confirmatory_20` trials passed `--strict-v2` (`v2_strict_verify_confirmatory_20.json`).
3. **Task 3 — Completed 5-Config Cowrie Harness (`scripts/run_cowrie_comparison.py`)**:
   - Implemented execution paths for all 5 configurations (`upstream_cowrie`, `praetor_static`, `praetor_random`, `praetor_rule_based`, `praetor_adaptive_cmarl`), readiness checks, isolated trial resets, Cowrie JSON/TTY snapshot preservation, and CPU/RSS/latency/throughput recording.
   - Live Cowrie execution remains **PENDING_LINUX_DOCKER** on this Windows 10 host (`cowrie_env_check.json`).
