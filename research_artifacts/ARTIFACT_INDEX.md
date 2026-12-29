# PRAETOR Artifact Index (Claims-to-Evidence Mapping)

**Frozen Phase 2 Commit:** `5f480f441add3677873ad629b3977582c5288b89` (`research/journal-audit`)  
**Baseline Commits:** `d0754cf75e37ec146c62ecba1bf72a897db5b9aa`, `89f17b9` (`main`)  
**Dependency Manifest:** [`phase2_dependencies.txt`](phase2_dependencies.txt)

| Manuscript / Audit Claim | Supporting Script / Test | Generated Artifact(s) | Observed Result |
| :--- | :--- | :--- | :--- |
| Policy actuation across HTTP, SSH, Telnet with bounded fallback | `tests/test_policy_actuation.py`, `scripts/verify_loopback.py` | [`logs/phase2_freeze_pytest.log`](logs/phase2_freeze_pytest.log) | 49/49 pytest passed; loopback passed |
| Controlled loopback policy delivery & correlation (`static`, `random`, `rule_based`, `adaptive_cmarl`) | `scripts/run_phase3_evaluation.py` | [`phase3_summary.json`](phase3_summary.json), [`phase3_seed_metrics.csv`](phase3_seed_metrics.csv), [`phase3_session_metrics.csv`](phase3_session_metrics.csv), [`phase3_raw_transcripts.jsonl`](phase3_raw_transcripts.jsonl) | 100% delivery success; 78.0%–78.6% ack correlation; `random` > `adaptive_cmarl` > `rule_based` = `static` on decoy diversity |
| Processing latency vs. artificial delay separation | `scripts/run_phase3_evaluation.py` | [`figures/fig2_latency_and_resources.png`](figures/fig2_latency_and_resources.png), [`phase3_summary.json`](phase3_summary.json) | Mean processing latency 284.7–347.7 ms; applied delay 0–500 ms |
| Forensic SHA-256 hash chain & external checkpoint tamper detection | `scripts/run_forensic_validation.py`, `tests/test_evidence_integrity.py` | [`forensic_validation_results.json`](forensic_validation_results.json), [`forensic_validation_results.csv`](forensic_validation_results.csv), [`exported_checkpoint.json`](exported_checkpoint.json) | 7/7 tamper & concurrency cases detected |
| Multi-seed digital-twin replay baseline comparison | `scripts/run_research_evaluation.py` | [`../validation/research_evaluation_results.json`](../validation/research_evaluation_results.json) | `rule_based` (5.235) ≈ `adaptive_cmarl` (5.180) > `random` (4.619) > `static` (2.738) |
| Isolated RL decision vs. end-to-end step throughput | `scripts/run_benchmarks.py` | [`../validation/benchmark_decision_results.json`](../validation/benchmark_decision_results.json) | 9.72 ms decision / 47.34 ms step; `rl_policies` 1 -> 42 rows |
| Versioned runtime ML schema (`praetor-runtime-v1`) | `ml/train_classifier.py`, `ml/evaluate_models.py` | [`../ml/models/model_metadata.json`](../ml/models/model_metadata.json), [`../ml/models/runtime_evaluation_results.json`](../ml/models/runtime_evaluation_results.json) | 1.0 macro-F1 on synthetic rules (not real-world validated) |
