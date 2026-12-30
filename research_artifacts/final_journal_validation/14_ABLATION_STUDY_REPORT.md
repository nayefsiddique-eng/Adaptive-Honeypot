# 14 — Component-Level Ablation Study Report

Evaluated across 10 held-out seeds (`6001–6010`) × 30 episodes per seed. Note: `CooperativeRLCoordinator` implements **Factored Multi-Agent Tabular Q-Learning** (3 independent Q-tables sharing a scalar joint reward, without joint value factorization or inter-agent communication), rather than deep/communicating CMARL.

| Configuration | Prediction Source | Chain Verified | Mean Telemetry ± Std | Mean Stages | Active (s) | Delay (s) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| `full_praetor` | `trained_model` | 10/10 | 5.03 ± 0.4895 | 1.9733 | 1.9347 | 2.4797 |
| `without_ml` | `heuristic_fallback` | 10/10 | 5.03 ± 0.4895 | 1.9733 | 1.9347 | 2.4797 |
| `without_rl` | `trained_model` | 10/10 | 5.2733 ± 0.556 | 2.0267 | 1.9957 | 0.8448 |
| `without_agent_coordination` | `trained_model` | 10/10 | 4.6667 ± 0.4491 | 1.9867 | 1.9577 | 1.2468 |
| `without_adaptive_deception` | `trained_model` | 10/10 | 2.7767 ± 0.212 | 1.9433 | 1.9303 | 0.0 |
| `without_evidence_correlation` | `trained_model` | 0/10 (disabled) | 5.03 ± 0.4895 | 1.9733 | 1.9347 | 2.4797 |
