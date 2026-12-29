# PRAETOR Audit Remediation Report (`FIX_REPORT.md`)

**Branch:** `fix/praetor-hardening` (branched from `main` at `89f17b9`)  
**Environment:** Windows, Python 3.14.5 (`.venv`), `pytest 9.1.1`

---

## Summary of Defects, Root Causes, and Fixes

### Phase 1 — Benchmark Correctness (P0)
- **Original Defect:** `scripts/run_benchmarks.py` logged repeated `no such table: rl_policies` errors while exiting `0` and writing `docs/BENCHMARK_REPORT.md` as if valid.
- **Root Cause:** `scripts/run_benchmarks.py` called `Base.metadata.create_all(bind=engine)` without importing `backend.models`, so `rl_policies` and `deception_transitions` were never registered. Simultaneously, `CooperativeRLCoordinator` in `backend/core/cooperative_rl_engine.py` caught SQLAlchemy exceptions and silently returned `EPSILON_START` / `20.0`.
- **Fix:**
  - Added `DeceptionTransition` to `backend/models/__init__.py` and added `register_models()` / `create_schema(bind_engine)` to `backend/database.py`.
  - Updated `CooperativeRLCoordinator.get_epsilon`, `get_agent_q`, and `set_agent_q` to re-raise `SQLAlchemyError` instead of silently returning defaults.
  - Updated `PRAETORResearchFramework` (`backend/core/research_framework.py`) to verify `rl_policies` and `deception_transitions` exist, seed/exercise real policy reads and writes, and distinguish `mean_decision_latency_ms` / `max_decision_latency_ms`, `mean_end_to_end_latency_ms` / `max_end_to_end_latency_ms`, `decision_throughput_decisions_per_sec`, and `session_throughput_sessions_per_sec`.
  - Updated `scripts/run_benchmarks.py` to use an isolated temporary SQLite DB and exit nonzero (`1`) on any DB/policy failure.
- **Changed Files:** `backend/models/__init__.py`, `backend/database.py`, `backend/core/cooperative_rl_engine.py`, `backend/core/research_framework.py`, `scripts/run_benchmarks.py`, `tests/test_benchmark_correctness.py`.

### Phase 2 — Local Integration Reliability (P0)
- **Original Defect:** Loopback telemetry ingestion failed when `HTTP_PROXY` / `ALL_PROXY` were set in the environment, and decoy listeners did not validate HTTP response status codes.
- **Root Cause:** `backend/honeypot/http_decoy.py`, `ssh_server.py`, and `telnet_server.py` created `httpx.AsyncClient(timeout=3.0)` with default `trust_env=True` and ignored non-2xx responses. On Windows, `scripts/verify_loopback.py` also failed on `TerminateProcess` exit code `1`, `TemporaryDirectory` cleanup locks, and killing `decoy` before async `report_event` tasks flushed.
- **Fix:**
  - Added `backend/honeypot/internal_client.py` (`is_internal_url`, `create_ingest_client`, `post_ingest_event`): sets `trust_env=False` for loopback/internal hosts while preserving `trust_env=True` for external URLs, validates `response.raise_for_status()`, and logs/counts failures.
  - Wired all three decoys (`http_decoy.py`, `ssh_server.py`, `telnet_server.py`) to `internal_client.py`.
  - Updated `scripts/verify_loopback.py` for Windows termination semantics, keep-alive isolation, and a 0.5s flush window before stopping the decoy runner.
- **Changed Files:** `backend/honeypot/internal_client.py`, `backend/honeypot/http_decoy.py`, `backend/honeypot/ssh_server.py`, `backend/honeypot/telnet_server.py`, `scripts/verify_loopback.py`, `tests/test_internal_integration.py`.

### Phase 3 — ML Training & Evaluation (P0)
- **Original Defect:** Deployed runtime training/inference (`ml/train_classifier.py`, `backend/services/classifier.py`) used 23 features and 8 classes, while `ml/generate_benchmark_dataset.py` and `ml/evaluate_realistic_benchmark.py` used 15 different features and 9 classes. `classifier.py` also lacked schema/provenance validation and mixed heuristic overrides without explicit fallback status.
- **Fix:**
  - Created `backend/services/ml_schema.py` (`MODEL_SCHEMA_VERSION = "praetor-runtime-v1"`, `RUNTIME_FEATURES`, `RUNTIME_CLASSES`, `validate_feature_vector`, `validate_model_metadata`).
  - Updated `ml/train_classifier.py` and `ml/evaluate_models.py` to deduplicate before splitting, save/validate `model_metadata.json` (schema, seed, provenance, dependency versions, class distributions, macro-F1, confusion matrix), and separate disjoint evaluation (`eval_seed=100`).
  - Updated `backend/services/classifier.py` to validate schema/metadata on load, raise `ValueError` on invalid input, and explicitly report `prediction_source: "heuristic_fallback"` / `fallback_active: True` when models are missing, incompatible, disabled, or low-confidence.
  - Marked `ml/generate_benchmark_dataset.py` and `ml/evaluate_realistic_benchmark.py` explicitly as `praetor-experimental-session-v1` (`compatible_with_runtime_classifier: false`, `real_world_validated: false`).
- **Changed Files:** `backend/services/ml_schema.py`, `backend/services/classifier.py`, `ml/train_classifier.py`, `ml/evaluate_models.py`, `ml/generate_benchmark_dataset.py`, `ml/evaluate_realistic_benchmark.py`, `tests/test_ml_pipeline.py`.

### Phase 4 — Research Evaluation (P1)
- **Original Defect:** `backend/core/digital_twin.py` rewarded `chosen_profile == attack` with hardcoded `+5` intel points, added `response_delay_ms` to `time_elapsed` dwell time, and attributed Q-learning updates to hardcoded `"twin_start"` / `"brute_force:high"`.
- **Fix:**
  - Rebuilt `backend/core/digital_twin.py` to evaluate continuation from observable decoy surface properties, separate `active_interaction_seconds` from `artificial_delay_seconds`, measure `distinct_telemetry_items` and `distinct_attack_stages`, and perform per-step Q-table updates on actual `(state_str, selected_agents)` with injectable `rng` for reproducibility.
  - Added `validation/research_eval_config.json` and `scripts/run_research_evaluation.py` comparing `static`, `random`, `rule_based`, and `adaptive_cmarl` across 10 seeds × 100 episodes per policy.
- **Changed Files:** `backend/core/digital_twin.py`, `backend/core/cooperative_rl_engine.py`, `validation/research_eval_config.json`, `scripts/run_research_evaluation.py`, `validation/research_evaluation_results.json`, `tests/test_research_evaluation.py`.

### Phase 5 — Documentation & Claims (P1)
- Reconciled `README.md`, `docs/BENCHMARK_REPORT.md`, `docs/RELATED_WORK.md`, and `docs/RESEARCH_DOCUMENTATION.md` with observed outputs.
- Removed unsupported "Real Traffic Validation: Yes" and novelty claims; added verified references for Q-Cowrie (Var Naseri et al., 2026), Hawkeyes (Hoang et al., 2026), and Cowrie.

---

## Observed Verification Results

| Check | Command | Observed Result |
|---|---|---|
| Full `pytest` suite | `.\.venv\Scripts\python.exe -m pytest -q` | **41 passed** (24 existing + 17 new regression tests) |
| Loopback integration (with `HTTP_PROXY` & `ALL_PROXY` set) | `$env:HTTP_PROXY="http://127.0.0.1:9"; $env:ALL_PROXY="http://127.0.0.1:9"; .\.venv\Scripts\python.exe scripts\verify_loopback.py` | **Exit 0** — SSH/HTTP/Telnet, parallel connections, stable key, auth (`401` unauth / `200` auth), dashboard (`200`), and persisted telemetry passed |
| Isolated RL benchmark | `.\.venv\Scripts\python.exe scripts\run_benchmarks.py --sessions 100` | **Exit 0** — `policy_rows: 1 -> 42`; mean decision latency `9.7209 ms` (max `26.4785 ms`); mean end-to-end step `47.3390 ms` (max `211.9336 ms`); decision throughput `102.87/s`; step throughput `21.12/s` |
| Runtime ML train & eval | `.\.venv\Scripts\python.exe ml\train_classifier.py` & `ml\evaluate_models.py` | **Exit 0** — `praetor-runtime-v1` v1.0.0; train `5647`, test `1412`, disjoint eval `3095`; `1.0` macro-F1 on trivially separable synthetic rules |
| Multi-seed research eval | `.\.venv\Scripts\python.exe scripts\run_research_evaluation.py` | **Exit 0** — `static`: `2.738 ± 0.108`; `random`: `4.619 ± 0.330`; `rule_based`: `5.235 ± 0.356`; `adaptive_cmarl`: `5.180 ± 0.324` (`distinct_telemetry_items`, 10 seeds × 100 episodes) |
| Docker isolation | `docker --version` | **Unverified** — `docker` CLI is not installed on this host |

---

## Limitations & Remaining Work
1. **Docker container isolation (`scripts/verify_container_isolation.sh`)** could not be verified because `docker` is unavailable on the local machine.
2. **No live-traffic validation:** All ML and digital-twin metrics are derived from synthetic data and isolated replay models; `adaptive_cmarl` did not outperform `rule_based` in the synthetic replay model.
3. **Real-world dataset evaluation:** Evaluating the runtime classifier on captured real-world honeypot/IDS telemetry remains future work.
