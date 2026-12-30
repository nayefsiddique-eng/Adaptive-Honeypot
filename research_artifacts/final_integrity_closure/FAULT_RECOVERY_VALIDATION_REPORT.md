# Fault Recovery & Evidence Durability Validation (`research/final-integrity-closure`)

## Improvements Implemented
- **Original Response Preservation**: `buffer_outage_event(...)` and `reconcile_buffered_events(...)` in `backend/honeypot/internal_client.py` preserve `original_observed_response_hash` and `original_canonical_response_hash` when a listener already generated a response during a management outage, tagging `recovery_evidence_source` explicitly as `"original_listener_response"` vs. `"synthetic_outage_marker"`.
- **Raw Observation Export**: `scripts/run_fault_injection_closure.py` exports `raw_fault_observations.jsonl` alongside `fault_injection_results.csv`.

## Observed Results (10 Localhost Conditions)
- All 6 outage/timeout/malformed/missing/expired/stale conditions activated safe fallback (`4/4`), retained `4/4` sanitized events in the bounded JSONL outage buffer (`PRAETOR_EVIDENCE_BUFFER_PATH`), and reconciled `4/4` events + `4/4` acks (`0` missing, `0` duplicates, `chain_valid = True`).
- `management_api_unavailable` preserved `"original_listener_response"` hashes; simulated/timeout conditions without listener-generated HTTP response bodies explicitly recorded `"synthetic_outage_marker"`.
- Live conditions (`interrupted_client_connection`, `duplicate_acknowledgement_delivery`, `concurrent_benign_sessions`, `service_restart_and_recovery`) recorded `4/4` events, `0` duplicate acks (duplicate retries rejected with `409 Conflict`), and `chain_valid = True`.
