# Implementation Changelog (`research/submission-closure`)

- `scripts/verify_exported_evidence.py`: Enforces strict non-empty bundles, manifest count checks, bidirectional event-decision-ack joins, raw payload SHA-256 preimage verification, canonical `applied_policy_hash` verification, independent client observation checks, and checkpoint validation.
- `tests/test_strict_verifier.py`: Automated regression tests covering valid bundle acceptance, 9 audit failure negative controls, and empty-directory rejection.
- `backend/models/attack.py`, `backend/models/evidence.py`, `backend/database.py`: Added nullable `connection_id` and `connection_seq` columns to `attack_logs`, `evidence_records`, and `policy_acknowledgements`, plus SQLite schema migration in `migrate_db()`.
- `backend/core/evidence_integrity.py`: Added `connection_id`, `connection_seq`, and `commit: bool = True` parameters to `append_evidence_record()`.
- `backend/core/cooperative_rl_engine.py`: Added runtime switch `PRAETOR_DISABLE_RL_COORDINATION=1` for uncoordinated single-agent service selection ablation.
- `backend/api/logs.py`:
  - Made `/api/logs/ingest` atomic (`db.flush()` followed by `append_evidence_record(..., commit=True)`).
  - Added optional `X-Ack-Token` header authentication on `/api/logs/ack` gated by `PRAETOR_REQUIRE_ACK_AUTH=1`.
  - Added runtime ablation support for `DISABLE_ML_MODELS=1` / `PRAETOR_DISABLE_ML=1`, `PRAETOR_POLICY_MODE=no_rl`, and `PRAETOR_DISABLE_EVIDENCE_CORRELATION=1`.
  - Persisted `connection_id` and `connection_seq` across `AttackLog`, `EvidenceRecord`, and `PolicyAcknowledgement`.
- `backend/honeypot/internal_client.py`: Added automatic `X-Ack-Token` header forwarding, bounded durable JSONL local outage buffer (`buffer_outage_event`, `get_buffer_stats`, `reset_buffer_stats`), and idempotent `reconcile_buffered_events()`.
- `backend/honeypot/{http_decoy,ssh_server,telnet_server}.py`: Propagated per-connection `connection_id` and monotonic `connection_seq` across ingest and ack payloads.
- `tests/test_security_hardening_closure.py`: Regression tests for ack token auth, duplicate ack rejection, atomic `connection_id`/`connection_seq` persistence, bounded outage buffering, reconciliation, and runtime ablation switches.
- `scripts/run_fault_injection_closure.py`, `scripts/run_closure_experiments.py`, `scripts/analyze_closure_results.py`: Controlled localhost fault-injection, 30-seed comparative evaluation, 10-seed runtime ablation, statistical analysis, and publication figure generation.
