# Forensic Security & Resilience Audit

| # | Mechanism / Attack Vector | Severity | Status | Evidence |
|---|---|---|---|---|
| 1 | Modification, Deletion, Duplication, Reordering | **Verified** | Detected (`4/4`) | `RESILIENCE_TEST_RESULTS.csv`, `tests/test_evidence_integrity.py` |
| 2 | Tail Truncation & Complete Chain Replacement | **Verified** | Detected (`2/2` via exported checkpoint) | `scripts/run_forensic_validation.py` |
| 3 | Checkpoint Rollback | **Partial** | Detected only if external checkpoint is retained off-host | `backend/core/evidence_integrity.py` |
| 4 | Concurrent Evidence Writes | **High** | Safe under single worker (`_CHAIN_LOCK`); unsafe under `--workers > 1` | `backend/core/evidence_integrity.py` |
| 5 | Crash Recovery & Transaction Durability | **Medium** | `/ack` commits ack+chain atomically; `/ingest` commits `AttackLog` before `EvidenceRecord` | `backend/api/logs.py` |
| 6 | Acknowledgement Authenticity & Replay | **High** | Enforces `decision_id` existence (404), identity tuple match (409), and duplicate rejection (409); lacks caller HMAC/API-key auth | `backend/api/logs.py` |
| 7 | Credential Redaction | **Medium** | Console logs `[REDACTED]`; `AttackLog.raw_payload` stores `username:password` (synthetic fixtures only) | `backend/honeypot/ssh_server.py` |
| 8 | Session Isolation | **High** | `AttackerSession` merges same-IP connections within 30 min | `backend/api/logs.py` |

**Tamper Detection vs. Tamper Prevention:** PRAETOR's SQLite SHA-256 hash chain provides **post-hoc tamper detection**, not tamper prevention or standalone legal evidentiary admissibility.
