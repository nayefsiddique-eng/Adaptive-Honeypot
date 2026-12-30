# Phase 1 Baseline Verification Report

**Branch:** `research/final-journal-validation` (branched from `research/phase4-correlation` at `cd110c4735ad170db8ff408384a398d434e7a6a0`, which builds on `research/journal-audit` at `b8e73b20c7e1aa662b86ee3ffa6f6a94ac32d276`; `main` remains untouched at `89f17b943a7d4f583cbc404953cd0f4f9f396e26`).  
**Dependency Manifest:** [`dependencies.txt`](dependencies.txt)

## 1. Architectural Verification Checklist
- **SSH & Telnet Authentication Acknowledgement:** Verified in `backend/honeypot/ssh_server.py` (`async def validate_password`) and `backend/honeypot/telnet_server.py` (login loop). Both await `report_event_with_policy` and `acknowledge_auth_outcome` (`timing_scope="local_auth_outcome"`, `applied_profile="local_auth"` — local allowlist outcomes, NOT adaptive RL decisions).
- **Decision & Session Correlation:** `/api/logs/ingest` generates `decision_id` (UUID4), `policy_epoch`, `raw_payload_hash`, and `event_id` (`AttackLog.id`), appending an immutable `"decision"` `EvidenceRecord`. `/api/logs/ack` validates `(session_id, event_id, protocol, raw_payload_hash)` and appends an `"acknowledgement"` `EvidenceRecord` atomically.
- **Per-Connection Identifiers:** **Unresolved Gap (High):** `AttackerSession` still aggregates by `ip_address` within a 30-minute window (`backend/api/logs.py`), merging concurrent/sequential connections from the same IP.
- **Ack Authentication & Replay Protection:** **Partial:** `/api/logs/ack` rejects unknown `decision_id` (404), mismatched identity (409), and duplicate `decision_id` (409) under `_ACK_LOCK`, but lacks cryptographic caller authentication (`require_management_key` or HMAC).
- **Concurrent Writes & Persistence:** Single-worker `threading.Lock()` (`_ACK_LOCK`, `_CHAIN_LOCK`) serializes writes; multi-worker (`--workers > 1`) concurrency is unsafe. `/api/logs/ingest` commits `AttackLog` separately before `append_evidence_record()`.
- **Policy Delivery, Fallback & Protocol Actuation:** HTTP applies `Server` banner, bounded `response_delay_ms`, dynamic `decoy_files`, and `fake_credentials_accepted`; SSH/Telnet apply bounded `response_delay_ms` and in-memory `FakeFilesystem` `decoy_files` on shell commands (SSH handshake banner is static at startup). Missing, malformed, stale-epoch, expired-TTL, and timeout responses trigger `DEFAULT_LOCAL_FALLBACK_POLICY`.

## 2. Baseline Test Execution
- **Pytest (`.\.venv\Scripts\python.exe -m pytest -v`):** **50 passed, 1 warning in 73.60s** ([`EXPERIMENT_EXECUTION_LOGS/phase1_pytest.log`](EXPERIMENT_EXECUTION_LOGS/phase1_pytest.log)).
- **Loopback Integration (`.\.venv\Scripts\python.exe scripts\verify_loopback.py`):** Executed and logged to [`EXPERIMENT_EXECUTION_LOGS/phase1_verify_loopback.log`](EXPERIMENT_EXECUTION_LOGS/phase1_verify_loopback.log).
