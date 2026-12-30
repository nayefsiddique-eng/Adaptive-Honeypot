# Research Final Closure Report (`research/submission-final`)

## 1. Provenance & Preservation
- **Branch**: `research/submission-final` (branched from `research/final-integrity-closure` at `5947f9e02d247d758701d064b03bbf25669a969a`).
- **Historical Preservation**: `main`, `research/journal-audit`, `research/phase4-correlation`, `research/final-journal-validation`, `research/submission-closure`, and `research/final-integrity-closure` remain untouched, alongside all prior datasets (`120`-trial comparative batch, `60`-trial configuration comparison, `20`-trial canonical SSH pilot, and prior fault-injection outputs).

## 2. Technical Closures Completed
1. **Strict Evidence Verifier (`20/20` Negative Controls Detected)**:
   - Closed all 5 newly identified audit weaknesses (`NC-16`–`NC-20`): duplicate client observation substitution (one-to-one `Counter` matching + unique `observation_id`), cross-table `connection_id` tampering without chain update (`EvidenceRecord` vs. `events`/`decisions`/`acks` cross-check), `raw_payload` preimage removal on upgraded schema, client `step` order tampering, and `raw_wire_hash` tampering against retained `client_wire_b64`.
   - Tested against both unit fixtures and mutated copies of actual exported pilot evidence (`tests/test_strict_verifier.py`).
2. **Three-Way Policy Verification (`selected_policy_preimage` Persisted)**:
   - Added `selected_policy_json` to `EvidenceRecord` (`backend/models/evidence.py`, `backend/database.py`, `backend/core/evidence_integrity.py`, `backend/api/logs.py`) and exported `selected_policy_preimage` + `selected_policy_hash` in `08_POLICY_DECISIONS.jsonl`, recomputed offline in `scripts/verify_exported_evidence.py`.
3. **Complete Response Evidence Capture**:
   - Exported `server_response_b64` and `canonical_response_hash` in `09_POLICY_ACKNOWLEDGEMENTS.jsonl` and `client_wire_b64`, `raw_wire_hash`, `canonical_response_text`, `canonical_response_hash`, and `observation_id` in `12_SANITIZED_CLIENT_OBSERVATIONS.jsonl`.
   - Explicitly distinguished normalized canonical output (`1.0000`) from raw network wire bytes.
4. **Actual-Listener Fault Recovery (`7/7` Conditions)**:
   - Executed `scripts/run_fault_recovery_final.py` against live `http_decoy.py` and `telnet_server.py` processes, using `attach_listener_response_to_buffer(...)` to preserve real `original_listener_response` hashes and `server_response_b64` across outages and process restarts (`0` duplicates, `chain_valid = True`).
5. **Post-Fix Confirmatory Experiment (`5` Matched Seeds = `20` Trials)**:
   - `20/20` trials passed `scripts/verify_exported_evidence.py` (`confirmatory_20_verify.json`) with `1.0000` evidence completeness, `1.0000` correlation completeness, `1.0000` reconstruction F1, and `1.0000` canonical response-hash agreement (`220/220` observations).
6. **Comprehensive SHA-256 Manifest**:
   - `SHA256_MANIFEST.txt` covers all backend source, experimental scripts, automated tests, configuration files, dependency manifests, raw datasets, statistical outputs, figures, and reports (excluding `.venv`, secrets, `.db`, and `SHA256_MANIFEST.txt` itself).
