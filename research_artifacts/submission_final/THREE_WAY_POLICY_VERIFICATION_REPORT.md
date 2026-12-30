# Three-Way Policy Verification Report (`research/submission-final`)

## Persisted Correlation Chain
1. **Selected Policy (Management Plane)**: `EvidenceRecord.selected_policy_json` stores the canonical JSON preimage (`decision_id`, `recommended_strategy`, `deception`) alongside `applied_policy_hash` (`SHA-256`) and is exported in `08_POLICY_DECISIONS.jsonl` (`selected_policy_preimage`, `selected_policy_hash`). Offline verification in `scripts/verify_exported_evidence.py` recomputes `sha256_text(canonical_json(selected_policy_preimage)) == applied_policy_hash`.
2. **Applied Policy (Decoy Listener)**: `PolicyAcknowledgement` persists `applied_profile`, `applied_level`, `applied_delay_ms`, `applied_banner`, `applied_decoy_files`, `connection_id`, `connection_seq`, and `server_response_b64`.
3. **Observed Behavior (Client)**: Independently captures HTTP `Server` header, HTTP status/body bytes, SSH/Telnet authentication outcomes, raw wire bytes (`client_wire_b64`), and canonicalized command output (`canonical_response_text`).

## Client-Observable vs. Server-Only Properties
- **Client-observable**: HTTP `Server` banner, HTTP status/body, SSH/Telnet auth accept/reject (`local_auth_outcome`), SSH/Telnet command responses, and lower-bound delay latency.
- **Server-reported only**: `intel` agent action labels (`log_keystrokes`, `enrich_metadata`) and unprobed `exposed_ports` lists.
