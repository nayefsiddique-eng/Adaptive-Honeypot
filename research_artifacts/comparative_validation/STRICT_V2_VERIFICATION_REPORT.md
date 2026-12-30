# Strict v2 Verification Report (`research/comparative-validation`)

## Summary
`scripts/verify_exported_evidence.py` introduces `--strict-v2` (`strict_v2=True`), separating historical dataset verification (`strict_v2=False`) from strict `v2` schema enforcement:
- **Mandatory v2 Fields**: Requires `connection_id`, `connection_seq`, `raw_payload`, `selected_policy_preimage`, `server_response_b64`, `canonical_response_hash`, `observation_id`, `client_wire_b64`, and `raw_wire_hash` (for non-auth interactions).
- **Per-Connection Sequence Continuity**: Enforces gap-free `1..k` ordering within each `connection_id` and `conn_group`.
- **One-to-One `(protocol, connection_seq, observed_response_hash)` Binding**: Prevents identical-hash observation swaps across different sequence numbers.
- **Preimage Verification**: Recomputes SHA-256 digests from `raw_payload`, `selected_policy_preimage`, `server_response_b64`, `client_wire_b64`, and `canonical_response_text`.

## Verification Results
- `tests/test_strict_verifier.py`: **6/6 passed** (`25` negative controls total: `20` existing + `5` new v2 strict controls on `confirmatory_20`).
- `v2_strict_verify_confirmatory_20.json`: **20/20 trials passed (`0` failed)**.
