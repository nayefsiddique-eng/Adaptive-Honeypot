# Three-Way Policy Verification Report (`research/final-integrity-closure`)

## Architecture
1. **Selected Policy (Management Plane)**: `POST /api/logs/ingest` now returns `applied_policy_hash` and `selected_policy_preimage` (`decision_id`, `recommended_strategy`, `deception`) alongside the `"decision"` `EvidenceRecord`.
2. **Applied Policy (Decoy Listener)**: Listeners (`http_decoy.py`, `ssh_server.py`, `telnet_server.py`) validate policy freshness/bounds (`parse_and_validate_policy`), apply protocol-appropriate behavior, and `await send_policy_ack(...)` to `POST /api/logs/ack` with `connection_id`, `connection_seq`, `applied_profile`, `applied_level`, `applied_delay_ms`, `applied_banner`, `applied_decoy_files`, and `observed_response_hash`.
3. **Independently Observed Behavior (Client)**: Captures HTTP status, `Server` header, and response body hash; SSH/Telnet authentication outcome (`auth_outcome_hash`), raw wire bytes, and canonicalized command output hash.

## Verification Scope Distinction
- **Independently Verified Properties**: HTTP `Server` header, HTTP status/body hash, SSH/Telnet auth accept/reject outcome (`local_auth_outcome`), SSH/Telnet canonical command response hash, and lower-bound interaction latency vs. configured `response_delay_ms`.
- **Properties Not Independently Verifiable from Single-Session Client Probes**: `intel` agent enrichment actions (`log_keystrokes`, `enrich_metadata`) and unprobed `exposed_ports` lists remain listener/backend-asserted rather than client-observed.
- **Acknowledgement Presence**: Treated strictly as a signed/authenticated listener assertion (`X-Ack-Token`), never as standalone proof that every policy property was observed externally.
