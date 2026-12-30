# Fault Recovery Raw Validation Report (`research/submission-final`)

## Methodology
`scripts/run_fault_recovery_final.py` executed **7** fault conditions against live `http_decoy.py` and `telnet_server.py` processes on `127.0.0.1` (with `attach_listener_response_to_buffer` capturing real fallback HTTP responses rather than synthetic probe strings).

## Results (`fault_recovery_summary.csv`, `fault_recovery_events.jsonl`)
- `management_service_unavailable`: `3/3` buffered, `3/3` recovered, `3/3` `original_listener_response` hashes matched, `0` duplicates, `chain_valid = True`.
- `management_response_timeout`: `3/3` buffered, `3/3` recovered, `3/3` `original_listener_response` hashes matched, `0` duplicates, `chain_valid = True`.
- `buffered_evidence_replay_after_process_termination`: `3/3` buffered before listener termination, `3/3` recovered after restart, `3/3` `original_listener_response` hashes matched, `0` duplicates, `chain_valid = True`.
- `interrupted_client_connection`: `5/5` completed Telnet events/acks retained (`dup_acks = 0`, `chain_valid = True`).
- `duplicate_acknowledgement_delivery`: `409 Conflict` enforced (`1/1` ack, `0` duplicates, `chain_valid = True`).
- `management_service_restart` & `listener_process_restart`: `2/2` events/acks retained across restarts (`chain_valid = True`).
