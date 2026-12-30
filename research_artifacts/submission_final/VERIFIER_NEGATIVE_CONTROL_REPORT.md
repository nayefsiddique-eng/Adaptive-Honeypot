# Verifier Negative Control Report (`research/submission-final`)

## Summary
All **20** known negative controls (**15** existing + **5** newly discovered audit controls) are detected and rejected by `scripts/verify_exported_evidence.py`, tested across both synthetic unit-test bundles and mutated copies of actual exported pilot evidence (`tests/test_strict_verifier.py`).

## Five Newly Closed Controls (Tested on Real Pilot Copy)
1. **NC-16 (Duplicate client observation substitution)**: Fixed via one-to-one `Counter` consumption of `(protocol, observed_response_hash)` + mandatory unique `observation_id`.
2. **NC-17 (Modifying `connection_id` across event/decision/ack without chain update)**: Fixed by explicitly cross-checking `EvidenceRecord.connection_id` and `connection_seq` against exported `events`, `decisions`, and `acks`.
3. **NC-18 (Removing `raw_payload` preimage)**: Fixed by requiring `raw_payload` or `sanitized_payload` preimages on every event in upgraded schema bundles.
4. **NC-19 (Modifying client observation `step` number)**: Fixed by enforcing exact sequential `step` order (`1..N`) across `client_obs`.
5. **NC-20 (Modifying independently recorded `raw_wire_hash`)**: Fixed by recomputing SHA-256 directly from retained `client_wire_b64` and `canonical_response_text` preimages.

## Scope Qualification
Passing all 20 controls demonstrates detection against these specific tampering/omission vectors; it does not prove immunity against every conceivable form of tampering (e.g., simultaneous database + local checkpoint replacement by a privileged host attacker).
