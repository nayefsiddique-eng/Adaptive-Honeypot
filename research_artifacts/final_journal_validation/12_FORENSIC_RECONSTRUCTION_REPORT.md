# Phase 3 Event-Level Forensic Reconstruction Report

- **Trials Evaluated:** 120 (30 matched seeds 5001–5030 × 4 policies)
- **Mean Reconstruction F1:** 1.0000
- **Exact Sequence Reconstruction Rate:** 0/120
- **Evidence Integrity Verified:** 120/120

## Negative Controls (Intentional Tampering / Misassociation)
| Control | Detected | Sample Error |
| :--- | :---: | :--- |
| `incomplete_missing_event` | False |  |
| `misassociated_session` | True | Session mismatch on ack decision_id=0860bc7f-4dd2-4bd1-a0fb-ab03d76b179f: wrong-session-id |
| `modified_response_hash` | True | Client response hash mismatch for decision_id=05a62d2d-3cee-4bf6-bf5f-142739d0f9d2 |
| `truncated_chain` | True | Chain truncation: expected >= 26 records, found 25 |
| `reordered_chain` | True | Sequence gap or reordering: expected 1, got 2 |
