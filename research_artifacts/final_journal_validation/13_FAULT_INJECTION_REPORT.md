# Phase 4 Integrated Localhost Fault-Injection Report

All 10 fault-injection conditions were executed against live localhost (`127.0.0.1`) decoy and management processes (distinct from unit-test mocks).

| Condition | Safe Fallback | Response Consistent | Evidence Retained | Ack Completeness | Recovery (ms) | Unexpected Failure |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| `management_api_unavailable` | True | True | False | 0.0 | 3394.9 | False |
| `policy_retrieval_timeout` | True | True | False | 0.0 | 3586.51 | False |
| `malformed_policy_response` | True | True | False | 0.0 | 1506.48 | False |
| `missing_policy_response` | True | True | False | 0.0 | 1524.92 | False |
| `expired_policy_response` | True | True | True | 1.0 | 2294.06 | False |
| `stale_policy_epoch` | True | True | True | 1.0 | 2037.52 | False |
| `interrupted_client_connections` | False | True | True | 1.0 | 447.46 | False |
| `duplicate_acknowledgement_delivery` | False | True | True | 1.0 | 300.04 | False |
| `concurrent_benign_sessions` | False | True | True | 1.0 | 2729.44 | False |
| `service_restart_and_recovery` | True | True | True | 1.0 | 14338.99 | False |
