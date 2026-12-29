# PRAETOR Updated Research Contribution Summary

## Technical Architecture (Phase 2–3 Verified Pipeline)

```mermaid
flowchart LR
    Client["Benign Test Client (HTTP / SSH / Telnet)"] -->|"Protocol Request / Command"| Decoy["Decoy Listener (http_decoy / ssh_server / telnet_server)"]
    Decoy -->|"POST /api/logs/ingest (trust_env=False for loopback)"| API["FastAPI Ingestion & Decision Engine"]
    API -->|"Versioned ML (praetor-runtime-v1) + Policy Mode"| RL["RL / Rule / Static / Random Policy"]
    API -->|"Append 'decision' record"| Chain["SHA-256 Evidence Chain + Checkpoints"]
    API -->|"decision_id + policy_epoch + bounded deception"| Decoy
    Decoy -->|"Validate (missing/malformed/stale -> fallback) & Actuate"| Decoy
    Decoy -->|"POST /api/logs/ack (observed_response_hash)"| Chain
    Decoy -->|"Actuated Response (Banner / Delay / Decoy Files)"| Client
```

## Evidence-Backed Research Contributions
1. **Closed-Loop Policy Actuation with Verifiable Fallback:** Replaced fire-and-forget telemetry in PRAETOR's HTTP, SSH, and Telnet decoys with bounded, epoch-checked policy retrieval, explicit local fallback on missing/malformed/delayed/stale responses, and client-observable actuation (`Server` banners, bounded delays, and in-memory `FakeFilesystem` decoy files).
2. **Correlated, Tamper-Detectable Forensic Logging:** Implemented deterministic canonical JSON serialization, process-locked monotonic `sequence_index` ordering, append-only SHA-256 hash chaining across `"decision"` and `"acknowledgement"` records, and externally exportable checkpoints capable of detecting modification, deletion, duplication, reordering, truncation, and complete chain replacement.
3. **Reproducible, Non-Circular Evaluation Methodology:** Separated artificial `response_delay_ms` from processing latency and active interaction duration, separated synthetic runtime ML evaluation (`praetor-runtime-v1`) from experimental session benchmarks (`praetor-experimental-session-v1`), and reported all negative/inconclusive findings (including `adaptive_cmarl` not outperforming `rule_based` in synthetic replay, `random` yielding higher decoy-surface diversity than `adaptive_cmarl` under benign loopback probes, and the `78.6%` login-ack correlation gap).
