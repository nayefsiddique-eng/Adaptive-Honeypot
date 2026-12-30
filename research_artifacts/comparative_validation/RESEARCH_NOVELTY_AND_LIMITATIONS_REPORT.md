# Research Novelty and Limitations Report (`research/comparative-validation`)

## Defensible Contributions
1. **Verifiable Policy-to-Response Correlation**: End-to-end cryptographic linkage from `selected_policy_preimage` -> `PolicyAcknowledgement` (`server_response_b64`) -> independent client observations (`client_wire_b64`, `canonical_response_text`) across HTTP, SSH, and Telnet.
2. **Quantified Forensic Query Advantage over Flat Logs**: Statistically significant universal F1 improvement (`1.0000` vs. `0.3551`, `p = 7.74e-06`) on blinded investigator queries at `+0.0646 ms` reconstruction overhead.
3. **Strict Offline v2 Evidence Verification**: Rejects `25/25` known tampering/omission/swap negative controls against real exported bundles.

## Limitations & Pending Execution
1. **Upstream Cowrie Comparison Pending**: Linux/Docker unavailable on this Windows 10 host (`docker` missing); harness is delivered, execution is pending.
2. **Single-Worker Concurrency & Tamper Detection Scope**: `_CHAIN_LOCK`/`_ACK_LOCK` are process-local; hash chains detect tampering rather than preventing privileged compromise or establishing legal admissibility.
3. **No Adaptive Policy Superiority on Forensic Completeness**: All 4 PRAETOR policy modes achieve `1.0000` completeness; adaptive Q-learning trades higher latency (`response_delay_ms`) for lower throughput.
4. **Scripted Loopback Workloads**: Synthetic benign clients on `127.0.0.1` do not demonstrate real-world attacker engagement.
