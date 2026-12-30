# Critical Novelty Assessment

| Candidate Contribution | Established Technique vs. PRAETOR-Specific Contribution | Verdict |
|---|---|---|
| **Policy-to-response verification** | HTTP/SSH/Telnet decoys are standard; closing the loop with bounded epoch-checked policy validation, explicit fallback, and client-verified actuation acks is PRAETOR-specific engineering. | **Genuine Engineering & Forensic Readiness Contribution** |
| **Multi-protocol evidence correlation** | Causal logging is established (Olegård et al., 2025); binding `decision_id`, `event_id`, `raw_payload_hash`, and `observed_response_hash` across HTTP+SSH+Telnet is a PRAETOR integration contribution. | **Moderate Integration Contribution** |
| **Logical authentication outcome acknowledgement** | Auth logging is standard (e.g., Cowrie); correlating local accept/reject outcomes to `decision_id` with duplicate/mismatch rejection is incremental. | **Incremental Engineering Contribution** (not adaptive RL) |
| **Hash-linked forensic records** | SHA-256 hash chains and checkpoints are classical cryptographic primitives; applying them atomically to policy acks in a multi-protocol honeypot is an applied integration. | **Applied Forensic Integration** (tamper detection only) |
| **Adaptive deception evaluation** | Q-learning / CMARL are established; PRAETOR's contribution here is negative/corrective (demonstrating that CMARL does not outperform rule-based/random baselines in synthetic replay or benign probes). | **Methodological / Corrective Contribution** |
| **Independent client-side evidence verification** | Auditing server claims against independent client transcripts/headers in matched loopback trials prevents circular self-evaluation. | **Strong Methodological Contribution** |
