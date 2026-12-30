# Base Paper Analysis (Abstract & Metadata Level)

1. **Q-Cowrie (Var Naseri et al., *Int. J. Inf. Secur.*, 2026, DOI: `10.1007/s10207-026-01221-5`):**
   - **Contribution:** Extends Cowrie with RL/MDP to adapt SSH/Telnet responses across attack progression states.
   - **Gap for PRAETOR:** Does not address multi-protocol HTTP+SSH+Telnet policy-to-response cryptographic correlation or explicit acknowledgement tracking. PRAETOR **addresses** closed-loop ack correlation and hash chaining, but does **not** establish adaptive RL engagement superiority over Q-Cowrie.
2. **Hawkeyes (Hoang et al., *Computer Networks*, 2025, DOI: `10.1016/j.comnet.2025.111982`):**
   - **Contribution:** Formulates honeypot allocation as an RL optimization problem for cyber deception.
   - **Gap for PRAETOR:** Focuses on allocation strategy rather than per-interaction decoy-surface actuation verification and forensic chain-of-custody readiness. PRAETOR **addresses** per-interaction policy actuation verification and forensic evidence chaining.
3. **When is logging sufficient? (Olegård, Axelsson, & Li, *FSI: Digital Investigation*, 2025, DOI: `10.1016/j.fsidi.2025.301877`):**
   - **Contribution:** Demonstrates that standard logging lacks explicit event causality needed for forensic reconstruction and correlation.
   - **Gap for PRAETOR:** PRAETOR **partially addresses** this gap by linking `decision_id`, `event_id`, `session_id`, `PolicyAcknowledgement`, and SHA-256 hash-chained `EvidenceRecord`s across HTTP, SSH, and Telnet—while still limited by IP-based session aggregation and single-worker SQLite storage.
