# 03 — Detailed Analysis of Three Verified Base Papers

1. **Q-Cowrie (Var Naseri et al., *Int. J. Inf. Secur.*, 2026, DOI: `10.1007/s10207-026-01221-5`):** Adapts Cowrie SSH/Telnet responses using Q-learning/MDP; lacks HTTP coverage and hash-chained policy-to-response correlation.
2. **Hawkeyes (Hoang et al., *Computer Networks*, 2025, DOI: `10.1016/j.comnet.2025.111982`):** Optimizes RL honeypot allocation; does not verify application-layer decoy actuation or forensic evidence chains.
3. **When is logging sufficient? (Olegård, Axelsson, & Li, *FSI: Digital Investigation*, 2025, DOI: `10.1016/j.fsidi.2025.301877`):** Establishes that standard unlinked logs miss causal links needed for forensic reconstruction, directly motivating PRAETOR's `decision_id` ↔ `PolicyAcknowledgement` ↔ `EvidenceRecord` chain.
