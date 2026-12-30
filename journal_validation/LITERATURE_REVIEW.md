# Structured Literature Review (2022–2026 & Foundational Works)

**Scope & Verification Note:** Every citation, author list, year, venue, and DOI below was verified via web search against publisher/conference records. Because full-text PDFs were not hosted in the workspace, all analyses are explicitly labeled as **abstract- and metadata-level analyses**; no numerical results or unverified claims are fabricated.

---

## 1. Adaptive Honeypots & Reinforcement Learning Deception
1. **Q-Cowrie (Var Naseri et al., *Int. J. Inf. Secur.*, 2026, DOI: `10.1007/s10207-026-01221-5`):** Integrates Q-learning and an MDP framework into Cowrie (SSH/Telnet) to dynamically adapt responses across reconnaissance, compromise, and execution states. *PRAETOR comparison:* Q-Cowrie establishes that RL-driven SSH/Telnet adaptation predates PRAETOR; however, Q-Cowrie does not focus on cross-protocol HTTP+SSH+Telnet policy-to-response cryptographic correlation.
2. **Hawkeyes (Hoang et al., *Computer Networks*, 2025, DOI: `10.1016/j.comnet.2025.111982`):** Formulates honeypot allocation as an RL problem to optimize cyber deception strategies. *PRAETOR comparison:* Focuses on allocation/placement rather than per-interaction decoy-surface actuation and forensic evidence chaining.
3. **HoneyIoT (Guan et al., *ACM WiSec '23*, 2023, DOI: `10.1145/3558483.3590647`):** Applies RL to adaptive high-interaction IoT honeypots. *PRAETOR comparison:* Targets IoT firmware/device emulation rather than multi-protocol enterprise decoy correlation.
4. **SDN Adaptive Honeypot Deployment (*Computers & Security*, 2023–2024, DOI: `10.1016/j.cose.2023.103661`):** Uses RL for adaptive honeypot placement in SDNs. *PRAETOR comparison:* Operates at the network/SDN layer rather than application-layer evidence correlation.
5. **Comprehensive Survey on Cyber Deception Techniques (*Computers & Security*, Vol. 140, 2024, DOI: `10.1016/j.cose.2024.103792`):** Surveys deception techniques for honeypot performance.

## 2. Multi-Agent & Game-Theoretic Deception
6. **Collaborative Honeypot Defense in UAV Networks (Wang et al., *IEEE TIFS*, Vol. 19, 2024, DOI: `10.1109/TIFS.2023.3318942`):** Combines learning-based games with mobile honeypots for collaborative defense.

## 3. Digital Forensic Readiness, Causality & Evidence Integrity
7. **When is logging sufficient? (Olegård, Axelsson, & Li, *FSI: Digital Investigation*, Vol. 52, 2025, DOI: `10.1016/j.fsidi.2025.301877`):** Investigates tracking event causality for forensic analysis and correlation, showing raw unlinked logs are often insufficient for causal reconstruction. *PRAETOR comparison:* Directly motivates PRAETOR's explicit `decision_id` ↔ `event_id` ↔ `PolicyAcknowledgement` ↔ `EvidenceRecord` hash-linked causal chain.
8. **Evaluating Digital Forensic Readiness: A Honeypot Approach (Zimmermann & Obermeier, *SECRYPT*, 2024):** Evaluates SME digital forensic readiness using cloud-hosted forensic honeypots.
9. **Blockchain-Based Digital Chain of Custody for IoT (Malik et al., *JISA*, Vol. 77, 2023, DOI: `10.1016/j.jisa.2023.103579`):** Uses cryptographic verification for distributed evidence preservation. *PRAETOR comparison:* PRAETOR uses lightweight in-process SHA-256 hash chaining + exportable checkpoints (tamper detection), rather than distributed consensus (tamper-resistant external anchoring remains future work).
