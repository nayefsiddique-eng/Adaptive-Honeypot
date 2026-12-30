# 04 — PRAETOR Proposed Work, Research Gap, and Original Contribution

- **Research Gap:** Existing adaptive honeypots rarely verify that policy decisions are actually actuated by decoys, lack cross-protocol causal linking across HTTP/SSH/Telnet, and often conflate artificial response delays with attacker dwell time.
- **Original Contribution:** PRAETOR closes the decision-to-response loop with bounded, epoch-checked policy validation and fallback, atomic `PolicyAcknowledgement` + SHA-256 hash-chained `EvidenceRecord` persistence, and an independent client-side forensic utility evaluation framework.
