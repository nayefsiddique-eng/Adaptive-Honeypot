# Research Questions and Testable Hypotheses

**Primary Research Question (RQ1):**  
Does PRAETOR improve the completeness, integrity, traceability, or investigative usefulness of forensic evidence under controlled, matched interactions compared with static, random, rule-based, and upstream Cowrie baselines?

- **H1 (Forensic Traceability & Correlation):** PRAETOR's closed-loop acknowledgement and hash-chained evidence architecture achieves higher policy-to-response traceability and tamper-detection capability than unchained baselines, without degrading core auth/command logging completeness relative to Cowrie on shared SSH/Telnet fixtures.
- **H2 (Forensic Utility vs. Surface Diversity):** Under identical scripted benign workloads, `adaptive_cmarl` does **not** yield higher forensic reconstruction accuracy or investigative utility than `rule_based` or `static` configurations (null/negative hypothesis tested without bias).
- **H3 (Latency & Fallback Resilience):** Synchronous policy validation adds measurable processing latency compared with static/uncoupled logging, while bounded fallback prevents request failure under missing, malformed, delayed, or stale management responses.
