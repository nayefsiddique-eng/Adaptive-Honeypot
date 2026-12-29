# PRAETOR Journal Readiness Report

**Target:** Peer-Reviewed Cybersecurity / Digital Forensics Journal Submission  
**Evaluated Branch:** `research/phase4-correlation`

| Dimension | Status | Notes |
|---|---|---|
| **Implementation & Regression Tests** | **Ready** | 50/50 `pytest` tests pass; `verify_loopback.py` passes; SSH/Telnet auth + shell + HTTP actuation, correlation, and atomic ack+chain persistence verified |
| **Forensic Integrity Validation** | **Ready (with documented scope)** | 7/7 tamper & concurrency cases detected; explicitly scoped as post-hoc tamper detection (not tamper prevention or legal admissibility) |
| **Controlled Engineering Evaluation** | **Ready** | Phase 3 (24 trials / 72 sessions) and Phase 4 (96 PRAETOR trials + supplied 24 Cowrie 3.1.14 reference trials) cleanly separated and preserved |
| **Academic Integrity & Negative Results** | **Ready** | All negative/null results preserved (`adaptive_cmarl` vs `rule_based` in digital twin, `random` > `adaptive_cmarl` on Phase 3 surface diversity, `Holm_p = 0.09375`, Cowrie Windows limitation) |
| **Outstanding Requirements Before Submission** | **Action Needed in Manuscript** | (1) Re-run Cowrie 3.1.14 live on Linux/Docker if local Cowrie execution is required on the submission machine; (2) Add `/api/logs/ack` auth, per-connection session IDs, and DB-level locking for multi-worker claims; (3) Evaluate ML classifier on real-world captures before claiming ML detection efficacy |
