# Research Limitations Report

1. **Windows Execution Boundary for Upstream Cowrie:** Docker and WSL are unavailable on this evaluation host, and `cowrie start` exits `0` on Windows without starting a foreground listener. Upstream Cowrie 3.1.14 was verified via the supplied `raw/cowrie_matched` artifacts rather than executed live on Windows.
2. **Synthetic & Benign Loopback Workloads:** All experiments used benign scripted clients on `127.0.0.1` with synthetic credentials (`admin:admin`, `admin:invalid-fixture`); results do not measure real-world attacker engagement or field deception efficacy.
3. **IP-Based Session Aggregation:** `AttackerSession` merges concurrent/sequential connections from the same IP (`distinct_ip_sessions = 1` for 5 distinct connections in every trial).
4. **Single-Worker Locking & Unauthenticated `/ack`:** `_ACK_LOCK` and `_CHAIN_LOCK` are process-local `threading.Lock()` objects; `/api/logs/ack` lacks caller authentication; checkpoints are not anchored to external WORM/TSA storage.
5. **ML & CMARL Scope:** Runtime ML models (`praetor-runtime-v1`) are trained on trivially separable synthetic rules (`1.0` macro-F1) and were not validated on real-world captures. In digital-twin replay, `adaptive_cmarl` (`5.250 ± 0.438`) did not outperform `rule_based` (`5.370 ± 0.451`).
6. **Legal Admissibility:** In-process SHA-256 hash chaining provides post-hoc tamper detection, not tamper prevention or standalone legal admissibility.
