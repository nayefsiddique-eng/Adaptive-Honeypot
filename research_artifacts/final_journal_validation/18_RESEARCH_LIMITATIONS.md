# 18 — Research Limitations

1. **No Live Cowrie Execution on Windows Host:** Docker and WSL are unavailable on this Windows 10 host (`cowrie start` exits `0` without starting a foreground listener on Windows). No simulated baseline was substituted; Linux/Docker execution is required for live Cowrie comparison.
2. **Benign Loopback Workloads Only:** All trials used benign scripted clients on `127.0.0.1` with synthetic credentials; results do not measure human attacker engagement or real-world deception efficacy.
3. **IP-Based Session Aggregation:** `AttackerSession` groups connections by `ip_address` within a 30-minute window rather than per-connection socket/session IDs.
4. **Single-Worker Locking & Unauthenticated `/ack`:** `_ACK_LOCK` and `_CHAIN_LOCK` are process-local `threading.Lock()` instances; `/api/logs/ack` lacks caller authentication; checkpoints are not anchored to external WORM/TSA storage.
5. **Factored Tabular Q-Learning vs. CMARL:** `CooperativeRLCoordinator` updates 3 independent tabular Q-tables using a scalar joint reward without joint state-action factorization or inter-agent communication; "Factored Multi-Agent Tabular Q-Learning" is technically more accurate than "CMARL".
6. **Synthetic ML Data:** `praetor-runtime-v1` is trained on trivially separable synthetic rules (`1.0` macro-F1) and is incompatible with flow-based public IDS datasets without raw payload re-extraction.
7. **Tamper Detection vs. Legal Admissibility:** SQLite SHA-256 hash chaining provides post-hoc tamper detection within a single-worker database, not tamper-proof custody or standalone legal admissibility.
