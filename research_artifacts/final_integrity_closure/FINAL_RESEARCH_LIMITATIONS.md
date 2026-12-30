# Final Research Limitations (`research/final-integrity-closure`)

1. **No Live Upstream Cowrie Baseline on Windows**: Docker, WSL, and native Linux Cowrie are unavailable on this Windows 10 host; Cowrie is excluded rather than simulated.
2. **Single-Worker Process-Local Locking**: `_CHAIN_LOCK` and `_ACK_LOCK` (`threading.Lock`) serialize evidence writes within a single `uvicorn` worker; multi-worker SQLite write contention is not supported.
3. **Tamper Detection vs. Tamper Prevention**: SHA-256 hash chaining and local `EvidenceCheckpoint` records provide tamper detection, not tamper prevention or legal forensic admissibility without an external WORM store/HSM.
4. **Scripted Benign Loopback Clients**: All trials use deterministic benign clients on `127.0.0.1`; interaction latency is dominated by configured `response_delay_ms` and does not represent human attacker dwell time.
5. **Heuristic ML Mode in Baseline Comparisons**: Main 30-seed policy comparisons ran with `DISABLE_ML_MODELS=1` to isolate policy-actuation and evidence-correlation behavior from ML inference variance.
6. **RL Formulation Scope**: `CooperativeRLCoordinator` implements **shared-reward multi-agent tabular Q-learning**, not deep or communicating MARL.
