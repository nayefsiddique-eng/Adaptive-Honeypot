# Pre-Registered Experiment Protocol

1. **Configurations:** `static`, `random`, `rule_based`, `adaptive_cmarl` (PRAETOR), plus `cowrie_3.1.14` (documented as unavailable for live execution on Windows without Docker/WSL; supplied reference data analyzed separately).
2. **Isolation & Safety:** All traffic runs on `127.0.0.1` loopback using disposable temporary SQLite databases, ephemeral SSH keys, and synthetic credentials (`admin:admin`, `invalid-fixture`).
3. **Sample Size & Randomization:** Pilot variance from Phase 3 (`std = 0.0` for correlation completeness = 1.0 in Phase 4, `std = 3.94` for surface diversity) indicates `n = 12` matched blocks (`seeds 4001–4012`) with randomized configuration order per seed provides `12` independent paired replicates for Friedman / Wilcoxon / Holm–Bonferroni analysis and 95% exact Clopper–Pearson lower bound `>= 0.735` (or `0.8575` at `n = 24`).
4. **Endpoints:**
   - **Primary (Forensic Utility):** Auth outcome reconstruction accuracy, command-input reconstruction accuracy, HTTP response reconstruction, chronological consistency, missing-event rate, duplicate-event rate, investigator query accuracy, and SHA-256 chain verification rate.
   - **Secondary (Systems):** Policy actuation accuracy, fallback reliability under fault injection, processing latency (excluding `response_delay_ms`), CPU/RAM (recursive process tree via `psutil`), and throughput.
