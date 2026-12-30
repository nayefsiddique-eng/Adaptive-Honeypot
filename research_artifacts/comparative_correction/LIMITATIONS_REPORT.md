# Limitations Report (`research/comparative-correction`)

1. **Upstream Cowrie Execution Pending**: Docker/Linux is unavailable on this Windows 10 host (`cowrie_env_check.json`); live Cowrie comparison was not simulated and remains pending Linux/Docker execution.
2. **Sample Size for Confirmatory Seed-Block Wilcoxon Test**: At `N = 5` independent seed blocks, the minimum achievable two-sided exact Wilcoxon p-value is `0.0625` (not `< 0.05`); larger Linux-host runs (`30` seeds) are needed for formal `alpha = 0.05` significance on the 5-config comparison.
3. **Flat-Log Ablation Scope**: `flat_logs_ablation` measures the degradation of removing correlation metadata from PRAETOR logs, not an independent external honeypot baseline.
4. **Process-Local Concurrency & Tamper Detection Scope**: `_CHAIN_LOCK`/`_ACK_LOCK` are process-local; hash chaining detects tampering rather than preventing privileged local compromise or conferring legal admissibility.
