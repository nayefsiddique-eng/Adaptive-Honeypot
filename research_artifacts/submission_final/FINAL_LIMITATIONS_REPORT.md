# Final Limitations Report (`research/submission-final`)

1. **No Live Upstream Cowrie Baseline**: Docker, WSL, and native Linux Cowrie are unavailable on this Windows 10 host (`NOT APPLICABLE`).
2. **Process-Local Concurrency Locks**: `_CHAIN_LOCK` and `_ACK_LOCK` (`threading.Lock`) protect single-worker `uvicorn` execution only.
3. **Tamper Detection vs. Prevention**: SHA-256 hash chaining and local checkpoints detect tampering rather than preventing privileged local compromise or establishing legal forensic admissibility.
4. **Synthetic Loopback Workloads**: Scripted benign clients on `127.0.0.1` do not demonstrate real-world human attacker engagement.
5. **Canonical vs. Raw Wire Equality**: `1.0000` canonical SSH response-hash agreement reflects normalized `LF` output equivalence (`canonicalize_terminal_response`), not raw PTY wire equality (`raw_wire_hash` includes command echo, `ONLCR` `\r\r\n`, and prompts).
6. **Non-Superiority of Adaptive Policy**: Adaptive shared-reward tabular Q-learning does not outperform static, random, or rule-based policies on evidence completeness (`1.0000` parity) and incurs higher latency due to configured artificial `response_delay_ms`.
