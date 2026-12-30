# 00 — Executive Research Summary (SRM-AP Supervisor Review)

- **Project:** PRAETOR — Adaptive Multi-Protocol Honeypot (`research/final-journal-validation`)
- **Core Result:** Closed-loop policy actuation, causal `decision_id`-to-`PolicyAcknowledgement` correlation, and SHA-256 hash chaining achieved `100%` (`48/48` trials, `672/672` decisions) forensic reconstruction accuracy across HTTP, SSH, and Telnet under isolated loopback evaluation (`n=12` seeds `4001–4012`), alongside `7/7` tamper-detection resilience tests.
- **Honest Negative Results:** `adaptive_cmarl` (`5.250 ± 0.438`) did **not** outperform `rule_based` (`5.370 ± 0.451`) in digital-twin replay (`ABLATION_STUDY.csv`), and reduced loopback throughput vs. `static` (`p = 0.00293`) due to applied `200 ms` artificial delay.
- **Future Directions:** Per-connection session IDs, `/api/logs/ack` HMAC/key auth, external WORM checkpoint anchoring, Linux/Docker live Cowrie re-execution, and real-capture ML validation.
