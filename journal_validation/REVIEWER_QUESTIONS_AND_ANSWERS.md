# Reviewer Questions and Evidence-Supported Answers

1. **Q: Why does `adaptive_cmarl` not outperform `rule_based` in your ablation study?**  
   **A:** In `ABLATION_STUDY.csv` (`5.250 ± 0.438` vs. `5.370 ± 0.451`), `rule_based` maps known attack types directly without epsilon-greedy exploration overhead and incurs lower artificial delay (`0.866 s` vs. `2.857 s`). We report this negative finding transparently rather than tuning the simulator.
2. **Q: Do your hash chains provide legal forensic admissibility?**  
   **A:** No. As documented in `EVIDENCE_INTEGRITY_REPORT.md`, our SQLite SHA-256 hash chain provides post-hoc tamper detection under single-worker locking and requires external checkpoint anchoring for tamper resistance against host-root compromise.
3. **Q: Why was Cowrie not executed natively on the Windows test host?**  
   **A:** Docker and WSL are unavailable on this Windows host, and `cowrie start` exits `0` without starting a foreground listener on Windows. We preserved and verified the supplied `raw/cowrie_matched` reference (`96/96` auth, `144/144` commands) separately without simulating Cowrie.
4. **Q: Why did `AttackerSession` show `distinct_ip_sessions = 1` for 5 distinct connections?**  
   **A:** `backend/api/logs.py` aggregates `AttackerSession` by `ip_address` within a 30-minute window. We classify this as a High-severity architectural limitation in `FINAL_TECHNICAL_AUDIT.md`.
