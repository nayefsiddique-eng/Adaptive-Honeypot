# 01 — Baseline Audit (`research/final-journal-validation`)

- **Starting Commit:** `f19fa3c5547b705a3f604bd3ab414e5288bafae4` (`research/final-journal-validation`, preserving `main` at `89f17b943a7d4f583cbc404953cd0f4f9f396e26`).
- **Environment:** Windows 10 Pro 10.0.19045 (64-bit), Intel Core i5-2410M CPU @ 2.30GHz (2C/4T), 1.95 GB RAM, Python 3.14.5.
- **Dependency Manifest:** [`25_DEPENDENCY_MANIFEST.txt`](25_DEPENDENCY_MANIFEST.txt).
- **Regression Suite:** `50 passed, 1 warning in 91.89s` ([`logs/phase1_pytest.log`](logs/phase1_pytest.log)).
- **Remaining Weaknesses Identified Before Phase 2–7 Work:**
  1. Prior 48-trial evaluation did not export the underlying per-event DB records (`AttackLog`, `PolicyAcknowledgement`, `EvidenceRecord`) for standalone offline verification.
  2. Prior reconstruction evaluator pooled command hashes across protocols rather than verifying event-level protocol/session/order attribution.
  3. Fault-injection tests were unit-test mocks rather than live localhost fault-injection experiments.
  4. IP-based `AttackerSession` aggregation, unauthenticated `/api/logs/ack`, process-local locking, local-only checkpoints, and unverified bibliography metadata (`HoneyIoT` DOI, `10.1016/j.cose.2023.103661` misattribution).
