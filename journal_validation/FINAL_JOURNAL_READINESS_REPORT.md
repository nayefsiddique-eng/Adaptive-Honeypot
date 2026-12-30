# Final Journal Readiness Report (`research/final-journal-validation`)

## Peer-Reviewer Assessment
- **Originality & Significance:** Moderate-to-strong engineering and forensic-readiness integration (closed-loop policy actuation + causal acks + hash chaining + independent client-side verification), positioned honestly without inflated RL novelty claims.
- **Technical Correctness & Reproducibility:** High. 50/50 `pytest` tests pass, `verify_loopback.py` passes, 48 expanded loopback trials + 96 Phase 4 trials + 7/7 forensic resilience tests are fully reproducible with pinned seeds and raw CSV/JSON exports.
- **Statistical Rigour & Ethical Compliance:** High. Uses seed-level experimental units (`n=12`), Friedman + paired Wilcoxon + Holm–Bonferroni + Cohen's $d_z$, preserves all negative/null findings, and restricts all traffic to isolated `127.0.0.1` loopback with synthetic credentials.

## Unresolved Findings by Severity
- **Critical:** None.
- **High:** (1) IP-based session aggregation instead of per-connection session IDs; (2) unauthenticated `/api/logs/ack`; (3) process-local `_ACK_LOCK`/`_CHAIN_LOCK` unsafe for multi-worker deployment; (4) no external WORM/TSA checkpoint anchoring; (5) upstream Cowrie 3.1.14 requires Linux/Docker for live re-execution.
- **Medium:** (1) Non-atomic `AttackLog` vs `EvidenceRecord` commit in `/ingest`; (2) plaintext synthetic `username:password` in `AttackLog.raw_payload`; (3) static SSH startup banner; (4) discarded `prediction_source` on `AttackLog`; (5) ML classifier trained only on synthetic rules.
- **Low:** Unpinned `httpx`/`pydantic-settings`/`pytest` in `requirements.txt`.

## Recommended Target Venues (Scope-Matched)
1. *Forensic Science International: Digital Investigation* (Elsevier) — strong scope fit for causal event correlation, forensic utility evaluation, and hash-chain readiness.
2. *Computers & Security* (Elsevier) or *Journal of Information Security and Applications* (Elsevier) — appropriate for systems security engineering, adaptive deception evaluation, and negative-result reporting.

## Remaining Submission Requirements
1. Run `run_cowrie_reference.py` live on a Linux/Docker host if reviewers require single-host live Cowrie re-execution alongside PRAETOR.
2. Evaluate `praetor-runtime-v1` on real-world captured honeypot/IDS payloads (or explicitly scope the paper to forensic readiness & policy actuation rather than ML detection).
3. Address High-severity multi-worker/auth items if production multi-worker deployment is claimed.
