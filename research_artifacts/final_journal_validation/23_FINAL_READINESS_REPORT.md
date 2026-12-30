# 23 — Final Journal Readiness Report

## Acceptance Criteria Checklist
- [x] **All regression tests executed:** `50 passed, 1 warning in 91.89s` (`logs/phase1_pytest.log`).
- [x] **Raw forensic evidence exported:** `04_RAW_EVENT_RECORDS.jsonl` through `09_CLIENT_OBSERVATIONS.jsonl` + `10_EXPERIMENTAL_RESULTS.csv` (`120` trials).
- [x] **Evidence independently verifiable:** `scripts/verify_exported_evidence.py` verified `120/120` trials offline (`failed: 0`).
- [x] **Ground-truth reconstruction evaluated:** `12_FORENSIC_RECONSTRUCTION_REPORT.md` (`1.000` F1 across `120/120` trials + `5/5` negative controls detected).
- [x] **Actual integrated fault injection completed:** `13_FAULT_INJECTION_REPORT.md` (`10/10` live localhost conditions passed, `0` unexpected failures).
- [x] **Matched statistical evaluation completed:** `11_STATISTICAL_ANALYSIS_REPORT.md` (`n=30` matched blocks; Friedman + Wilcoxon + Holm–Bonferroni + Bootstrap CIs + SVG/PDF/PNG figures).
- [x] **Genuine component ablation evaluated:** `14_ABLATION_STUDY_REPORT.md` (6 configurations × 10 seeds).
- [x] **All numerical claims traceable to artifacts:** Verified across `01..25`.
- [x] **Bibliography checked:** `16_REFERENCE_VERIFICATION_REPORT.md` (corrected HoneyIoT DOI, removed misattributed `10.1016/j.cose.2023.103661`, verified all DOIs).
- [x] **Research limitations honestly documented:** `18_RESEARCH_LIMITATIONS.md` (including Cowrie Windows unavailability, `cpu_percent=0.0` sampling artifact, IP-aggregated sessions, synthetic ML).
- [x] **Reproducibility instructions validated:** `19_REPRODUCIBILITY_GUIDE.md`.
- [x] **Research archive verified:** `PRAETOR_Journal_Submission_Validation_Package.zip` + `24_SHA256_MANIFEST.txt`.
- [x] **Supervisor-review material prepared:** `22_SUPERVISOR_REVIEW_SUMMARY.md` + `journal_validation/SUPERVISOR_REVIEW_PACKAGE/`.

## Skeptical Peer-Reviewer Findings & Remaining Submission Requirements
- **High:** (1) Run live upstream Cowrie 3.1.14 on Linux/Docker if reviewers require side-by-side live Cowrie execution; (2) Replace IP-based `AttackerSession` aggregation with per-connection IDs; (3) Add `/api/logs/ack` caller auth, DB-level locking for multi-worker deployment, and external WORM checkpoint anchoring.
- **Medium:** (1) Evaluate `praetor-runtime-v1` on real-world captured payloads (or scope manuscript strictly to forensic readiness & actuation); (2) Fix `cpu_percent` sampling interval (`interval=0.2` after priming) if CPU utilization is reported; (3) Atomic `/ingest` `AttackLog` + `EvidenceRecord` commit.
- **Low:** Pin remaining dependencies in `requirements.txt`.
