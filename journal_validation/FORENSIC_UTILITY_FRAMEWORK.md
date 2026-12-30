# Forensic Evidence Utility Evaluation Framework

Unlike raw telemetry volume or decoy-file diversity, **forensic evidence utility** measures how accurately and completely an investigator can reconstruct ground-truth scripted interactions from persisted database and hash-chain artifacts.

## Evaluated Dimensions
1. **Authentication Outcome Reconstruction:** Fraction of ground-truth accepted/rejected SSH & Telnet logins accurately recovered with matching `accepted` outcome and `observed_response_hash`.
2. **Command-Input Reconstruction:** Fraction of ground-truth shell command inputs (`pwd`, `ls`, `whoami`, `uname -a`, `exit`) recovered in `AttackLog.raw_payload` and correlated `EvidenceRecord.raw_payload_hash`.
3. **HTTP Response Reconstruction:** Fraction of ground-truth HTTP requests (`GET /`, `GET /.env`, `POST /login`) whose `Server` banner, status, and body hash match `PolicyAcknowledgement.observed_response_hash`.
4. **Correlation Precision & Recall:** Precision = matched acks / total acks; Recall = matched acks / total planned decisions.
5. **Missing-Event Rate & Duplicate-Event Rate:** Fraction of ground-truth events absent from `AttackLog`/`EvidenceRecord` or duplicated in `PolicyAcknowledgement`.
6. **Session Attribution Accuracy:** Fraction of protocol interactions attributed to the expected IP-level session vs. per-connection identity (explicitly measuring IP-aggregation merging!).
7. **Chronological Consistency:** Monotonicity of `EvidenceRecord.sequence_index` and non-decreasing `AttackLog.id` order.
8. **Investigator Query Accuracy:** Accuracy of structured forensic queries (by `decision_id`, `protocol`, `accepted` status, and SHA-256 payload digest).
9. **Evidence Integrity Verification:** Independent `verify_evidence_chain(db)` + checkpoint verification.
