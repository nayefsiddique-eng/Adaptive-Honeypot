# Forensic Utility Evaluation Report

**Dataset:** [`FORENSIC_UTILITY_RESULTS.csv`](FORENSIC_UTILITY_RESULTS.csv) (`48` isolated trials: `12` seeds `4001–4012` × `4` policies)  
**Ground-Truth Schema:** [`GROUND_TRUTH_SCHEMA.json`](GROUND_TRUTH_SCHEMA.json)

## Observed Results Across All 48 Trials
- **Authentication Outcome Reconstruction:** `4/4` (`100.0%`) per trial (`192/192` total) across SSH & Telnet accept/reject outcomes.
- **Command-Input Reconstruction:** `6/6` (`100.0%`) per trial (`288/288` total) matching SHA-256 input digests.
- **HTTP Response Reconstruction:** `3/3` (`100.0%`) per trial (`144/144` total) matching `status|Server|body` hashes.
- **Correlation Precision & Recall:** `1.0000` precision and `1.0000` recall (`14/14` planned decisions per trial = `672/672`).
- **Missing & Duplicate Event Rates:** `0.0000` missing, `0.0000` duplicate across all 48 trials.
- **Chronological Consistency & Chain Verification:** `48/48` (`100%`) monotonic `sequence_index` and valid `verify_evidence_chain()`.
- **Session Attribution Limitation:** `distinct_ip_sessions = 1` in all `48/48` trials (5 separate protocol connections from `127.0.0.1` merged into 1 `AttackerSession` row due to IP-based aggregation).
