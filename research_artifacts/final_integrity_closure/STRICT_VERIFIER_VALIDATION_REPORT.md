# Strict Verifier Validation Report (`research/final-integrity-closure`)

## Overview
`scripts/verify_exported_evidence.py` and `tests/test_strict_verifier.py` were upgraded to close all **6** additional negative-control weaknesses identified in the submission closure audit, while preserving all **9** previously validated negative controls (**15 total negative controls**).

## Additional 6 Weaknesses Resolved

| ID | Audit Weakness | Root Cause in Prior Verifier | Implemented Fix | Test Status |
|---|---|---|---|---|
| NC-10 | Removing all but one client observation from a trial | Checked only `matched_obs_count == 0` | Enforces `len(client_obs) == len(events)` and exact count matching | **PASS** |
| NC-11 | Modifying original `raw_payload` preimage | Checked only `"sanitized_payload"` key, ignoring `"raw_payload"` | Recomputes SHA-256 on both `"sanitized_payload"` and `"raw_payload"` whenever present | **PASS** |
| NC-12 | Modifying an event's `connection_seq` | `connection_seq` excluded from `EvidenceRecord.canonical_payload` | Bound `connection_id` and `connection_seq` into `_build_canonical_dict` + cross-table check | **PASS** |
| NC-13 | Modifying `connection_id` consistently across related rows | `connection_id` excluded from `EvidenceRecord.canonical_payload` | Bound `connection_id` into `canonical_payload` SHA-256 hash + checkpoint verification | **PASS** |
| NC-14 | Modifying an independently recorded client response hash | Unmatched blind observations (`without decision_id`) were silently skipped | Requires every observation in `client_obs` to match a valid acknowledgement hash | **PASS** |
| NC-15 | Removing an entire trial while retaining the original manifest | Parsed only `manifest.get("trials", [])`, ignoring dict-keyed manifests (`06_GROUND_TRUTH_WORKLOAD_MANIFEST.json`) | Auto-discovers `06_GROUND_TRUTH_WORKLOAD_MANIFEST.json` and parses both list and dict-keyed schemas | **PASS** |

## Historical Evidence Handling
Historical bundles exported prior to `research/final-integrity-closure` (`research_artifacts/final_journal_validation/`, `research_artifacts/submission_closure/`) do not bind `connection_id`/`connection_seq` inside `canonical_payload`. Their hashes are **never** regenerated; `verify_exported_evidence.py` detects `canonical_payload` keys dynamically and preserves historical records unmodified.
