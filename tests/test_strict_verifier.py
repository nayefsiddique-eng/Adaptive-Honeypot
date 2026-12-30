"""Phase 1 negative-control tests for the strict standalone evidence verifier."""

import copy
import json

from scripts.verify_exported_evidence import (
    canonical_json,
    sha256_text,
    verify_directory,
    verify_trial_bundle,
)


def _valid_bundle():
    raw_payload = "GET /"
    raw_hash = sha256_text(raw_payload)
    obs_hash = sha256_text("200|Apache/2.4.52|<html></html>")
    dec_policy_hash = sha256_text(canonical_json({"decision_id": "d-1", "recommended_strategy": "unknown:low"}))
    ack_policy_hash = sha256_text(canonical_json({
        "decision_id": "d-1",
        "applied_profile": "unknown",
        "applied_level": "low",
        "applied_delay_ms": 0,
        "applied_banner": "Apache/2.4.52",
        "applied_decoy_files": [],
        "fallback_used": False,
    }))

    c1_canon = canonical_json({
        "sequence_index": 1, "record_type": "decision", "event_id": 1, "session_id": "s-1",
        "decision_id": "d-1", "protocol": "http", "raw_payload_hash": raw_hash,
        "applied_policy_hash": dec_policy_hash, "observed_response_hash": "",
        "fallback_used": False, "timing_scope": "decision_issued",
    })
    c1_hash = sha256_text(f"GENESIS|{c1_canon}")

    c2_canon = canonical_json({
        "sequence_index": 2, "record_type": "acknowledgement", "event_id": 1, "session_id": "s-1",
        "decision_id": "d-1", "protocol": "http", "raw_payload_hash": raw_hash,
        "applied_policy_hash": ack_policy_hash, "observed_response_hash": obs_hash,
        "fallback_used": False, "timing_scope": "current_interaction",
    })
    c2_hash = sha256_text(f"{c1_hash}|{c2_canon}")

    cp_hash = sha256_text(canonical_json({
        "start_seq": 1, "end_seq": 2, "record_count": 2, "head_hash": c1_hash, "tail_hash": c2_hash,
    }))

    return {
        "events": [{
            "trial_id": "t1", "event_id": 1, "session_id": "s-1", "protocol": "http",
            "sanitized_payload": raw_payload, "raw_payload_hash": raw_hash,
        }],
        "decisions": [{
            "trial_id": "t1", "decision_id": "d-1", "event_id": 1, "session_id": "s-1",
            "protocol": "http", "raw_payload_hash": raw_hash, "applied_policy_hash": dec_policy_hash,
        }],
        "acks": [{
            "trial_id": "t1", "decision_id": "d-1", "event_id": 1, "session_id": "s-1",
            "protocol": "http", "applied_profile": "unknown", "applied_level": "low",
            "applied_delay_ms": 0, "applied_banner": "Apache/2.4.52",
            "applied_decoy_files": [], "fallback_used": False,
            "observed_response_hash": obs_hash, "timing_scope": "current_interaction",
        }],
        "chain": [
            {
                "trial_id": "t1", "sequence_index": 1, "record_type": "decision", "event_id": 1,
                "session_id": "s-1", "decision_id": "d-1", "protocol": "http",
                "raw_payload_hash": raw_hash, "applied_policy_hash": dec_policy_hash,
                "observed_response_hash": "", "fallback_used": False,
                "timing_scope": "decision_issued", "canonical_payload": c1_canon,
                "prev_hash": "GENESIS", "record_hash": c1_hash,
            },
            {
                "trial_id": "t1", "sequence_index": 2, "record_type": "acknowledgement", "event_id": 1,
                "session_id": "s-1", "decision_id": "d-1", "protocol": "http",
                "raw_payload_hash": raw_hash, "applied_policy_hash": ack_policy_hash,
                "observed_response_hash": obs_hash, "fallback_used": False,
                "timing_scope": "current_interaction", "canonical_payload": c2_canon,
                "prev_hash": c1_hash, "record_hash": c2_hash,
            },
        ],
        "checkpoint": {
            "trial_id": "t1", "start_seq": 1, "end_seq": 2, "record_count": 2,
            "head_hash": c1_hash, "tail_hash": c2_hash, "checkpoint_hash": cp_hash,
        },
        "client_obs": [{"trial_id": "t1", "decision_id": "d-1", "observed_hash": obs_hash}],
    }


def test_strict_verifier_accepts_valid_bundle():
    b = _valid_bundle()
    res = verify_trial_bundle(**b)
    assert res["valid"] is True


def test_strict_verifier_rejects_all_audit_failure_cases():
    base = _valid_bundle()

    # 1. Empty bundle
    assert verify_trial_bundle(events=[], decisions=[], acks=[], chain=[], checkpoint=None, client_obs=[])["valid"] is False

    # 2. Missing raw event
    b = copy.deepcopy(base)
    b["events"] = []
    assert verify_trial_bundle(**b)["valid"] is False

    # 3. Removal of all independent client observations
    b = copy.deepcopy(base)
    b["client_obs"] = []
    assert verify_trial_bundle(**b)["valid"] is False

    # 4. Removal of integrity checkpoint
    b = copy.deepcopy(base)
    b["checkpoint"] = None
    assert verify_trial_bundle(**b)["valid"] is False

    # 5. Modification of raw event payload hash
    b = copy.deepcopy(base)
    b["events"][0]["raw_payload_hash"] = "0" * 64
    assert verify_trial_bundle(**b)["valid"] is False

    # 6. Modification of acknowledgement applied_profile
    b = copy.deepcopy(base)
    b["acks"][0]["applied_profile"] = "sql_injection"
    assert verify_trial_bundle(**b)["valid"] is False

    # 7. Orphan acknowledgement
    b = copy.deepcopy(base)
    b["acks"].append(dict(b["acks"][0], decision_id="d-orphan"))
    assert verify_trial_bundle(**b)["valid"] is False

    # 8. Incorrect session association
    b = copy.deepcopy(base)
    b["acks"][0]["session_id"] = "s-wrong"
    assert verify_trial_bundle(**b)["valid"] is False

    # 9. Expected event count mismatch
    assert verify_trial_bundle(**base, expected_event_count=2)["valid"] is False


def test_strict_verifier_rejects_empty_directory(tmp_path):
    res = verify_directory(tmp_path)
    assert res["failed"] >= 1
