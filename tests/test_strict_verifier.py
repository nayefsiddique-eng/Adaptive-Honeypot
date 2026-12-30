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


def test_strict_verifier_rejects_six_additional_audit_controls(tmp_path):
    """Covers all 6 additional negative controls identified in the independent closure audit."""
    base = _valid_bundle()
    # Upgrade base to include raw_payload preimage and connection_id/connection_seq binding
    base["events"][0]["raw_payload"] = "GET /"
    base["events"][0]["connection_id"] = "http-conn-1"
    base["events"][0]["connection_seq"] = 1
    base["decisions"][0]["connection_id"] = "http-conn-1"
    base["decisions"][0]["connection_seq"] = 1
    base["acks"][0]["connection_id"] = "http-conn-1"
    base["acks"][0]["connection_seq"] = 1

    c1_canon = canonical_json({
        "sequence_index": 1, "record_type": "decision", "event_id": 1, "session_id": "s-1",
        "decision_id": "d-1", "protocol": "http", "raw_payload_hash": base["events"][0]["raw_payload_hash"],
        "applied_policy_hash": base["decisions"][0]["applied_policy_hash"], "observed_response_hash": "",
        "fallback_used": False, "timing_scope": "decision_issued",
        "connection_id": "http-conn-1", "connection_seq": 1,
    })
    c1_hash = sha256_text(f"GENESIS|{c1_canon}")
    c2_canon = canonical_json({
        "sequence_index": 2, "record_type": "acknowledgement", "event_id": 1, "session_id": "s-1",
        "decision_id": "d-1", "protocol": "http", "raw_payload_hash": base["events"][0]["raw_payload_hash"],
        "applied_policy_hash": base["chain"][1]["applied_policy_hash"],
        "observed_response_hash": base["acks"][0]["observed_response_hash"],
        "fallback_used": False, "timing_scope": "current_interaction",
        "connection_id": "http-conn-1", "connection_seq": 1,
    })
    c2_hash = sha256_text(f"{c1_hash}|{c2_canon}")
    base["chain"][0].update({"canonical_payload": c1_canon, "record_hash": c1_hash, "connection_id": "http-conn-1", "connection_seq": 1})
    base["chain"][1].update({"canonical_payload": c2_canon, "prev_hash": c1_hash, "record_hash": c2_hash, "connection_id": "http-conn-1", "connection_seq": 1})
    base["checkpoint"] = {
        "start_seq": 1, "end_seq": 2, "record_count": 2,
        "head_hash": c1_hash, "tail_hash": c2_hash,
        "checkpoint_hash": sha256_text(canonical_json({
            "start_seq": 1, "end_seq": 2, "record_count": 2, "head_hash": c1_hash, "tail_hash": c2_hash,
        })),
    }
    assert verify_trial_bundle(**base)["valid"] is True

    # NC-10: Removing all but one client observation when 2 events exist
    b = copy.deepcopy(base)
    b["events"].append(dict(b["events"][0], event_id=2))
    assert verify_trial_bundle(**b)["valid"] is False

    # NC-11: Modifying original raw_payload preimage
    b = copy.deepcopy(base)
    b["events"][0]["raw_payload"] = "GET /tampered"
    assert verify_trial_bundle(**b)["valid"] is False

    # NC-12: Modifying an event's connection_seq
    b = copy.deepcopy(base)
    b["events"][0]["connection_seq"] = 99
    assert verify_trial_bundle(**b)["valid"] is False

    # NC-13: Modifying connection_id consistently across related rows without updating chain hash
    b = copy.deepcopy(base)
    for bucket in ("events", "decisions", "acks", "chain"):
        for row in b[bucket]:
            row["connection_id"] = "http-conn-tampered"
    assert verify_trial_bundle(**b)["valid"] is False

    # NC-14: Modifying independently recorded client response hash (blind observation)
    b = copy.deepcopy(base)
    b["client_obs"] = [{"protocol": "http", "observed_response_hash": "f" * 64}]
    assert verify_trial_bundle(**b)["valid"] is False

    # NC-15: Removing an entire trial while retaining original dict-keyed manifest
    manifest_path = tmp_path / "06_GROUND_TRUTH_WORKLOAD_MANIFEST.json"
    manifest_path.write_text(json.dumps({
        "trial_1": {"trial_id": "trial_1", "expected_event_count": 1},
        "trial_2_missing": {"trial_id": "trial_2_missing", "expected_event_count": 1},
    }), encoding="utf-8")
    for fname, rows in [
        ("07_RAW_EVENT_RECORDS.jsonl", [dict(r, trial_id="trial_1") for r in base["events"]]),
        ("08_POLICY_DECISIONS.jsonl", [dict(r, trial_id="trial_1") for r in base["decisions"]]),
        ("09_POLICY_ACKNOWLEDGEMENTS.jsonl", [dict(r, trial_id="trial_1") for r in base["acks"]]),
        ("10_EVIDENCE_CHAIN_RECORDS.jsonl", [dict(r, trial_id="trial_1") for r in base["chain"]]),
        ("12_SANITIZED_CLIENT_OBSERVATIONS.jsonl", [dict(r, trial_id="trial_1") for r in base["client_obs"]]),
    ]:
        (tmp_path / fname).write_text("\n".join(json.dumps(r) for r in rows) + "\n", encoding="utf-8")
    (tmp_path / "11_INTEGRITY_CHECKPOINTS.json").write_text(
        json.dumps([dict(base["checkpoint"], trial_id="trial_1")]), encoding="utf-8"
    )
    dir_res = verify_directory(tmp_path, manifest_path=manifest_path)
    assert dir_res["failed"] == 1
    assert dir_res["trials_verified"] == 2


def test_strict_verifier_rejects_five_remaining_weaknesses_on_real_pilot_copy():
    """Tests all 5 newly identified audit mutations on a copy of actual exported pilot evidence."""
    import base64
    from pathlib import Path

    pilot_dir = Path(__file__).resolve().parents[1] / "research_artifacts" / "final_integrity_closure" / "ssh_canonical_pilot"
    tid = "pilot_s7001_static"
    events = [json.loads(l) for l in (pilot_dir / "07_RAW_EVENT_RECORDS.jsonl").read_text(encoding="utf-8").splitlines() if json.loads(l)["trial_id"] == tid]
    decisions = [json.loads(l) for l in (pilot_dir / "08_POLICY_DECISIONS.jsonl").read_text(encoding="utf-8").splitlines() if json.loads(l)["trial_id"] == tid]
    acks = [json.loads(l) for l in (pilot_dir / "09_POLICY_ACKNOWLEDGEMENTS.jsonl").read_text(encoding="utf-8").splitlines() if json.loads(l)["trial_id"] == tid]
    chain = [json.loads(l) for l in (pilot_dir / "10_EVIDENCE_CHAIN_RECORDS.jsonl").read_text(encoding="utf-8").splitlines() if json.loads(l)["trial_id"] == tid]
    obs = [json.loads(l) for l in (pilot_dir / "12_SANITIZED_CLIENT_OBSERVATIONS.jsonl").read_text(encoding="utf-8").splitlines() if json.loads(l)["trial_id"] == tid]
    cps = json.loads((pilot_dir / "11_INTEGRITY_CHECKPOINTS.json").read_text(encoding="utf-8"))
    cp = next(c for c in cps if c["trial_id"] == tid)

    base = {
        "events": events, "decisions": decisions, "acks": acks,
        "chain": chain, "checkpoint": cp, "client_obs": obs,
    }
    assert verify_trial_bundle(**base)["valid"] is True

    # NC-16: Replacing one client observation with a duplicate of another
    b = copy.deepcopy(base)
    b["client_obs"][1] = copy.deepcopy(b["client_obs"][0])
    assert verify_trial_bundle(**b)["valid"] is False

    # NC-17: Changing connection_id across event, decision, and ack without updating integrity chain
    b = copy.deepcopy(base)
    for bucket in ("events", "decisions", "acks"):
        b[bucket][0]["connection_id"] = "mutated-conn-id"
    assert verify_trial_bundle(**b)["valid"] is False

    # NC-18: Removing original raw_payload preimage on upgraded schema
    b = copy.deepcopy(base)
    del b["events"][0]["raw_payload"]
    assert verify_trial_bundle(**b)["valid"] is False

    # NC-19: Modifying client observation step number
    b = copy.deepcopy(base)
    b["client_obs"][0]["step"] = 99
    assert verify_trial_bundle(**b)["valid"] is False

    # NC-20: Modifying independently recorded raw_wire_hash
    b = copy.deepcopy(base)
    b["client_obs"][0]["client_wire_b64"] = base64.b64encode(b"200|Apache|real").decode("ascii")
    b["client_obs"][0]["raw_wire_hash"] = "0" * 64
    assert verify_trial_bundle(**b)["valid"] is False


def test_strict_v2_schema_rejects_missing_fields_swaps_and_conn_gaps():
    """Tests strict v2 mandatory fields, identical-hash conn_seq swaps, and server preimage checks on confirmatory_20."""
    import base64
    from pathlib import Path

    conf_dir = Path(__file__).resolve().parents[1] / "research_artifacts" / "submission_final" / "confirmatory_20"
    tid = "pilot_s7001_static"
    events = [json.loads(l) for l in (conf_dir / "07_RAW_EVENT_RECORDS.jsonl").read_text(encoding="utf-8").splitlines() if json.loads(l)["trial_id"] == tid]
    decisions = [json.loads(l) for l in (conf_dir / "08_POLICY_DECISIONS.jsonl").read_text(encoding="utf-8").splitlines() if json.loads(l)["trial_id"] == tid]
    acks = [json.loads(l) for l in (conf_dir / "09_POLICY_ACKNOWLEDGEMENTS.jsonl").read_text(encoding="utf-8").splitlines() if json.loads(l)["trial_id"] == tid]
    chain = [json.loads(l) for l in (conf_dir / "10_EVIDENCE_CHAIN_RECORDS.jsonl").read_text(encoding="utf-8").splitlines() if json.loads(l)["trial_id"] == tid]
    obs = [json.loads(l) for l in (conf_dir / "12_SANITIZED_CLIENT_OBSERVATIONS.jsonl").read_text(encoding="utf-8").splitlines() if json.loads(l)["trial_id"] == tid]
    cps = json.loads((conf_dir / "11_INTEGRITY_CHECKPOINTS.json").read_text(encoding="utf-8"))
    cp = next(c for c in cps if c["trial_id"] == tid)

    base = {"events": events, "decisions": decisions, "acks": acks, "chain": chain, "checkpoint": cp, "client_obs": obs}
    assert verify_trial_bundle(**base, strict_v2=True)["valid"] is True

    # v2-NC1: Missing mandatory selected_policy_preimage
    b = copy.deepcopy(base)
    del b["decisions"][0]["selected_policy_preimage"]
    assert verify_trial_bundle(**b, strict_v2=True)["valid"] is False

    # v2-NC2: Missing server_response_b64 preimage on current_interaction ack
    b = copy.deepcopy(base)
    del b["acks"][0]["server_response_b64"]
    assert verify_trial_bundle(**b, strict_v2=True)["valid"] is False

    # v2-NC3: Tampered server_response_b64 preimage
    b = copy.deepcopy(base)
    b["acks"][0]["server_response_b64"] = base64.b64encode(b"tampered-server-response").decode("ascii")
    assert verify_trial_bundle(**b, strict_v2=True)["valid"] is False

    # v2-NC4: Intra-connection conn_seq gap/disorder in client_obs
    b = copy.deepcopy(base)
    b["client_obs"][9]["conn_seq"], b["client_obs"][10]["conn_seq"] = b["client_obs"][10]["conn_seq"], b["client_obs"][9]["conn_seq"]
    assert verify_trial_bundle(**b, strict_v2=True)["valid"] is False

    # v2-NC5: Identical-hash swap across different conn_seq values
    b = copy.deepcopy(base)
    b["client_obs"][5]["observed_response_hash"] = b["client_obs"][6]["observed_response_hash"]
    assert verify_trial_bundle(**b, strict_v2=True)["valid"] is False

    # Task 2 (8 newly identified verifier weaknesses on real exported bundle)
    # W1: Swapped HTTP observations with renumbered steps
    b = copy.deepcopy(base)
    b["client_obs"][0], b["client_obs"][1] = b["client_obs"][1], b["client_obs"][0]
    b["client_obs"][0]["step"], b["client_obs"][1]["step"] = 1, 2
    b["client_obs"][0]["observation_id"] = f"{tid}:step:1"
    b["client_obs"][1]["observation_id"] = f"{tid}:step:2"
    assert verify_trial_bundle(**b, strict_v2=True)["valid"] is False

    # W2: Contradictory authentication outcome
    b = copy.deepcopy(base)
    b["client_obs"][3]["auth_outcome"] = "accepted"  # step 4 was rejected
    assert verify_trial_bundle(**b, strict_v2=True)["valid"] is False

    # W3: Modified command label
    b = copy.deepcopy(base)
    b["client_obs"][5]["command"] = "cat /etc/passwd"
    assert verify_trial_bundle(**b, strict_v2=True)["valid"] is False

    # W4: Replaced canonical client text and matching self-hash
    b = copy.deepcopy(base)
    b["client_obs"][0]["canonical_response_text"] = "200|Apache|forged"
    b["client_obs"][0]["canonical_response_hash"] = sha256_text("200|Apache|forged")
    assert verify_trial_bundle(**b, strict_v2=True)["valid"] is False

    # W5: Replaced raw client bytes and matching self-hash
    b = copy.deepcopy(base)
    forged_b = b"200|Apache|forged-wire"
    b["client_obs"][0]["client_wire_b64"] = base64.b64encode(forged_b).decode("ascii")
    b["client_obs"][0]["raw_wire_hash"] = sha256_text(forged_b.decode("ascii"))
    assert verify_trial_bundle(**b, strict_v2=True)["valid"] is False

    # W6: Incorrect acknowledgement canonical digest
    b = copy.deepcopy(base)
    b["acks"][0]["canonical_response_hash"] = "a" * 64
    assert verify_trial_bundle(**b, strict_v2=True)["valid"] is False

    # W7: Response relabelled as auth_attempt to bypass mandatory preimages
    b = copy.deepcopy(base)
    b["client_obs"][0]["kind"] = "auth_attempt"
    del b["client_obs"][0]["client_wire_b64"]
    assert verify_trial_bundle(**b, strict_v2=True)["valid"] is False

    # W8: Arbitrary client conn_group substitution
    b = copy.deepcopy(base)
    b["client_obs"][0]["conn_group"] = b["client_obs"][1]["conn_group"]
    assert verify_trial_bundle(**b, strict_v2=True)["valid"] is False


def test_strict_verifier_rejects_empty_directory(tmp_path):
    res = verify_directory(tmp_path)
    assert res["failed"] >= 1
