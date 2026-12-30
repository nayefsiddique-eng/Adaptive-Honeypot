"""
Phase 3 Event-Level Ground-Truth Forensic Reconstruction & Negative-Control Evaluator.

Evaluates all 8 investigator questions per event and computes:
- Reconstruction precision, recall, F1-score
- Exact sequence reconstruction rate
- Event attribution accuracy
- Evidence completeness
- Incorrect association rate
- Negative controls (incomplete, misassociated, modified, truncated, replaced)
"""

from __future__ import annotations

import copy
import json
import sys
from pathlib import Path
from typing import Any, Dict, List

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts.verify_exported_evidence import canonical_json, sha256_text, verify_trial_bundle  # noqa: E402


def evaluate_trial_reconstruction(
    *,
    expected_events: List[Dict[str, Any]],
    events: List[Dict[str, Any]],
    decisions: List[Dict[str, Any]],
    acks: List[Dict[str, Any]],
    chain: List[Dict[str, Any]],
    checkpoint: Dict[str, Any] | None,
    client_obs: List[Dict[str, Any]],
) -> Dict[str, Any]:
    dec_by_event = {d["event_id"]: d for d in decisions}
    ack_by_dec = {a["decision_id"]: a for a in acks}
    evt_by_id = {e["event_id"]: e for e in events}
    obs_by_dec = {o["decision_id"]: o for o in client_obs if o.get("decision_id")}

    tp = 0
    fp = 0
    fn = 0
    wrong_assoc = 0
    seq_matches = 0

    for exp in expected_events:
        # Match event by protocol + payload_hash + order index
        matched_evt = None
        for e in events:
            if e["protocol"].lower() == exp["protocol"].lower() and e["raw_payload_hash"] == exp["raw_payload_hash"]:
                if e.get("event_id") not in [x.get("matched_eid") for x in expected_events if "matched_eid" in x]:
                    matched_evt = e
                    exp["matched_eid"] = e["event_id"]
                    break
        if matched_evt is None:
            fn += 1
            continue

        eid = matched_evt["event_id"]
        dec = dec_by_event.get(eid)
        if dec is None:
            fn += 1
            continue
        ack = ack_by_dec.get(dec["decision_id"])
        if ack is None:
            fn += 1
            continue

        # Answer investigator questions 1-7:
        q1_proto = matched_evt["protocol"].lower() == ack["protocol"].lower() == exp["protocol"].lower()
        q2_session = matched_evt["session_id"] == dec["session_id"] == ack["session_id"]
        q3_auth = (exp["kind"] != "auth") or (ack["observed_response_hash"] == exp["expected_response_hash"])
        q4_cmd = (exp["kind"] != "command") or (matched_evt["raw_payload_hash"] == exp["raw_payload_hash"])
        q5_resp = True
        if exp["kind"] == "http" and dec["decision_id"] in obs_by_dec:
            q5_resp = ack["observed_response_hash"] == obs_by_dec[dec["decision_id"]]["observed_hash"]
        q6_policy = bool(ack["applied_profile"])

        if q1_proto and q2_session and q3_auth and q4_cmd and q5_resp and q6_policy:
            tp += 1
        else:
            wrong_assoc += 1
            fn += 1

    # Check sequence reconstruction (Q7)
    observed_order = [(e["protocol"].lower(), e["raw_payload_hash"]) for e in sorted(events, key=lambda x: x["event_id"])]
    expected_order = [(e["protocol"].lower(), e["raw_payload_hash"]) for e in expected_events]
    exact_seq = observed_order == expected_order

    # Any extra/orphan acks count as false positives
    fp += max(0, len(acks) - tp - wrong_assoc)

    # Q8: Missing/altered detection via standalone verifier
    ver = verify_trial_bundle(
        events=events, decisions=decisions, acks=acks, chain=chain, checkpoint=checkpoint, client_obs=client_obs
    )

    prec = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    rec = tp / (tp + fn) if (tp + fn) > 0 else 0.0
    f1 = (2 * prec * rec / (prec + rec)) if (prec + rec) > 0 else 0.0

    return {
        "precision": round(prec, 4),
        "recall": round(rec, 4),
        "f1_score": round(f1, 4),
        "exact_sequence_reconstructed": exact_seq,
        "attribution_accuracy": round(tp / len(expected_events), 4) if expected_events else 0.0,
        "evidence_completeness": round(len(ack_by_dec) / len(expected_events), 4) if expected_events else 0.0,
        "incorrect_association_rate": round(wrong_assoc / len(expected_events), 4) if expected_events else 0.0,
        "integrity_verified": ver["valid"],
        "integrity_errors": ver["errors"],
    }


def run_negative_controls(sample_bundle: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Run synthetic negative controls on a valid bundle to verify tamper/error detection."""
    results = []
    # 1. Incomplete (delete 1 decision & event)
    b1 = copy.deepcopy(sample_bundle)
    b1["events"] = b1["events"][:-1]
    v1 = verify_trial_bundle(**b1)
    results.append({"control": "incomplete_missing_event", "detected": not v1["valid"], "errors": v1["errors"][:2]})

    # 2. Misassociated (swap session_id on first ack)
    b2 = copy.deepcopy(sample_bundle)
    b2["acks"][0]["session_id"] = "wrong-session-id"
    v2 = verify_trial_bundle(**b2)
    results.append({"control": "misassociated_session", "detected": not v2["valid"], "errors": v2["errors"][:2]})

    # 3. Modified response hash
    b3 = copy.deepcopy(sample_bundle)
    if b3["client_obs"]:
        b3["client_obs"][0]["observed_hash"] = "0" * 64
    v3 = verify_trial_bundle(**b3)
    results.append({"control": "modified_response_hash", "detected": not v3["valid"], "errors": v3["errors"][:2]})

    # 4. Deleted chain record
    b4 = copy.deepcopy(sample_bundle)
    b4["chain"] = b4["chain"][:-1]
    v4 = verify_trial_bundle(**b4)
    results.append({"control": "truncated_chain", "detected": not v4["valid"], "errors": v4["errors"][:2]})

    # 5. Reordered chain records
    b5 = copy.deepcopy(sample_bundle)
    if len(b5["chain"]) >= 2:
        b5["chain"][0], b5["chain"][1] = b5["chain"][1], b5["chain"][0]
    v5 = verify_trial_bundle(**b5)
    results.append({"control": "reordered_chain", "detected": not v5["valid"], "errors": v5["errors"][:2]})

    return results
