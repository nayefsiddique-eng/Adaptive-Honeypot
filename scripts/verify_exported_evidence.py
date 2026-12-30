"""
Standalone Forensic Evidence Verifier (Zero Running Server Required).

Validates exported JSONL/JSON artifacts from research_artifacts/final_journal_validation/:
- 04_RAW_EVENT_RECORDS.jsonl
- 05_POLICY_DECISIONS.jsonl
- 06_POLICY_ACKNOWLEDGEMENTS.jsonl
- 07_EVIDENCE_CHAIN_RECORDS.jsonl
- 08_INTEGRITY_CHECKPOINTS.json
- 09_CLIENT_OBSERVATIONS.jsonl

Checks:
1. Missing records (event <-> decision <-> ack)
2. Duplicate records (sequence_index, decision_id, ack)
3. Orphan acknowledgements
4. Incorrect session associations
5. Incorrect response hashes (ack vs independent client observation)
6. Modified records (canonical payload & SHA-256 recomputation)
7. Deleted records (sequence gaps)
8. Reordered records (sequence order vs file order)
9. Chain truncation (against retained checkpoint)
10. Complete chain replacement (against retained checkpoint)
"""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
from typing import Any, Dict, List

GENESIS_HASH = "GENESIS"


def canonical_json(data: Dict[str, Any]) -> str:
    return json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _load_jsonl(path: Path) -> List[Dict[str, Any]]:
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def verify_trial_bundle(
    *,
    events: List[Dict[str, Any]],
    decisions: List[Dict[str, Any]],
    acks: List[Dict[str, Any]],
    chain: List[Dict[str, Any]],
    checkpoint: Dict[str, Any] | None,
    client_obs: List[Dict[str, Any]],
) -> Dict[str, Any]:
    errors: List[str] = []

    # 1 & 2. Event & decision uniqueness / completeness
    event_ids = [e["event_id"] for e in events]
    if len(event_ids) != len(set(event_ids)):
        errors.append("Duplicate event_id in raw events")
    event_map = {e["event_id"]: e for e in events}

    dec_ids = [d["decision_id"] for d in decisions]
    if len(dec_ids) != len(set(dec_ids)):
        errors.append("Duplicate decision_id in policy decisions")
    dec_map = {d["decision_id"]: d for d in decisions}

    for eid in event_map:
        if not any(d["event_id"] == eid for d in decisions):
            errors.append(f"Missing policy decision for event_id={eid}")

    # 3, 4, 5. Acknowledgements: orphan, duplicate, session mismatch, response hash mismatch
    ack_dec_ids = [a["decision_id"] for a in acks]
    if len(ack_dec_ids) != len(set(ack_dec_ids)):
        errors.append("Duplicate acknowledgement for same decision_id")
    ack_map = {a["decision_id"]: a for a in acks}

    for did in dec_map:
        if did not in ack_map:
            errors.append(f"Missing acknowledgement for decision_id={did}")

    for a in acks:
        did = a["decision_id"]
        if did not in dec_map:
            errors.append(f"Orphan acknowledgement for unknown decision_id={did}")
            continue
        d = dec_map[did]
        if a["session_id"] != d["session_id"]:
            errors.append(f"Session mismatch on ack decision_id={did}: {a['session_id']} != {d['session_id']}")
        if a["event_id"] != d["event_id"]:
            errors.append(f"Event mismatch on ack decision_id={did}: {a['event_id']} != {d['event_id']}")
        if a["protocol"].lower() != d["protocol"].lower():
            errors.append(f"Protocol mismatch on ack decision_id={did}")

    # Independent client observation hash verification
    for obs in client_obs:
        did = obs.get("decision_id")
        if did and did in ack_map:
            if obs["observed_hash"] != ack_map[did]["observed_response_hash"]:
                errors.append(f"Client response hash mismatch for decision_id={did}")

    # 6, 7, 8, 9, 10. Evidence hash-chain & checkpoint verification
    expected_prev = GENESIS_HASH
    expected_seq = 1
    seen_seqs = set()
    seq_map: Dict[int, Dict[str, Any]] = {}

    for rec in chain:
        seq = rec["sequence_index"]
        if seq in seen_seqs:
            errors.append(f"Duplicate sequence_index={seq} in evidence chain")
        seen_seqs.add(seq)
        if seq != expected_seq:
            errors.append(f"Sequence gap or reordering: expected {expected_seq}, got {seq}")
        if rec["prev_hash"] != expected_prev:
            errors.append(f"Broken prev_hash at seq={seq}")

        canon = canonical_json({
            "sequence_index": int(rec["sequence_index"]),
            "record_type": str(rec["record_type"]),
            "event_id": int(rec["event_id"]) if rec["event_id"] is not None else None,
            "session_id": str(rec["session_id"]),
            "decision_id": str(rec["decision_id"]),
            "protocol": str(rec["protocol"]).lower(),
            "raw_payload_hash": str(rec["raw_payload_hash"]),
            "applied_policy_hash": str(rec["applied_policy_hash"]),
            "observed_response_hash": str(rec["observed_response_hash"]),
            "fallback_used": bool(rec["fallback_used"]),
            "timing_scope": str(rec["timing_scope"]),
        })
        if rec["canonical_payload"] != canon:
            errors.append(f"Modified record fields vs canonical_payload at seq={seq}")
        recomputed = sha256_text(f"{rec['prev_hash']}|{rec['canonical_payload']}")
        if rec["record_hash"] != recomputed:
            errors.append(f"Hash mismatch at seq={seq}")

        seq_map[seq] = rec
        expected_prev = rec["record_hash"]
        expected_seq += 1

    if checkpoint is not None:
        cp_expected = sha256_text(canonical_json({
            "start_seq": checkpoint["start_seq"],
            "end_seq": checkpoint["end_seq"],
            "record_count": checkpoint["record_count"],
            "head_hash": checkpoint["head_hash"],
            "tail_hash": checkpoint["tail_hash"],
        }))
        if checkpoint["checkpoint_hash"] != cp_expected:
            errors.append("Checkpoint self-hash mismatch")
        if len(chain) < int(checkpoint["end_seq"]):
            errors.append(f"Chain truncation: expected >= {checkpoint['end_seq']} records, found {len(chain)}")
        hrec = seq_map.get(int(checkpoint["start_seq"]))
        trec = seq_map.get(int(checkpoint["end_seq"]))
        if not hrec or hrec["record_hash"] != checkpoint["head_hash"]:
            errors.append("Checkpoint head_hash mismatch (possible complete chain replacement)")
        if not trec or trec["record_hash"] != checkpoint["tail_hash"]:
            errors.append("Checkpoint tail_hash mismatch (possible truncation or replacement)")

    return {"valid": len(errors) == 0, "error_count": len(errors), "errors": errors}


def main() -> int:
    parser = argparse.ArgumentParser(description="Standalone offline verifier for exported PRAETOR evidence")
    parser.add_argument("--dir", type=Path, required=True, help="Directory containing exported 04..09 artifacts")
    args = parser.parse_args()

    events = _load_jsonl(args.dir / "04_RAW_EVENT_RECORDS.jsonl")
    decisions = _load_jsonl(args.dir / "05_POLICY_DECISIONS.jsonl")
    acks = _load_jsonl(args.dir / "06_POLICY_ACKNOWLEDGEMENTS.jsonl")
    chain = _load_jsonl(args.dir / "07_EVIDENCE_CHAIN_RECORDS.jsonl")
    client_obs = _load_jsonl(args.dir / "09_CLIENT_OBSERVATIONS.jsonl")
    cp_path = args.dir / "08_INTEGRITY_CHECKPOINTS.json"
    checkpoints = json.loads(cp_path.read_text(encoding="utf-8")) if cp_path.exists() else []

    by_trial: Dict[str, Dict[str, Any]] = {}
    for col, rows in [("events", events), ("decisions", decisions), ("acks", acks), ("chain", chain), ("client_obs", client_obs)]:
        for r in rows:
            tid = r["trial_id"]
            by_trial.setdefault(tid, {"events": [], "decisions": [], "acks": [], "chain": [], "client_obs": []})[col].append(r)

    cp_by_trial = {c["trial_id"]: c for c in checkpoints}
    passed = 0
    failed = 0
    for tid, bundle in sorted(by_trial.items()):
        res = verify_trial_bundle(
            events=bundle["events"],
            decisions=bundle["decisions"],
            acks=bundle["acks"],
            chain=bundle["chain"],
            checkpoint=cp_by_trial.get(tid),
            client_obs=bundle["client_obs"],
        )
        if res["valid"]:
            passed += 1
        else:
            failed += 1
            print(f"[FAIL] {tid}: {res['errors'][:3]}")

    print(json.dumps({"trials_verified": passed + failed, "passed": passed, "failed": failed}, indent=2))
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
