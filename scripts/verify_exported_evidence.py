"""
Strict Standalone Forensic Evidence Verifier (Zero Running Server Required).

Rejects empty bundles, missing raw events, missing client observations, missing
checkpoints, modified raw event payload hashes, modified acknowledgement policy
fields, orphan/duplicate records, broken joins, truncation, and chain replacement.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import re
from collections import Counter
from pathlib import Path
from typing import Any, Dict, List, Optional

GENESIS_HASH = "GENESIS"
_ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]")
_PROMPT_RE = re.compile(r"^root@[^:\s]+:[^\s#]*#\s*$")


def _canonicalize_terminal(text: str, *, command: Optional[str] = None) -> str:
    cleaned = _ANSI_RE.sub("", text or "")
    cleaned = cleaned.replace("\r\r\n", "\n").replace("\r\n", "\n").replace("\r", "\n")
    lines = cleaned.split("\n")
    if command is not None and lines and lines[0].strip() == command.strip():
        lines = lines[1:]
    filtered = [ln for ln in lines if not _PROMPT_RE.match(ln.strip())]
    while filtered and not filtered[0].strip():
        filtered.pop(0)
    while filtered and not filtered[-1].strip():
        filtered.pop()
    return ("\n".join(filtered) + "\n") if filtered else ""


def _auth_outcome_hash(protocol: str, accepted: bool) -> str:
    return sha256_text(f"auth-outcome-v1|{protocol.lower()}|{'accepted' if accepted else 'rejected'}")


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
    checkpoint: Optional[Dict[str, Any]],
    client_obs: List[Dict[str, Any]],
    expected_event_count: Optional[int] = None,
    strict_v2: bool = False,
) -> Dict[str, Any]:
    errors: List[str] = []

    # 0. Reject empty or incomplete bundles
    if not events:
        errors.append("Empty or missing raw event records")
    if not decisions:
        errors.append("Empty or missing policy decision records")
    if not acks:
        errors.append("Empty or missing policy acknowledgement records")
    if not chain:
        errors.append("Empty or missing evidence chain records")
    if not client_obs:
        errors.append("Missing independent client observations")
    if checkpoint is None:
        errors.append("Missing integrity checkpoint")

    if expected_event_count is not None and len(events) != expected_event_count:
        errors.append(f"Event count mismatch: expected {expected_event_count}, got {len(events)}")

    if errors:
        return {"valid": False, "error_count": len(errors), "errors": errors}

    # 1. Event uniqueness & preimage hash check
    event_ids = [e["event_id"] for e in events]
    if len(event_ids) != len(set(event_ids)):
        errors.append("Duplicate event_id in raw events")
    event_map = {e["event_id"]: e for e in events}

    is_upgraded = (
        strict_v2
        or any(e.get("connection_id") is not None for e in events)
        or any("selected_policy_preimage" in d for d in decisions)
        or any("observation_id" in o for o in client_obs)
    )
    if strict_v2:
        for req_k in ("trial_id", "event_id", "session_id", "connection_id", "connection_seq", "protocol", "raw_payload", "raw_payload_hash"):
            for e in events:
                if e.get(req_k) is None:
                    errors.append(f"v2_strict missing mandatory event field '{req_k}' on event_id={e.get('event_id')}")
        for req_k in ("decision_id", "event_id", "session_id", "connection_id", "connection_seq", "protocol", "raw_payload_hash", "applied_policy_hash", "selected_policy_preimage"):
            for d in decisions:
                if d.get(req_k) is None:
                    errors.append(f"v2_strict missing mandatory decision field '{req_k}' on decision_id={d.get('decision_id')}")
        for req_k in ("decision_id", "event_id", "session_id", "connection_id", "connection_seq", "protocol", "applied_profile", "applied_level", "observed_response_hash"):
            for a in acks:
                if a.get(req_k) is None:
                    errors.append(f"v2_strict missing mandatory ack field '{req_k}' on decision_id={a.get('decision_id')}")
                if a.get("timing_scope") == "current_interaction" and (a.get("server_response_b64") is None or a.get("canonical_response_hash") is None):
                    errors.append(f"v2_strict missing server response preimage on ack decision_id={a.get('decision_id')}")
        for idx, o in enumerate(client_obs):
            for req_k in ("observation_id", "step", "protocol", "conn_group", "conn_seq", "observed_response_hash"):
                if o.get(req_k) is None:
                    errors.append(f"v2_strict missing mandatory client_obs field '{req_k}' at #{idx}")
            if o.get("kind") != "auth_attempt":
                for req_k in ("client_wire_b64", "raw_wire_hash", "canonical_response_text", "canonical_response_hash"):
                    if o.get(req_k) is None:
                        errors.append(f"v2_strict missing response preimage field '{req_k}' at client_obs #{idx}")

        # Enforce gap-free per-connection sequence continuity (1..k)
        ev_by_conn: Dict[str, List[int]] = {}
        for e in events:
            if e.get("connection_id") is not None and e.get("connection_seq") is not None:
                ev_by_conn.setdefault(str(e["connection_id"]), []).append(int(e["connection_seq"]))
        for cid, seqs in ev_by_conn.items():
            if seqs != list(range(1, len(seqs) + 1)):
                errors.append(f"v2_strict event connection_seq gap/disorder in {cid}: {seqs}")

        obs_by_group: Dict[str, List[int]] = {}
        for o in client_obs:
            if o.get("conn_group") is not None and o.get("conn_seq") is not None:
                obs_by_group.setdefault(f"{o.get('protocol')}:{o.get('conn_group')}", []).append(int(o["conn_seq"]))
        for grp, seqs in obs_by_group.items():
            if seqs != list(range(1, len(seqs) + 1)):
                errors.append(f"v2_strict client_obs conn_seq gap/disorder in {grp}: {seqs}")
    for e in events:
        has_pre = False
        for pre_key in ("sanitized_payload", "raw_payload"):
            if pre_key in e and e[pre_key] is not None:
                has_pre = True
                recomputed_raw = sha256_text(str(e[pre_key]))
                if recomputed_raw != e["raw_payload_hash"]:
                    errors.append(f"{pre_key} preimage hash mismatch for event_id={e['event_id']}")
        if is_upgraded and not has_pre:
            errors.append(f"Missing raw payload preimage for upgraded event_id={e['event_id']}")

    # 2. Decision uniqueness & bidirectional event <-> decision join
    dec_ids = [d["decision_id"] for d in decisions]
    if len(dec_ids) != len(set(dec_ids)):
        errors.append("Duplicate decision_id in policy decisions")
    dec_map = {d["decision_id"]: d for d in decisions}
    dec_by_event = {d["event_id"]: d for d in decisions}

    for eid, ev in event_map.items():
        if eid not in dec_by_event:
            errors.append(f"Missing policy decision for event_id={eid}")
            continue
        d = dec_by_event[eid]
        if d["session_id"] != ev["session_id"]:
            errors.append(f"Event-decision session mismatch for event_id={eid}")
        if d["protocol"].lower() != ev["protocol"].lower():
            errors.append(f"Event-decision protocol mismatch for event_id={eid}")
        if d["raw_payload_hash"] != ev["raw_payload_hash"]:
            errors.append(f"Event-decision raw_payload_hash mismatch for event_id={eid}")
        if ev.get("connection_id") is not None and d.get("connection_id") != ev.get("connection_id"):
            errors.append(f"Event-decision connection_id mismatch for event_id={eid}")
        if ev.get("connection_seq") is not None and d.get("connection_seq") != ev.get("connection_seq"):
            errors.append(f"Event-decision connection_seq mismatch for event_id={eid}")

    for did, d in dec_map.items():
        if d["event_id"] not in event_map:
            errors.append(f"Orphan policy decision decision_id={did} referencing missing event_id={d['event_id']}")

    # 3. Acknowledgement uniqueness & bidirectional decision <-> ack join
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
        if d.get("connection_id") is not None and a.get("connection_id") != d.get("connection_id"):
            errors.append(f"Ack-decision connection_id mismatch for decision_id={did}")
        if d.get("connection_seq") is not None and a.get("connection_seq") != d.get("connection_seq"):
            errors.append(f"Ack-decision connection_seq mismatch for decision_id={did}")

    # 4. Independent client observation verification (strict one-to-one, unique IDs, ordered steps, preimage digests)
    if len(client_obs) != len(events):
        errors.append(f"Client observation count mismatch: expected {len(events)}, got {len(client_obs)}")

    obs_ids = [o.get("observation_id") for o in client_obs if o.get("observation_id") is not None]
    if obs_ids:
        if len(obs_ids) != len(client_obs):
            errors.append("Partial observation_id coverage across client observations")
        if len(obs_ids) != len(set(obs_ids)):
            errors.append("Duplicate observation_id in client observations")

    steps = [o.get("step") for o in client_obs if o.get("step") is not None]
    if steps:
        if len(steps) != len(client_obs):
            errors.append("Partial step coverage across client observations")
        elif steps != list(range(1, len(client_obs) + 1)):
            errors.append(f"Invalid or out-of-order client observation steps: {steps}")

    matched_obs_count = 0
    ordered_events = sorted(events, key=lambda e: int(e["event_id"]))
    ack_by_event = {a["event_id"]: a for a in acks}
    conn_id_to_grp: Dict[str, str] = {}
    grp_to_conn_id: Dict[str, str] = {}

    if strict_v2:
        ack_pool = Counter((a["protocol"].lower(), a.get("connection_seq"), a["observed_response_hash"]) for a in acks)
    else:
        ack_pool = Counter((a["protocol"].lower(), a["observed_response_hash"]) for a in acks)
    for idx, obs in enumerate(client_obs):
        if obs.get("client_wire_b64") is not None and obs.get("raw_wire_hash") is not None:
            raw_b = base64.b64decode(obs["client_wire_b64"].encode("ascii"))
            if hashlib.sha256(raw_b).hexdigest() != obs["raw_wire_hash"]:
                errors.append(f"Client wire preimage hash mismatch at observation #{idx}")
        if obs.get("canonical_response_text") is not None and obs.get("canonical_response_hash") is not None:
            if sha256_text(str(obs["canonical_response_text"])) != obs["canonical_response_hash"]:
                errors.append(f"Client canonical_response_text hash mismatch at observation #{idx}")

        if strict_v2 and idx < len(ordered_events):
            ev_i = ordered_events[idx]
            ack_i = ack_by_event.get(ev_i["event_id"])
            if obs.get("observation_id") and obs.get("step") is not None:
                if not str(obs["observation_id"]).endswith(f":step:{obs['step']}"):
                    errors.append(f"v2_strict observation_id/step mismatch at #{idx}")
            if obs.get("protocol", "").lower() != ev_i["protocol"].lower():
                errors.append(f"v2_strict positional protocol mismatch at #{idx}")
            if obs.get("conn_seq") != ev_i.get("connection_seq"):
                errors.append(f"v2_strict positional conn_seq mismatch at #{idx}")
            if ack_i is not None:
                obs_h_i = obs.get("observed_hash") or obs.get("observed_response_hash")
                if obs_h_i != ack_i["observed_response_hash"]:
                    errors.append(f"v2_strict positional event-ack-client response mismatch at #{idx} (possible swap)")
                # Prevent relabelling responses as auth_attempt or vice versa
                ack_scope = ack_i.get("timing_scope")
                if obs.get("kind") == "auth_attempt" and ack_scope != "local_auth_outcome":
                    errors.append(f"v2_strict non-auth interaction relabelled as auth_attempt at #{idx}")
                if ack_scope == "local_auth_outcome" and obs.get("kind") != "auth_attempt":
                    errors.append(f"v2_strict auth interaction missing auth_attempt kind at #{idx}")
                # Check auth_outcome consistency
                if obs.get("kind") == "auth_attempt":
                    ao = obs.get("auth_outcome")
                    if ao not in {"accepted", "rejected"}:
                        errors.append(f"v2_strict invalid auth_outcome={ao!r} at #{idx}")
                    elif obs_h_i != _auth_outcome_hash(obs["protocol"], ao == "accepted"):
                        errors.append(f"v2_strict contradictory auth_outcome={ao!r} vs observed_response_hash at #{idx}")
                # Check command label consistency
                if obs.get("kind") == "command":
                    if obs.get("command") is None or str(obs["command"]) != str(ev_i.get("raw_payload")):
                        errors.append(f"v2_strict command label mismatch at #{idx}")
                # Verify canonical_response_text against client_wire_b64 and server_response_b64
                if obs.get("client_wire_b64") is not None and ack_i.get("server_response_b64") is not None:
                    cli_text = base64.b64decode(obs["client_wire_b64"].encode("ascii")).decode("utf-8", errors="ignore")
                    srv_bytes = base64.b64decode(ack_i["server_response_b64"].encode("ascii"))
                    srv_text = srv_bytes.decode("utf-8", errors="ignore")
                    if obs["protocol"].lower() == "http":
                        if obs.get("canonical_response_text") != cli_text:
                            errors.append(f"v2_strict HTTP canonical_response_text != client_wire_b64 at #{idx}")
                        if base64.b64decode(obs["client_wire_b64"].encode("ascii")) != srv_bytes:
                            errors.append(f"v2_strict HTTP client_wire_b64 != server_response_b64 at #{idx}")
                    else:
                        re_cli = _canonicalize_terminal(cli_text, command=obs.get("command"))
                        re_srv = _canonicalize_terminal(srv_text)
                        if obs.get("canonical_response_text") != re_cli:
                            errors.append(f"v2_strict terminal canonical_response_text != client_wire_b64 at #{idx}")
                        if re_cli != re_srv:
                            errors.append(f"v2_strict terminal client vs server canonical mismatch at #{idx}")

            # Enforce injective connection_id <-> (protocol, conn_group) binding
            cid = str(ev_i.get("connection_id"))
            grp = f"{obs.get('protocol','').lower()}:{obs.get('conn_group')}"
            if cid in conn_id_to_grp and conn_id_to_grp[cid] != grp:
                errors.append(f"v2_strict connection_id {cid} mapped to multiple conn_groups")
            if grp in grp_to_conn_id and grp_to_conn_id[grp] != cid:
                errors.append(f"v2_strict conn_group {grp} mapped to multiple connection_ids")
            conn_id_to_grp[cid] = grp
            grp_to_conn_id[grp] = cid

        did = obs.get("decision_id")
        obs_h = obs.get("observed_hash") or obs.get("observed_response_hash")
        if did:
            if did not in ack_map:
                errors.append(f"Client observation references unacknowledged decision_id={did}")
                continue
            if obs_h != ack_map[did]["observed_response_hash"]:
                errors.append(f"Client response hash mismatch for decision_id={did}")
            else:
                matched_obs_count += 1
        elif obs_h and obs.get("protocol"):
            key = (str(obs["protocol"]).lower(), obs.get("conn_seq"), obs_h) if strict_v2 else (str(obs["protocol"]).lower(), obs_h)
            if ack_pool[key] > 0:
                ack_pool[key] -= 1
                matched_obs_count += 1
            else:
                errors.append(f"Unmatched or duplicate client observation #{idx} for protocol={obs.get('protocol')}")
        else:
            errors.append(f"Malformed client observation #{idx} missing hash/protocol")
    if matched_obs_count == 0:
        errors.append("No independent client observations correlated with acknowledgements")

    # 5. Evidence hash-chain verification + cross-table field checks
    expected_prev = GENESIS_HASH
    expected_seq = 1
    seen_seqs = set()
    seq_map: Dict[int, Dict[str, Any]] = {}
    chain_dec_map: Dict[str, Dict[str, Any]] = {}
    chain_ack_map: Dict[str, Dict[str, Any]] = {}

    for rec in chain:
        seq = rec["sequence_index"]
        if seq in seen_seqs:
            errors.append(f"Duplicate sequence_index={seq} in evidence chain")
        seen_seqs.add(seq)
        if seq != expected_seq:
            errors.append(f"Sequence gap or reordering: expected {expected_seq}, got {seq}")
        if rec["prev_hash"] != expected_prev:
            errors.append(f"Broken prev_hash at seq={seq}")

        canon_dict: Dict[str, Any] = {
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
        }
        try:
            existing_canon = json.loads(rec["canonical_payload"])
        except Exception:
            existing_canon = {}
        has_conn_binding = "connection_id" in existing_canon or "connection_seq" in existing_canon
        if has_conn_binding:
            canon_dict["connection_id"] = str(rec["connection_id"]) if rec.get("connection_id") is not None else None
            canon_dict["connection_seq"] = int(rec["connection_seq"]) if rec.get("connection_seq") is not None else None
        elif rec.get("connection_id") is not None or rec.get("connection_seq") is not None:
            # New v2 records with connection metadata must bind it in canonical_payload
            if rec.get("schema_version") == 2:
                errors.append(f"Missing connection binding in canonical_payload at seq={seq}")

        canon = canonical_json(canon_dict)
        if rec["canonical_payload"] != canon:
            errors.append(f"Modified record fields vs canonical_payload at seq={seq}")
        recomputed = sha256_text(f"{rec['prev_hash']}|{rec['canonical_payload']}")
        if rec["record_hash"] != recomputed:
            errors.append(f"Hash mismatch at seq={seq}")

        if rec["record_type"] == "decision":
            chain_dec_map[rec["decision_id"]] = rec
        elif rec["record_type"] == "acknowledgement":
            chain_ack_map[rec["decision_id"]] = rec

        seq_map[seq] = rec
        expected_prev = rec["record_hash"]
        expected_seq += 1

    # Verify every decision and ack matches its corresponding chain record & applied_policy_hash
    for did, d in dec_map.items():
        crec = chain_dec_map.get(did)
        if crec is None:
            errors.append(f"Missing chain decision record for decision_id={did}")
            continue
        if crec["raw_payload_hash"] != d["raw_payload_hash"]:
            errors.append(f"Chain decision raw_payload_hash mismatch for decision_id={did}")
        if crec["applied_policy_hash"] != d["applied_policy_hash"]:
            errors.append(f"Chain decision applied_policy_hash mismatch for decision_id={did}")
        if d.get("connection_id") is not None and crec.get("connection_id") != d.get("connection_id"):
            errors.append(f"Chain-decision connection_id mismatch for decision_id={did}")
        if d.get("connection_seq") is not None and crec.get("connection_seq") != d.get("connection_seq"):
            errors.append(f"Chain-decision connection_seq mismatch for decision_id={did}")
        if d.get("selected_policy_preimage") is not None:
            recomputed_sel = sha256_text(canonical_json(d["selected_policy_preimage"]))
            if recomputed_sel != d["applied_policy_hash"]:
                errors.append(f"Selected policy preimage hash mismatch for decision_id={did}")

    for did, a in ack_map.items():
        crec = chain_ack_map.get(did)
        if crec is None:
            errors.append(f"Missing chain acknowledgement record for decision_id={did}")
            continue
        if a.get("connection_id") is not None and crec.get("connection_id") != a.get("connection_id"):
            errors.append(f"Chain-ack connection_id mismatch for decision_id={did}")
        if a.get("connection_seq") is not None and crec.get("connection_seq") != a.get("connection_seq"):
            errors.append(f"Chain-ack connection_seq mismatch for decision_id={did}")
        if strict_v2 and a.get("server_response_b64") is not None:
            srv_bytes = base64.b64decode(a["server_response_b64"].encode("ascii"))
            if a["protocol"].lower() == "ssh":
                norm_srv = _canonicalize_terminal(srv_bytes.decode("utf-8", errors="ignore"))
                srv_digest = sha256_text(norm_srv)
                exp_canon_digest = srv_digest
            elif a["protocol"].lower() == "telnet":
                srv_digest = hashlib.sha256(srv_bytes).hexdigest()
                exp_canon_digest = sha256_text(_canonicalize_terminal(srv_bytes.decode("utf-8", errors="ignore")))
            else:
                srv_digest = hashlib.sha256(srv_bytes).hexdigest()
                exp_canon_digest = srv_digest
            if srv_digest != a["observed_response_hash"]:
                errors.append(f"Server response preimage hash mismatch for decision_id={did}")
            if a.get("canonical_response_hash") is not None and exp_canon_digest != a["canonical_response_hash"]:
                errors.append(f"Ack canonical_response_hash mismatch for decision_id={did}")
        expected_applied_hash = sha256_text(canonical_json({
            "decision_id": a["decision_id"],
            "applied_profile": a["applied_profile"],
            "applied_level": a["applied_level"],
            "applied_delay_ms": a["applied_delay_ms"],
            "applied_banner": a["applied_banner"],
            "applied_decoy_files": sorted(a.get("applied_decoy_files") or []),
            "fallback_used": a["fallback_used"],
        }))
        if crec["applied_policy_hash"] != expected_applied_hash:
            errors.append(f"Modified acknowledgement policy metadata (applied_policy_hash mismatch) for decision_id={did}")
        if crec["observed_response_hash"] != a["observed_response_hash"]:
            errors.append(f"Chain ack observed_response_hash mismatch for decision_id={did}")

    # 6. Required checkpoint validation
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


def verify_directory(evidence_dir: Path, manifest_path: Optional[Path] = None, *, strict_v2: bool = False) -> Dict[str, Any]:
    """Verify an exported artifact directory against strict rules and optional workload manifest."""
    obs_file = evidence_dir / "12_SANITIZED_CLIENT_OBSERVATIONS.jsonl"
    if not obs_file.exists():
        obs_file = evidence_dir / "09_CLIENT_OBSERVATIONS.jsonl"

    ev_file = evidence_dir / "07_RAW_EVENT_RECORDS.jsonl"
    if not ev_file.exists():
        ev_file = evidence_dir / "04_RAW_EVENT_RECORDS.jsonl"

    dec_file = evidence_dir / "08_POLICY_DECISIONS.jsonl"
    if not dec_file.exists():
        dec_file = evidence_dir / "05_POLICY_DECISIONS.jsonl"

    ack_file = evidence_dir / "09_POLICY_ACKNOWLEDGEMENTS.jsonl"
    if not ack_file.exists():
        ack_file = evidence_dir / "06_POLICY_ACKNOWLEDGEMENTS.jsonl"

    chain_file = evidence_dir / "10_EVIDENCE_CHAIN_RECORDS.jsonl"
    if not chain_file.exists():
        chain_file = evidence_dir / "07_EVIDENCE_CHAIN_RECORDS.jsonl"

    cp_file = evidence_dir / "11_INTEGRITY_CHECKPOINTS.json"
    if not cp_file.exists():
        cp_file = evidence_dir / "08_INTEGRITY_CHECKPOINTS.json"

    missing_files = [
        f.name for f in (ev_file, dec_file, ack_file, chain_file, cp_file, obs_file) if not f.exists()
    ]
    if missing_files:
        return {
            "trials_verified": 0,
            "passed": 0,
            "failed": 1,
            "errors": [f"Missing mandatory artifact files: {', '.join(missing_files)}"],
        }

    events = _load_jsonl(ev_file)
    decisions = _load_jsonl(dec_file)
    acks = _load_jsonl(ack_file)
    chain = _load_jsonl(chain_file)
    client_obs = _load_jsonl(obs_file)
    checkpoints = json.loads(cp_file.read_text(encoding="utf-8"))

    by_trial: Dict[str, Dict[str, Any]] = {}
    for col, rows in [("events", events), ("decisions", decisions), ("acks", acks), ("chain", chain), ("client_obs", client_obs)]:
        for r in rows:
            tid = r["trial_id"]
            by_trial.setdefault(tid, {"events": [], "decisions": [], "acks": [], "chain": [], "client_obs": []})[col].append(r)

    cp_by_trial = {c["trial_id"]: c for c in checkpoints}
    expected_counts: Dict[str, int] = {}
    effective_manifest = manifest_path
    if effective_manifest is None:
        auto_manifest = evidence_dir / "06_GROUND_TRUTH_WORKLOAD_MANIFEST.json"
        if auto_manifest.exists():
            effective_manifest = auto_manifest
    if effective_manifest is not None and effective_manifest.exists():
        manifest = json.loads(effective_manifest.read_text(encoding="utf-8"))
        if isinstance(manifest, dict) and "trials" in manifest and isinstance(manifest["trials"], list):
            for t in manifest["trials"]:
                expected_counts[t["trial_id"]] = int(t["expected_event_count"])
                by_trial.setdefault(t["trial_id"], {"events": [], "decisions": [], "acks": [], "chain": [], "client_obs": []})
        elif isinstance(manifest, dict):
            for tid, t in manifest.items():
                if isinstance(t, dict) and "expected_event_count" in t:
                    expected_counts[tid] = int(t["expected_event_count"])
                    by_trial.setdefault(tid, {"events": [], "decisions": [], "acks": [], "chain": [], "client_obs": []})

    if not by_trial:
        return {"trials_verified": 0, "passed": 0, "failed": 1, "errors": ["Empty evidence bundle: 0 trials found"]}

    passed = 0
    failed = 0
    sample_errors: List[str] = []
    for tid, bundle in sorted(by_trial.items()):
        res = verify_trial_bundle(
            events=bundle["events"],
            decisions=bundle["decisions"],
            acks=bundle["acks"],
            chain=bundle["chain"],
            checkpoint=cp_by_trial.get(tid),
            client_obs=bundle["client_obs"],
            expected_event_count=expected_counts.get(tid),
            strict_v2=strict_v2,
        )
        if res["valid"]:
            passed += 1
        else:
            failed += 1
            sample_errors.append(f"{tid}: {res['errors'][0]}")

    return {
        "trials_verified": passed + failed,
        "passed": passed,
        "failed": failed,
        "sample_errors": sample_errors[:10],
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Strict standalone offline verifier for exported PRAETOR evidence")
    parser.add_argument("--dir", type=Path, required=True, help="Directory containing exported artifacts")
    parser.add_argument("--manifest", type=Path, default=None, help="Optional ground-truth workload manifest JSON")
    parser.add_argument("--strict-v2", action="store_true", help="Enforce strict v2 schema mandatory fields and per-connection bindings")
    args = parser.parse_args()

    res = verify_directory(args.dir, manifest_path=args.manifest, strict_v2=args.strict_v2)
    print(json.dumps(res, indent=2))
    return 0 if res["failed"] == 0 and res["trials_verified"] > 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
