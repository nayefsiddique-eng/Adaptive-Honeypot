"""
Deterministic forensic evidence serialization, SHA-256 hash chaining,
trusted checkpoints, and tamper-detection verification.

Note: An in-process SQLite hash chain provides post-hoc tamper-detection
against modification, deletion, duplication, and reordering, but does not
constitute tamper-proof hardware storage or standalone legal admissibility
without external checkpoint anchoring.
"""

from __future__ import annotations

import hashlib
import json
import threading
from typing import Any, Dict, List, Optional

from sqlalchemy.orm import Session

from backend.models.evidence import EvidenceCheckpoint, EvidenceRecord

GENESIS_HASH = "GENESIS"
_CHAIN_LOCK = threading.Lock()


def canonical_json(data: Dict[str, Any]) -> str:
    """Serialize a dictionary deterministically for cryptographic hashing."""
    return json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def sha256_text(text: str) -> str:
    """Return lowercase SHA-256 hex digest of UTF-8 encoded text."""
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _build_canonical_dict(
    *,
    sequence_index: int,
    record_type: str,
    event_id: Optional[int],
    session_id: str,
    decision_id: str,
    protocol: str,
    raw_payload_hash: str,
    applied_policy_hash: str,
    observed_response_hash: str,
    fallback_used: bool,
    timing_scope: str,
    connection_id: Optional[str] = None,
    connection_seq: Optional[int] = None,
) -> Dict[str, Any]:
    payload: Dict[str, Any] = {
        "sequence_index": int(sequence_index),
        "record_type": str(record_type),
        "event_id": int(event_id) if event_id is not None else None,
        "session_id": str(session_id),
        "decision_id": str(decision_id),
        "protocol": str(protocol).lower(),
        "raw_payload_hash": str(raw_payload_hash),
        "applied_policy_hash": str(applied_policy_hash),
        "observed_response_hash": str(observed_response_hash),
        "fallback_used": bool(fallback_used),
        "timing_scope": str(timing_scope),
    }
    if connection_id is not None or connection_seq is not None:
        payload["connection_id"] = str(connection_id) if connection_id is not None else None
        payload["connection_seq"] = int(connection_seq) if connection_seq is not None else None
    return payload


def append_evidence_record(
    db: Session,
    *,
    record_type: str,
    event_id: Optional[int],
    session_id: str,
    decision_id: str,
    protocol: str,
    raw_payload_hash: str,
    applied_policy_hash: str,
    observed_response_hash: str = "",
    fallback_used: bool = False,
    timing_scope: str = "current_interaction",
    connection_id: Optional[str] = None,
    connection_seq: Optional[int] = None,
    selected_policy_json: Optional[str] = None,
    commit: bool = True,
) -> EvidenceRecord:
    """
    Append an immutable evidence record to the SHA-256 hash chain under a lock
    so concurrent events receive a strictly monotonic sequence_index.
    """
    with _CHAIN_LOCK:
        last = (
            db.query(EvidenceRecord)
            .order_by(EvidenceRecord.sequence_index.desc())
            .first()
        )
        next_seq = (last.sequence_index + 1) if last else 1
        prev_hash = last.record_hash if last else GENESIS_HASH

        canonical_dict = _build_canonical_dict(
            sequence_index=next_seq,
            record_type=record_type,
            event_id=event_id,
            session_id=session_id,
            decision_id=decision_id,
            protocol=protocol,
            raw_payload_hash=raw_payload_hash,
            applied_policy_hash=applied_policy_hash,
            observed_response_hash=observed_response_hash,
            fallback_used=fallback_used,
            timing_scope=timing_scope,
            connection_id=connection_id,
            connection_seq=connection_seq,
        )
        canonical_str = canonical_json(canonical_dict)
        record_hash = sha256_text(f"{prev_hash}|{canonical_str}")

        rec = EvidenceRecord(
            sequence_index=next_seq,
            record_type=record_type,
            event_id=event_id,
            session_id=session_id,
            connection_id=connection_id,
            connection_seq=connection_seq,
            decision_id=decision_id,
            protocol=str(protocol).lower(),
            raw_payload_hash=raw_payload_hash,
            applied_policy_hash=applied_policy_hash,
            observed_response_hash=observed_response_hash,
            fallback_used=fallback_used,
            timing_scope=timing_scope,
            canonical_payload=canonical_str,
            selected_policy_json=selected_policy_json,
            prev_hash=prev_hash,
            record_hash=record_hash,
        )
        db.add(rec)
        if commit:
            db.commit()
            db.refresh(rec)
        else:
            db.flush()
        return rec


def create_checkpoint(db: Session) -> Optional[EvidenceCheckpoint]:
    """Create a cryptographic checkpoint summarizing the current evidence chain."""
    with _CHAIN_LOCK:
        records = db.query(EvidenceRecord).order_by(EvidenceRecord.sequence_index.asc()).all()
        if not records:
            return None
        first = records[0]
        last = records[-1]
        cp_payload = canonical_json({
            "start_seq": first.sequence_index,
            "end_seq": last.sequence_index,
            "record_count": len(records),
            "head_hash": first.record_hash,
            "tail_hash": last.record_hash,
        })
        cp = EvidenceCheckpoint(
            start_seq=first.sequence_index,
            end_seq=last.sequence_index,
            record_count=len(records),
            head_hash=first.record_hash,
            tail_hash=last.record_hash,
            checkpoint_hash=sha256_text(cp_payload),
        )
        db.add(cp)
        db.commit()
        db.refresh(cp)
        return cp


def verify_evidence_chain(db: Session) -> Dict[str, Any]:
    """
    Verify the full evidence hash chain and all checkpoints.
    Detects modification, deletion, duplication, and reordering.
    """
    records = db.query(EvidenceRecord).order_by(EvidenceRecord.id.asc()).all()
    errors: List[str] = []
    seen_sequences: set[int] = set()
    expected_prev = GENESIS_HASH
    expected_seq = 1

    seq_to_record: Dict[int, EvidenceRecord] = {}

    for rec in records:
        if rec.sequence_index in seen_sequences:
            errors.append(f"Duplicate sequence_index {rec.sequence_index} at record id={rec.id}")
        seen_sequences.add(rec.sequence_index)

        if rec.sequence_index != expected_seq:
            errors.append(
                f"Sequence mismatch at id={rec.id}: expected {expected_seq}, got {rec.sequence_index}"
            )

        if rec.prev_hash != expected_prev:
            errors.append(
                f"Chain link broken at seq={rec.sequence_index}: expected prev_hash={expected_prev}, got {rec.prev_hash}"
            )

        try:
            canon_obj = json.loads(rec.canonical_payload)
        except Exception:
            canon_obj = {}
        has_conn_binding = "connection_id" in canon_obj or "connection_seq" in canon_obj
        reconstructed = canonical_json(
            _build_canonical_dict(
                sequence_index=rec.sequence_index,
                record_type=rec.record_type,
                event_id=rec.event_id,
                session_id=rec.session_id,
                decision_id=rec.decision_id,
                protocol=rec.protocol,
                raw_payload_hash=rec.raw_payload_hash,
                applied_policy_hash=rec.applied_policy_hash,
                observed_response_hash=rec.observed_response_hash,
                fallback_used=rec.fallback_used,
                timing_scope=rec.timing_scope,
                connection_id=rec.connection_id if has_conn_binding else None,
                connection_seq=rec.connection_seq if has_conn_binding else None,
            )
        )
        if rec.canonical_payload != reconstructed:
            errors.append(f"Column/canonical payload mismatch at seq={rec.sequence_index}")

        recomputed_hash = sha256_text(f"{rec.prev_hash}|{rec.canonical_payload}")
        if rec.record_hash != recomputed_hash:
            errors.append(f"Hash mismatch (tampered record) at seq={rec.sequence_index}")

        seq_to_record[rec.sequence_index] = rec
        expected_prev = rec.record_hash
        expected_seq += 1

    checkpoints = db.query(EvidenceCheckpoint).order_by(EvidenceCheckpoint.id.asc()).all()
    checkpoints_verified = 0
    for cp in checkpoints:
        cp_expected = sha256_text(
            canonical_json({
                "start_seq": cp.start_seq,
                "end_seq": cp.end_seq,
                "record_count": cp.record_count,
                "head_hash": cp.head_hash,
                "tail_hash": cp.tail_hash,
            })
        )
        if cp.checkpoint_hash != cp_expected:
            errors.append(f"Checkpoint id={cp.id} self-hash mismatch")
        head_rec = seq_to_record.get(cp.start_seq)
        tail_rec = seq_to_record.get(cp.end_seq)
        if not head_rec or head_rec.record_hash != cp.head_hash:
            errors.append(f"Checkpoint id={cp.id} head_hash mismatch for seq={cp.start_seq}")
        if not tail_rec or tail_rec.record_hash != cp.tail_hash:
            errors.append(f"Checkpoint id={cp.id} tail_hash mismatch for seq={cp.end_seq}")
        checkpoints_verified += 1

    return {
        "valid": len(errors) == 0,
        "total_records": len(records),
        "checkpoints_verified": checkpoints_verified,
        "errors": errors,
    }


def verify_against_external_checkpoint(
    db: Session,
    external_checkpoint: Dict[str, Any],
) -> Dict[str, Any]:
    """
    Verify the current database evidence chain against an independently exported
    checkpoint (detects truncation and complete chain replacement).
    """
    chain_res = verify_evidence_chain(db)
    errors = list(chain_res["errors"])

    records = db.query(EvidenceRecord).order_by(EvidenceRecord.sequence_index.asc()).all()
    seq_map = {r.sequence_index: r for r in records}

    start_seq = int(external_checkpoint["start_seq"])
    end_seq = int(external_checkpoint["end_seq"])
    expected_head = external_checkpoint["head_hash"]
    expected_tail = external_checkpoint["tail_hash"]

    if len(records) < end_seq:
        errors.append(
            f"Chain truncation detected: expected at least {end_seq} records, found {len(records)}"
        )

    head_rec = seq_map.get(start_seq)
    tail_rec = seq_map.get(end_seq)
    if not head_rec or head_rec.record_hash != expected_head:
        errors.append(
            f"External checkpoint head_hash mismatch at seq={start_seq} (possible chain replacement)"
        )
    if not tail_rec or tail_rec.record_hash != expected_tail:
        errors.append(
            f"External checkpoint tail_hash mismatch at seq={end_seq} (possible chain replacement or truncation)"
        )

    return {
        "valid": len(errors) == 0,
        "total_records": len(records),
        "errors": errors,
    }
