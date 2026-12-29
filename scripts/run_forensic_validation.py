"""
Phase 3 Forensic Integrity Validation Suite.

Tests:
1. Concurrent multi-threaded evidence-chain appends
2. Independent external checkpoint export
3. Tamper detection across all 6 classes:
   - modification
   - deletion
   - duplication
   - reordering
   - truncation (against exported checkpoint)
   - complete_chain_replacement (against exported checkpoint)
"""

from __future__ import annotations

import csv
import json
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from sqlalchemy import create_engine, text
from sqlalchemy.orm import sessionmaker

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from backend.core.evidence_integrity import (  # noqa: E402
    append_evidence_record,
    create_checkpoint,
    verify_against_external_checkpoint,
    verify_evidence_chain,
)
from backend.database import create_schema  # noqa: E402
from backend.models.evidence import EvidenceRecord  # noqa: E402


def _setup_chain(tmpdir: Path, count: int = 8):
    tmpdir.mkdir(parents=True, exist_ok=True)
    db_file = tmpdir / "forensic.db"
    engine = create_engine(
        f"sqlite:///{db_file}",
        connect_args={"check_same_thread": False, "timeout": 30.0},
    )
    create_schema(engine)
    SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)

    def worker(i: int):
        db = SessionLocal()
        try:
            append_evidence_record(
                db,
                record_type="decision",
                event_id=i + 1,
                session_id=f"sess-{i}",
                decision_id=f"dec-{i}",
                protocol="ssh",
                raw_payload_hash=f"raw-{i}",
                applied_policy_hash=f"pol-{i}",
            )
        finally:
            db.close()

    with ThreadPoolExecutor(max_workers=4) as pool:
        list(pool.map(worker, range(count)))

    db = SessionLocal()
    cp = create_checkpoint(db)
    ext_cp = {
        "id": cp.id,
        "start_seq": cp.start_seq,
        "end_seq": cp.end_seq,
        "record_count": cp.record_count,
        "head_hash": cp.head_hash,
        "tail_hash": cp.tail_hash,
        "checkpoint_hash": cp.checkpoint_hash,
    }
    baseline_res = verify_against_external_checkpoint(db, ext_cp)
    db.close()
    return engine, SessionLocal, ext_cp, baseline_res


def run_validation(out_dir: Path) -> dict:
    out_dir.mkdir(parents=True, exist_ok=True)
    cases = []

    with tempfile.TemporaryDirectory(prefix="praetor-forensic-") as tmp:
        base = Path(tmp)

        # 0. Concurrent baseline + external checkpoint export
        eng, SL, ext_cp, base_res = _setup_chain(base / "base")
        (out_dir / "exported_checkpoint.json").write_text(
            json.dumps(ext_cp, indent=2) + "\n", encoding="utf-8"
        )
        cases.append({
            "test_case": "concurrent_append_and_checkpoint",
            "expected_valid": True,
            "observed_valid": base_res["valid"],
            "detected": base_res["valid"] is True,
            "error_count": len(base_res["errors"]),
            "sample_error": "",
        })
        eng.dispose()

        # 1. Modification
        d = base / "mod"
        d.mkdir()
        eng, SL, ext_cp, _ = _setup_chain(d)
        with eng.begin() as conn:
            conn.execute(text("UPDATE evidence_records SET raw_payload_hash = 'evil' WHERE sequence_index = 3"))
        db = SL()
        res = verify_against_external_checkpoint(db, ext_cp)
        db.close()
        eng.dispose()
        cases.append({
            "test_case": "modification",
            "expected_valid": False,
            "observed_valid": res["valid"],
            "detected": res["valid"] is False,
            "error_count": len(res["errors"]),
            "sample_error": res["errors"][0] if res["errors"] else "",
        })

        # 2. Deletion
        d = base / "del"
        d.mkdir()
        eng, SL, ext_cp, _ = _setup_chain(d)
        with eng.begin() as conn:
            conn.execute(text("DELETE FROM evidence_records WHERE sequence_index = 4"))
        db = SL()
        res = verify_against_external_checkpoint(db, ext_cp)
        db.close()
        eng.dispose()
        cases.append({
            "test_case": "deletion",
            "expected_valid": False,
            "observed_valid": res["valid"],
            "detected": res["valid"] is False,
            "error_count": len(res["errors"]),
            "sample_error": res["errors"][0] if res["errors"] else "",
        })

        # 3. Duplication
        d = base / "dup"
        d.mkdir()
        eng, SL, ext_cp, _ = _setup_chain(d)
        db = SL()
        first = db.query(EvidenceRecord).filter(EvidenceRecord.sequence_index == 1).first()
        dup = EvidenceRecord(
            sequence_index=99,
            record_type=first.record_type,
            event_id=first.event_id,
            session_id=first.session_id,
            decision_id=first.decision_id,
            protocol=first.protocol,
            raw_payload_hash=first.raw_payload_hash,
            applied_policy_hash=first.applied_policy_hash,
            observed_response_hash=first.observed_response_hash,
            fallback_used=first.fallback_used,
            timing_scope=first.timing_scope,
            canonical_payload=first.canonical_payload,
            prev_hash=first.prev_hash,
            record_hash="dup_" + first.record_hash[:20],
        )
        db.add(dup)
        db.commit()
        res = verify_against_external_checkpoint(db, ext_cp)
        db.close()
        eng.dispose()
        cases.append({
            "test_case": "duplication",
            "expected_valid": False,
            "observed_valid": res["valid"],
            "detected": res["valid"] is False,
            "error_count": len(res["errors"]),
            "sample_error": res["errors"][0] if res["errors"] else "",
        })

        # 4. Reordering
        d = base / "reord"
        d.mkdir()
        eng, SL, ext_cp, _ = _setup_chain(d)
        with eng.begin() as conn:
            conn.execute(text("UPDATE evidence_records SET sequence_index = 999 WHERE id = 2"))
            conn.execute(text("UPDATE evidence_records SET sequence_index = 2 WHERE id = 3"))
            conn.execute(text("UPDATE evidence_records SET sequence_index = 3 WHERE id = 2"))
        db = SL()
        res = verify_against_external_checkpoint(db, ext_cp)
        db.close()
        eng.dispose()
        cases.append({
            "test_case": "reordering",
            "expected_valid": False,
            "observed_valid": res["valid"],
            "detected": res["valid"] is False,
            "error_count": len(res["errors"]),
            "sample_error": res["errors"][0] if res["errors"] else "",
        })

        # 5. Truncation (tail records deleted)
        d = base / "trunc"
        d.mkdir()
        eng, SL, ext_cp, _ = _setup_chain(d)
        with eng.begin() as conn:
            conn.execute(text("DELETE FROM evidence_records WHERE sequence_index >= 7"))
        db = SL()
        res = verify_against_external_checkpoint(db, ext_cp)
        db.close()
        eng.dispose()
        cases.append({
            "test_case": "truncation",
            "expected_valid": False,
            "observed_valid": res["valid"],
            "detected": res["valid"] is False,
            "error_count": len(res["errors"]),
            "sample_error": res["errors"][0] if res["errors"] else "",
        })

        # 6. Complete chain replacement (all records & checkpoints wiped and replaced with valid-looking forged chain)
        d = base / "replace"
        d.mkdir()
        eng, SL, ext_cp, _ = _setup_chain(d)
        with eng.begin() as conn:
            conn.execute(text("DELETE FROM evidence_checkpoints"))
            conn.execute(text("DELETE FROM evidence_records"))
        db = SL()
        for i in range(8):
            append_evidence_record(
                db,
                record_type="decision",
                event_id=i + 100,
                session_id=f"forged-{i}",
                decision_id=f"forged-dec-{i}",
                protocol="http",
                raw_payload_hash=f"forged-raw-{i}",
                applied_policy_hash=f"forged-pol-{i}",
            )
        # Note: internal verify_evidence_chain() sees a self-consistent forged chain,
        # while verify_against_external_checkpoint() catches the complete replacement!
        internal_only = verify_evidence_chain(db)
        external_res = verify_against_external_checkpoint(db, ext_cp)
        db.close()
        eng.dispose()
        cases.append({
            "test_case": "complete_chain_replacement",
            "expected_valid": False,
            "observed_valid": external_res["valid"],
            "detected": external_res["valid"] is False,
            "error_count": len(external_res["errors"]),
            "sample_error": (
                f"internal_only_valid={internal_only['valid']}; external={external_res['errors'][0]}"
                if external_res["errors"]
                else ""
            ),
        })

    summary = {
        "total_cases": len(cases),
        "all_passed": all(c["detected"] for c in cases),
        "cases": cases,
        "limitation_note": (
            "In-process SHA-256 hash chaining with process-local threading.Lock provides "
            "tamper detection, not tamper prevention. Complete chain replacement is only "
            "detectable when checkpoints are exported/anchored externally."
        ),
    }

    (out_dir / "forensic_validation_results.json").write_text(
        json.dumps(summary, indent=2) + "\n", encoding="utf-8"
    )
    with (out_dir / "forensic_validation_results.csv").open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(
            f,
            fieldnames=["test_case", "expected_valid", "observed_valid", "detected", "error_count", "sample_error"],
        )
        writer.writeheader()
        writer.writerows(cases)

    return summary


def main() -> int:
    res = run_validation(ROOT / "research_artifacts")
    print(f"[+] Forensic Validation: {sum(c['detected'] for c in res['cases'])}/{res['total_cases']} cases passed")
    for c in res["cases"]:
        print(f"    {c['test_case']:32s} | detected={c['detected']} | {c['sample_error'][:80]}")
    return 0 if res["all_passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
