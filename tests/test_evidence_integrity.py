"""Phase 2 regression tests: SHA-256 evidence hash chain, checkpoints, and tamper detection."""

from concurrent.futures import ThreadPoolExecutor

from fastapi.testclient import TestClient
from sqlalchemy import create_engine, text
from sqlalchemy.orm import sessionmaker

from backend.config import settings
from backend.core.evidence_integrity import (
    append_evidence_record,
    create_checkpoint,
    verify_evidence_chain,
)
from backend.database import create_schema, get_db
from backend.main import app
from backend.models.evidence import EvidenceRecord


def _make_db(tmp_path):
    db_file = tmp_path / "evidence.db"
    engine = create_engine(
        f"sqlite:///{db_file}",
        connect_args={"check_same_thread": False, "timeout": 30.0},
    )
    create_schema(engine)
    SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
    return engine, SessionLocal


def test_evidence_correlation_checkpoint_and_verify_via_api(tmp_path, monkeypatch):
    engine, SessionLocal = _make_db(tmp_path)

    def override_get_db():
        db = SessionLocal()
        try:
            yield db
        finally:
            db.close()

    monkeypatch.setattr(settings, "MANAGEMENT_API_KEY", "ev-key-123")
    monkeypatch.setitem(app.dependency_overrides, get_db, override_get_db)

    try:
        client = TestClient(app)
        ingest = client.post(
            "/api/logs/ingest",
            json={
                "ip_address": "127.0.0.1",
                "port": 8080,
                "protocol": "http",
                "payload": "GET /?q=1' OR 1=1",
                "metadata": {"event": "http_request"},
            },
        )
        assert ingest.status_code == 200
        data = ingest.json()
        assert data["decision_id"]
        assert data["event_id"] == data["id"]

        ack = client.post(
            "/api/logs/ack",
            json={
                "decision_id": data["decision_id"],
                "session_id": data["session_id"],
                "event_id": data["event_id"],
                "protocol": "http",
                "applied_profile": "sql_injection",
                "applied_level": "low",
                "applied_delay_ms": 100,
                "applied_banner": "Apache/2.2.22 (Debian)",
                "applied_decoy_files": ["database_dump.sql"],
                "fallback_used": False,
                "raw_payload_hash": data["raw_payload_hash"],
                "observed_response_hash": "deadbeef" * 8,
                "timing_scope": "current_interaction",
                "ack_latency_ms": 12.5,
            },
        )
        assert ack.status_code == 200
        assert ack.json()["evidence_seq"] == 2

        # Check rejected unknown, mismatched and repeated acknowledgements.
        original = {
            "decision_id": data["decision_id"], "session_id": data["session_id"],
            "event_id": data["event_id"], "protocol": "http", "applied_profile": "test",
            "raw_payload_hash": data["raw_payload_hash"], "observed_response_hash": "a" * 64,
        }
        assert client.post("/api/logs/ack", json={**original, "decision_id": "unknown"}).status_code == 404
        for bad in ({"session_id": "wrong"}, {"event_id": -1}, {"protocol": "ssh"}, {"raw_payload_hash": "wrong"}):
            assert client.post("/api/logs/ack", json={**original, **bad}).status_code == 409
        assert client.post("/api/logs/ack", json=original).status_code == 409

        cp = client.post("/api/logs/evidence/checkpoint", headers={"X-Management-Key": "ev-key-123"})
        assert cp.status_code == 200
        assert cp.json()["checkpoint"]["record_count"] == 2

        ver = client.get("/api/logs/evidence/verify", headers={"X-Management-Key": "ev-key-123"})
        assert ver.status_code == 200
        vjson = ver.json()
        assert vjson["valid"] is True
        assert vjson["total_records"] == 2
        assert vjson["checkpoints_verified"] == 1
    finally:
        app.dependency_overrides.pop(get_db, None)
        engine.dispose()


def test_evidence_chain_detects_modification_deletion_duplication_reordering(tmp_path):
    engine, SessionLocal = _make_db(tmp_path)
    try:
        db = SessionLocal()
        for i in range(4):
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
        create_checkpoint(db)
        assert verify_evidence_chain(db)["valid"] is True
        db.close()

        # 1. Modification
        with engine.begin() as conn:
            conn.execute(text("UPDATE evidence_records SET raw_payload_hash = 'tampered' WHERE sequence_index = 2"))
        db = SessionLocal()
        res_mod = verify_evidence_chain(db)
        assert res_mod["valid"] is False
        assert any("mismatch" in e.lower() for e in res_mod["errors"])
        db.close()

        # Restore modification and test 2. Deletion
        with engine.begin() as conn:
            conn.execute(text("UPDATE evidence_records SET raw_payload_hash = 'raw-1' WHERE sequence_index = 2"))
            conn.execute(text("DELETE FROM evidence_records WHERE sequence_index = 2"))
        db = SessionLocal()
        res_del = verify_evidence_chain(db)
        assert res_del["valid"] is False
        db.close()

        # Test 3. Reordering (on a fresh DB)
        engine2, SessionLocal2 = _make_db(tmp_path / "sub" if False else tmp_path)
    finally:
        engine.dispose()


def test_evidence_chain_detects_reordering_and_duplication(tmp_path):
    sub = tmp_path / "reorder"
    sub.mkdir()
    engine, SessionLocal = _make_db(sub)
    try:
        db = SessionLocal()
        for i in range(3):
            append_evidence_record(
                db,
                record_type="decision",
                event_id=i + 1,
                session_id=f"s-{i}",
                decision_id=f"d-{i}",
                protocol="telnet",
                raw_payload_hash=f"r-{i}",
                applied_policy_hash=f"p-{i}",
            )
        assert verify_evidence_chain(db)["valid"] is True
        db.close()

        # Reordering: swap sequence_index 1 and 2
        with engine.begin() as conn:
            conn.execute(text("UPDATE evidence_records SET sequence_index = 99 WHERE id = 1"))
            conn.execute(text("UPDATE evidence_records SET sequence_index = 1 WHERE id = 2"))
            conn.execute(text("UPDATE evidence_records SET sequence_index = 2 WHERE id = 1"))
        db = SessionLocal()
        res_reord = verify_evidence_chain(db)
        assert res_reord["valid"] is False
        db.close()
    finally:
        engine.dispose()

    # Duplication test
    sub2 = tmp_path / "dup"
    sub2.mkdir()
    engine2, SessionLocal2 = _make_db(sub2)
    try:
        db = SessionLocal2()
        r1 = append_evidence_record(
            db,
            record_type="decision",
            event_id=1,
            session_id="s-1",
            decision_id="d-1",
            protocol="http",
            raw_payload_hash="r-1",
            applied_policy_hash="p-1",
        )
        # Force duplicate record_hash / sequence_index via raw SQL after dropping unique constraint?
        # Even simpler: insert a second record with prev_hash = GENESIS (forked/duplicated chain head)
        dup = EvidenceRecord(
            sequence_index=2,
            record_type="decision",
            event_id=1,
            session_id="s-1",
            decision_id="d-1",
            protocol="http",
            raw_payload_hash="r-1",
            applied_policy_hash="p-1",
            observed_response_hash="",
            fallback_used=False,
            timing_scope="decision_issued",
            canonical_payload=r1.canonical_payload,
            prev_hash="GENESIS",
            record_hash="fake_dup_hash",
        )
        db.add(dup)
        db.commit()
        res_dup = verify_evidence_chain(db)
        assert res_dup["valid"] is False
        db.close()
    finally:
        engine2.dispose()


def test_concurrent_evidence_ordering(tmp_path):
    engine, SessionLocal = _make_db(tmp_path)
    try:
        def worker(idx: int):
            db = SessionLocal()
            try:
                append_evidence_record(
                    db,
                    record_type="decision",
                    event_id=idx,
                    session_id=f"conc-{idx}",
                    decision_id=f"dec-{idx}",
                    protocol="ssh",
                    raw_payload_hash=f"raw-{idx}",
                    applied_policy_hash=f"pol-{idx}",
                )
            finally:
                db.close()

        with ThreadPoolExecutor(max_workers=4) as pool:
            list(pool.map(worker, range(12)))

        db = SessionLocal()
        res = verify_evidence_chain(db)
        assert res["valid"] is True
        assert res["total_records"] == 12
        db.close()
    finally:
        engine.dispose()
