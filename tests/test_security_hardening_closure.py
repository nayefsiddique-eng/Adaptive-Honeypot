"""Regression tests for Phase 2 & 5 security hardening, buffering, and ablation switches."""

from __future__ import annotations

import asyncio
import logging
import os
from pathlib import Path
from unittest.mock import AsyncMock

import httpx
import pytest
from fastapi.testclient import TestClient

from backend.database import SessionLocal, init_db
from backend.honeypot.internal_client import (
    buffer_outage_event,
    get_buffer_stats,
    reconcile_buffered_events,
    reset_buffer_stats,
)
from backend.main import app
from backend.models.attack import AttackLog
from backend.models.evidence import EvidenceRecord, PolicyAcknowledgement


@pytest.fixture(autouse=True)
def _clean_env_and_db(monkeypatch, tmp_path):
    init_db()
    buf_path = tmp_path / "outage_buffer.jsonl"
    monkeypatch.setenv("PRAETOR_EVIDENCE_BUFFER_PATH", str(buf_path))
    monkeypatch.setenv("PRAETOR_EVIDENCE_BUFFER_MAX_ITEMS", "2")
    reset_buffer_stats()
    yield
    reset_buffer_stats()


def test_ack_auth_enforced_when_enabled(monkeypatch):
    monkeypatch.setenv("PRAETOR_REQUIRE_ACK_AUTH", "1")
    monkeypatch.setenv("PRAETOR_ACK_TOKEN", "closure-secret-token")
    client = TestClient(app)

    ingest = client.post(
        "/api/logs/ingest",
        json={
            "ip_address": "127.0.0.1",
            "port": 8080,
            "protocol": "http",
            "payload": "GET /admin HTTP/1.1",
            "metadata": {"connection_id": "http-conn-1", "connection_seq": 1},
        },
    )
    assert ingest.status_code == 200
    body = ingest.json()

    ack_payload = {
        "decision_id": body["decision_id"],
        "session_id": body["session_id"],
        "event_id": body["event_id"],
        "connection_id": "http-conn-1",
        "connection_seq": 1,
        "protocol": "http",
        "applied_profile": "reconnaissance",
        "applied_level": "low",
        "applied_delay_ms": 0,
        "applied_banner": "Apache/2.4.52 (Ubuntu)",
        "applied_decoy_files": [],
        "fallback_used": False,
        "raw_payload_hash": body["raw_payload_hash"],
        "observed_response_hash": "a" * 64,
    }

    # Missing token -> 401
    r_unauth = client.post("/api/logs/ack", json=ack_payload)
    assert r_unauth.status_code == 401

    # Wrong token -> 401
    r_bad = client.post("/api/logs/ack", json=ack_payload, headers={"X-Ack-Token": "wrong"})
    assert r_bad.status_code == 401

    # Valid token -> 200
    r_ok = client.post("/api/logs/ack", json=ack_payload, headers={"X-Ack-Token": "closure-secret-token"})
    assert r_ok.status_code == 200

    # Duplicate ack -> 409
    r_dup = client.post("/api/logs/ack", json=ack_payload, headers={"X-Ack-Token": "closure-secret-token"})
    assert r_dup.status_code == 409

    # Verify connection_id and connection_seq persisted atomically
    with SessionLocal() as db:
        ev = db.query(AttackLog).filter_by(id=body["event_id"]).one()
        assert ev.connection_id == "http-conn-1"
        assert ev.connection_seq == 1
        rec = db.query(EvidenceRecord).filter_by(decision_id=body["decision_id"], record_type="decision").one()
        assert rec.connection_id == "http-conn-1"
        assert rec.connection_seq == 1
        ack = db.query(PolicyAcknowledgement).filter_by(decision_id=body["decision_id"]).one()
        assert ack.connection_id == "http-conn-1"
        assert ack.connection_seq == 1


def test_bounded_outage_buffer_and_reconciliation():
    logger = logging.getLogger("test_buffer")
    ev1 = {"ip_address": "127.0.0.1", "port": 2222, "protocol": "ssh", "payload": "whoami", "metadata": {"connection_id": "ssh-1", "connection_seq": 1}}
    ev2 = {"ip_address": "127.0.0.1", "port": 2222, "protocol": "ssh", "payload": "id", "metadata": {"connection_id": "ssh-1", "connection_seq": 2}}
    ev3 = {"ip_address": "127.0.0.1", "port": 2222, "protocol": "ssh", "payload": "ls", "metadata": {"connection_id": "ssh-1", "connection_seq": 3}}

    assert buffer_outage_event(ev1, "transport_error", logger) is True
    assert buffer_outage_event(ev2, "transport_error", logger) is True
    # Capacity is 2 -> 3rd must not be silently dropped, overflow counter increments
    assert buffer_outage_event(ev3, "transport_error", logger) is False
    stats = get_buffer_stats()
    assert stats["queued_items"] == 2
    assert stats["overflow_dropped_count"] == 1

    # Reconcile against FastAPI ASGITransport
    async def _run_reconcile():
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as async_client:
            return await reconcile_buffered_events(
                async_client, "http://testserver/api/logs/ingest", logger
            )

    res = asyncio.run(_run_reconcile())
    assert res["attempted"] == 2
    assert res["recovered"] == 2
    assert res["acked"] == 2
    assert res["remaining"] == 0


def test_canonical_terminal_response_and_original_hash_buffer():
    from backend.honeypot.internal_client import canonicalize_terminal_response, sha256_canonical_response, sha256_response

    wire = "whoami\r\nroot\r\r\nroot@prod-web-03:/root# "
    assert canonicalize_terminal_response(wire, command="whoami") == "root\n"
    assert sha256_canonical_response(wire, command="whoami") == sha256_response("root\n")

    logger = logging.getLogger("test_orig_hash")
    orig_h = sha256_response("200|Apache|fallback-body")
    ev = {
        "ip_address": "127.0.0.1", "port": 8080, "protocol": "http", "payload": "GET /",
        "metadata": {"connection_id": "http-orig", "connection_seq": 1, "original_observed_response_hash": orig_h},
    }
    assert buffer_outage_event(ev, "transport_error", logger) is True

    async def _run_reconcile():
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as async_client:
            return await reconcile_buffered_events(async_client, "http://testserver/api/logs/ingest", logger)

    res = asyncio.run(_run_reconcile())
    assert res["recovered"] == 1
    with SessionLocal() as db:
        ack = db.query(PolicyAcknowledgement).filter_by(connection_id="http-orig").order_by(PolicyAcknowledgement.id.desc()).first()
        assert ack is not None
        assert ack.observed_response_hash == orig_h


def test_runtime_ablation_switches(monkeypatch):
    client = TestClient(app)
    monkeypatch.setenv("DISABLE_ML_MODELS", "1")
    monkeypatch.setenv("PRAETOR_DISABLE_RL_COORDINATION", "1")
    monkeypatch.setenv("PRAETOR_DISABLE_EVIDENCE_CORRELATION", "1")

    r = client.post(
        "/api/logs/ingest",
        json={
            "ip_address": "127.0.0.1",
            "port": 2323,
            "protocol": "telnet",
            "payload": "uname -a",
            "metadata": {"connection_id": "telnet-ablation", "connection_seq": 1},
        },
    )
    assert r.status_code == 200
    body = r.json()
    assert body["confidence"] == 0.0
    # Evidence correlation disabled -> no EvidenceRecord created for this decision
    with SessionLocal() as db:
        rec = db.query(EvidenceRecord).filter_by(decision_id=body["decision_id"]).first()
        assert rec is None
