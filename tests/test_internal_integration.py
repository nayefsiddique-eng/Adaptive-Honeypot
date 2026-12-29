"""Regression tests for Phase 2: Internal transport reliability, proxy isolation, and auth/persistence."""

import asyncio
import logging

import httpx
import pytest
from fastapi.testclient import TestClient

from backend.honeypot import http_decoy, ssh_server, telnet_server
from backend.honeypot.internal_client import (
    create_ingest_client,
    get_failed_ingest_count,
    is_internal_url,
    post_ingest_event,
    reset_failed_ingest_count,
)


def test_is_internal_url_classification():
    assert is_internal_url("http://127.0.0.1:8000/api/logs/ingest") is True
    assert is_internal_url("http://localhost:8000/api/logs/ingest") is True
    assert is_internal_url("http://backend:8000/api/logs/ingest") is True
    assert is_internal_url("https://api.example.com/ingest") is False


def test_create_ingest_client_bypasses_proxy_for_loopback_and_preserves_external(monkeypatch):
    monkeypatch.setenv("HTTP_PROXY", "http://127.0.0.1:9")
    monkeypatch.setenv("HTTPS_PROXY", "http://127.0.0.1:9")
    monkeypatch.setenv("ALL_PROXY", "http://127.0.0.1:9")

    internal_client = create_ingest_client("http://127.0.0.1:8000/api/logs/ingest")
    external_client = create_ingest_client("https://intel.example.com/api/report")
    try:
        assert internal_client._trust_env is False
        assert external_client._trust_env is True
    finally:
        asyncio.run(internal_client.aclose())
        asyncio.run(external_client.aclose())


def test_post_ingest_event_surfaces_http_error_and_transport_error(caplog):
    reset_failed_ingest_count()
    logger = logging.getLogger("test_ingest")

    def handler_500(request: httpx.Request) -> httpx.Response:
        return httpx.Response(500, text="Internal Server Error")

    async def run():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler_500)) as client:
            ok = await post_ingest_event(
                client,
                "http://127.0.0.1:8000/api/logs/ingest",
                {"ip_address": "127.0.0.1", "port": 22, "protocol": "ssh", "payload": "test"},
                logger,
                "SSH",
            )
            assert ok is False

        async with httpx.AsyncClient(
            transport=httpx.MockTransport(lambda req: (_ for _ in ()).throw(httpx.ConnectError("refused")))
        ) as client:
            ok2 = await post_ingest_event(
                client,
                "http://127.0.0.1:8000/api/logs/ingest",
                {"ip_address": "127.0.0.1", "port": 80, "protocol": "http", "payload": "test"},
                logger,
                "HTTP",
            )
            assert ok2 is False

    with caplog.at_level(logging.ERROR):
        asyncio.run(run())

    assert get_failed_ingest_count() == 2
    assert "HTTP 500" in caplog.text
    assert "transport failure" in caplog.text


def test_all_three_decoys_report_with_proxy_env_set(monkeypatch):
    monkeypatch.setenv("HTTP_PROXY", "http://127.0.0.1:9")
    monkeypatch.setenv("ALL_PROXY", "http://127.0.0.1:9")

    captured = []

    def ok_handler(request: httpx.Request) -> httpx.Response:
        captured.append(request.read().decode("utf-8"))
        return httpx.Response(200, json={"status": "ok"})

    async def run_all():
        transport = httpx.MockTransport(ok_handler)
        for mod in (http_decoy, ssh_server, telnet_server):
            client = httpx.AsyncClient(transport=transport, trust_env=False)
            monkeypatch.setattr(mod, "_http_client", client)
            monkeypatch.setattr(mod, "_http_client_url", mod.BACKEND_INGEST_URL)
            ok = await mod.report_event("127.0.0.1", 1234, "test-payload", {"event": "test"})
            assert ok is True
            await client.aclose()
            monkeypatch.setattr(mod, "_http_client", None)

    asyncio.run(run_all())
    assert len(captured) == 3
    assert '"protocol":"http"' in captured[0].replace(" ", "")
    assert '"protocol":"ssh"' in captured[1].replace(" ", "")
    assert '"protocol":"telnet"' in captured[2].replace(" ", "")


def test_management_auth_and_sqlite_persistence(tmp_path, monkeypatch):
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker
    from backend.database import create_schema, get_db
    from backend.main import app
    from backend.config import settings

    db_file = tmp_path / "persist.db"
    engine = create_engine(f"sqlite:///{db_file}", connect_args={"check_same_thread": False})
    create_schema(engine)
    SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)

    def override_get_db():
        db = SessionLocal()
        try:
            yield db
        finally:
            db.close()

    monkeypatch.setattr(settings, "MANAGEMENT_API_KEY", "test-mgmt-key-123")
    monkeypatch.setitem(app.dependency_overrides, get_db, override_get_db)

    try:
        client = TestClient(app)
        # Unauthenticated management route must be rejected
        assert client.get("/api/logs/recent").status_code == 401

        # Ingest one log
        resp = client.post(
            "/api/logs/ingest",
            json={"ip_address": "127.0.0.1", "port": 2222, "protocol": "ssh", "payload": "admin:admin", "metadata": {"event": "login_attempt"}},
        )
        assert resp.status_code == 200

        # Authenticated read returns persisted log
        logs_resp = client.get("/api/logs/recent", headers={"X-Management-Key": "test-mgmt-key-123"})
        assert logs_resp.status_code == 200
        rows = logs_resp.json()
        assert len(rows) == 1
        assert rows[0]["protocol"].lower() == "ssh"
    finally:
        app.dependency_overrides.pop(get_db, None)
        engine.dispose()
