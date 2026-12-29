"""Phase 2 regression tests: policy actuation, independent client observation, and fallback."""

import asyncio
import time

import httpx
import pytest
from aiohttp import web
from aiohttp.test_utils import TestClient as AiohttpTestClient, TestServer as AiohttpTestServer

from backend.honeypot import http_decoy
from backend.honeypot.fake_filesystem import FakeFilesystem
from backend.honeypot.internal_client import (
    MAX_APPLIED_DELAY_MS,
    parse_and_validate_policy,
    report_event_and_get_policy,
    sha256_response,
)
from backend.honeypot.ssh_server import dispatch_command


def test_parse_and_validate_policy_handles_missing_malformed_stale_and_bounds():
    # Missing
    r_missing = parse_and_validate_policy(None)
    assert r_missing["fallback_used"] is True
    assert r_missing["fallback_reason"] == "malformed_or_missing_response"

    # Malformed
    r_malformed = parse_and_validate_policy({"decision_id": "d1", "session_id": "s1", "policy_epoch": 100, "deception": "not-a-dict"})
    assert r_malformed["fallback_used"] is True

    # Stale epoch
    now_ms = int(time.time() * 1000)
    r_stale_epoch = parse_and_validate_policy(
        {
            "decision_id": "d1",
            "session_id": "s1",
            "policy_epoch": 50,
            "deception": {"response_delay_ms": 10, "fake_banners": {}, "decoy_files": []},
        },
        min_epoch=100,
        now_ms=now_ms,
    )
    assert r_stale_epoch["fallback_used"] is True
    assert r_stale_epoch["fallback_reason"] == "stale_policy_epoch"

    # Expired TTL
    r_expired = parse_and_validate_policy(
        {
            "decision_id": "d1",
            "session_id": "s1",
            "policy_epoch": 1000,
            "deception": {"response_delay_ms": 10, "fake_banners": {}, "decoy_files": []},
        },
        now_ms=100000,
    )
    assert r_expired["fallback_used"] is True
    assert r_expired["fallback_reason"] == "stale_policy_expired"

    # Valid + bounded delay clamping
    r_valid = parse_and_validate_policy(
        {
            "decision_id": "d-ok",
            "session_id": "s-ok",
            "policy_epoch": now_ms,
            "deception": {
                "response_delay_ms": 999999,
                "fake_banners": {"http": "nginx/1.14.0"},
                "decoy_files": ["api_keys.json"],
            },
        },
        now_ms=now_ms,
    )
    assert r_valid["fallback_used"] is False
    assert r_valid["deception"]["response_delay_ms"] == MAX_APPLIED_DELAY_MS


def test_delayed_management_timeout_triggers_safe_fallback():
    import logging

    def timeout_handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("simulated backend timeout")

    async def run():
        async with httpx.AsyncClient(transport=httpx.MockTransport(timeout_handler)) as client:
            return await report_event_and_get_policy(
                client,
                "http://127.0.0.1:8000/api/logs/ingest",
                {"ip_address": "127.0.0.1", "port": 80, "protocol": "http", "payload": "GET /"},
                logging.getLogger("test"),
                "HTTP",
            )

    res = asyncio.run(run())
    assert res["fallback_used"] is True
    assert res["fallback_reason"] == "transport_error"


def test_http_decoy_actuates_banner_decoy_file_and_sends_ack(monkeypatch):
    acks = []
    now_ms = int(time.time() * 1000)

    def backend_handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/ingest"):
            return httpx.Response(
                200,
                json={
                    "id": 7,
                    "event_id": 7,
                    "decision_id": "dec-http-7",
                    "policy_epoch": now_ms,
                    "raw_payload_hash": "abc123",
                    "session_id": "sess-http-7",
                    "autonomous_decision": {"recommended_strategy": "xss:medium"},
                    "deception": {
                        "action": "active_deception",
                        "interaction_level": "medium",
                        "honeypot_state": "web_decoy",
                        "fake_services": ["http:80"],
                        "fake_banners": {"http": "nginx/1.14.0 (Ubuntu)"},
                        "response_delay_ms": 10,
                        "fake_credentials_accepted": False,
                        "decoy_files": ["api_keys.json"],
                    },
                },
            )
        if request.url.path.endswith("/ack"):
            import json
            acks.append(json.loads(request.read().decode("utf-8")))
            return httpx.Response(200, json={"status": "acknowledged"})
        return httpx.Response(404)

    async def run():
        transport = httpx.MockTransport(backend_handler)
        client = httpx.AsyncClient(transport=transport, trust_env=False)
        monkeypatch.setattr(http_decoy, "_http_client", client)
        monkeypatch.setattr(http_decoy, "_http_client_url", http_decoy.BACKEND_INGEST_URL)
        monkeypatch.setattr(http_decoy, "_last_policy_epoch", 0)
        monkeypatch.setenv("PRAETOR_EXPOSE_CORRELATION_HEADERS", "1")

        app = web.Application()
        app.router.add_route("*", "/{tail:.*}", http_decoy.handle_request)
        async with AiohttpTestClient(AiohttpTestServer(app)) as tc:
            resp = await tc.get("/api_keys.json")
            body = await resp.text()
            assert resp.status == 200
            assert resp.headers.get("Server") == "nginx/1.14.0 (Ubuntu)"
            assert resp.headers.get("X-PRAETOR-Decision-Id") == "dec-http-7"
            assert "api_keys.json" in body
            await asyncio.sleep(0.05)  # allow async ack task to complete

        await client.aclose()
        monkeypatch.setattr(http_decoy, "_http_client", None)
        return body

    body_text = asyncio.run(run())
    assert len(acks) == 1
    ack = acks[0]
    assert ack["decision_id"] == "dec-http-7"
    assert ack["session_id"] == "sess-http-7"
    assert ack["applied_banner"] == "nginx/1.14.0 (Ubuntu)"
    assert ack["observed_response_hash"] == sha256_response(
        f"200|nginx/1.14.0 (Ubuntu)|{body_text}"
    )


def test_fake_filesystem_inject_decoy_files_isolated():
    fs = FakeFilesystem()
    applied = fs.inject_decoy_files(["passwords.txt", "../../etc/escape_attempt", "users_table.csv"])
    assert "passwords.txt" in applied
    assert "users_table.csv" in applied
    listing = dispatch_command(fs, "ls")
    assert listing is not None
    assert "passwords.txt" in listing
    assert "users_table.csv" in listing
    content = dispatch_command(fs, "cat passwords.txt")
    assert content is not None and "synthetic decoy artifact" in content
