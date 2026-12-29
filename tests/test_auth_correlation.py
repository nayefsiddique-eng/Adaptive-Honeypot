"""Real loopback client observations; mock management transport for focused actuation."""
import asyncio
import hashlib
import json
import time

import asyncssh
import httpx
import pytest

from backend.honeypot import ssh_server, telnet_server


def test_auth_outcomes_correlated_with_real_client_accept_and_reject(monkeypatch):
    events, acks = [], []

    def manager(req):
        data = json.loads(req.read())
        if req.url.path.endswith("/ingest"):
            events.append(data)
            number = len(events)
            return httpx.Response(200, json={
                "event_id": number, "decision_id": f"d-{number}", "session_id": "test-session",
                "policy_epoch": int(time.time() * 1000),
                "raw_payload_hash": hashlib.sha256(data["payload"].encode()).hexdigest(),
                "deception": {"fake_banners": {}, "decoy_files": [], "response_delay_ms": 0},
                "autonomous_decision": {"recommended_strategy": "unknown:low"},
            })
        acks.append(data)
        return httpx.Response(200, json={"status": "acknowledged"})

    async def run():
        async with httpx.AsyncClient(transport=httpx.MockTransport(manager)) as client:
            for listener in (ssh_server, telnet_server):
                monkeypatch.setattr(listener, "_http_client", client)
                monkeypatch.setattr(listener, "_http_client_url", listener.BACKEND_INGEST_URL)
                monkeypatch.setattr(listener, "_last_policy_epoch", 0)
            ssh = await asyncssh.create_server(
                ssh_server.HoneypotSSHServer, "127.0.0.1", 0,
                server_host_keys=[asyncssh.generate_private_key("ssh-ed25519")],
            )
            tel = await asyncio.start_server(telnet_server.handle_telnet_client, "127.0.0.1", 0)
            try:
                options = dict(host="127.0.0.1", port=ssh.get_port(),
                               username="admin", known_hosts=None,
                               preferred_auth="password")
                with pytest.raises(asyncssh.PermissionDenied):
                    await asyncssh.connect(**options, password="invalid-fixture")
                async with asyncssh.connect(**options, password="admin"):
                    pass

                reader, writer = await asyncio.open_connection(
                    "127.0.0.1", tel.sockets[0].getsockname()[1])
                async def read_until(marker):
                    return await asyncio.wait_for(reader.readuntil(marker), 3)
                try:
                    await read_until(b"login: ")
                    writer.write(b"admin\n")
                    await read_until(b"Password: ")
                    writer.write(b"invalid-fixture\n")
                    await read_until(b"Login incorrect")
                    await read_until(b"login: ")
                    writer.write(b"admin\n")
                    await read_until(b"Password: ")
                    writer.write(b"admin\n")
                    await read_until(b"Access granted.")
                    await read_until(b"# ")  # auth ack must have completed
                finally:
                    writer.close()
                    await writer.wait_closed()
            finally:
                ssh.close()
                await ssh.wait_closed()
                tel.close()
                await tel.wait_closed()

    asyncio.run(run())
    assert len(events) == len(acks) == 4
    for number, (event, ack) in enumerate(zip(events, acks), 1):
        expected = "accepted" if number in (2, 4) else "rejected"
        assert event["metadata"]["accepted"] is (expected == "accepted")
        assert ack["decision_id"] == f"d-{number}"
        assert ack["event_id"] == number
        assert ack["timing_scope"] == "local_auth_outcome"
        assert ack["applied_profile"] == "local_auth"
        assert ack["applied_decoy_files"] == []
        assert ack["applied_delay_ms"] == 0
        assert not ack["fallback_used"]
        assert ack["observed_response_hash"] == hashlib.sha256(
            f"auth-outcome-v1|{event['protocol']}|{expected}".encode()).hexdigest()
