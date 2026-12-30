"""
Real Telnet Honeypot for PRAETOR/MIRAGE (Phase 3).

This is a genuine asyncio-stream Telnet server listening on port 2323 (or HONEYPOT_TELNET_PORT).
It simulates a classic BusyBox/embedded Linux router shell:
- Displays Telnet login prompts and handles authentication
- Authenticates weak/default credentials (root:root, admin:admin, telecom:telecom)
- Interactively wires inputs to FakeFilesystem (sharing the same shell/file decoy engine as SSH)
- Reports all login retries and commands to the PRAETOR backend API at /api/logs/ingest
"""

import asyncio
import base64
import logging
import os
import time
import uuid
from datetime import datetime, timezone
import httpx

from backend.honeypot.fake_filesystem import FakeFilesystem, HOSTNAME
from backend.honeypot.internal_client import (
    acknowledge_auth_outcome,
    attach_listener_response_to_buffer,
    create_ingest_client,
    report_event_and_get_policy,
    send_policy_ack,
    sha256_canonical_response,
    sha256_response,
)
from backend.honeypot.ssh_server import dispatch_command, WEAK_CREDENTIALS

logger = logging.getLogger("telnet_honeypot")
logging.basicConfig(level=logging.INFO)

LISTEN_PORT = int(os.environ.get("HONEYPOT_TELNET_PORT", 2323))
BACKEND_INGEST_URL = os.environ.get("BACKEND_INGEST_URL", "http://127.0.0.1:8000/api/logs/ingest")

_http_client: httpx.AsyncClient | None = None
_http_client_url: str | None = None
_last_policy_epoch: int = 0


async def get_http_client() -> httpx.AsyncClient:
    global _http_client, _http_client_url
    if _http_client is None or _http_client_url != BACKEND_INGEST_URL:
        if _http_client is not None:
            await _http_client.aclose()
        _http_client = create_ingest_client(BACKEND_INGEST_URL, timeout=1.5)
        _http_client_url = BACKEND_INGEST_URL
    return _http_client


async def report_event_with_policy(ip: str, port: int, payload: str, metadata: dict) -> dict:
    """Send captured Telnet event and return validated policy envelope."""
    global _last_policy_epoch
    client = await get_http_client()
    policy = await report_event_and_get_policy(
        client,
        BACKEND_INGEST_URL,
        {
            "ip_address": ip,
            "port": port,
            "protocol": "telnet",
            "payload": payload,
            "metadata": metadata,
        },
        logger,
        "TELNET",
        min_epoch=_last_policy_epoch,
    )
    if not policy["fallback_used"] and policy["policy_epoch"] > _last_policy_epoch:
        _last_policy_epoch = policy["policy_epoch"]
    return policy


async def report_event(ip: str, port: int, payload: str, metadata: dict) -> bool:
    """Send captured Telnet event to PRAETOR ingestion pipeline."""
    policy = await report_event_with_policy(ip, port, payload, metadata)
    return not policy["fallback_used"] or policy["fallback_reason"] not in {
        "http_status_error",
        "transport_error",
    }


async def handle_telnet_client(reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
    peer = writer.get_extra_info("peername")
    client_ip = peer[0] if peer else "127.0.0.1"
    client_port = peer[1] if peer else 0

    logger.info(f"[+] Telnet connection from {client_ip}:{client_port}")
    fs = FakeFilesystem()
    login_attempts = 0
    conn_id = f"telnet-{uuid.uuid4().hex[:12]}"
    conn_seq = 0

    try:
        writer.write(b"\r\nBusyBox v1.31.1 (Ubuntu 1:1.31.1-4ubuntu1) built-in shell (ash)\r\n")
        writer.write(f"{HOSTNAME} login: ".encode("utf-8"))
        await writer.drain()

        username = ""
        password = ""

        # Login authentication loop
        while login_attempts < 3:
            user_line = await reader.readline()
            if not user_line:
                writer.close()
                return
            username = user_line.decode("utf-8", errors="ignore").strip()

            writer.write(b"Password: ")
            await writer.drain()

            pass_line = await reader.readline()
            if not pass_line:
                writer.close()
                return
            password = pass_line.decode("utf-8", errors="ignore").strip()

            login_attempts += 1
            conn_seq += 1
            accepted = (username, password) in WEAK_CREDENTIALS or (username == "admin" and password == "admin")

            started_at = time.perf_counter()
            policy = await report_event_with_policy(
                client_ip, LISTEN_PORT,
                f"{username}:{password}",
                {
                    "event": "login_attempt",
                    "accepted": accepted,
                    "attempt_number": login_attempts,
                    "username": username,
                    "connection_id": conn_id,
                    "connection_seq": conn_seq,
                }
            )

            if accepted:
                writer.write(b"\r\nAccess granted.\r\n\r\n")
            else:
                writer.write(b"\r\nLogin incorrect\r\n")
                if login_attempts < 3:
                    writer.write(f"{HOSTNAME} login: ".encode("utf-8"))
            await writer.drain()
            client = await get_http_client()
            await acknowledge_auth_outcome(
                client, BACKEND_INGEST_URL, policy, "telnet", accepted, started_at, logger,
                connection_id=conn_id, connection_seq=conn_seq,
            )
            if accepted:
                break

        if login_attempts >= 3 and not ((username, password) in WEAK_CREDENTIALS or (username == "admin" and password == "admin")):
            writer.write(b"\r\nToo many login failures.\r\n")
            await writer.drain()
            writer.close()
            return

        # Shell command execution loop
        while True:
            prompt = f"root@{HOSTNAME}:{fs.pwd()}# "
            writer.write(prompt.encode("utf-8"))
            await writer.drain()

            cmd_line_bytes = await reader.readline()
            if not cmd_line_bytes:
                break

            cmd_line = cmd_line_bytes.decode("utf-8", errors="ignore").strip()
            if not cmd_line:
                continue

            conn_seq += 1
            t_ack_start = time.perf_counter()
            policy_env = await report_event_with_policy(
                client_ip, LISTEN_PORT, cmd_line,
                {"event": "command", "username": username, "connection_id": conn_id, "connection_seq": conn_seq}
            )
            deception = policy_env["deception"]
            applied_files = fs.inject_decoy_files(deception.get("decoy_files", []))
            delay_ms = int(deception.get("response_delay_ms", 0))
            if delay_ms > 0:
                await asyncio.sleep(delay_ms / 1000.0)

            output = dispatch_command(fs, cmd_line)
            resp_text = "logout\r\n" if output is None else ((output.replace("\n", "\r\n") + "\r\n") if output else "")
            observed_hash = sha256_response(resp_text)
            canon_hash = sha256_canonical_response(resp_text)
            server_b64 = base64.b64encode(resp_text.encode("utf-8", errors="ignore")).decode("ascii")
            if policy_env.get("fallback_used"):
                attach_listener_response_to_buffer(
                    policy_env.get("event_uuid"),
                    observed_hash,
                    canonical_response_hash=canon_hash,
                    server_response_b64=server_b64,
                )
            ack_latency_ms = round((time.perf_counter() - t_ack_start) * 1000.0, 3)

            client = await get_http_client()
            await send_policy_ack(
                client,
                BACKEND_INGEST_URL,
                {
                    "decision_id": policy_env["decision_id"],
                    "session_id": policy_env["session_id"],
                    "event_id": policy_env["event_id"],
                    "connection_id": conn_id,
                    "connection_seq": conn_seq,
                    "protocol": "telnet",
                    "applied_profile": policy_env["profile"],
                    "applied_level": deception.get("interaction_level", "low"),
                    "applied_delay_ms": delay_ms,
                    "applied_banner": "BusyBox v1.31.1",
                    "applied_decoy_files": applied_files,
                    "fallback_used": policy_env["fallback_used"],
                    "fallback_reason": policy_env["fallback_reason"],
                    "raw_payload_hash": policy_env["raw_payload_hash"],
                    "observed_response_hash": observed_hash,
                    "canonical_response_hash": canon_hash,
                    "server_response_b64": server_b64,
                    "timing_scope": "current_interaction",
                    "ack_latency_ms": ack_latency_ms,
                },
                logger,
                "TELNET",
            )

            if output is None:
                writer.write(b"logout\r\n")
                await writer.drain()
                break

            if output:
                writer.write((output.replace("\n", "\r\n") + "\r\n").encode("utf-8"))
                await writer.drain()

    except Exception as e:
        logger.warning(f"Error handling Telnet client {client_ip}: {e}")
    finally:
        logger.info(f"[-] Telnet session closed: {client_ip}")
        writer.close()
        await writer.wait_closed()


async def main():
    server = await asyncio.start_server(handle_telnet_client, os.environ.get("HONEYPOT_BIND_HOST", "127.0.0.1"), LISTEN_PORT)
    logger.info(f"[*] Starting Real Telnet Honeypot on port {LISTEN_PORT}...")
    async with server:
        await server.serve_forever()


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        logger.info("[*] Telnet Honeypot stopped.")
