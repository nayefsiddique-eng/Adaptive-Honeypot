"""Integrated localhost-only fault-injection suite for PRAETOR submission closure.

Evaluates all 10 fault conditions with actual bounded local evidence buffering,
idempotent reconciliation, and database verification. Never manufactures success.
"""

from __future__ import annotations

import asyncio
import csv
import json
import logging
import os
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Dict, List

import httpx

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from backend.honeypot.internal_client import (
    create_ingest_client,
    get_buffer_stats,
    parse_and_validate_policy,
    reconcile_buffered_events,
    report_event_and_get_policy,
    reset_buffer_stats,
    send_policy_ack,
    sha256_response,
)


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _wait_ready(url: str, timeout: float = 30.0) -> bool:
    base_url = url.replace("/health", "/")
    deadline = time.time() + timeout
    with httpx.Client(timeout=2.0, trust_env=False) as c:
        while time.time() < deadline:
            try:
                r = c.get(base_url, headers={"Accept": "application/json"})
                if r.status_code == 200:
                    return True
            except Exception:
                pass
            time.sleep(0.2)
    return False


def _start_backend(db_path: Path, port: int, extra_env: Dict[str, str] | None = None) -> subprocess.Popen:
    env = os.environ.copy()
    env["DATABASE_URL"] = f"sqlite:///{db_path}"
    env["PRAETOR_REQUIRE_ACK_AUTH"] = "1"
    env["PRAETOR_ACK_TOKEN"] = "fault-closure-token"
    env["MANAGEMENT_API_KEY"] = "fault-closure-token"
    env["PRAETOR_POLICY_MODE"] = "adaptive_cmarl"
    env["DISABLE_ML_MODELS"] = "1"
    if extra_env:
        env.update(extra_env)
    return subprocess.Popen(
        [sys.executable, "-m", "uvicorn", "backend.main:app", "--host", "127.0.0.1", "--port", str(port), "--log-level", "warning"],
        cwd=str(ROOT),
        env=env,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
        text=True,
    )


def _query_db_counts(db_path: Path) -> Dict[str, int]:
    import sqlite3
    conn = sqlite3.connect(str(db_path))
    try:
        cur = conn.cursor()
        ev = cur.execute("SELECT COUNT(*) FROM attack_logs").fetchone()[0]
        rec = cur.execute("SELECT COUNT(*) FROM evidence_records").fetchone()[0]
        ack = cur.execute("SELECT COUNT(*) FROM policy_acknowledgements").fetchone()[0]
        dup_ack = cur.execute(
            "SELECT COUNT(*) FROM (SELECT decision_id, COUNT(*) c FROM policy_acknowledgements GROUP BY decision_id HAVING c > 1)"
        ).fetchone()[0]
        return {"events": ev, "evidence_records": rec, "acks": ack, "dup_acks": dup_ack}
    finally:
        conn.close()


async def _run_all(out_csv: Path, raw_obs_jsonl: Path | None = None) -> List[Dict[str, Any]]:
    logger = logging.getLogger("fault_injection_closure")
    results: List[Dict[str, Any]] = []
    raw_observations: List[Dict[str, Any]] = []

    with tempfile.TemporaryDirectory(prefix="praetor_fi_", ignore_cleanup_errors=True) as tmp:
        tmp_dir = Path(tmp)
        os.environ["PRAETOR_ACK_TOKEN"] = "fault-closure-token"
        os.environ["MANAGEMENT_API_KEY"] = "fault-closure-token"

        # Conditions 1-4: Outage / Timeout / Malformed / Missing with durable local buffer + reconciliation
        outage_conditions = [
            ("management_api_unavailable", "unavailable"),
            ("policy_retrieval_timeout", "timeout"),
            ("malformed_policy_response", "malformed"),
            ("missing_policy_response", "missing"),
            ("expired_policy", "expired"),
            ("stale_policy_epoch", "stale"),
        ]

        for idx, (cond_name, mode) in enumerate(outage_conditions, start=1):
            db_path = tmp_dir / f"fi_{idx}.db"
            buf_path = tmp_dir / f"buf_{idx}.jsonl"
            os.environ["PRAETOR_EVIDENCE_BUFFER_PATH"] = str(buf_path)
            os.environ["PRAETOR_EVIDENCE_BUFFER_MAX_ITEMS"] = "100"
            reset_buffer_stats()

            planned = 4
            t0 = time.perf_counter()
            fallback_count = 0

            if mode == "unavailable":
                dead_port = _free_port()
                ingest_url = f"http://127.0.0.1:{dead_port}/api/logs/ingest"
                async with create_ingest_client(ingest_url, timeout=0.5) as client:
                    for s in range(planned):
                        orig_hash = sha256_response(f"200|Apache/2.4.52|fallback-probe-{s}")
                        pol = await report_event_and_get_policy(
                            client, ingest_url,
                            {"ip_address": "127.0.0.1", "port": 8080, "protocol": "http", "payload": f"GET /probe/{s}", "metadata": {"connection_id": f"fi-{idx}-{s}", "connection_seq": 1, "original_observed_response_hash": orig_hash}},
                            logger, "FI",
                        )
                        if pol["fallback_used"]:
                            fallback_count += 1
            elif mode == "timeout":
                # Local stub socket that accepts and sleeps longer than client timeout
                srv_port = _free_port()
                async def _slow_handler(reader, writer):
                    await asyncio.sleep(1.2)
                    writer.close()
                srv = await asyncio.start_server(_slow_handler, "127.0.0.1", srv_port)
                ingest_url = f"http://127.0.0.1:{srv_port}/api/logs/ingest"
                async with create_ingest_client(ingest_url, timeout=0.25) as client:
                    for s in range(planned):
                        pol = await report_event_and_get_policy(
                            client, ingest_url,
                            {"ip_address": "127.0.0.1", "port": 2222, "protocol": "ssh", "payload": f"whoami #{s}", "metadata": {"connection_id": f"fi-{idx}-{s}", "connection_seq": 1}},
                            logger, "FI",
                        )
                        if pol["fallback_used"]:
                            fallback_count += 1
                srv.close()
                await srv.wait_closed()
            else:
                # Mock HTTP transport returning malformed, missing, expired, or stale policy JSON
                def _mock_handler(request: httpx.Request) -> httpx.Response:
                    if mode == "malformed":
                        return httpx.Response(200, json={"unexpected": "schema"})
                    if mode == "missing":
                        return httpx.Response(200, content=b"{}", headers={"content-type": "application/json"})
                    if mode == "expired":
                        return httpx.Response(200, json={
                            "decision_id": "dec-exp", "session_id": "sess-exp", "event_id": 1,
                            "policy_epoch": 1000, "raw_payload_hash": "0" * 64,
                            "deception": {"response_delay_ms": 0, "fake_banners": {}, "decoy_files": []},
                        })
                    # stale epoch < min_epoch
                    return httpx.Response(200, json={
                        "decision_id": "dec-stale", "session_id": "sess-stale", "event_id": 1,
                        "policy_epoch": int(time.time() * 1000) - 5000, "raw_payload_hash": "0" * 64,
                        "deception": {"response_delay_ms": 0, "fake_banners": {}, "decoy_files": []},
                    })

                transport = httpx.MockTransport(_mock_handler)
                async with httpx.AsyncClient(transport=transport) as mclient:
                    min_ep = int(time.time() * 1000) if mode == "stale" else 0
                    for s in range(planned):
                        pol = await report_event_and_get_policy(
                            mclient, "http://127.0.0.1:8000/api/logs/ingest",
                            {"ip_address": "127.0.0.1", "port": 2323, "protocol": "telnet", "payload": f"id #{s}", "metadata": {"connection_id": f"fi-{idx}-{s}", "connection_seq": 1}},
                            logger, "FI", min_epoch=min_ep,
                        )
                        if pol["fallback_used"]:
                            fallback_count += 1

            retained = get_buffer_stats()["queued_items"]

            # Now start real PRAETOR backend and reconcile
            real_port = _free_port()
            proc = _start_backend(db_path, real_port)
            try:
                assert _wait_ready(f"http://127.0.0.1:{real_port}/health")
                real_ingest = f"http://127.0.0.1:{real_port}/api/logs/ingest"
                t_rec_start = time.perf_counter()
                async with create_ingest_client(real_ingest, timeout=3.0) as rclient:
                    rec_summary = await reconcile_buffered_events(rclient, real_ingest, logger)
                    verify_resp = await rclient.get(
                        f"http://127.0.0.1:{real_port}/api/logs/evidence/verify",
                        headers={"X-Management-Key": "fault-closure-token"},
                    )
                    chain_valid = verify_resp.status_code == 200 and verify_resp.json().get("valid", False)
                rec_ms = round((time.perf_counter() - t_rec_start) * 1000.0, 2)
                counts = _query_db_counts(db_path)
                raw_observations.append({
                    "condition": cond_name, "mode": mode, "planned": planned,
                    "retained": retained, "recovered_events": counts["events"],
                    "correlated_acks": counts["acks"], "chain_valid": chain_valid,
                    "recovery_evidence_source": "original_listener_response" if mode == "unavailable" else "synthetic_outage_marker",
                })
            finally:
                proc.terminate()
                proc.wait(timeout=10)

            missing = max(0, planned - counts["events"])
            results.append({
                "condition": cond_name,
                "planned_events": planned,
                "fallback_activated_count": fallback_count,
                "locally_retained_events": retained,
                "successfully_recovered_events": counts["events"],
                "missing_events": missing,
                "duplicate_events": counts["dup_acks"],
                "correlated_acks": counts["acks"],
                "chain_valid": chain_valid,
                "recovery_time_ms": rec_ms,
                "total_duration_ms": round((time.perf_counter() - t0) * 1000.0, 2),
            })

        # Conditions 7-10 on live backend
        live_conditions = [
            "interrupted_client_connection",
            "duplicate_acknowledgement_delivery",
            "concurrent_benign_sessions",
            "service_restart_and_recovery",
        ]
        for idx, cond_name in enumerate(live_conditions, start=7):
            db_path = tmp_dir / f"fi_{idx}.db"
            port = _free_port()
            proc = _start_backend(db_path, port)
            t0 = time.perf_counter()
            planned = 4
            fallback_count = 0
            chain_valid = False
            rec_ms = 0.0
            try:
                assert _wait_ready(f"http://127.0.0.1:{port}/health")
                ingest_url = f"http://127.0.0.1:{port}/api/logs/ingest"
                async with create_ingest_client(ingest_url, timeout=3.0) as client:
                    if cond_name == "interrupted_client_connection":
                        # 2 completed interactions + 2 aborted before ack
                        for s in range(planned):
                            pol = await report_event_and_get_policy(
                                client, ingest_url,
                                {"ip_address": "127.0.0.1", "port": 2222, "protocol": "ssh", "payload": f"cmd_{s}", "metadata": {"connection_id": f"int-{s}", "connection_seq": 1}},
                                logger, "FI",
                            )
                            if s < 2:
                                await send_policy_ack(client, ingest_url, {
                                    "decision_id": pol["decision_id"], "session_id": pol["session_id"],
                                    "event_id": pol["event_id"], "connection_id": f"int-{s}", "connection_seq": 1,
                                    "protocol": "ssh", "applied_profile": pol["profile"], "applied_level": "low",
                                    "applied_delay_ms": 0, "applied_banner": "SSH-2.0", "applied_decoy_files": [],
                                    "fallback_used": False, "raw_payload_hash": pol["raw_payload_hash"],
                                    "observed_response_hash": "b" * 64,
                                }, logger, "FI")
                    elif cond_name == "duplicate_acknowledgement_delivery":
                        for s in range(planned):
                            pol = await report_event_and_get_policy(
                                client, ingest_url,
                                {"ip_address": "127.0.0.1", "port": 8080, "protocol": "http", "payload": f"GET /{s}", "metadata": {"connection_id": f"dup-{s}", "connection_seq": 1}},
                                logger, "FI",
                            )
                            ack_body = {
                                "decision_id": pol["decision_id"], "session_id": pol["session_id"],
                                "event_id": pol["event_id"], "connection_id": f"dup-{s}", "connection_seq": 1,
                                "protocol": "http", "applied_profile": pol["profile"], "applied_level": "low",
                                "applied_delay_ms": 0, "applied_banner": "Apache", "applied_decoy_files": [],
                                "fallback_used": False, "raw_payload_hash": pol["raw_payload_hash"],
                                "observed_response_hash": "c" * 64,
                            }
                            ok1 = await send_policy_ack(client, ingest_url, ack_body, logger, "FI")
                            ok2 = await send_policy_ack(client, ingest_url, ack_body, logger, "FI")
                            assert ok1 is True and ok2 is False
                    elif cond_name == "concurrent_benign_sessions":
                        async def _one(s: int):
                            pol = await report_event_and_get_policy(
                                client, ingest_url,
                                {"ip_address": "127.0.0.1", "port": 2323, "protocol": "telnet", "payload": f"id_{s}", "metadata": {"connection_id": f"conc-{s}", "connection_seq": 1}},
                                logger, "FI",
                            )
                            await send_policy_ack(client, ingest_url, {
                                "decision_id": pol["decision_id"], "session_id": pol["session_id"],
                                "event_id": pol["event_id"], "connection_id": f"conc-{s}", "connection_seq": 1,
                                "protocol": "telnet", "applied_profile": pol["profile"], "applied_level": "low",
                                "applied_delay_ms": 0, "applied_banner": "BusyBox", "applied_decoy_files": [],
                                "fallback_used": False, "raw_payload_hash": pol["raw_payload_hash"],
                                "observed_response_hash": "d" * 64,
                            }, logger, "FI")
                        await asyncio.gather(*[_one(s) for s in range(planned)])
                    elif cond_name == "service_restart_and_recovery":
                        for s in range(2):
                            pol = await report_event_and_get_policy(
                                client, ingest_url,
                                {"ip_address": "127.0.0.1", "port": 8080, "protocol": "http", "payload": f"GET /pre/{s}", "metadata": {"connection_id": f"rst-{s}", "connection_seq": 1}},
                                logger, "FI",
                            )
                            await send_policy_ack(client, ingest_url, {
                                "decision_id": pol["decision_id"], "session_id": pol["session_id"],
                                "event_id": pol["event_id"], "connection_id": f"rst-{s}", "connection_seq": 1,
                                "protocol": "http", "applied_profile": pol["profile"], "applied_level": "low",
                                "applied_delay_ms": 0, "applied_banner": "Apache", "applied_decoy_files": [],
                                "fallback_used": False, "raw_payload_hash": pol["raw_payload_hash"],
                                "observed_response_hash": "e" * 64,
                            }, logger, "FI")
                        proc.terminate()
                        proc.wait(timeout=10)
                        t_r = time.perf_counter()
                        proc = _start_backend(db_path, port)
                        assert _wait_ready(f"http://127.0.0.1:{port}/health")
                        rec_ms = round((time.perf_counter() - t_r) * 1000.0, 2)
                        for s in range(2, planned):
                            pol = await report_event_and_get_policy(
                                client, ingest_url,
                                {"ip_address": "127.0.0.1", "port": 8080, "protocol": "http", "payload": f"GET /post/{s}", "metadata": {"connection_id": f"rst-{s}", "connection_seq": 1}},
                                logger, "FI",
                            )
                            await send_policy_ack(client, ingest_url, {
                                "decision_id": pol["decision_id"], "session_id": pol["session_id"],
                                "event_id": pol["event_id"], "connection_id": f"rst-{s}", "connection_seq": 1,
                                "protocol": "http", "applied_profile": pol["profile"], "applied_level": "low",
                                "applied_delay_ms": 0, "applied_banner": "Apache", "applied_decoy_files": [],
                                "fallback_used": False, "raw_payload_hash": pol["raw_payload_hash"],
                                "observed_response_hash": "e" * 64,
                            }, logger, "FI")

                    verify_resp = await client.get(
                        f"http://127.0.0.1:{port}/api/logs/evidence/verify",
                        headers={"X-Management-Key": "fault-closure-token"},
                    )
                    chain_valid = verify_resp.status_code == 200 and verify_resp.json().get("valid", False)
                counts = _query_db_counts(db_path)
                raw_observations.append({
                    "condition": cond_name, "planned": planned,
                    "recovered_events": counts["events"],
                    "correlated_acks": counts["acks"], "chain_valid": chain_valid,
                    "recovery_evidence_source": "live_listener_response",
                })
            finally:
                if proc.poll() is None:
                    proc.terminate()
                    proc.wait(timeout=10)

            results.append({
                "condition": cond_name,
                "planned_events": planned,
                "fallback_activated_count": fallback_count,
                "locally_retained_events": 0,
                "successfully_recovered_events": counts["events"],
                "missing_events": max(0, planned - counts["events"]),
                "duplicate_events": counts["dup_acks"],
                "correlated_acks": counts["acks"],
                "chain_valid": chain_valid,
                "recovery_time_ms": rec_ms,
                "total_duration_ms": round((time.perf_counter() - t0) * 1000.0, 2),
            })

    out_csv.parent.mkdir(parents=True, exist_ok=True)
    fieldnames = list(results[0].keys())
    with out_csv.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(results)
    if raw_obs_jsonl is not None:
        raw_obs_jsonl.write_text("\n".join(json.dumps(r) for r in raw_observations) + "\n", encoding="utf-8")
    return results


def main() -> int:
    out_dir = ROOT / "research_artifacts" / "final_integrity_closure"
    out = out_dir / "fault_injection_results.csv"
    raw_obs = out_dir / "raw_fault_observations.jsonl"
    rows = asyncio.run(_run_all(out, raw_obs))
    print(json.dumps(rows, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
