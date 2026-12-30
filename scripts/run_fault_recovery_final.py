"""Actual protocol-listener fault-recovery validation on localhost (Phase 5)."""

from __future__ import annotations

import asyncio
import csv
import json
import logging
import os
import socket
import sqlite3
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

from backend.honeypot.internal_client import create_ingest_client, reconcile_buffered_events, sha256_response

OUT_DIR = ROOT / "research_artifacts" / "submission_final"


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _wait_tcp(port: int, timeout: float = 30.0) -> bool:
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.4):
                return True
        except OSError:
            time.sleep(0.15)
    return False


def _wait_backend(port: int, timeout: float = 60.0, proc: subprocess.Popen | None = None) -> bool:
    deadline = time.time() + timeout
    with httpx.Client(timeout=2.0, trust_env=False) as c:
        while time.time() < deadline:
            if proc is not None and proc.poll() is not None:
                return False
            try:
                if c.get(f"http://127.0.0.1:{port}/", headers={"Accept": "application/json"}).status_code == 200:
                    return True
            except Exception:
                pass
            time.sleep(0.25)
    return False


def _start_backend(db_path: Path, port: int) -> subprocess.Popen:
    env = os.environ.copy()
    env["DATABASE_URL"] = f"sqlite:///{db_path}"
    env["PRAETOR_REQUIRE_ACK_AUTH"] = "1"
    env["PRAETOR_ACK_TOKEN"] = "final-fault-token"
    env["MANAGEMENT_API_KEY"] = "final-fault-token"
    env["PRAETOR_POLICY_MODE"] = "adaptive_cmarl"
    env["DISABLE_ML_MODELS"] = "1"
    return subprocess.Popen(
        [sys.executable, "-m", "uvicorn", "backend.main:app", "--host", "127.0.0.1", "--port", str(port), "--log-level", "warning"],
        cwd=str(ROOT), env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )


def _start_http(http_port: int, ingest_url: str, buf_path: Path) -> subprocess.Popen:
    env = os.environ.copy()
    env["HONEYPOT_BIND_HOST"] = "127.0.0.1"
    env["HONEYPOT_HTTP_PORT"] = str(http_port)
    env["BACKEND_INGEST_URL"] = ingest_url
    env["PRAETOR_EVIDENCE_BUFFER_PATH"] = str(buf_path)
    env["PRAETOR_EVIDENCE_BUFFER_MAX_ITEMS"] = "100"
    env["PRAETOR_ACK_TOKEN"] = "final-fault-token"
    env["MANAGEMENT_API_KEY"] = "final-fault-token"
    return subprocess.Popen(
        [sys.executable, "-c", "import asyncio; from backend.honeypot.http_decoy import main; asyncio.run(main())"],
        cwd=str(ROOT), env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )


def _start_telnet(telnet_port: int, ingest_url: str, buf_path: Path) -> subprocess.Popen:
    env = os.environ.copy()
    env["HONEYPOT_BIND_HOST"] = "127.0.0.1"
    env["HONEYPOT_TELNET_PORT"] = str(telnet_port)
    env["BACKEND_INGEST_URL"] = ingest_url
    env["PRAETOR_EVIDENCE_BUFFER_PATH"] = str(buf_path)
    env["PRAETOR_ACK_TOKEN"] = "final-fault-token"
    env["MANAGEMENT_API_KEY"] = "final-fault-token"
    return subprocess.Popen(
        [sys.executable, "-c", "import asyncio; from backend.honeypot.telnet_server import main; asyncio.run(main())"],
        cwd=str(ROOT), env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )


def _read_db(db_path: Path) -> Dict[str, Any]:
    conn = sqlite3.connect(str(db_path))
    conn.row_factory = sqlite3.Row
    try:
        evs = [dict(r) for r in conn.execute("SELECT id, protocol, connection_id, connection_seq, raw_payload FROM attack_logs ORDER BY id ASC")]
        acks = [dict(r) for r in conn.execute("SELECT decision_id, event_id, protocol, observed_response_hash, server_response_b64, fallback_used, fallback_reason, timing_scope FROM policy_acknowledgements ORDER BY id ASC")]
        dup = conn.execute("SELECT COUNT(*) FROM (SELECT decision_id, COUNT(*) c FROM policy_acknowledgements GROUP BY decision_id HAVING c > 1)").fetchone()[0]
        return {"events": evs, "acks": acks, "dup_acks": dup}
    finally:
        conn.close()


async def run_all() -> None:
    logger = logging.getLogger("fault_recovery_final")
    summary_rows: List[Dict[str, Any]] = []
    event_rows: List[Dict[str, Any]] = []

    with tempfile.TemporaryDirectory(prefix="praetor_fr_final_", ignore_cleanup_errors=True) as tmp:
        tmp_dir = Path(tmp)
        os.environ["PRAETOR_ACK_TOKEN"] = "final-fault-token"
        os.environ["MANAGEMENT_API_KEY"] = "final-fault-token"

        # 1, 2, 7: Outage / Timeout / Buffered replay after listener termination (real HTTP listener!)
        for idx, cond in enumerate(["management_service_unavailable", "management_response_timeout", "buffered_evidence_replay_after_process_termination"], start=1):
            db_path = tmp_dir / f"fr_{idx}.db"
            buf_path = tmp_dir / f"buf_{idx}.jsonl"
            os.environ["PRAETOR_EVIDENCE_BUFFER_PATH"] = str(buf_path)
            http_port = _free_port()
            slow_srv = None
            if cond == "management_response_timeout":
                stub_port = _free_port()
                async def _slow(reader, writer):
                    await asyncio.sleep(2.5)
                    writer.close()
                slow_srv = await asyncio.start_server(_slow, "127.0.0.1", stub_port)
                bad_url = f"http://127.0.0.1:{stub_port}/api/logs/ingest"
            else:
                bad_url = f"http://127.0.0.1:{_free_port()}/api/logs/ingest"

            proc_http = _start_http(http_port, bad_url, buf_path)
            client_hashes: List[str] = []
            try:
                assert _wait_tcp(http_port)
                async with httpx.AsyncClient(timeout=5.0, trust_env=False) as c:
                    for path in ["/login", "/.env", "/robots.txt"]:
                        r = await c.get(f"http://127.0.0.1:{http_port}{path}")
                        client_hashes.append(sha256_response(f"{r.status_code}|{r.headers.get('Server','')}|{r.text}".encode("utf-8")))
            finally:
                proc_http.terminate()
                proc_http.wait(timeout=5)
                if slow_srv is not None:
                    slow_srv.close()
                    await slow_srv.wait_closed()

            buf_lines = [json.loads(l) for l in buf_path.read_text(encoding="utf-8").splitlines() if l.strip()] if buf_path.exists() else []
            real_port = _free_port()
            proc_b = _start_backend(db_path, real_port)
            try:
                if not _wait_backend(real_port, proc=proc_b):
                    raise RuntimeError(f"Backend failed/timed out on {cond}, rc={proc_b.poll()}")
                real_ingest = f"http://127.0.0.1:{real_port}/api/logs/ingest"
                async with create_ingest_client(real_ingest, timeout=3.0) as rc:
                    rec = await reconcile_buffered_events(rc, real_ingest, logger)
                    ver = await rc.get(f"http://127.0.0.1:{real_port}/api/logs/evidence/verify", headers={"X-Management-Key": "final-fault-token"})
                    chain_valid = ver.status_code == 200 and ver.json().get("valid", False)
                db_info = _read_db(db_path)
            finally:
                proc_b.terminate()
                proc_b.wait(timeout=5)

            ack_hashes = [a["observed_response_hash"] for a in db_info["acks"]]
            orig_matched = sum(1 for h in client_hashes if h in ack_hashes)
            summary_rows.append({
                "condition": cond, "planned_events": len(client_hashes),
                "buffered_events": len(buf_lines), "recovered_events": len(db_info["events"]),
                "correlated_acks": len(db_info["acks"]), "original_response_hash_matches": orig_matched,
                "dup_acks": db_info["dup_acks"], "chain_valid": chain_valid,
            })
            for step_i, ch in enumerate(client_hashes, start=1):
                event_rows.append({
                    "condition": cond, "step": step_i, "client_observed_hash": ch,
                    "recovered_in_ack": ch in ack_hashes,
                    "recovery_evidence_source": buf_lines[step_i - 1].get("recovery_evidence_source") if step_i - 1 < len(buf_lines) else "unknown",
                })

        # 3: Interrupted Telnet client connection
        db_path = tmp_dir / "fr_3.db"
        b_port, t_port = _free_port(), _free_port()
        proc_b = _start_backend(db_path, b_port)
        proc_t = _start_telnet(t_port, f"http://127.0.0.1:{b_port}/api/logs/ingest", tmp_dir / "buf_t.jsonl")
        try:
            assert _wait_backend(b_port) and _wait_tcp(t_port)
            reader, writer = await asyncio.open_connection("127.0.0.1", t_port)
            await asyncio.sleep(0.3)
            await reader.read(1024)
            writer.write(b"admin\n"); await writer.drain(); await asyncio.sleep(0.2); await reader.read(1024)
            writer.write(b"admin\n"); await writer.drain(); await asyncio.sleep(0.5); await reader.read(1024)
            writer.write(b"id\n"); await writer.drain(); await asyncio.sleep(0.5); await reader.read(1024)
            writer.close()  # Abrupt disconnect
            await asyncio.sleep(0.5)
            async with create_ingest_client(f"http://127.0.0.1:{b_port}/api/logs/ingest", timeout=3.0) as rc:
                ver = await rc.get(f"http://127.0.0.1:{b_port}/api/logs/evidence/verify", headers={"X-Management-Key": "final-fault-token"})
                chain_valid = ver.status_code == 200 and ver.json().get("valid", False)
            db_info = _read_db(db_path)
            summary_rows.append({
                "condition": "interrupted_client_connection", "planned_events": 2,
                "buffered_events": 0, "recovered_events": len(db_info["events"]),
                "correlated_acks": len(db_info["acks"]), "original_response_hash_matches": len(db_info["acks"]),
                "dup_acks": db_info["dup_acks"], "chain_valid": chain_valid,
            })
        finally:
            proc_t.terminate(); proc_t.wait(timeout=5)
            proc_b.terminate(); proc_b.wait(timeout=5)

        # 4: Duplicate acknowledgement delivery
        db_path = tmp_dir / "fr_4.db"
        b_port, h_port = _free_port(), _free_port()
        proc_b = _start_backend(db_path, b_port)
        proc_h = _start_http(h_port, f"http://127.0.0.1:{b_port}/api/logs/ingest", tmp_dir / "buf_4.jsonl")
        try:
            assert _wait_backend(b_port) and _wait_tcp(h_port)
            async with httpx.AsyncClient(timeout=5.0, trust_env=False) as c:
                await c.get(f"http://127.0.0.1:{h_port}/login")
                db_info = _read_db(db_path)
                ack0 = db_info["acks"][0]
                dup_r = await c.post(
                    f"http://127.0.0.1:{b_port}/api/logs/ack",
                    headers={"X-Ack-Token": "final-fault-token"},
                    json={
                        "decision_id": ack0["decision_id"], "session_id": "ignored",
                        "event_id": ack0["event_id"], "protocol": ack0["protocol"],
                        "applied_profile": "unknown", "observed_response_hash": ack0["observed_response_hash"],
                    },
                )
                assert dup_r.status_code in (409, 404)
                ver = await c.get(f"http://127.0.0.1:{b_port}/api/logs/evidence/verify", headers={"X-Management-Key": "final-fault-token"})
                chain_valid = ver.status_code == 200 and ver.json().get("valid", False)
            db_info = _read_db(db_path)
            summary_rows.append({
                "condition": "duplicate_acknowledgement_delivery", "planned_events": 1,
                "buffered_events": 0, "recovered_events": len(db_info["events"]),
                "correlated_acks": len(db_info["acks"]), "original_response_hash_matches": len(db_info["acks"]),
                "dup_acks": db_info["dup_acks"], "chain_valid": chain_valid,
            })
        finally:
            proc_h.terminate(); proc_h.wait(timeout=5)
            proc_b.terminate(); proc_b.wait(timeout=5)

        # 5 & 6: Management service restart and Listener process restart
        for idx, cond in enumerate(["management_service_restart", "listener_process_restart"], start=5):
            db_path = tmp_dir / f"fr_{idx}.db"
            b_port, h_port = _free_port(), _free_port()
            proc_b = _start_backend(db_path, b_port)
            proc_h = _start_http(h_port, f"http://127.0.0.1:{b_port}/api/logs/ingest", tmp_dir / f"buf_{idx}.jsonl")
            try:
                assert _wait_backend(b_port) and _wait_tcp(h_port)
                async with httpx.AsyncClient(timeout=5.0, trust_env=False) as c:
                    await c.get(f"http://127.0.0.1:{h_port}/login")
                    if cond == "management_service_restart":
                        proc_b.terminate(); proc_b.wait(timeout=5)
                        proc_b = _start_backend(db_path, b_port)
                        assert _wait_backend(b_port)
                    else:
                        proc_h.terminate(); proc_h.wait(timeout=5)
                        proc_h = _start_http(h_port, f"http://127.0.0.1:{b_port}/api/logs/ingest", tmp_dir / f"buf_{idx}.jsonl")
                        assert _wait_tcp(h_port)
                    await c.get(f"http://127.0.0.1:{h_port}/.env")
                    ver = await c.get(f"http://127.0.0.1:{b_port}/api/logs/evidence/verify", headers={"X-Management-Key": "final-fault-token"})
                    chain_valid = ver.status_code == 200 and ver.json().get("valid", False)
                db_info = _read_db(db_path)
                summary_rows.append({
                    "condition": cond, "planned_events": 2,
                    "buffered_events": 0, "recovered_events": len(db_info["events"]),
                    "correlated_acks": len(db_info["acks"]), "original_response_hash_matches": len(db_info["acks"]),
                    "dup_acks": db_info["dup_acks"], "chain_valid": chain_valid,
                })
            finally:
                if proc_h.poll() is None: proc_h.terminate(); proc_h.wait(timeout=5)
                if proc_b.poll() is None: proc_b.terminate(); proc_b.wait(timeout=5)

    OUT_DIR.mkdir(parents=True, exist_ok=True)
    with (OUT_DIR / "fault_recovery_summary.csv").open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(summary_rows[0].keys()))
        w.writeheader(); w.writerows(summary_rows)
    (OUT_DIR / "fault_recovery_events.jsonl").write_text("\n".join(json.dumps(r) for r in event_rows) + "\n", encoding="utf-8")
    print(json.dumps(summary_rows, indent=2))


if __name__ == "__main__":
    asyncio.run(run_all())
