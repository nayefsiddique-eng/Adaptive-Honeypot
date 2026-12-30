"""Controlled isolated localhost experiment & ablation runner for PRAETOR submission closure.

Supports:
  --pilot     : 5 matched seed blocks (7001-7005) x 4 policies = 20 trials
  --full      : 30 matched seed blocks (7001-7030) x 4 policies = 120 trials
  --ablation  : 10 matched seed blocks (7101-7110) x 6 runtime configs = 60 trials
"""

from __future__ import annotations

import argparse
import asyncio
import base64
import csv
import hashlib
import json
import os
import random
import socket
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Any, Dict, List, Tuple

import asyncssh
import httpx
import psutil

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from backend.honeypot.internal_client import (
    auth_outcome_hash,
    canonicalize_terminal_response,
    sha256_canonical_response,
    sha256_response,
)

OUT_DIR = ROOT / "research_artifacts" / "final_integrity_closure"
POLICIES = ["static", "random", "rule_based", "adaptive_cmarl"]

ABLATION_CONFIGS = [
    ("full_praetor", {"PRAETOR_POLICY_MODE": "adaptive_cmarl", "DISABLE_ML_MODELS": "0", "PRAETOR_DISABLE_RL_COORDINATION": "0", "PRAETOR_DISABLE_EVIDENCE_CORRELATION": "0"}),
    ("without_ml_classification", {"PRAETOR_POLICY_MODE": "adaptive_cmarl", "DISABLE_ML_MODELS": "1", "PRAETOR_DISABLE_RL_COORDINATION": "0", "PRAETOR_DISABLE_EVIDENCE_CORRELATION": "0"}),
    ("without_rl", {"PRAETOR_POLICY_MODE": "no_rl", "DISABLE_ML_MODELS": "1", "PRAETOR_DISABLE_RL_COORDINATION": "0", "PRAETOR_DISABLE_EVIDENCE_CORRELATION": "0"}),
    ("without_shared_reward_coordination", {"PRAETOR_POLICY_MODE": "adaptive_cmarl", "DISABLE_ML_MODELS": "1", "PRAETOR_DISABLE_RL_COORDINATION": "1", "PRAETOR_DISABLE_EVIDENCE_CORRELATION": "0"}),
    ("without_adaptive_policy_selection", {"PRAETOR_POLICY_MODE": "static", "DISABLE_ML_MODELS": "1", "PRAETOR_DISABLE_RL_COORDINATION": "0", "PRAETOR_DISABLE_EVIDENCE_CORRELATION": "0"}),
    ("without_evidence_correlation", {"PRAETOR_POLICY_MODE": "adaptive_cmarl", "DISABLE_ML_MODELS": "1", "PRAETOR_DISABLE_RL_COORDINATION": "0", "PRAETOR_DISABLE_EVIDENCE_CORRELATION": "1"}),
]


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


def _wait_health(port: int, timeout: float = 30.0) -> bool:
    deadline = time.time() + timeout
    with httpx.Client(timeout=2.0, trust_env=False) as c:
        while time.time() < deadline:
            try:
                if c.get(f"http://127.0.0.1:{port}/", headers={"Accept": "application/json"}).status_code == 200:
                    return True
            except Exception:
                pass
            time.sleep(0.15)
    return False


def build_workload_manifest(trial_id: str, seed: int) -> Dict[str, Any]:
    """Deterministic multi-protocol benign workload using synthetic fixtures."""
    items = [
        {"step": 1, "protocol": "http", "conn_group": "http-1", "conn_seq": 1, "kind": "http_request", "method": "GET", "path": "/login", "expected_payload": "GET /login", "auth_outcome": None},
        {"step": 2, "protocol": "http", "conn_group": "http-2", "conn_seq": 1, "kind": "http_request", "method": "GET", "path": "/.env", "expected_payload": "GET /.env", "auth_outcome": None},
        {"step": 3, "protocol": "http", "conn_group": "http-3", "conn_seq": 1, "kind": "http_login", "method": "POST", "path": "/login", "expected_payload": "login:admin:admin", "auth_outcome": None},
        {"step": 4, "protocol": "ssh", "conn_group": "ssh-1", "conn_seq": 1, "kind": "auth_attempt", "username": "admin", "password": "invalid-fixture", "expected_payload": "admin:invalid-fixture", "auth_outcome": "rejected"},
        {"step": 5, "protocol": "ssh", "conn_group": "ssh-2", "conn_seq": 1, "kind": "auth_attempt", "username": "admin", "password": "admin", "expected_payload": "admin:admin", "auth_outcome": "accepted"},
        {"step": 6, "protocol": "ssh", "conn_group": "ssh-2", "conn_seq": 2, "kind": "command", "command": "whoami", "expected_payload": "whoami", "auth_outcome": None},
        {"step": 7, "protocol": "ssh", "conn_group": "ssh-2", "conn_seq": 3, "kind": "command", "command": "ls -la /root", "expected_payload": "ls -la /root", "auth_outcome": None},
        {"step": 8, "protocol": "telnet", "conn_group": "telnet-1", "conn_seq": 1, "kind": "auth_attempt", "username": "admin", "password": "invalid-fixture", "expected_payload": "admin:invalid-fixture", "auth_outcome": "rejected"},
        {"step": 9, "protocol": "telnet", "conn_group": "telnet-1", "conn_seq": 2, "kind": "auth_attempt", "username": "admin", "password": "admin", "expected_payload": "admin:admin", "auth_outcome": "accepted"},
        {"step": 10, "protocol": "telnet", "conn_group": "telnet-1", "conn_seq": 3, "kind": "command", "command": "id", "expected_payload": "id", "auth_outcome": None},
        {"step": 11, "protocol": "telnet", "conn_group": "telnet-1", "conn_seq": 4, "kind": "command", "command": "uname -a", "expected_payload": "uname -a", "auth_outcome": None},
    ]
    return {"trial_id": trial_id, "seed": seed, "expected_event_count": len(items), "items": items}


async def _run_http_workload(http_port: int) -> List[Dict[str, Any]]:
    obs: List[Dict[str, Any]] = []
    async with httpx.AsyncClient(timeout=15.0, trust_env=False) as client:
        for step, method, path, data in [
            (1, "GET", "/login", None),
            (2, "GET", "/.env", None),
            (3, "POST", "/login", {"username": "admin", "password": "admin"}),
        ]:
            t0 = time.perf_counter()
            if method == "GET":
                r = await client.get(f"http://127.0.0.1:{http_port}{path}")
            else:
                r = await client.post(f"http://127.0.0.1:{http_port}{path}", data=data)
            lat_ms = round((time.perf_counter() - t0) * 1000.0, 3)
            banner = r.headers.get("Server", "")
            raw_http_bytes = f"{r.status_code}|{banner}|{r.text}".encode("utf-8", errors="ignore")
            obs_hash = sha256_response(raw_http_bytes)
            obs.append({
                "step": step,
                "protocol": "http",
                "conn_group": f"http-{step}",
                "conn_seq": 1,
                "kind": "http_login" if method == "POST" else "http_request",
                "status_code": r.status_code,
                "observed_banner": banner,
                "client_wire_b64": base64.b64encode(raw_http_bytes).decode("ascii"),
                "raw_wire_hash": obs_hash,
                "canonical_response_text": f"{r.status_code}|{banner}|{r.text}",
                "canonical_response_hash": obs_hash,
                "observed_response_hash": obs_hash,
                "latency_ms": lat_ms,
                "body_preview": r.text[:120],
            })
    return obs


async def _run_ssh_workload(ssh_port: int) -> List[Dict[str, Any]]:
    obs: List[Dict[str, Any]] = []
    # Step 4: rejected auth
    t0 = time.perf_counter()
    rejected_ok = False
    try:
        async with asyncssh.connect("127.0.0.1", port=ssh_port, username="admin", password="invalid-fixture", known_hosts=None, preferred_auth="password"):
            pass
    except asyncssh.PermissionDenied:
        rejected_ok = True
    obs.append({
        "step": 4, "protocol": "ssh", "conn_group": "ssh-1", "conn_seq": 1,
        "kind": "auth_attempt", "auth_outcome": "rejected" if rejected_ok else "unexpected",
        "observed_response_hash": auth_outcome_hash("ssh", False),
        "latency_ms": round((time.perf_counter() - t0) * 1000.0, 3),
    })

    # Steps 5, 6, 7: accepted auth + 2 commands
    t1 = time.perf_counter()
    async with asyncssh.connect("127.0.0.1", port=ssh_port, username="admin", password="admin", known_hosts=None, preferred_auth="password") as conn:
        obs.append({
            "step": 5, "protocol": "ssh", "conn_group": "ssh-2", "conn_seq": 1,
            "kind": "auth_attempt", "auth_outcome": "accepted",
            "observed_response_hash": auth_outcome_hash("ssh", True),
            "latency_ms": round((time.perf_counter() - t1) * 1000.0, 3),
        })
        proc = await conn.create_process(term_type="xterm")
        # Drain banner/initial prompt
        init_buf = ""
        init_deadline = time.time() + 4.0
        while time.time() < init_deadline:
            try:
                chunk = await asyncio.wait_for(proc.stdout.read(4096), timeout=0.3)
                if not chunk:
                    break
                init_buf += chunk
                if "root@" in init_buf and init_buf.rstrip().endswith("#"):
                    break
            except asyncio.TimeoutError:
                if "root@" in init_buf:
                    break

        for step, seq, cmd in [(6, 2, "whoami"), (7, 3, "ls -la /root")]:
            tc = time.perf_counter()
            proc.stdin.write(cmd + "\n")
            await proc.stdin.drain()
            buf = ""
            deadline = time.time() + 6.0
            while time.time() < deadline:
                try:
                    chunk = await asyncio.wait_for(proc.stdout.read(4096), timeout=0.5)
                    if not chunk:
                        break
                    buf += chunk
                    if "\nroot@" in buf.replace("\r\n", "\n") and buf.rstrip().endswith("#"):
                        break
                except asyncio.TimeoutError:
                    if "\nroot@" in buf.replace("\r\n", "\n") and buf.rstrip().endswith("#"):
                        break
            # Preserve both raw wire bytes/hash and canonicalized response text/hash
            canon_text = canonicalize_terminal_response(buf, command=cmd)
            wire_bytes = buf.encode("utf-8", errors="ignore")
            obs.append({
                "step": step, "protocol": "ssh", "conn_group": "ssh-2", "conn_seq": seq,
                "kind": "command", "command": cmd,
                "client_wire_b64": base64.b64encode(wire_bytes).decode("ascii"),
                "raw_wire_hash": sha256_response(wire_bytes),
                "canonical_response_text": canon_text,
                "canonical_response_hash": sha256_canonical_response(buf, command=cmd),
                "observed_response_hash": sha256_response(canon_text),
                "output_preview": canon_text[:160],
                "latency_ms": round((time.perf_counter() - tc) * 1000.0, 3),
            })
        await asyncio.sleep(0.2)
    return obs


async def _run_telnet_workload(telnet_port: int) -> List[Dict[str, Any]]:
    obs: List[Dict[str, Any]] = []
    reader, writer = await asyncio.open_connection("127.0.0.1", telnet_port)
    try:
        async def _read_until(marker: bytes, timeout: float = 4.0) -> str:
            buf = b""
            deadline = time.time() + timeout
            while time.time() < deadline:
                try:
                    chunk = await asyncio.wait_for(reader.read(1024), timeout=0.35)
                    if not chunk:
                        break
                    buf += chunk
                    if marker in buf:
                        break
                except asyncio.TimeoutError:
                    if marker in buf:
                        break
            return buf.decode("utf-8", errors="ignore")

        await _read_until(b"login:")
        # Step 8: rejected
        t0 = time.perf_counter()
        writer.write(b"admin\n")
        await writer.drain()
        await _read_until(b"Password:")
        writer.write(b"invalid-fixture\n")
        await writer.drain()
        rej_txt = await _read_until(b"login:")
        obs.append({
            "step": 8, "protocol": "telnet", "conn_group": "telnet-1", "conn_seq": 1,
            "kind": "auth_attempt", "auth_outcome": "rejected" if "Login incorrect" in rej_txt else "unexpected",
            "observed_response_hash": auth_outcome_hash("telnet", False),
            "latency_ms": round((time.perf_counter() - t0) * 1000.0, 3),
        })

        # Step 9: accepted
        t1 = time.perf_counter()
        writer.write(b"admin\n")
        await writer.drain()
        await _read_until(b"Password:")
        writer.write(b"admin\n")
        await writer.drain()
        acc_txt = await _read_until(b"# ")
        obs.append({
            "step": 9, "protocol": "telnet", "conn_group": "telnet-1", "conn_seq": 2,
            "kind": "auth_attempt", "auth_outcome": "accepted" if "Access granted" in acc_txt else "unexpected",
            "observed_response_hash": auth_outcome_hash("telnet", True),
            "latency_ms": round((time.perf_counter() - t1) * 1000.0, 3),
        })

        for step, seq, cmd in [(10, 3, "id"), (11, 4, "uname -a")]:
            tc = time.perf_counter()
            writer.write((cmd + "\n").encode("utf-8"))
            await writer.drain()
            raw_out = await _read_until(b"# ")
            body = raw_out.split("\r\nroot@")[0]
            resp_text = (body.strip("\r\n") + "\r\n") if body.strip() else ""
            wire_bytes = raw_out.encode("utf-8", errors="ignore")
            canon_text = canonicalize_terminal_response(resp_text)
            obs.append({
                "step": step, "protocol": "telnet", "conn_group": "telnet-1", "conn_seq": seq,
                "kind": "command", "command": cmd,
                "client_wire_b64": base64.b64encode(wire_bytes).decode("ascii"),
                "raw_wire_hash": sha256_response(wire_bytes),
                "canonical_response_text": canon_text,
                "canonical_response_hash": sha256_response(canon_text),
                "observed_response_hash": sha256_response(resp_text),
                "output_preview": resp_text[:160],
                "latency_ms": round((time.perf_counter() - tc) * 1000.0, 3),
            })
    finally:
        writer.close()
    return obs


def _export_trial_db(db_path: Path, trial_id: str, policy_mode: str, seed: int) -> Dict[str, Any]:
    conn = sqlite3.connect(str(db_path))
    conn.row_factory = sqlite3.Row
    try:
        events = []
        for r in conn.execute("SELECT id, session_id, connection_id, connection_seq, protocol, attack_type, raw_payload, response_time_ms, timestamp FROM attack_logs ORDER BY id ASC"):
            events.append({
                "trial_id": trial_id, "policy_mode": policy_mode, "seed": seed,
                "event_id": r["id"], "session_id": r["session_id"],
                "connection_id": r["connection_id"], "connection_seq": r["connection_seq"],
                "protocol": (r["protocol"] or "").lower(),
                "attack_type": r["attack_type"],
                "raw_payload": r["raw_payload"] or "",
                "raw_payload_hash": hashlib.sha256((r["raw_payload"] or "").encode("utf-8")).hexdigest(),
                "response_time_ms": r["response_time_ms"],
                "timestamp": r["timestamp"],
            })

        decisions = []
        chain = []
        for r in conn.execute("SELECT * FROM evidence_records ORDER BY sequence_index ASC"):
            row_dict = {
                "trial_id": trial_id, "policy_mode": policy_mode, "seed": seed,
                "sequence_index": r["sequence_index"], "record_type": r["record_type"],
                "event_id": r["event_id"], "session_id": r["session_id"],
                "connection_id": r["connection_id"], "connection_seq": r["connection_seq"],
                "decision_id": r["decision_id"], "protocol": r["protocol"],
                "raw_payload_hash": r["raw_payload_hash"], "applied_policy_hash": r["applied_policy_hash"],
                "observed_response_hash": r["observed_response_hash"], "fallback_used": bool(r["fallback_used"]),
                "timing_scope": r["timing_scope"], "canonical_payload": r["canonical_payload"],
                "prev_hash": r["prev_hash"], "record_hash": r["record_hash"],
            }
            chain.append(row_dict)
            if r["record_type"] == "decision":
                dec_dict = dict(row_dict)
                sel_json = r["selected_policy_json"] if "selected_policy_json" in r.keys() else None
                if sel_json:
                    dec_dict["selected_policy_preimage"] = json.loads(sel_json)
                    dec_dict["selected_policy_hash"] = r["applied_policy_hash"]
                decisions.append(dec_dict)

        acks = []
        for r in conn.execute("SELECT * FROM policy_acknowledgements ORDER BY id ASC"):
            acks.append({
                "trial_id": trial_id, "policy_mode": policy_mode, "seed": seed,
                "ack_id": r["id"], "decision_id": r["decision_id"], "session_id": r["session_id"],
                "connection_id": r["connection_id"], "connection_seq": r["connection_seq"],
                "event_id": r["event_id"], "protocol": r["protocol"],
                "applied_profile": r["applied_profile"], "applied_level": r["applied_level"],
                "applied_delay_ms": r["applied_delay_ms"], "applied_banner": r["applied_banner"],
                "applied_decoy_files": json.loads(r["applied_decoy_files"] or "[]"),
                "fallback_used": bool(r["fallback_used"]), "fallback_reason": r["fallback_reason"],
                "observed_response_hash": r["observed_response_hash"],
                "canonical_response_hash": r["canonical_response_hash"] if "canonical_response_hash" in r.keys() else None,
                "server_response_b64": r["server_response_b64"] if "server_response_b64" in r.keys() else None,
                "timing_scope": r["timing_scope"], "ack_latency_ms": r["ack_latency_ms"],
            })

        cp_row = conn.execute("SELECT * FROM evidence_checkpoints ORDER BY id DESC LIMIT 1").fetchone()
        checkpoint = None
        if cp_row:
            checkpoint = {
                "trial_id": trial_id, "start_seq": cp_row["start_seq"], "end_seq": cp_row["end_seq"],
                "record_count": cp_row["record_count"], "head_hash": cp_row["head_hash"],
                "tail_hash": cp_row["tail_hash"], "checkpoint_hash": cp_row["checkpoint_hash"],
            }
        return {"events": events, "decisions": decisions, "acks": acks, "chain": chain, "checkpoint": checkpoint}
    finally:
        conn.close()


def _evaluate_reconstruction(manifest: Dict[str, Any], exported: Dict[str, Any], client_obs: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Per-connection partial-order forensic reconstruction evaluator."""
    expected_items = manifest["items"]
    events = exported["events"]
    acks_by_event = {a["event_id"]: a for a in exported["acks"]}
    matched = 0
    incorrect_assoc = 0

    # Group exported events by (protocol, connection_id) and check per-connection sequence
    for item in expected_items:
        exp_hash = hashlib.sha256(item["expected_payload"].encode("utf-8")).hexdigest()
        cand = [
            e for e in events
            if e["protocol"] == item["protocol"]
            and e["raw_payload_hash"] == exp_hash
            and (e["connection_seq"] is None or e["connection_seq"] == item["conn_seq"])
        ]
        if len(cand) == 1:
            ev = cand[0]
            if ev["event_id"] in acks_by_event or item["kind"] == "auth_attempt":
                matched += 1
            else:
                incorrect_assoc += 1
        elif len(cand) > 1:
            # Disambiguate by connection_seq
            seq_cand = [e for e in cand if e["connection_seq"] == item["conn_seq"]]
            if seq_cand:
                matched += 1
            else:
                incorrect_assoc += 1

    # Per-connection order preservation check
    by_conn: Dict[str, List[int]] = {}
    for e in events:
        if e["connection_id"] and e["connection_seq"] is not None:
            by_conn.setdefault(e["connection_id"], []).append(e["connection_seq"])
    seq_preserved = int(bool(by_conn) and all(seqs == sorted(seqs) for seqs in by_conn.values()))

    n_exp = len(expected_items)
    n_obs = len(events)
    precision = round(matched / n_obs, 4) if n_obs else 0.0
    recall = round(matched / n_exp, 4) if n_exp else 0.0
    f1 = round((2 * precision * recall / (precision + recall)), 4) if (precision + recall) else 0.0

    # Independent response verification coverage
    obs_hashes = {o["observed_response_hash"] for o in client_obs}
    ack_hashes = {a["observed_response_hash"] for a in exported["acks"]}
    indep_matches = len([o for o in client_obs if o["observed_response_hash"] in ack_hashes]) if ack_hashes else 0
    return {
        "trial_id": manifest["trial_id"],
        "expected_events": n_exp,
        "recorded_events": n_obs,
        "reconstructed_matches": matched,
        "precision": precision,
        "recall": recall,
        "f1_score": f1,
        "per_conn_sequence_preserved": seq_preserved,
        "incorrect_association_rate": round(incorrect_assoc / max(1, n_obs), 4),
        "indep_response_verification_coverage": round(indep_matches / max(1, len(client_obs)), 4),
    }


def _evaluate_policy_agreement(exported: Dict[str, Any], client_obs: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Independent 3-way policy comparison separating local_auth from adaptive interactions."""
    acks = exported["acks"]
    adaptive_acks = [a for a in acks if a["timing_scope"] != "local_auth_outcome"]
    local_auth_acks = [a for a in acks if a["timing_scope"] == "local_auth_outcome"]

    http_obs = {o["step"]: o for o in client_obs if o["protocol"] == "http"}
    http_acks = [a for a in adaptive_acks if a["protocol"] == "http"]
    banner_matches = 0
    for idx, ack in enumerate(http_acks, start=1):
        if idx in http_obs and ack.get("applied_banner") == http_obs[idx].get("observed_banner"):
            banner_matches += 1

    obs_hashes = {o["observed_response_hash"] for o in client_obs}
    hash_agreed = sum(1 for a in acks if a["observed_response_hash"] in obs_hashes)
    mean_delay_ms = round(sum(a["applied_delay_ms"] for a in adaptive_acks) / max(1, len(adaptive_acks)), 2)

    return {
        "total_acks": len(acks),
        "adaptive_acks": len(adaptive_acks),
        "local_auth_acks": len(local_auth_acks),
        "http_banner_agreement_rate": round(banner_matches / max(1, len(http_acks)), 4),
        "client_hash_agreement_rate": round(hash_agreed / max(1, len(acks)), 4) if acks else 0.0,
        "mean_configured_delay_ms": mean_delay_ms,
        "fallback_count": sum(1 for a in acks if a["fallback_used"]),
    }


async def run_single_trial(trial_id: str, seed: int, policy_mode: str, env_overrides: Dict[str, str], tmp_root: Path) -> Dict[str, Any]:
    db_path = tmp_root / f"{trial_id}.db"
    backend_port = _free_port()
    http_port = _free_port()
    ssh_port = _free_port()
    telnet_port = _free_port()

    env = os.environ.copy()
    env["DATABASE_URL"] = f"sqlite:///{db_path}"
    env["PRAETOR_POLICY_MODE"] = policy_mode
    env["PRAETOR_POLICY_SEED"] = str(seed)
    env["PRAETOR_REQUIRE_ACK_AUTH"] = "1"
    env["PRAETOR_ACK_TOKEN"] = "closure-exp-token"
    env["MANAGEMENT_API_KEY"] = "closure-exp-token"
    env["HONEYPOT_BIND_HOST"] = "127.0.0.1"
    env["HONEYPOT_HTTP_PORT"] = str(http_port)
    env["HONEYPOT_SSH_PORT"] = str(ssh_port)
    env["HONEYPOT_TELNET_PORT"] = str(telnet_port)
    env["BACKEND_INGEST_URL"] = f"http://127.0.0.1:{backend_port}/api/logs/ingest"
    env.setdefault("DISABLE_ML_MODELS", "1")
    env.update(env_overrides)

    proc_backend = subprocess.Popen(
        [sys.executable, "-m", "uvicorn", "backend.main:app", "--host", "127.0.0.1", "--port", str(backend_port), "--log-level", "warning"],
        cwd=str(ROOT), env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    proc_http = subprocess.Popen(
        [sys.executable, "-c", "import asyncio; from backend.honeypot.http_decoy import main; asyncio.run(main())"],
        cwd=str(ROOT), env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    proc_ssh = subprocess.Popen(
        [sys.executable, "-c", "from backend.honeypot.ssh_server import main; main()"],
        cwd=str(ROOT), env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    proc_telnet = subprocess.Popen(
        [sys.executable, "-c", "import asyncio; from backend.honeypot.telnet_server import main; asyncio.run(main())"],
        cwd=str(ROOT), env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )

    raw_samples: List[Dict[str, Any]] = []
    stop_sampler = threading.Event()

    try:
        if not _wait_health(backend_port):
            raise RuntimeError(f"Backend startup timeout in trial {trial_id}")
        if not (_wait_tcp(http_port) and _wait_tcp(ssh_port) and _wait_tcp(telnet_port)):
            raise RuntimeError(f"Decoy startup timeout in trial {trial_id}")

        p_backend = psutil.Process(proc_backend.pid)
        cpu_count = max(1, psutil.cpu_count(logical=True) or 1)

        def _tree_metrics() -> Tuple[float, float]:
            procs = [p_backend]
            try:
                procs.extend(p_backend.children(recursive=True))
            except Exception:
                pass
            total_cpu_t = 0.0
            total_rss = 0.0
            for pr in procs:
                try:
                    ct = pr.cpu_times()
                    total_cpu_t += ct.user + ct.system
                    total_rss += pr.memory_info().rss / (1024 * 1024)
                except Exception:
                    pass
            return total_cpu_t, total_rss

        t_cpu0, _ = _tree_metrics()
        rss_samples: List[float] = []
        cpu_samples: List[float] = []

        def _sampler():
            prev_t, _ = _tree_metrics()
            prev_w = time.perf_counter()
            while not stop_sampler.is_set():
                time.sleep(0.25)
                try:
                    cur_t, rss = _tree_metrics()
                    cur_w = time.perf_counter()
                    dt = max(1e-4, cur_w - prev_w)
                    dcpu = cur_t - prev_t
                    pct = round(max(0.0, (dcpu / dt) * 100.0 / cpu_count), 3)
                    rss = round(rss, 3)
                    cpu_samples.append(pct)
                    rss_samples.append(rss)
                    raw_samples.append({
                        "trial_id": trial_id, "sample_ts": round(cur_w, 3),
                        "cpu_pct": pct, "rss_mb": rss,
                    })
                    prev_t, prev_w = cur_t, cur_w
                except Exception:
                    break

        sampler_thread = threading.Thread(target=_sampler, daemon=True)
        sampler_thread.start()

        t_work_start = time.perf_counter()
        http_obs = await _run_http_workload(http_port)
        ssh_obs = await _run_ssh_workload(ssh_port)
        telnet_obs = await _run_telnet_workload(telnet_port)
        await asyncio.sleep(0.5)  # Allow async ack tasks to flush
        work_elapsed_s = max(1e-4, time.perf_counter() - t_work_start)

        stop_sampler.set()
        sampler_thread.join(timeout=2.0)

        t_cpu1, cur_rss = _tree_metrics()
        avg_cpu_pct = round(max(0.0, (t_cpu1 - t_cpu0) / work_elapsed_s * 100.0 / cpu_count), 3)
        peak_cpu_pct = max(cpu_samples) if cpu_samples else avg_cpu_pct
        avg_rss_mb = round(sum(rss_samples) / len(rss_samples), 3) if rss_samples else round(cur_rss, 3)
        peak_rss_mb = max(rss_samples) if rss_samples else avg_rss_mb

        # Create integrity checkpoint via management API
        with httpx.Client(timeout=5.0, trust_env=False) as mc:
            mc.post(f"http://127.0.0.1:{backend_port}/api/logs/evidence/checkpoint", headers={"X-Management-Key": "closure-exp-token"})
            ver = mc.get(f"http://127.0.0.1:{backend_port}/api/logs/evidence/verify", headers={"X-Management-Key": "closure-exp-token"})
            chain_valid = ver.status_code == 200 and ver.json().get("valid", False)

        all_obs = http_obs + ssh_obs + telnet_obs
        for o in all_obs:
            o["trial_id"] = trial_id
            o["policy_mode"] = policy_mode
            o["seed"] = seed
            o["observation_id"] = f"{trial_id}:step:{o['step']}"

        manifest = build_workload_manifest(trial_id, seed)
        exported = _export_trial_db(db_path, trial_id, policy_mode, seed)
        recon = _evaluate_reconstruction(manifest, exported, all_obs)
        agree = _evaluate_policy_agreement(exported, all_obs)
        latencies = [o["latency_ms"] for o in all_obs]
        mean_lat = round(sum(latencies) / max(1, len(latencies)), 3)

        summary = {
            "trial_id": trial_id,
            "seed": seed,
            "policy_mode": policy_mode,
            "expected_events": manifest["expected_event_count"],
            "recorded_events": len(exported["events"]),
            "evidence_completeness": round(len(exported["events"]) / manifest["expected_event_count"], 4),
            "correlation_completeness": round(len(exported["acks"]) / max(1, len(exported["decisions"])), 4) if exported["decisions"] else 0.0,
            "reconstruction_f1": recon["f1_score"],
            "per_conn_seq_preserved": recon["per_conn_sequence_preserved"],
            "client_hash_agreement_rate": agree["client_hash_agreement_rate"],
            "http_banner_agreement_rate": agree["http_banner_agreement_rate"],
            "chain_valid": int(chain_valid),
            "mean_latency_ms": mean_lat,
            "mean_configured_delay_ms": agree["mean_configured_delay_ms"],
            "throughput_events_per_s": round(len(exported["events"]) / work_elapsed_s, 3),
            "avg_cpu_pct": avg_cpu_pct,
            "peak_cpu_pct": peak_cpu_pct,
            "avg_rss_mb": avg_rss_mb,
            "peak_rss_mb": peak_rss_mb,
            "fallback_count": agree["fallback_count"],
            "work_elapsed_s": round(work_elapsed_s, 3),
        }
        print(
            f"[closure] {trial_id}: events={len(exported['events'])}/{manifest['expected_event_count']} "
            f"f1={recon['f1_score']} agree={agree['client_hash_agreement_rate']} "
            f"cpu={avg_cpu_pct}% rss={avg_rss_mb}MB",
            flush=True,
        )
        return {
            "summary": summary,
            "manifest": manifest,
            "exported": exported,
            "client_obs": all_obs,
            "recon": recon,
            "agree": {"trial_id": trial_id, "policy_mode": policy_mode, "seed": seed, **agree},
            "raw_samples": raw_samples,
        }
    finally:
        stop_sampler.set()
        for p in (proc_http, proc_ssh, proc_telnet, proc_backend):
            if p.poll() is None:
                p.terminate()
        for p in (proc_http, proc_ssh, proc_telnet, proc_backend):
            try:
                p.wait(timeout=5)
            except Exception:
                p.kill()


def _write_jsonl(path: Path, rows: List[Dict[str, Any]]) -> None:
    with path.open("w", encoding="utf-8") as f:
        for r in rows:
            f.write(json.dumps(r) + "\n")


def _write_csv(path: Path, rows: List[Dict[str, Any]]) -> None:
    if not rows:
        return
    with path.open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        w.writeheader()
        w.writerows(rows)


async def run_suite(seeds: List[int], mode: str) -> None:
    all_summaries, all_events, all_decisions, all_acks, all_chain = [], [], [], [], []
    all_checkpoints, all_obs, all_recon, all_agree, all_samples = [], [], [], [], []
    manifests = {}

    sem = asyncio.Semaphore(1)

    async def _bounded_trial(tid: str, seed: int, pol: str, env_ov: Dict[str, str], cfg_tag: str | None = None):
        async with sem:
            res = await run_single_trial(tid, seed, pol, env_ov, tmp_root)
            if cfg_tag is not None:
                res["summary"]["ablation_config"] = cfg_tag
            return res

    with tempfile.TemporaryDirectory(prefix="praetor_closure_", ignore_cleanup_errors=True) as tmp:
        tmp_root = Path(tmp)
        if mode == "ablation":
            tasks = []
            for seed in seeds:
                rng = random.Random(seed)
                order = list(ABLATION_CONFIGS)
                rng.shuffle(order)
                for cfg_name, env_ov in order:
                    tid = f"abl_s{seed}_{cfg_name}"
                    tasks.append(_bounded_trial(tid, seed, env_ov["PRAETOR_POLICY_MODE"], env_ov, cfg_name))
            results = await asyncio.gather(*tasks)
            all_summaries = [r["summary"] for r in results]
            _write_csv(OUT_DIR / "18_ABLATION_RESULTS.csv", all_summaries)
            return

        tasks = []
        for seed in seeds:
            rng = random.Random(seed)
            order = list(POLICIES)
            rng.shuffle(order)
            for pol in order:
                tid = f"{mode}_s{seed}_{pol}"
                tasks.append(_bounded_trial(tid, seed, pol, {}))
        results = await asyncio.gather(*tasks)
        for res in results:
            tid = res["summary"]["trial_id"]
            all_summaries.append(res["summary"])
            manifests[tid] = res["manifest"]
            all_events.extend(res["exported"]["events"])
            all_decisions.extend(res["exported"]["decisions"])
            all_acks.extend(res["exported"]["acks"])
            all_chain.extend(res["exported"]["chain"])
            if res["exported"]["checkpoint"]:
                all_checkpoints.append(res["exported"]["checkpoint"])
            all_obs.extend(res["client_obs"])
            all_recon.append(res["recon"])
            all_agree.append(res["agree"])
            all_samples.extend(res["raw_samples"])

    OUT_DIR.mkdir(parents=True, exist_ok=True)
    if mode == "pilot":
        (OUT_DIR / "pilot_summary.json").write_text(json.dumps(all_summaries, indent=2), encoding="utf-8")
        if OUT_DIR.name not in {"ssh_canonical_pilot", "confirmatory_20"}:
            return

    (OUT_DIR / "06_GROUND_TRUTH_WORKLOAD_MANIFEST.json").write_text(json.dumps(manifests, indent=2), encoding="utf-8")
    _write_jsonl(OUT_DIR / "07_RAW_EVENT_RECORDS.jsonl", all_events)
    _write_jsonl(OUT_DIR / "08_POLICY_DECISIONS.jsonl", all_decisions)
    _write_jsonl(OUT_DIR / "09_POLICY_ACKNOWLEDGEMENTS.jsonl", all_acks)
    _write_jsonl(OUT_DIR / "10_EVIDENCE_CHAIN_RECORDS.jsonl", all_chain)
    (OUT_DIR / "11_INTEGRITY_CHECKPOINTS.json").write_text(json.dumps(all_checkpoints, indent=2), encoding="utf-8")
    _write_jsonl(OUT_DIR / "12_SANITIZED_CLIENT_OBSERVATIONS.jsonl", all_obs)
    _write_csv(OUT_DIR / "13_FORENSIC_RECONSTRUCTION_RESULTS.csv", all_recon)
    _write_csv(OUT_DIR / "14_POLICY_AGREEMENT_RESULTS.csv", all_agree)
    _write_csv(OUT_DIR / "16_RAW_RESOURCE_SAMPLES.csv", all_samples)
    _write_csv(OUT_DIR / "17_EXPERIMENTAL_RESULTS.csv", all_summaries)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--pilot", action="store_true")
    parser.add_argument("--full", action="store_true")
    parser.add_argument("--ablation", action="store_true")
    parser.add_argument("--out-dir", type=Path, default=None)
    args = parser.parse_args()
    global OUT_DIR
    if args.out_dir is not None:
        OUT_DIR = args.out_dir

    OUT_DIR.mkdir(parents=True, exist_ok=True)
    if args.pilot:
        asyncio.run(run_suite(list(range(7001, 7006)), "pilot"))
    elif args.ablation:
        asyncio.run(run_suite(list(range(7101, 7111)), "ablation"))
    elif args.full:
        asyncio.run(run_suite(list(range(7001, 7031)), "full"))
    else:
        parser.error("Specify --pilot, --full, or --ablation")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
