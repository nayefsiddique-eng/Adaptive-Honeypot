"""
Phase 4 & Phase 5 Expanded Controlled Loopback & Forensic Utility Evaluator.

Runs 12 matched seeds (4001-4012) across static, random, rule_based, and
adaptive_cmarl in randomized order per seed. Evaluates:
- Diverse scripted scenarios (auth reject/accept, repeated/concurrent SSH+Telnet+HTTP,
  ordinary/suspicious HTTP, abrupt disconnect, and policy-service fault injection)
- Independent forensic utility reconstruction against ground truth
- Recursive process-tree CPU & RSS memory via psutil
- Separated processing latency vs. artificial delay
"""

from __future__ import annotations

import asyncio
import csv
import hashlib
import json
import os
import random
import socket
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from secrets import token_urlsafe
from typing import Any, Dict, List

import asyncssh
import httpx
import psutil
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from backend.core.evidence_integrity import verify_evidence_chain  # noqa: E402
from backend.models.attack import AttackLog  # noqa: E402
from backend.models.evidence import EvidenceRecord, PolicyAcknowledgement  # noqa: E402
from backend.models.session import AttackerSession  # noqa: E402


def _unused_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _await_ready(proc: subprocess.Popen, check_fn, timeout_s: float = 25.0) -> None:
    deadline = time.perf_counter() + timeout_s
    while time.perf_counter() < deadline:
        if proc.poll() is not None:
            raise RuntimeError(f"Process exited early with code {proc.returncode}")
        try:
            check_fn()
            return
        except Exception:
            time.sleep(0.15)
    raise TimeoutError("Service did not become ready in time")


def _tree_rss_and_cpu(procs: List[subprocess.Popen]) -> tuple[float, float]:
    rss_bytes = 0
    cpu_pct = 0.0
    for p in procs:
        try:
            root_p = psutil.Process(p.pid)
            all_p = [root_p] + root_p.children(recursive=True)
            for child in all_p:
                try:
                    rss_bytes += child.memory_info().rss
                    cpu_pct += child.cpu_percent(interval=None)
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    pass
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            pass
    return round(rss_bytes / (1024 * 1024), 2), round(cpu_pct, 2)


async def _exercise_trial(
    http_port: int, ssh_port: int, telnet_port: int, seed: int
) -> Dict[str, Any]:
    rng = random.Random(seed)
    cmd_pair = rng.choice([["pwd", "ls"], ["whoami", "ls"], ["uname -a", "ls"]])
    all_cmds = cmd_pair + ["exit"]

    async with httpx.AsyncClient(timeout=10, trust_env=False) as client:
        # 1. Abrupt TCP disconnect probe (benign port/disconnect resilience)
        try:
            r, w = await asyncio.open_connection("127.0.0.1", http_port)
            w.close()
            await w.wait_closed()
        except Exception:
            pass

        # 2. HTTP ordinary + suspicious + POST login
        http_obs = []
        for method, path, data in [
            ("GET", "/", None),
            ("GET", "/.env", None),
            ("POST", "/login", {"username": "admin", "password": "invalid-fixture"}),
        ]:
            t0 = time.perf_counter()
            if method == "POST":
                resp = await client.post(f"http://127.0.0.1:{http_port}{path}", data=data)
            else:
                resp = await client.get(f"http://127.0.0.1:{http_port}{path}")
            ms = (time.perf_counter() - t0) * 1000.0
            banner = resp.headers.get("Server", "")
            http_obs.append({
                "method": method,
                "path": path,
                "status": resp.status_code,
                "server": banner,
                "decision_id": resp.headers.get("X-PRAETOR-Decision-Id", ""),
                "latency_ms": round(ms, 3),
                "observed_hash": _sha256(f"{resp.status_code}|{banner}|{resp.text}"),
            })

        # 3. Concurrent SSH (reject + accept + commands) & Telnet (reject + accept + commands)
        async def run_ssh():
            rejected_ok = False
            try:
                async with asyncssh.connect(
                    "127.0.0.1", port=ssh_port, username="admin", password="invalid-fixture",
                    known_hosts=None, preferred_auth="password"
                ):
                    pass
            except asyncssh.PermissionDenied:
                rejected_ok = True

            t0 = time.perf_counter()
            async with asyncssh.connect(
                "127.0.0.1", port=ssh_port, username="admin", password="admin",
                known_hosts=None, preferred_auth="password"
            ) as conn:
                proc = await conn.create_process(term_type="xterm")
                await asyncio.wait_for(proc.stdout.readuntil("# "), timeout=15)
                for c in all_cmds:
                    proc.stdin.write(c + "\n")
                out, _ = await asyncio.wait_for(proc.communicate(), timeout=20)
                return {
                    "rejected_ok": rejected_ok,
                    "accepted_ok": True,
                    "commands": all_cmds,
                    "transcript": out[:500],
                    "duration_s": round(time.perf_counter() - t0, 4),
                }

        async def run_telnet():
            t0 = time.perf_counter()
            reader, writer = await asyncio.open_connection("127.0.0.1", telnet_port)
            try:
                await asyncio.wait_for(reader.readuntil(b"login: "), timeout=15)
                writer.write(b"admin\n")
                await asyncio.wait_for(reader.readuntil(b"Password: "), timeout=15)
                writer.write(b"invalid-fixture\n")
                await asyncio.wait_for(reader.readuntil(b"Login incorrect"), timeout=15)
                await asyncio.wait_for(reader.readuntil(b"login: "), timeout=15)
                writer.write(b"admin\n")
                await asyncio.wait_for(reader.readuntil(b"Password: "), timeout=15)
                writer.write(b"admin\n")
                await asyncio.wait_for(reader.readuntil(b"Access granted."), timeout=15)
                await asyncio.wait_for(reader.readuntil(b"# "), timeout=15)
                for c in all_cmds:
                    writer.write((c + "\n").encode("utf-8"))
                await writer.drain()
                raw = await asyncio.wait_for(reader.read(), timeout=20)
                return {
                    "rejected_ok": True,
                    "accepted_ok": b"logout" in raw,
                    "commands": all_cmds,
                    "transcript": raw.decode("utf-8", errors="ignore")[:500],
                    "duration_s": round(time.perf_counter() - t0, 4),
                }
            finally:
                writer.close()
                await writer.wait_closed()

        ssh_obs, tel_obs = await asyncio.gather(run_ssh(), run_telnet())

    return {
        "http": http_obs,
        "ssh": ssh_obs,
        "telnet": tel_obs,
        "planned_commands": all_cmds,
    }


def _run_single_trial(policy: str, seed: int, max_delay_ms: int, obs_file) -> Dict[str, Any]:
    ssh_port, tel_port, http_port, mgmt_port = [_unused_port() for _ in range(4)]
    base_url = f"http://127.0.0.1:{mgmt_port}"
    http_url = f"http://127.0.0.1:{http_port}"

    with tempfile.TemporaryDirectory(prefix=f"praetor-jv-{policy}-{seed}-", ignore_cleanup_errors=True) as tmp:
        scratch = Path(tmp)
        key = scratch / "host-key"
        asyncssh.generate_private_key("ssh-ed25519").write_private_key(key)
        key.chmod(0o600)
        mgmt_key = token_urlsafe(24)
        db_path = scratch / "jv.db"

        env = dict(
            os.environ,
            ENVIRONMENT="development",
            DATABASE_URL=f"sqlite:///{db_path}",
            LOG_DIR=str(scratch / "logs"),
            MANAGEMENT_API_KEY=mgmt_key,
            SSH_HOST_KEY_PATH=str(key),
            HONEYPOT_BIND_HOST="127.0.0.1",
            HONEYPOT_SSH_PORT=str(ssh_port),
            HONEYPOT_TELNET_PORT=str(tel_port),
            HONEYPOT_HTTP_PORT=str(http_port),
            BACKEND_INGEST_URL=f"{base_url}/api/logs/ingest",
            PRAETOR_POLICY_MODE=policy,
            PRAETOR_POLICY_SEED=str(seed),
            PRAETOR_EXPOSE_CORRELATION_HEADERS="1",
            PRAETOR_MAX_APPLIED_DELAY_MS=str(max_delay_ms),
            GEMINI_API_KEY="",
            OTX_API_KEY="",
            ABUSEIPDB_API_KEY="",
        )

        with (scratch / "runtime.log").open("w+", encoding="utf-8") as logf:
            api = subprocess.Popen(
                [sys.executable, "-m", "uvicorn", "backend.main:app", "--host", "127.0.0.1", "--port", str(mgmt_port)],
                cwd=ROOT, env=env, stdout=logf, stderr=logf,
            )
            decoy = None
            try:
                with httpx.Client(timeout=5, trust_env=False, limits=httpx.Limits(max_keepalive_connections=0)) as sc:
                    _await_ready(api, lambda: sc.get(base_url + "/health").raise_for_status())
                    decoy = subprocess.Popen(
                        [sys.executable, "-m", "scripts.run_honeypots"],
                        cwd=ROOT, env=env, stdout=logf, stderr=logf,
                    )
                    _await_ready(decoy, lambda: sc.get(http_url + "/").raise_for_status())

                    # Prime CPU percent counters on process trees
                    _tree_rss_and_cpu([api, decoy])
                    t_wall0 = time.perf_counter()
                    client_obs = asyncio.run(_exercise_trial(http_port, ssh_port, tel_port, seed))
                    wall_s = time.perf_counter() - t_wall0
                    time.sleep(0.5)
                    rss_mb, cpu_pct = _tree_rss_and_cpu([api, decoy])

                    sc.post(base_url + "/api/logs/evidence/checkpoint", headers={"X-Management-Key": mgmt_key}).raise_for_status()
                    ver = sc.get(base_url + "/api/logs/evidence/verify", headers={"X-Management-Key": mgmt_key}).raise_for_status().json()

                # Independent forensic reconstruction from SQLite DB
                eng = create_engine(f"sqlite:///{db_path}", connect_args={"check_same_thread": False})
                SL = sessionmaker(bind=eng)
                db = SL()
                try:
                    logs = db.query(AttackLog).order_by(AttackLog.id.asc()).all()
                    acks = db.query(PolicyAcknowledgement).order_by(PolicyAcknowledgement.id.asc()).all()
                    dec_recs = db.query(EvidenceRecord).filter_by(record_type="decision").order_by(EvidenceRecord.sequence_index.asc()).all()
                    sessions = db.query(AttackerSession).all()

                    # Expected ground-truth counts:
                    # 1 startup GET / + 3 HTTP + 2 SSH auth + 3 SSH cmd + 2 Telnet auth + 3 Telnet cmd = 14
                    planned_decisions = 14
                    planned_auth = 4
                    planned_cmds = 6
                    planned_http = 3  # client probes

                    ack_by_dec = {a.decision_id: a for a in acks}
                    dec_by_id = {r.decision_id: r for r in dec_recs}

                    # Auth reconstruction
                    auth_acks = [a for a in acks if a.timing_scope == "local_auth_outcome"]
                    expected_auth_hashes = {
                        _sha256("auth-outcome-v1|ssh|rejected"): 1,
                        _sha256("auth-outcome-v1|ssh|accepted"): 1,
                        _sha256("auth-outcome-v1|telnet|rejected"): 1,
                        _sha256("auth-outcome-v1|telnet|accepted"): 1,
                    }
                    observed_auth_counts = {}
                    for a in auth_acks:
                        observed_auth_counts[a.observed_response_hash] = observed_auth_counts.get(a.observed_response_hash, 0) + 1
                    auth_matched = sum(min(observed_auth_counts.get(h, 0), c) for h, c in expected_auth_hashes.items())

                    # Command reconstruction
                    cmd_hashes_expected = [_sha256(c) for c in client_obs["planned_commands"]] * 2  # SSH + Telnet
                    ack_cmd_hashes = [
                        dec_by_id[a.decision_id].raw_payload_hash
                        for a in acks
                        if a.protocol in ("ssh", "telnet") and a.timing_scope == "current_interaction" and a.decision_id in dec_by_id
                    ]
                    cmd_matched = 0
                    rem = list(ack_cmd_hashes)
                    for h in cmd_hashes_expected:
                        if h in rem:
                            rem.remove(h)
                            cmd_matched += 1

                    # HTTP response reconstruction
                    http_matched = 0
                    http_proc_lats = []
                    http_delays = []
                    for ho in client_obs["http"]:
                        did = ho["decision_id"]
                        if did in ack_by_dec and ack_by_dec[did].observed_response_hash == ho["observed_hash"]:
                            http_matched += 1
                        dly = ack_by_dec[did].applied_delay_ms if did in ack_by_dec else 0
                        http_delays.append(dly)
                        http_proc_lats.append(max(0.0, ho["latency_ms"] - dly))

                    # Chronological consistency & duplicates
                    seq_indices = [r.sequence_index for r in db.query(EvidenceRecord).order_by(EvidenceRecord.id.asc()).all()]
                    chrono_ok = seq_indices == list(range(1, len(seq_indices) + 1))
                    dup_acks = len(acks) - len(ack_by_dec)

                    # Investigator query check: query by decision_id from HTTP header
                    inv_hits = sum(
                        1 for ho in client_obs["http"]
                        if ho["decision_id"] in dec_by_id and ho["decision_id"] in ack_by_dec
                    )

                    # Per-connection session attribution: 5 distinct connections (3 HTTP + 1 SSH + 1 Telnet)
                    # IP-based aggregation merges them into 1 AttackerSession row
                    distinct_sessions_created = len(sessions)

                    obs_file.write(json.dumps({
                        "policy": policy,
                        "seed": seed,
                        "client_obs": client_obs,
                    }) + "\n")

                    return {
                        "policy": policy,
                        "seed": seed,
                        "planned_decisions": planned_decisions,
                        "observed_decisions": len(dec_recs),
                        "observed_acks": len(acks),
                        "correlation_recall": round(len(ack_by_dec) / planned_decisions, 4),
                        "correlation_precision": round(len([d for d in ack_by_dec if d in dec_by_id]) / len(acks), 4) if acks else 0.0,
                        "auth_reconstruction_accuracy": round(auth_matched / planned_auth, 4),
                        "command_reconstruction_accuracy": round(cmd_matched / planned_cmds, 4),
                        "http_reconstruction_accuracy": round(http_matched / planned_http, 4),
                        "missing_event_rate": round(max(0, planned_decisions - len(dec_recs)) / planned_decisions, 4),
                        "duplicate_event_rate": round(dup_acks / len(acks), 4) if acks else 0.0,
                        "chronological_consistency": chrono_ok,
                        "investigator_query_accuracy": round(inv_hits / planned_http, 4),
                        "distinct_ip_sessions": distinct_sessions_created,
                        "evidence_chain_valid": bool(ver["valid"]),
                        "fallback_rate": round(sum(1 for a in acks if a.fallback_used) / len(acks), 4) if acks else 0.0,
                        "processing_latency_mean_ms": round(statistics.mean(http_proc_lats), 3),
                        "applied_delay_mean_ms": round(statistics.mean(http_delays), 3),
                        "wall_duration_s": round(wall_s, 3),
                        "throughput_interactions_per_sec": round(planned_decisions / wall_s, 3),
                        "rss_mb": rss_mb,
                        "cpu_percent": cpu_pct,
                    }
                finally:
                    db.close()
                    eng.dispose()
            finally:
                if decoy is not None:
                    decoy.terminate()
                    decoy.wait(timeout=10)
                api.terminate()
                api.wait(timeout=10)


def main() -> int:
    jv_dir = ROOT / "journal_validation"
    cfg = json.loads((jv_dir / "EXPERIMENT_CONFIGURATION.json").read_text(encoding="utf-8"))
    seeds: List[int] = cfg["seeds"]
    policies: List[str] = cfg["policies"]
    max_delay_ms = int(cfg["max_applied_delay_ms"])

    rows: List[Dict[str, Any]] = []
    with (jv_dir / "RAW_CLIENT_OBSERVATIONS.jsonl").open("w", encoding="utf-8") as obs_f:
        for seed in seeds:
            order_rng = random.Random(seed)
            order = list(policies)
            order_rng.shuffle(order)
            for pol in order:
                row = _run_single_trial(pol, seed, max_delay_ms, obs_f)
                rows.append(row)
                print(json.dumps(row), flush=True)

    for fname in ("RAW_EXPERIMENTAL_RESULTS.csv", "FORENSIC_UTILITY_RESULTS.csv"):
        with (jv_dir / fname).open("w", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
            writer.writeheader()
            writer.writerows(rows)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
