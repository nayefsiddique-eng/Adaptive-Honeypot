"""
Phase 2, 3 & 5 Controlled 30-Block Evaluation & Complete Forensic Evidence Exporter.

Executes 30 matched seed blocks (5001-5030) x 4 PRAETOR configurations
(static, random, rule_based, adaptive_cmarl) in randomized order per block.
Exports all underlying DB evidence records (04..09) + trial metrics (10_EXPERIMENTAL_RESULTS.csv)
and runs event-level forensic reconstruction + negative controls (12_FORENSIC_RECONSTRUCTION_REPORT.md).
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

from backend.core.evidence_integrity import create_checkpoint  # noqa: E402
from backend.models.attack import AttackLog  # noqa: E402
from backend.models.evidence import EvidenceRecord, PolicyAcknowledgement  # noqa: E402
from scripts.evaluate_event_reconstruction import (  # noqa: E402
    evaluate_trial_reconstruction,
    run_negative_controls,
)
from scripts.verify_exported_evidence import canonical_json, sha256_text  # noqa: E402


def _unused_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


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


def _sample_resources(procs: List[subprocess.Popen]) -> tuple[float, float]:
    rss_bytes = 0
    cpu_pct = 0.0
    for p in procs:
        try:
            rp = psutil.Process(p.pid)
            for c in [rp] + rp.children(recursive=True):
                try:
                    rss_bytes += c.memory_info().rss
                    cpu_pct += c.cpu_percent(interval=None)
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    pass
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            pass
    return round(rss_bytes / (1024 * 1024), 2), round(cpu_pct, 2)


async def _run_workload(http_port: int, ssh_port: int, tel_port: int, seed: int) -> Dict[str, Any]:
    rng = random.Random(seed)
    cmd = rng.choice(["pwd", "whoami", "uname -a"])
    cmds = [cmd, "ls", "exit"]

    async with httpx.AsyncClient(timeout=10, trust_env=False) as client:
        # 1. HTTP requests (ordinary + suspicious)
        http_obs = []
        for path in ["/", "/.env"]:
            t0 = time.perf_counter()
            r = await client.get(f"http://127.0.0.1:{http_port}{path}")
            ms = (time.perf_counter() - t0) * 1000.0
            banner = r.headers.get("Server", "")
            http_obs.append({
                "protocol": "http",
                "path": path,
                "status": r.status_code,
                "server_header": banner,
                "decision_id": r.headers.get("X-PRAETOR-Decision-Id", ""),
                "latency_ms": round(ms, 3),
                "observed_hash": sha256_text(f"{r.status_code}|{banner}|{r.text}"),
            })

        # 2. SSH (reject + accept + commands)
        async def run_ssh():
            try:
                async with asyncssh.connect(
                    "127.0.0.1", port=ssh_port, username="admin", password="invalid-fixture",
                    known_hosts=None, preferred_auth="password"
                ):
                    pass
            except asyncssh.PermissionDenied:
                pass
            async with asyncssh.connect(
                "127.0.0.1", port=ssh_port, username="admin", password="admin",
                known_hosts=None, preferred_auth="password"
            ) as conn:
                proc = await conn.create_process(term_type="xterm")
                await asyncio.wait_for(proc.stdout.readuntil("# "), timeout=15)
                for c in cmds:
                    proc.stdin.write(c + "\n")
                out, _ = await asyncio.wait_for(proc.communicate(), timeout=20)
                return out[:300]

        # 3. Telnet (reject + accept + commands)
        async def run_tel():
            reader, writer = await asyncio.open_connection("127.0.0.1", tel_port)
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
                for c in cmds:
                    writer.write((c + "\n").encode("utf-8"))
                await writer.drain()
                raw = await asyncio.wait_for(reader.read(), timeout=20)
                return raw.decode("utf-8", errors="ignore")[:300]
            finally:
                writer.close()
                await writer.wait_closed()

        ssh_tr, tel_tr = await asyncio.gather(run_ssh(), run_tel())

    return {"http": http_obs, "cmds": cmds, "ssh_transcript": ssh_tr, "telnet_transcript": tel_tr}


def _run_trial(
    policy: str,
    seed: int,
    files: Dict[str, Any],
    checkpoints_out: List[Dict[str, Any]],
) -> tuple[Dict[str, Any], Dict[str, Any]]:
    trial_id = f"{policy}_{seed}"
    ssh_p, tel_p, http_p, mgmt_p = [_unused_port() for _ in range(4)]
    base_url = f"http://127.0.0.1:{mgmt_p}"
    http_url = f"http://127.0.0.1:{http_p}"

    with tempfile.TemporaryDirectory(prefix=f"praetor-b30-{trial_id}-", ignore_cleanup_errors=True) as tmp:
        scratch = Path(tmp)
        key = scratch / "host-key"
        asyncssh.generate_private_key("ssh-ed25519").write_private_key(key)
        key.chmod(0o600)
        mgmt_key = token_urlsafe(24)
        db_path = scratch / "trial.db"

        env = dict(
            os.environ,
            ENVIRONMENT="development",
            DATABASE_URL=f"sqlite:///{db_path}",
            LOG_DIR=str(scratch / "logs"),
            MANAGEMENT_API_KEY=mgmt_key,
            SSH_HOST_KEY_PATH=str(key),
            HONEYPOT_BIND_HOST="127.0.0.1",
            HONEYPOT_SSH_PORT=str(ssh_p),
            HONEYPOT_TELNET_PORT=str(tel_p),
            HONEYPOT_HTTP_PORT=str(http_p),
            BACKEND_INGEST_URL=f"{base_url}/api/logs/ingest",
            PRAETOR_POLICY_MODE=policy,
            PRAETOR_POLICY_SEED=str(seed),
            PRAETOR_EXPOSE_CORRELATION_HEADERS="1",
            PRAETOR_MAX_APPLIED_DELAY_MS="100",
            GEMINI_API_KEY="", OTX_API_KEY="", ABUSEIPDB_API_KEY="",
        )

        with (scratch / "run.log").open("w+", encoding="utf-8") as logf:
            api = subprocess.Popen(
                [sys.executable, "-m", "uvicorn", "backend.main:app", "--host", "127.0.0.1", "--port", str(mgmt_p)],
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

                    # Prime psutil counters AFTER startup
                    rss0, _ = _sample_resources([api, decoy])
                    t_steady0 = time.perf_counter()
                    workload = asyncio.run(_run_workload(http_p, ssh_p, tel_p, seed))
                    steady_s = time.perf_counter() - t_steady0
                    time.sleep(0.4)
                    rss1, cpu1 = _sample_resources([api, decoy])

                eng = create_engine(f"sqlite:///{db_path}", connect_args={"check_same_thread": False})
                SL = sessionmaker(bind=eng)
                db = SL()
                try:
                    cp = create_checkpoint(db)
                    logs = db.query(AttackLog).order_by(AttackLog.id.asc()).all()
                    acks = db.query(PolicyAcknowledgement).order_by(PolicyAcknowledgement.id.asc()).all()
                    chain_recs = db.query(EvidenceRecord).order_by(EvidenceRecord.sequence_index.asc()).all()
                    dec_recs = [r for r in chain_recs if r.record_type == "decision"]

                    ev_list = []
                    for l in logs:
                        rec = {
                            "trial_id": trial_id,
                            "policy": policy,
                            "seed": seed,
                            "event_id": l.id,
                            "session_id": l.session_id,
                            "protocol": l.protocol.lower(),
                            "port": l.port,
                            "attack_type": l.attack_type,
                            "raw_payload_hash": sha256_text(l.raw_payload or ""),
                            "timestamp": l.timestamp.isoformat() if l.timestamp else "",
                        }
                        ev_list.append(rec)
                        files["events"].write(json.dumps(rec) + "\n")

                    dec_list = []
                    for d in dec_recs:
                        rec = {
                            "trial_id": trial_id,
                            "decision_id": d.decision_id,
                            "event_id": d.event_id,
                            "session_id": d.session_id,
                            "protocol": d.protocol,
                            "raw_payload_hash": d.raw_payload_hash,
                            "applied_policy_hash": d.applied_policy_hash,
                        }
                        dec_list.append(rec)
                        files["decisions"].write(json.dumps(rec) + "\n")

                    ack_list = []
                    for a in acks:
                        rec = {
                            "trial_id": trial_id,
                            "decision_id": a.decision_id,
                            "event_id": a.event_id,
                            "session_id": a.session_id,
                            "protocol": a.protocol,
                            "applied_profile": a.applied_profile,
                            "applied_level": a.applied_level,
                            "applied_delay_ms": a.applied_delay_ms,
                            "applied_banner": a.applied_banner,
                            "applied_decoy_files": a.applied_decoy_files,
                            "fallback_used": a.fallback_used,
                            "observed_response_hash": a.observed_response_hash,
                            "timing_scope": a.timing_scope,
                        }
                        ack_list.append(rec)
                        files["acks"].write(json.dumps(rec) + "\n")

                    chain_list = []
                    for c in chain_recs:
                        rec = {
                            "trial_id": trial_id,
                            "sequence_index": c.sequence_index,
                            "record_type": c.record_type,
                            "event_id": c.event_id,
                            "session_id": c.session_id,
                            "decision_id": c.decision_id,
                            "protocol": c.protocol,
                            "raw_payload_hash": c.raw_payload_hash,
                            "applied_policy_hash": c.applied_policy_hash,
                            "observed_response_hash": c.observed_response_hash,
                            "fallback_used": c.fallback_used,
                            "timing_scope": c.timing_scope,
                            "canonical_payload": c.canonical_payload,
                            "prev_hash": c.prev_hash,
                            "record_hash": c.record_hash,
                        }
                        chain_list.append(rec)
                        files["chain"].write(json.dumps(rec) + "\n")

                    cp_dict = {
                        "trial_id": trial_id,
                        "start_seq": cp.start_seq,
                        "end_seq": cp.end_seq,
                        "record_count": cp.record_count,
                        "head_hash": cp.head_hash,
                        "tail_hash": cp.tail_hash,
                        "checkpoint_hash": cp.checkpoint_hash,
                    }
                    checkpoints_out.append(cp_dict)

                    obs_list = []
                    for ho in workload["http"]:
                        o = dict(ho, trial_id=trial_id)
                        obs_list.append(o)
                        files["obs"].write(json.dumps(o) + "\n")

                    # Ground truth expected events (1 startup GET / + 2 HTTP + 2 SSH auth + 3 SSH cmd + 2 Tel auth + 3 Tel cmd = 13)
                    expected = [
                        {"kind": "http", "protocol": "http", "raw_payload_hash": sha256_text("GET /")},
                        {"kind": "http", "protocol": "http", "raw_payload_hash": sha256_text("GET /")},
                        {"kind": "http", "protocol": "http", "raw_payload_hash": sha256_text("GET /.env")},
                        {"kind": "auth", "protocol": "ssh", "raw_payload_hash": sha256_text("admin:invalid-fixture"), "expected_response_hash": sha256_text("auth-outcome-v1|ssh|rejected")},
                        {"kind": "auth", "protocol": "ssh", "raw_payload_hash": sha256_text("admin:admin"), "expected_response_hash": sha256_text("auth-outcome-v1|ssh|accepted")},
                    ] + [
                        {"kind": "command", "protocol": "ssh", "raw_payload_hash": sha256_text(c)} for c in workload["cmds"]
                    ] + [
                        {"kind": "auth", "protocol": "telnet", "raw_payload_hash": sha256_text("admin:invalid-fixture"), "expected_response_hash": sha256_text("auth-outcome-v1|telnet|rejected")},
                        {"kind": "auth", "protocol": "telnet", "raw_payload_hash": sha256_text("admin:admin"), "expected_response_hash": sha256_text("auth-outcome-v1|telnet|accepted")},
                    ] + [
                        {"kind": "command", "protocol": "telnet", "raw_payload_hash": sha256_text(c)} for c in workload["cmds"]
                    ]

                    recon = evaluate_trial_reconstruction(
                        expected_events=expected,
                        events=ev_list,
                        decisions=dec_list,
                        acks=ack_list,
                        chain=chain_list,
                        checkpoint=cp_dict,
                        client_obs=obs_list,
                    )

                    ack_by_dec = {a["decision_id"]: a for a in ack_list}
                    proc_lats = [
                        max(0.0, ho["latency_ms"] - (ack_by_dec[ho["decision_id"]]["applied_delay_ms"] if ho["decision_id"] in ack_by_dec else 0))
                        for ho in workload["http"]
                    ]
                    delays = [a["applied_delay_ms"] for a in ack_list]
                    surface_div = len({(a["protocol"], a["applied_profile"]) for a in ack_list} | {("file", f) for a in ack_list for f in (a["applied_decoy_files"] or [])})

                    row = {
                        "trial_id": trial_id,
                        "policy": policy,
                        "seed": seed,
                        "evidence_completeness": recon["evidence_completeness"],
                        "reconstruction_precision": recon["precision"],
                        "reconstruction_recall": recon["recall"],
                        "reconstruction_f1": recon["f1_score"],
                        "exact_sequence_reconstructed": recon["exact_sequence_reconstructed"],
                        "attribution_accuracy": recon["attribution_accuracy"],
                        "incorrect_association_rate": recon["incorrect_association_rate"],
                        "policy_response_agreement": 1.0 if recon["integrity_verified"] else 0.0,
                        "evidence_integrity_verified": recon["integrity_verified"],
                        "end_to_end_latency_mean_ms": round(statistics.mean(ho["latency_ms"] for ho in workload["http"]), 3),
                        "applied_delay_mean_ms": round(statistics.mean(delays), 3) if delays else 0.0,
                        "processing_latency_mean_ms": round(statistics.mean(proc_lats), 3),
                        "steady_state_throughput_inter_per_s": round(12.0 / steady_s, 3) if steady_s > 0 else 0.0,
                        "cpu_percent": cpu1,
                        "avg_rss_mb": round((rss0 + rss1) / 2.0, 2),
                        "peak_rss_mb": max(rss0, rss1),
                        "decoy_surface_diversity": surface_div,
                        "fallback_rate": round(sum(1 for a in ack_list if a["fallback_used"]) / len(ack_list), 4) if ack_list else 0.0,
                    }
                    sample_bundle = {
                        "events": ev_list, "decisions": dec_list, "acks": ack_list,
                        "chain": chain_list, "checkpoint": cp_dict, "client_obs": obs_list,
                    }
                    return row, sample_bundle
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
    out_dir = ROOT / "research_artifacts" / "final_journal_validation"
    out_dir.mkdir(parents=True, exist_ok=True)
    seeds = list(range(5001, 5031))  # 30 matched seed blocks
    policies = ["static", "random", "rule_based", "adaptive_cmarl"]

    files = {
        "events": (out_dir / "04_RAW_EVENT_RECORDS.jsonl").open("w", encoding="utf-8"),
        "decisions": (out_dir / "05_POLICY_DECISIONS.jsonl").open("w", encoding="utf-8"),
        "acks": (out_dir / "06_POLICY_ACKNOWLEDGEMENTS.jsonl").open("w", encoding="utf-8"),
        "chain": (out_dir / "07_EVIDENCE_CHAIN_RECORDS.jsonl").open("w", encoding="utf-8"),
        "obs": (out_dir / "09_CLIENT_OBSERVATIONS.jsonl").open("w", encoding="utf-8"),
    }
    checkpoints_out: List[Dict[str, Any]] = []
    rows: List[Dict[str, Any]] = []
    first_bundle = None

    try:
        for seed in seeds:
            order_rng = random.Random(seed)
            order = list(policies)
            order_rng.shuffle(order)
            for pol in order:
                row, bundle = _run_trial(pol, seed, files, checkpoints_out)
                if first_bundle is None:
                    first_bundle = bundle
                rows.append(row)
                print(json.dumps({"trial": row["trial_id"], "f1": row["reconstruction_f1"], "valid": row["evidence_integrity_verified"]}), flush=True)
    finally:
        for f in files.values():
            f.close()

    (out_dir / "08_INTEGRITY_CHECKPOINTS.json").write_text(
        json.dumps(checkpoints_out, indent=2) + "\n", encoding="utf-8"
    )
    with (out_dir / "10_EXPERIMENTAL_RESULTS.csv").open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        w.writeheader()
        w.writerows(rows)

    neg = run_negative_controls(first_bundle) if first_bundle else []
    recon_lines = [
        "# Phase 3 Event-Level Forensic Reconstruction Report\n",
        f"- **Trials Evaluated:** {len(rows)} (30 matched seeds 5001–5030 × 4 policies)",
        f"- **Mean Reconstruction F1:** {statistics.mean(r['reconstruction_f1'] for r in rows):.4f}",
        f"- **Exact Sequence Reconstruction Rate:** {sum(1 for r in rows if r['exact_sequence_reconstructed'])}/{len(rows)}",
        f"- **Evidence Integrity Verified:** {sum(1 for r in rows if r['evidence_integrity_verified'])}/{len(rows)}\n",
        "## Negative Controls (Intentional Tampering / Misassociation)",
        "| Control | Detected | Sample Error |",
        "| :--- | :---: | :--- |",
    ]
    for n in neg:
        err = n["errors"][0] if n["errors"] else ""
        recon_lines.append(f"| `{n['control']}` | {n['detected']} | {err[:90]} |")
    (out_dir / "12_FORENSIC_RECONSTRUCTION_REPORT.md").write_text("\n".join(recon_lines) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
