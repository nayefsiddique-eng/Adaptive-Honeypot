"""Complete Reproducible Linux/Docker Upstream Cowrie vs. PRAETOR Harness (Task 3).

Supports all 5 configurations on identical loopback SSH + Telnet workloads:
  1. upstream_cowrie (pinned cowrie/cowrie:2.6.1 container)
  2. praetor_static
  3. praetor_random
  4. praetor_rule_based
  5. praetor_adaptive_cmarl

Excludes HTTP from Cowrie comparisons. Executes live experiments ONLY when
Docker/Linux is available (`--check-env` exits cleanly if unavailable).
"""

from __future__ import annotations

import argparse
import asyncio
import csv
import json
import os
import random
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Dict, List

import psutil

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts.run_closure_experiments import (
    _export_trial_db,
    _free_port,
    _run_ssh_workload,
    _run_telnet_workload,
    _wait_health,
    _wait_tcp,
)

CONFIGS = [
    "upstream_cowrie",
    "praetor_static",
    "praetor_random",
    "praetor_rule_based",
    "praetor_adaptive_cmarl",
]


def check_environment() -> Dict[str, Any]:
    docker_bin = shutil.which("docker")
    compose_ok = False
    if docker_bin:
        r = subprocess.run([docker_bin, "compose", "version"], capture_output=True, text=True)
        compose_ok = r.returncode == 0
    return {
        "os": sys.platform,
        "docker_available": bool(docker_bin),
        "docker_compose_available": compose_ok,
        "ready_for_live_cowrie": bool(docker_bin and compose_ok),
        "blocker": None if (docker_bin and compose_ok) else "Docker / Docker Compose not available; live Cowrie execution pending Linux/Docker.",
    }


async def _run_praetor_ssh_telnet_trial(seed: int, policy_mode: str, tmp_root: Path) -> Dict[str, Any]:
    tid = f"cowrie_cmp_s{seed}_{policy_mode}"
    db_path = tmp_root / f"{tid}.db"
    b_port, s_port, t_port = _free_port(), _free_port(), _free_port()
    env = os.environ.copy()
    env["DATABASE_URL"] = f"sqlite:///{db_path}"
    env["PRAETOR_POLICY_MODE"] = policy_mode
    env["PRAETOR_POLICY_SEED"] = str(seed)
    env["PRAETOR_REQUIRE_ACK_AUTH"] = "1"
    env["PRAETOR_ACK_TOKEN"] = "cowrie-cmp-token"
    env["MANAGEMENT_API_KEY"] = "cowrie-cmp-token"
    env["HONEYPOT_BIND_HOST"] = "127.0.0.1"
    env["HONEYPOT_SSH_PORT"] = str(s_port)
    env["HONEYPOT_TELNET_PORT"] = str(t_port)
    env["BACKEND_INGEST_URL"] = f"http://127.0.0.1:{b_port}/api/logs/ingest"
    env["DISABLE_ML_MODELS"] = "1"

    pb = subprocess.Popen([sys.executable, "-m", "uvicorn", "backend.main:app", "--host", "127.0.0.1", "--port", str(b_port), "--log-level", "warning"], cwd=str(ROOT), env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    ps = subprocess.Popen([sys.executable, "-c", "from backend.honeypot.ssh_server import main; main()"], cwd=str(ROOT), env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    pt = subprocess.Popen([sys.executable, "-c", "import asyncio; from backend.honeypot.telnet_server import main; asyncio.run(main())"], cwd=str(ROOT), env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        if not (_wait_health(b_port) and _wait_tcp(s_port) and _wait_tcp(t_port)):
            raise RuntimeError(f"Service startup failed for {tid}")
        p_b = psutil.Process(pb.pid)
        t_cpu0 = sum(pr.cpu_times().user + pr.cpu_times().system for pr in [p_b] + p_b.children(recursive=True))
        t0 = time.perf_counter()
        obs = (await _run_ssh_workload(s_port)) + (await _run_telnet_workload(t_port))
        elapsed = max(1e-4, time.perf_counter() - t0)
        t_cpu1 = sum(pr.cpu_times().user + pr.cpu_times().system for pr in [p_b] + p_b.children(recursive=True))
        rss_mb = sum(pr.memory_info().rss for pr in [p_b] + p_b.children(recursive=True)) / (1024 * 1024)
        exported = _export_trial_db(db_path, tid, policy_mode, seed)
        return {
            "seed": seed, "config": f"praetor_{policy_mode}", "protocol_scope": "ssh+telnet",
            "expected_interactions": 8, "recorded_events": len(exported["events"]),
            "correlated_acks": len(exported["acks"]),
            "mean_latency_ms": round(sum(o["latency_ms"] for o in obs) / max(1, len(obs)), 3),
            "throughput_events_per_s": round(len(exported["events"]) / elapsed, 3),
            "cpu_pct": round((t_cpu1 - t_cpu0) / elapsed * 100.0 / max(1, psutil.cpu_count(logical=True) or 1), 3),
            "rss_mb": round(rss_mb, 3),
        }
    finally:
        for p in (ps, pt, pb):
            if p.poll() is None:
                p.terminate()
        for p in (ps, pt, pb):
            try: p.wait(timeout=5)
            except Exception: p.kill()


def main() -> int:
    parser = argparse.ArgumentParser(description="Complete 5-config Cowrie vs PRAETOR comparative harness")
    parser.add_argument("--check-env", action="store_true", help="Check Docker/Linux availability and exit")
    parser.add_argument("--seeds", type=int, default=30, help="Number of matched seed blocks")
    parser.add_argument("--out-dir", type=Path, default=ROOT / "research_artifacts" / "comparative_correction")
    args = parser.parse_args()

    env_info = check_environment()
    if args.check_env or not env_info["ready_for_live_cowrie"]:
        print(json.dumps(env_info, indent=2))
        return 0 if args.check_env else 2

    compose_file = ROOT / "docker" / "cowrie" / "docker-compose.cowrie-eval.yml"
    cowrie_logs_root = ROOT / "docker" / "cowrie" / "cowrie_logs"
    rows: List[Dict[str, Any]] = []

    with tempfile.TemporaryDirectory(prefix="praetor_cowrie_cmp_", ignore_cleanup_errors=True) as tmp:
        tmp_root = Path(tmp)
        for seed in range(9001, 9001 + args.seeds):
            order = list(CONFIGS)
            random.Random(seed).shuffle(order)
            for cfg in order:
                if cfg == "upstream_cowrie":
                    if cowrie_logs_root.exists():
                        shutil.rmtree(cowrie_logs_root, ignore_errors=True)
                    cowrie_logs_root.mkdir(parents=True, exist_ok=True)
                    subprocess.run(["docker", "compose", "-f", str(compose_file), "up", "-d"], check=True)
                    try:
                        assert _wait_tcp(2223) and _wait_tcp(2324)
                        t0 = time.perf_counter()
                        obs = asyncio.run(_run_ssh_workload(2223)) + asyncio.run(_run_telnet_workload(2324))
                        elapsed = max(1e-4, time.perf_counter() - t0)
                        snap_dir = args.out_dir / "cowrie_snapshots" / f"seed_{seed}"
                        shutil.copytree(cowrie_logs_root, snap_dir, dirs_exist_ok=True)
                        cowrie_json = snap_dir / "cowrie.json"
                        rec_count = sum(1 for l in cowrie_json.read_text(encoding="utf-8").splitlines() if l.strip()) if cowrie_json.exists() else 0
                        rows.append({
                            "seed": seed, "config": cfg, "protocol_scope": "ssh+telnet",
                            "expected_interactions": 8, "recorded_events": rec_count,
                            "correlated_acks": 0,
                            "mean_latency_ms": round(sum(o["latency_ms"] for o in obs) / max(1, len(obs)), 3),
                            "throughput_events_per_s": round(len(obs) / elapsed, 3),
                            "cpu_pct": None, "rss_mb": None,
                        })
                    finally:
                        subprocess.run(["docker", "compose", "-f", str(compose_file), "down"], check=False)
                else:
                    pol = cfg.replace("praetor_", "", 1)
                    rows.append(asyncio.run(_run_praetor_ssh_telnet_trial(seed, pol, tmp_root)))

    out_csv = args.out_dir / "cowrie_comparative_results.csv"
    out_csv.parent.mkdir(parents=True, exist_ok=True)
    with out_csv.open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        w.writeheader()
        w.writerows(rows)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
