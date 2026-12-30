"""Reproducible Linux/Docker upstream Cowrie vs. PRAETOR comparative harness (SSH + Telnet only).

Excludes HTTP because upstream Cowrie does not serve HTTP.
Never simulates Cowrie when Docker/Linux is unavailable.
"""

from __future__ import annotations

import argparse
import asyncio
import csv
import json
import os
import random
import shutil
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Dict, List

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts.run_closure_experiments import _run_ssh_workload, _run_telnet_workload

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
        "blocker": None if (docker_bin and compose_ok) else "Docker / Docker Compose not installed on host; live upstream Cowrie execution cannot run.",
    }


async def run_shared_ssh_telnet_workload(ssh_port: int, telnet_port: int) -> List[Dict[str, Any]]:
    ssh_obs = await _run_ssh_workload(ssh_port)
    telnet_obs = await _run_telnet_workload(telnet_port)
    return ssh_obs + telnet_obs


def main() -> int:
    parser = argparse.ArgumentParser(description="Upstream Cowrie vs PRAETOR SSH/Telnet comparative harness")
    parser.add_argument("--check-env", action="store_true", help="Check Docker/Linux availability and exit")
    parser.add_argument("--seeds", type=int, default=30, help="Number of matched seed blocks (default 30)")
    parser.add_argument("--out-dir", type=Path, default=ROOT / "research_artifacts" / "comparative_validation")
    args = parser.parse_args()

    env_info = check_environment()
    if args.check_env or not env_info["ready_for_live_cowrie"]:
        print(json.dumps(env_info, indent=2))
        return 0 if args.check_env else 2

    # When executed on a Linux/Docker host:
    compose_file = ROOT / "docker" / "cowrie" / "docker-compose.cowrie-eval.yml"
    subprocess.run(["docker", "compose", "-f", str(compose_file), "up", "-d"], check=True)
    try:
        rows: List[Dict[str, Any]] = []
        for seed in range(9001, 9001 + args.seeds):
            order = list(CONFIGS)
            random.Random(seed).shuffle(order)
            for cfg in order:
                t0 = time.perf_counter()
                if cfg == "upstream_cowrie":
                    obs = asyncio.run(run_shared_ssh_telnet_workload(2223, 2324))
                    rows.append({
                        "seed": seed, "config": cfg, "protocol_scope": "ssh+telnet",
                        "client_interactions": len(obs), "elapsed_s": round(time.perf_counter() - t0, 3),
                    })
        out_csv = args.out_dir / "cowrie_comparative_results.csv"
        out_csv.parent.mkdir(parents=True, exist_ok=True)
        if rows:
            with out_csv.open("w", newline="", encoding="utf-8") as f:
                w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
                w.writeheader()
                w.writerows(rows)
    finally:
        subprocess.run(["docker", "compose", "-f", str(compose_file), "down"], check=False)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
