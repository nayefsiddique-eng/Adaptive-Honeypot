"""
Phase 3 Controlled Loopback Experimental Evaluation & Phase 4 Artifact Exporter.

Runs isolated loopback experiments (127.0.0.1) across static, random, rule_based,
and adaptive_cmarl policies using benign automated HTTP, SSH, and Telnet clients.
"""

from __future__ import annotations

import asyncio
import csv
import json
import math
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
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import psutil
from scipy import stats
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from backend.models.evidence import EvidenceRecord, PolicyAcknowledgement  # noqa: E402
from backend.honeypot.internal_client import parse_and_validate_policy  # noqa: E402


def _unused_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _percentile(values: List[float], pct: float) -> float:
    if not values:
        return 0.0
    return float(np.percentile(values, pct))


def _t_ci95(values: List[float]) -> tuple[float, float, float, float]:
    n = len(values)
    if n == 0:
        return 0.0, 0.0, 0.0, 0.0
    mean = float(statistics.mean(values))
    if n < 2:
        return mean, 0.0, mean, mean
    std = float(statistics.stdev(values))
    se = std / math.sqrt(n)
    if se == 0.0:
        return mean, 0.0, mean, mean
    low, high = stats.t.interval(0.95, df=n - 1, loc=mean, scale=se)
    return mean, std, float(low), float(high)


def _cliffs_delta(x: List[float], y: List[float]) -> float:
    if not x or not y:
        return 0.0
    gt = sum(1 for a in x for b in y if a > b)
    lt = sum(1 for a in x for b in y if a < b)
    return round((gt - lt) / (len(x) * len(y)), 4)


async def _run_http_probe(http_url: str, client: httpx.AsyncClient, path: str, method: str = "GET", data: dict | None = None) -> Dict[str, Any]:
    t0 = time.perf_counter()
    try:
        if method == "POST":
            resp = await client.post(http_url + path, data=data or {})
        else:
            resp = await client.get(http_url + path)
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        return {
            "protocol": "http",
            "ok": True,
            "status": resp.status_code,
            "server_header": resp.headers.get("Server", ""),
            "decision_id": resp.headers.get("X-PRAETOR-Decision-Id", ""),
            "body_snippet": resp.text[:160],
            "latency_ms": round(elapsed_ms, 3),
            "error": None,
        }
    except Exception as exc:
        return {
            "protocol": "http",
            "ok": False,
            "status": 0,
            "server_header": "",
            "decision_id": "",
            "body_snippet": "",
            "latency_ms": round((time.perf_counter() - t0) * 1000.0, 3),
            "error": str(exc),
        }


async def _run_ssh_probe(port: int, cmds: List[str]) -> Dict[str, Any]:
    t0 = time.perf_counter()
    try:
        async with asyncssh.connect(
            "127.0.0.1", port=port, username="admin", password="admin", known_hosts=None
        ) as conn:
            proc = await conn.create_process(term_type="xterm")
            await asyncio.wait_for(proc.stdout.readuntil("# "), timeout=15)
            for cmd in cmds:
                proc.stdin.write(cmd + "\n")
            proc.stdin.write("exit\n")
            out, _ = await asyncio.wait_for(proc.communicate(), timeout=20)
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            return {
                "protocol": "ssh",
                "ok": True,
                "transcript": out[:500],
                "latency_ms": round(elapsed_ms, 3),
                "error": None,
            }
    except Exception as exc:
        return {
            "protocol": "ssh",
            "ok": False,
            "transcript": "",
            "latency_ms": round((time.perf_counter() - t0) * 1000.0, 3),
            "error": str(exc),
        }


async def _run_telnet_probe(port: int, cmds: List[str]) -> Dict[str, Any]:
    t0 = time.perf_counter()
    try:
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        try:
            await asyncio.wait_for(reader.readuntil(b"login: "), timeout=15)
            writer.write(b"admin\n")
            await writer.drain()
            await asyncio.wait_for(reader.readuntil(b"Password: "), timeout=15)
            writer.write(b"admin\n")
            await writer.drain()
            await asyncio.wait_for(reader.readuntil(b"Access granted."), timeout=15)
            for cmd in cmds:
                writer.write((cmd + "\n").encode("utf-8"))
            writer.write(b"exit\n")
            await writer.drain()
            raw = await asyncio.wait_for(reader.read(), timeout=20)
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            return {
                "protocol": "telnet",
                "ok": b"logout" in raw,
                "transcript": raw.decode("utf-8", errors="ignore")[:500],
                "latency_ms": round(elapsed_ms, 3),
                "error": None,
            }
        finally:
            writer.close()
            await writer.wait_closed()
    except Exception as exc:
        return {
            "protocol": "telnet",
            "ok": False,
            "transcript": "",
            "latency_ms": round((time.perf_counter() - t0) * 1000.0, 3),
            "error": str(exc),
        }


def _run_negative_controls() -> List[Dict[str, Any]]:
    now_ms = int(time.time() * 1000)
    controls = [
        ("missing_response", parse_and_validate_policy(None)),
        ("malformed_response", parse_and_validate_policy({"decision_id": "d", "deception": "bad"})),
        (
            "stale_epoch_response",
            parse_and_validate_policy(
                {"decision_id": "d", "session_id": "s", "policy_epoch": 10, "deception": {"response_delay_ms": 0, "fake_banners": {}, "decoy_files": []}},
                min_epoch=100,
                now_ms=now_ms,
            ),
        ),
        (
            "expired_ttl_response",
            parse_and_validate_policy(
                {"decision_id": "d", "session_id": "s", "policy_epoch": 1000, "deception": {"response_delay_ms": 0, "fake_banners": {}, "decoy_files": []}},
                now_ms=100000,
            ),
        ),
    ]
    return [
        {
            "control": name,
            "fallback_used": res["fallback_used"],
            "fallback_reason": res["fallback_reason"],
            "passed": res["fallback_used"] is True,
        }
        for name, res in controls
    ]


def _run_single_seed_trial(
    policy: str,
    seed: int,
    sessions_per_seed: int,
    transcripts_file,
) -> tuple[Dict[str, Any], List[Dict[str, Any]]]:
    ssh_port, telnet_port, http_port, mgmt_port = [_unused_port() for _ in range(4)]
    base_url = f"http://127.0.0.1:{mgmt_port}"
    http_url = f"http://127.0.0.1:{http_port}"

    rng = random.Random(seed)
    http_paths_pool = ["/", "/?q=1' OR 1=1", "/.env", "/admin", "/?x=<script>alert(1)</script>"]
    shell_cmds_pool = [["pwd", "ls"], ["whoami", "ls"], ["uname -a", "ls"]]

    with tempfile.TemporaryDirectory(prefix=f"praetor-p3-{policy}-{seed}-", ignore_cleanup_errors=True) as tmp:
        scratch = Path(tmp)
        key = scratch / "host-key"
        asyncssh.generate_private_key("ssh-ed25519").write_private_key(key)
        key.chmod(0o600)
        mgmt_key = token_urlsafe(24)
        db_path = scratch / "eval.db"

        env = dict(
            os.environ,
            ENVIRONMENT="development",
            DATABASE_URL=f"sqlite:///{db_path}",
            LOG_DIR=str(scratch / "logs"),
            MANAGEMENT_API_KEY=mgmt_key,
            SSH_HOST_KEY_PATH=str(key),
            HONEYPOT_BIND_HOST="127.0.0.1",
            HONEYPOT_SSH_PORT=str(ssh_port),
            HONEYPOT_TELNET_PORT=str(telnet_port),
            HONEYPOT_HTTP_PORT=str(http_port),
            BACKEND_INGEST_URL=f"{base_url}/api/logs/ingest",
            PRAETOR_POLICY_MODE=policy,
            PRAETOR_POLICY_SEED=str(seed),
            PRAETOR_EXPOSE_CORRELATION_HEADERS="1",
            PRAETOR_MAX_APPLIED_DELAY_MS="500",
            GEMINI_API_KEY="",
            OTX_API_KEY="",
            ABUSEIPDB_API_KEY="",
        )

        with (scratch / "runtime.log").open("w+", encoding="utf-8") as logf:
            api = subprocess.Popen(
                [sys.executable, "-m", "uvicorn", "backend.main:app", "--host", "127.0.0.1", "--port", str(mgmt_port)],
                cwd=ROOT,
                env=env,
                stdout=logf,
                stderr=logf,
            )
            decoy = None
            try:
                with httpx.Client(timeout=5, trust_env=False, limits=httpx.Limits(max_keepalive_connections=0)) as sync_client:
                    for _ in range(50):
                        try:
                            sync_client.get(base_url + "/health").raise_for_status()
                            break
                        except Exception:
                            time.sleep(0.2)

                    decoy = subprocess.Popen(
                        [sys.executable, "-m", "scripts.run_honeypots"],
                        cwd=ROOT,
                        env=env,
                        stdout=logf,
                        stderr=logf,
                    )
                    for _ in range(50):
                        try:
                            sync_client.get(http_url + "/").raise_for_status()
                            break
                        except Exception:
                            time.sleep(0.2)

                    api_proc = psutil.Process(api.pid)
                    decoy_proc = psutil.Process(decoy.pid)
                    api_proc.cpu_percent(interval=None)
                    decoy_proc.cpu_percent(interval=None)

                    async def run_workload():
                        async with httpx.AsyncClient(timeout=10, trust_env=False) as aclient:
                            sess_rows = []
                            t_wall_start = time.perf_counter()
                            for s_idx in range(sessions_per_seed):
                                h_path = rng.choice(http_paths_pool)
                                s_cmds = rng.choice(shell_cmds_pool)
                                t_sess_start = time.perf_counter()
                                h_res, s_res, t_res = await asyncio.gather(
                                    _run_http_probe(http_url, aclient, h_path),
                                    _run_ssh_probe(ssh_port, s_cmds),
                                    _run_telnet_probe(telnet_port, s_cmds),
                                )
                                sess_wall_s = time.perf_counter() - t_sess_start
                                sess_rows.append({
                                    "policy": policy,
                                    "seed": seed,
                                    "session_index": s_idx,
                                    "http_ok": h_res["ok"],
                                    "http_status": h_res["status"],
                                    "http_server": h_res["server_header"],
                                    "http_decision_id": h_res["decision_id"],
                                    "http_latency_ms": h_res["latency_ms"],
                                    "ssh_ok": s_res["ok"],
                                    "ssh_latency_ms": s_res["latency_ms"],
                                    "telnet_ok": t_res["ok"],
                                    "telnet_latency_ms": t_res["latency_ms"],
                                    "session_wall_s": round(sess_wall_s, 4),
                                })
                                transcripts_file.write(json.dumps({
                                    "policy": policy,
                                    "seed": seed,
                                    "session_index": s_idx,
                                    "http": h_res,
                                    "ssh": s_res,
                                    "telnet": t_res,
                                }) + "\n")
                            total_wall_s = time.perf_counter() - t_wall_start
                            return sess_rows, total_wall_s

                    session_rows, total_wall_s = asyncio.run(run_workload())
                    time.sleep(0.5)  # allow final async acks to flush

                    cpu_pct = api_proc.cpu_percent(interval=None) + decoy_proc.cpu_percent(interval=None)
                    mem_mb = (api_proc.memory_info().rss + decoy_proc.memory_info().rss) / (1024 * 1024)

                    cp_resp = sync_client.post(
                        base_url + "/api/logs/evidence/checkpoint",
                        headers={"X-Management-Key": mgmt_key},
                    ).raise_for_status().json()
                    ver_resp = sync_client.get(
                        base_url + "/api/logs/evidence/verify",
                        headers={"X-Management-Key": mgmt_key},
                    ).raise_for_status().json()

                    # Inspect DB acks & decisions for this isolated trial
                    eng = create_engine(f"sqlite:///{db_path}", connect_args={"check_same_thread": False})
                    SL = sessionmaker(bind=eng)
                    db = SL()
                    try:
                        acks = db.query(PolicyAcknowledgement).all()
                        dec_recs = db.query(EvidenceRecord).filter(EvidenceRecord.record_type == "decision").all()
                        ack_by_dec = {a.decision_id: a for a in acks}

                        # Independent HTTP Server-header verification against acked banner
                        http_matches = 0
                        http_total = 0
                        for sr in session_rows:
                            did = sr["http_decision_id"]
                            if did and did in ack_by_dec:
                                http_total += 1
                                if sr["http_server"] == ack_by_dec[did].applied_banner:
                                    http_matches += 1

                        delivered_ok = sum(1 for a in acks if not a.fallback_used)
                        total_acks = len(acks)
                        total_decisions = len(dec_recs)
                        delays_ms = [a.applied_delay_ms for a in acks]
                        raw_latencies = [sr["http_latency_ms"] for sr in session_rows]
                        proc_latencies = [
                            max(0.0, sr["http_latency_ms"] - (ack_by_dec[sr["http_decision_id"]].applied_delay_ms if sr["http_decision_id"] in ack_by_dec else 0.0))
                            for sr in session_rows
                        ]
                        timeouts = sum(1 for sr in session_rows if not (sr["http_ok"] and sr["ssh_ok"] and sr["telnet_ok"]))
                        unique_artifacts = set()
                        for a in acks:
                            unique_artifacts.add((a.protocol, a.applied_profile))
                            for f in (a.applied_decoy_files or []):
                                unique_artifacts.add(("file", f))

                        seed_summary = {
                            "policy": policy,
                            "seed": seed,
                            "sessions": sessions_per_seed,
                            "policy_delivery_success_rate": round(delivered_ok / total_acks, 4) if total_acks else 0.0,
                            "policy_application_failure_rate": round(1.0 - (delivered_ok / total_acks), 4) if total_acks else 1.0,
                            "http_client_banner_match_rate": round(http_matches / http_total, 4) if http_total else 0.0,
                            "fallback_frequency": round(sum(1 for a in acks if a.fallback_used) / total_acks, 4) if total_acks else 0.0,
                            "evidence_correlation_completeness": round(len(ack_by_dec) / total_decisions, 4) if total_decisions else 0.0,
                            "evidence_integrity_verified": bool(ver_resp["valid"]),
                            "processing_latency_mean_ms": round(statistics.mean(proc_latencies), 3) if proc_latencies else 0.0,
                            "processing_latency_p50_ms": round(_percentile(proc_latencies, 50), 3),
                            "processing_latency_p95_ms": round(_percentile(proc_latencies, 95), 3),
                            "processing_latency_p99_ms": round(_percentile(proc_latencies, 99), 3),
                            "mean_applied_delay_ms": round(statistics.mean(delays_ms), 3) if delays_ms else 0.0,
                            "active_interaction_duration_s": round(
                                statistics.mean(max(0.0, sr["session_wall_s"] - (sum(delays_ms) / 1000.0 / max(1, sessions_per_seed))) for sr in session_rows),
                                4,
                            ),
                            "cpu_percent": round(cpu_pct, 2),
                            "memory_rss_mb": round(mem_mb, 2),
                            "concurrent_session_throughput_per_sec": round(sessions_per_seed / total_wall_s, 4) if total_wall_s > 0 else 0.0,
                            "timeout_error_rate": round(timeouts / sessions_per_seed, 4),
                            "unique_telemetry_yield": len(unique_artifacts),
                        }
                    finally:
                        db.close()
                        eng.dispose()
                    return seed_summary, session_rows
            finally:
                if decoy is not None:
                    decoy.terminate()
                    decoy.wait(timeout=10)
                api.terminate()
                api.wait(timeout=10)


def _generate_figures(summary_by_policy: Dict[str, Any], out_dir: Path) -> None:
    policies = list(summary_by_policy.keys())
    x = np.arange(len(policies))

    # Figure 1: Telemetry Yield & Delivery Success
    fig, axes = plt.subplots(1, 2, figsize=(10, 4.2), dpi=300)
    tel_means = [summary_by_policy[p]["unique_telemetry_yield"]["mean"] for p in policies]
    tel_err = [
        max(0.0, summary_by_policy[p]["unique_telemetry_yield"]["ci95_high"] - summary_by_policy[p]["unique_telemetry_yield"]["mean"])
        for p in policies
    ]
    axes[0].bar(x, tel_means, yerr=tel_err, capsize=4, color=["#64748b", "#94a3b8", "#0284c7", "#0f766e"])
    axes[0].set_xticks(x)
    axes[0].set_xticklabels(policies, rotation=15)
    axes[0].set_ylabel("Unique Telemetry Artifacts / Seed")
    axes[0].set_title("Unique Telemetry Yield (Mean ± 95% CI)")
    axes[0].grid(axis="y", linestyle="--", alpha=0.4)

    del_means = [summary_by_policy[p]["policy_delivery_success_rate"]["mean"] * 100.0 for p in policies]
    corr_means = [summary_by_policy[p]["evidence_correlation_completeness"]["mean"] * 100.0 for p in policies]
    w = 0.35
    axes[1].bar(x - w / 2, del_means, width=w, label="Policy Delivery (%)", color="#0284c7")
    axes[1].bar(x + w / 2, corr_means, width=w, label="Evidence Correlation (%)", color="#0f766e")
    axes[1].set_xticks(x)
    axes[1].set_xticklabels(policies, rotation=15)
    axes[1].set_ylim(0, 110)
    axes[1].set_ylabel("Percentage (%)")
    axes[1].set_title("Policy Delivery & Evidence Correlation")
    axes[1].legend(fontsize=8)
    axes[1].grid(axis="y", linestyle="--", alpha=0.4)

    plt.tight_layout()
    fig.savefig(out_dir / "fig1_telemetry_and_delivery.png", dpi=300)
    plt.close(fig)

    # Figure 2: Processing Latency vs Artificial Delay & Memory
    fig2, axes2 = plt.subplots(1, 2, figsize=(10, 4.2), dpi=300)
    proc_means = [summary_by_policy[p]["processing_latency_mean_ms"]["mean"] for p in policies]
    delay_means = [summary_by_policy[p]["mean_applied_delay_ms"]["mean"] for p in policies]
    axes2[0].bar(x - w / 2, proc_means, width=w, label="Processing Latency (ms)", color="#2563eb")
    axes2[0].bar(x + w / 2, delay_means, width=w, label="Applied Artificial Delay (ms)", color="#f59e0b")
    axes2[0].set_xticks(x)
    axes2[0].set_xticklabels(policies, rotation=15)
    axes2[0].set_ylabel("Milliseconds (ms)")
    axes2[0].set_title("Processing Latency vs. Artificial Delay")
    axes2[0].legend(fontsize=8)
    axes2[0].grid(axis="y", linestyle="--", alpha=0.4)

    mem_means = [summary_by_policy[p]["memory_rss_mb"]["mean"] for p in policies]
    axes2[1].bar(x, mem_means, color="#475569")
    axes2[1].set_xticks(x)
    axes2[1].set_xticklabels(policies, rotation=15)
    axes2[1].set_ylabel("RSS Memory (MB)")
    axes2[1].set_title("API + Decoy Combined RSS Memory")
    axes2[1].grid(axis="y", linestyle="--", alpha=0.4)

    plt.tight_layout()
    fig2.savefig(out_dir / "fig2_latency_and_resources.png", dpi=300)
    plt.close(fig2)


def main() -> int:
    art_dir = ROOT / "research_artifacts"
    fig_dir = art_dir / "figures"
    fig_dir.mkdir(parents=True, exist_ok=True)
    cfg = json.loads((art_dir / "phase3_experiment_config.json").read_text(encoding="utf-8"))

    seeds: List[int] = cfg["seeds"]
    sessions_per_seed: int = int(cfg["sessions_per_seed"])
    policies: List[str] = cfg["policies"]

    all_seed_rows: List[Dict[str, Any]] = []
    all_session_rows: List[Dict[str, Any]] = []

    with (art_dir / "phase3_raw_transcripts.jsonl").open("w", encoding="utf-8") as tf:
        for policy in policies:
            print(f"[*] Running controlled loopback trials for policy={policy} ({len(seeds)} seeds x {sessions_per_seed} sessions)...")
            for seed in seeds:
                seed_row, sess_rows = _run_single_seed_trial(policy, seed, sessions_per_seed, tf)
                all_seed_rows.append(seed_row)
                all_session_rows.extend(sess_rows)

    # Export CSVs
    with (art_dir / "phase3_seed_metrics.csv").open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=list(all_seed_rows[0].keys()))
        writer.writeheader()
        writer.writerows(all_seed_rows)

    with (art_dir / "phase3_session_metrics.csv").open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=list(all_session_rows[0].keys()))
        writer.writeheader()
        writer.writerows(all_session_rows)

    # Aggregate statistics per policy
    metric_keys = [
        "policy_delivery_success_rate",
        "policy_application_failure_rate",
        "http_client_banner_match_rate",
        "fallback_frequency",
        "evidence_correlation_completeness",
        "processing_latency_mean_ms",
        "processing_latency_p95_ms",
        "mean_applied_delay_ms",
        "active_interaction_duration_s",
        "cpu_percent",
        "memory_rss_mb",
        "concurrent_session_throughput_per_sec",
        "timeout_error_rate",
        "unique_telemetry_yield",
    ]
    summary_by_policy: Dict[str, Any] = {}
    for policy in policies:
        rows = [r for r in all_seed_rows if r["policy"] == policy]
        p_sum: Dict[str, Any] = {
            "n_seeds": len(rows),
            "all_chains_verified": all(r["evidence_integrity_verified"] for r in rows),
        }
        for k in metric_keys:
            mean, std, lo, hi = _t_ci95([float(r[k]) for r in rows])
            p_sum[k] = {
                "mean": round(mean, 4),
                "std": round(std, 4),
                "ci95_low": round(lo, 4),
                "ci95_high": round(hi, 4),
            }
        summary_by_policy[policy] = p_sum

    # Pairwise statistical tests (adaptive_cmarl vs baselines) on unique_telemetry_yield
    cmarl_vals = [float(r["unique_telemetry_yield"]) for r in all_seed_rows if r["policy"] == "adaptive_cmarl"]
    stat_tests: Dict[str, Any] = {}
    for base in ("static", "random", "rule_based"):
        base_vals = [float(r["unique_telemetry_yield"]) for r in all_seed_rows if r["policy"] == base]
        u_stat, p_mwu = stats.mannwhitneyu(cmarl_vals, base_vals, alternative="two-sided")
        stat_tests[f"adaptive_cmarl_vs_{base}"] = {
            "endpoint": "unique_telemetry_yield",
            "mann_whitney_u": round(float(u_stat), 4),
            "p_value": round(float(p_mwu), 6),
            "cliffs_delta": _cliffs_delta(cmarl_vals, base_vals),
        }

    neg_controls = _run_negative_controls()
    _generate_figures(summary_by_policy, fig_dir)

    report = {
        "config": cfg,
        "summary_by_policy": summary_by_policy,
        "statistical_comparisons": stat_tests,
        "negative_controls": neg_controls,
    }
    (art_dir / "phase3_summary.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

    print("[+] Phase 3 Controlled Loopback Summary:")
    for p, s in summary_by_policy.items():
        print(
            f"    {p:15s} | delivery={s['policy_delivery_success_rate']['mean']:.3f} "
            f"| corr={s['evidence_correlation_completeness']['mean']:.3f} "
            f"| telemetry={s['unique_telemetry_yield']['mean']:.2f} "
            f"| proc_ms={s['processing_latency_mean_ms']['mean']:.2f}"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
