"""Supplemental, bounded loopback correlation study. Does not overwrite Phase 3.

All inputs are synthetic. This study verifies logical auth outcomes and HTTP
response hashes independently; it does not claim wire-level shell verification
or relative forensic utility. The matched blocks are exploratory.
"""
from __future__ import annotations
import argparse
import asyncio
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import random
import socket
import subprocess
import sys
import tempfile
import time

import asyncssh
import httpx
from sqlalchemy import create_engine
from sqlalchemy.orm import Session

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from backend.models.evidence import EvidenceRecord, PolicyAcknowledgement
from scripts.run_phase3_evaluation import _unused_port, _run_ssh_probe, _run_telnet_probe

POLICIES = ["static", "random", "rule_based", "adaptive_cmarl"]


def digest(value):
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def await_ready(proc, check):
    for _ in range(250):
        if proc.poll() is not None:
            raise RuntimeError(f"service exited {proc.returncode}")
        try:
            check()
            return
        except (OSError, httpx.HTTPError):
            time.sleep(.1)
    raise TimeoutError("service did not become ready")


def tcp_ready(port):
    with socket.create_connection(("127.0.0.1", port), timeout=.2):
        pass


async def probes(ssh, tel, http, count, seed):
    observations = []
    async with httpx.AsyncClient(timeout=15, trust_env=False) as client:
        for i in range(count):
            fixture = f"invalid-test-{seed}-{i}"
            # A deliberately invalid fixture, then an independently observed success.
            rejected = False
            try:
                async with asyncssh.connect("127.0.0.1", port=ssh, username="admin",
                                            password=fixture, preferred_auth="password",
                                            known_hosts=None):
                    pass
            except asyncssh.PermissionDenied:
                rejected = True
            observations.append({"protocol":"ssh","kind":"auth","accepted":not rejected,
                                 "expected":False,"fixture_hash":digest(f"admin:{fixture}")})
            reader, writer = await asyncio.open_connection("127.0.0.1", tel)
            try:
                await asyncio.wait_for(reader.readuntil(b"login: "), 10)
                writer.write(b"admin\n")
                await asyncio.wait_for(reader.readuntil(b"Password: "), 10)
                writer.write((fixture+"\n").encode())
                response = await asyncio.wait_for(reader.readuntil(b"login: "), 10)
                observations.append({"protocol":"telnet","kind":"auth",
                                     "accepted":b"Login incorrect" not in response,
                                     "expected":False,"fixture_hash":digest(f"admin:{fixture}")})
            finally:
                writer.close()
                await writer.wait_closed()
            # Benign commands only. Each successful session sends two commands + exit.
            s, t = await asyncio.gather(_run_ssh_probe(ssh, ["pwd", "ls"]),
                                        _run_telnet_probe(tel, ["pwd", "ls"]))
            for row in (s, t):
                observations.append({"protocol":row["protocol"],"kind":"auth",
                                     "accepted":row["ok"],"expected":True,
                                     "fixture_hash":digest("admin:admin"),"session_probe":row})
            h = await client.get(f"http://127.0.0.1:{http}/?fixture={seed}-{i}")
            observations.append({"protocol":"http","kind":"http","decision_id":h.headers.get("X-PRAETOR-Decision-Id"),
                                 "status":h.status_code,"banner":h.headers.get("Server",""),
                                 "response_hash":digest(f"{h.status_code}|{h.headers.get('Server','')}|{h.text}")})
    return observations


def as_dict(row, names):
    return {name:getattr(row, name) for name in names}


def trial(policy, seed, bundles, out):
    ssh, tel, http, mgmt = [_unused_port() for _ in range(4)]
    base = f"http://127.0.0.1:{mgmt}"
    expected_count = bundles * 11  # 4 login outcomes, 6 shell commands, 1 HTTP.
    prefix = out / f"{seed}_{policy}"
    with tempfile.TemporaryDirectory(prefix="praetor-p4-", ignore_cleanup_errors=True) as tmp:
        tmp = Path(tmp)
        key = tmp/"key"
        asyncssh.generate_private_key("ssh-ed25519").write_private_key(key)
        key.chmod(0o600)
        api_key = os.urandom(24).hex()
        db_path = tmp/"isolated.db"
        env = dict(os.environ, ENVIRONMENT="development", DATABASE_URL=f"sqlite:///{db_path}",
                   LOG_DIR=str(tmp/"logs"), MANAGEMENT_API_KEY=api_key, SSH_HOST_KEY_PATH=str(key),
                   HONEYPOT_BIND_HOST="127.0.0.1", HONEYPOT_SSH_PORT=str(ssh),
                   HONEYPOT_TELNET_PORT=str(tel), HONEYPOT_HTTP_PORT=str(http),
                   BACKEND_INGEST_URL=base+"/api/logs/ingest", PRAETOR_POLICY_MODE=policy,
                   PRAETOR_POLICY_SEED=str(seed), PRAETOR_EXPOSE_CORRELATION_HEADERS="1",
                   PRAETOR_MAX_APPLIED_DELAY_MS="500", DISABLE_ML_MODELS="1",
                   GEMINI_API_KEY="", OTX_API_KEY="", ABUSEIPDB_API_KEY="", GEOIP_LOOKUP_BASE_URL="")
        with prefix.with_suffix(".log").open("w",encoding="utf-8") as log, httpx.Client(timeout=5,trust_env=False) as mg:
            processes = []
            try:
                api = subprocess.Popen([sys.executable,"-m","uvicorn","backend.main:app","--host","127.0.0.1","--port",str(mgmt)],
                                       cwd=ROOT,env=env,stdout=log,stderr=log)
                processes.append(api)
                await_ready(api, lambda:mg.get(base+"/health").raise_for_status())
                dec = subprocess.Popen([sys.executable,"-m","scripts.run_honeypots"],cwd=ROOT,env=env,stdout=log,stderr=log)
                processes.append(dec)
                for port in (ssh,tel,http):
                    await_ready(dec,lambda:tcp_ready(port))
                observations = asyncio.run(probes(ssh,tel,http,bundles,seed))
                # Waiting for asynchronous shell/HTTP acknowledgements is bounded.
                engine = create_engine(f"sqlite:///{db_path}")
                try:
                    until = time.monotonic()+4
                    while time.monotonic()<until:
                        with Session(engine) as db:
                            if db.query(PolicyAcknowledgement).count()>=expected_count:
                                break
                        time.sleep(.05)
                    headers={"X-Management-Key":api_key}
                    checkpoint=mg.post(base+"/api/logs/evidence/checkpoint",headers=headers).raise_for_status().json()
                    verification=mg.get(base+"/api/logs/evidence/verify",headers=headers).raise_for_status().json()
                    with Session(engine) as db:
                        fields=("sequence_index","record_type","event_id","session_id","decision_id","protocol",
                                "raw_payload_hash","applied_policy_hash","observed_response_hash","fallback_used",
                                "timing_scope","canonical_payload","prev_hash","record_hash")
                        chain=[as_dict(r,fields) for r in db.query(EvidenceRecord).order_by(EvidenceRecord.sequence_index)]
                        acks=[as_dict(r,("decision_id","session_id","event_id","protocol","applied_profile","applied_level",
                                        "applied_delay_ms","applied_banner","applied_decoy_files","fallback_used","fallback_reason",
                                        "observed_response_hash","timing_scope","ack_latency_ms")) for r in db.query(PolicyAcknowledgement)]
                finally:
                    engine.dispose()
                decisions={r["decision_id"]:r for r in chain if r["record_type"]=="decision"}
                ack_records=[r for r in chain if r["record_type"]=="acknowledgement"]
                count_records=Counter(r["decision_id"] for r in ack_records)
                count_acks=Counter(a["decision_id"] for a in acks)
                by_ack={a["decision_id"]:a for a in acks}
                verified={}
                auth_matches=Counter()
                for ar in ack_records:
                    did=ar["decision_id"]
                    d=decisions.get(did)
                    a=by_ack.get(did)
                    if not d or not a or count_records[did]!=1 or count_acks[did]!=1:
                        continue
                    identity=("event_id","session_id","protocol")
                    if not all(d[k]==ar[k]==a[k] for k in identity):
                        continue
                    if d["raw_payload_hash"]!=ar["raw_payload_hash"] or a["observed_response_hash"]!=ar["observed_response_hash"]:
                        continue
                    verified[did]=a
                    if a["timing_scope"]=="local_auth_outcome":
                        auth_matches[(a["protocol"],d["raw_payload_hash"],a["observed_response_hash"])]+=1
                expected_auth=Counter()
                http_matches=0
                for ob in observations:
                    if ob["kind"]=="auth" and ob["accepted"]==ob["expected"]:
                        outcome="accepted" if ob["accepted"] else "rejected"
                        expected_auth[(ob["protocol"],ob["fixture_hash"],digest(f"auth-outcome-v1|{ob['protocol']}|{outcome}"))]+=1
                    if ob["kind"]=="http":
                        a=verified.get(ob["decision_id"])
                        http_matches+=bool(a and a["observed_response_hash"]==ob["response_hash"] and a["applied_banner"]==ob["banner"])
                auth_matched=sum((auth_matches & expected_auth).values())
                current=[a for a in verified.values() if a["timing_scope"]=="current_interaction"]
                summary={
                    "policy":policy,"seed":seed,"bundles":bundles,"planned_decisions":expected_count,
                    "decisions":len(decisions),"ack_rows":len(acks),"ack_chain_rows":len(ack_records),
                    "correlated_unique":len(verified),
                    "planned_auth_outcomes":4*bundles,"auth_outcomes_client_matched":auth_matched,
                    "planned_http":bundles,"http_client_hash_matches":http_matches,
                    "planned_shell_http_interactions":7*bundles,
                    "nonfallback_correlated_shell_http":sum(not a["fallback_used"] for a in current),
                    "nonfallback_correlated_auth":sum(not a["fallback_used"] for a in verified.values() if a["timing_scope"]=="local_auth_outcome"),
                    "chain_valid":verification["valid"],"checkpoint_created":checkpoint["status"]=="created"
                }
                prefix.with_suffix(".json").write_text(json.dumps({"summary":summary,"client_observations":observations,
                    "chain":chain,"acknowledgements":acks,"checkpoint":checkpoint,"verification":verification},indent=2)+"\n")
                return summary
            finally:
                for proc in reversed(processes):
                    proc.terminate()
                    try: proc.wait(timeout=10)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                        proc.wait()


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out",type=Path,required=True)
    parser.add_argument("--blocks",type=int,default=2)
    parser.add_argument("--bundles",type=int,default=2)
    parser.add_argument("--first-seed",type=int,default=1001)
    args=parser.parse_args()
    if args.blocks<1 or args.bundles<1: parser.error("positive trial counts required")
    out=args.out.resolve()
    out.mkdir(parents=True,exist_ok=False)
    summaries=[]
    for seed in range(args.first_seed,args.first_seed+args.blocks):
        order=POLICIES.copy()
        random.Random(seed).shuffle(order)
        for policy in order:
            row=trial(policy,seed,args.bundles,out)
            print(json.dumps(row),flush=True)
            summaries.append(row)
            (out/"summary.json").write_text(json.dumps(summaries,indent=2)+"\n")
    return 0


if __name__=="__main__":
    raise SystemExit(main())
