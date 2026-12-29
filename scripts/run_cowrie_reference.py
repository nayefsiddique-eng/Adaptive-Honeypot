"""Upstream Cowrie 3.1.14 reference: SSH/Telnet only, benign localhost fixtures.

Comparison is restricted to auth outcome and input-command logging. HTTP,
PRAETOR-specific decisions, adaptive policy actuation and SHA-256 chain are N/A.
Each block uses a fresh Cowrie state directory and a matching fixture allowlist.
"""
import argparse
import asyncio
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import random
import subprocess
import sys
import tempfile
import time

import asyncssh
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from scripts.run_phase4_correlation import await_ready, tcp_ready
from scripts.run_phase3_evaluation import _unused_port

async def until_prompt(reader, timeout=10):
    """Accept either the normal user prompt or root prompt."""
    async def collect():
        out=""
        while True:
            ch=await reader.read(1)
            if not ch: raise EOFError("shell closed before prompt")
            if isinstance(ch,bytes): ch=ch.decode("utf-8","ignore")
            out+=ch
            if out.endswith(("$ ","# ")): return out
    return await asyncio.wait_for(collect(),timeout)

async def exercise(ssh,tel,seed):
    bad=f"invalid-test-{seed}-0"
    observations=[]
    options=dict(host="127.0.0.1",port=ssh,username="admin",known_hosts=None,preferred_auth="password")
    try:
        async with asyncssh.connect(**options,password=bad):
            observations.append({"protocol":"ssh","auth":"bad","accepted":True})
    except asyncssh.PermissionDenied:
        observations.append({"protocol":"ssh","auth":"bad","accepted":False})
    async with asyncssh.connect(**options,password="admin") as conn:
        proc=await conn.create_process(term_type="xterm")
        await until_prompt(proc.stdout)
        outputs=[]
        for command in ("pwd","ls"):
            proc.stdin.write(command+"\n")
            outputs.append(await until_prompt(proc.stdout))
        proc.stdin.write("exit\n")
        await asyncio.wait_for(proc.wait_closed(),10)
        observations.append({"protocol":"ssh","auth":"good","accepted":True,"outputs":outputs})
    reader,writer=await asyncio.open_connection("127.0.0.1",tel)
    try:
        async def read(marker):
            return await asyncio.wait_for(reader.readuntil(marker),10)
        await read(b"login: ")
        writer.write(b"admin\r\n")
        await read(b"Password: ")
        writer.write((bad+"\r\n").encode())
        rejection=await read(b"login: ")
        observations.append({"protocol":"telnet","auth":"bad","accepted":b"Login incorrect" not in rejection})
    finally:
        writer.close()
        await writer.wait_closed()
    reader,writer=await asyncio.open_connection("127.0.0.1",tel)
    try:
        await asyncio.wait_for(reader.readuntil(b"login: "),10)
        writer.write(b"admin\r\n")
        await asyncio.wait_for(reader.readuntil(b"Password: "),10)
        writer.write(b"admin\r\n")
        await until_prompt(reader)
        outputs=[]
        for command in ("pwd","ls"):
            writer.write((command+"\r\n").encode())
            outputs.append(await until_prompt(reader))
        writer.write(b"exit\r\n")
        await asyncio.wait_for(reader.read(),10)
        observations.append({"protocol":"telnet","auth":"good","accepted":True,"outputs":outputs})
    finally:
        writer.close()
        await writer.wait_closed()
    return observations

def trial(seed,exe,out):
    ssh,tel=_unused_port(),_unused_port()
    with tempfile.TemporaryDirectory(prefix="cowrie-reference-") as path:
        state=Path(path)
        subprocess.run([exe,"init"],cwd=state,check=True,capture_output=True)
        cfg=f"""[honeypot]
backend = shell
auth_class = UserDB
[ssh]
enabled = true
listen_endpoints = tcp:{ssh}:interface=127.0.0.1
forwarding = false
forward_redirect = false
forward_tunnel = false
[telnet]
enabled = true
listen_endpoints = tcp:{tel}:interface=127.0.0.1
[output_jsonlog]
enabled = true
"""
        (state/"etc/cowrie.cfg").write_text(cfg)
        (state/"etc/userdb.txt").write_text("admin:x:admin\n")
        env={k:v for k,v in os.environ.items() if not k.startswith("COWRIE_")}
        env.update(COWRIE_STDOUT="yes",AUTHBIND_ENABLED="no",PATH=str(Path(exe).parent)+os.pathsep+env.get("PATH", ""))
        with (out/f"{seed}.log").open("w",encoding="utf-8") as log:
            proc=subprocess.Popen([exe,"start"],cwd=state,env=env,stdout=log,stderr=log)
            try:
                await_ready(proc,lambda:tcp_ready(ssh))
                await_ready(proc,lambda:tcp_ready(tel))
                obs=asyncio.run(exercise(ssh,tel,seed))
                time.sleep(.3)
            finally:
                proc.terminate()
                try:proc.wait(timeout=10)
                except subprocess.TimeoutExpired:proc.kill();proc.wait()
        rows=[json.loads(line) for line in (state/"var/log/cowrie/cowrie.json").read_text().splitlines()]
        # Protocol from connect event, using destination ports for disambiguation.
        prot={}
        for row in rows:
            if row.get("eventid")=="cowrie.session.connect":
                port=row.get("dst_port")
                if port in (ssh,tel):prot[row["session"]]="ssh" if port==ssh else "telnet"
                elif row.get("protocol") in ("ssh","telnet"):prot[row["session"]]=row["protocol"]
        auth=Counter()
        commands=Counter()
        for row in rows:
            protocol=prot.get(row.get("session"))
            if row.get("eventid") in ("cowrie.login.success","cowrie.login.failed"):
                auth[(protocol,row.get("password"),row.get("eventid")=="cowrie.login.success")]+=1
            if row.get("eventid")=="cowrie.command.input":
                commands[(protocol,row.get("input"))]+=1
        expected_auth=Counter((r["protocol"], "admin" if r["auth"]=="good" else f"invalid-test-{seed}-0", r["accepted"]) for r in obs)
        expected_commands=Counter((p,c) for p in ("ssh","telnet") for c in ("pwd","ls","exit"))
        result={"seed":seed,"cowrie_version":"3.1.14","actual_observations":obs,"auth_expected":4,
                "auth_client_outcome_matches":sum((expected_auth&auth).values()),"command_expected":6,
                "client_input_log_matches":sum((expected_commands&commands).values()),
                "raw_event_count":len(rows),"reference_config":cfg}
        (out/f"{seed}.json").write_text(json.dumps({"summary":result,"events":rows},indent=2)+"\n")
        return result

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--cowrie",type=Path,required=True)
    p.add_argument("--out",type=Path,required=True)
    p.add_argument("--blocks",type=int,default=1)
    p.add_argument("--first-seed",type=int,default=3001)
    a=p.parse_args()
    out=a.out.resolve();out.mkdir(parents=True,exist_ok=False)
    summary=[]
    for seed in range(a.first_seed,a.first_seed+a.blocks):
        r=trial(seed,str(a.cowrie.resolve()),out)
        summary.append(r)
        (out/"summary.json").write_text(json.dumps(summary,indent=2)+"\n")
        print(json.dumps({k:v for k,v in r.items() if k not in ("actual_observations","reference_config")}),flush=True)
    return 0

if __name__=="__main__":
    raise SystemExit(main())
