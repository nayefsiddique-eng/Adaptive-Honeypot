"""Independently recalculate engineering coverage from exported trial JSON.

Expected full study: 24 predetermined matched blocks, four PRAETOR policies
plus upstream Cowrie, one bundle per trial.
"""
import argparse
import collections
import csv
import hashlib
import json
from pathlib import Path
import re

def sha(s):
    return hashlib.sha256(s.encode()).hexdigest()

def canonical(v):
    return json.dumps(v,sort_keys=True,separators=(",",":"),ensure_ascii=True)

def evidence_identity(r):
    return tuple(r[k] for k in ("decision_id","session_id","event_id","protocol"))

def check_praetor(path):
    t=json.loads(path.read_text())
    rows=t["chain"]
    checkpoint=t["checkpoint"]["checkpoint"]
    fields=("sequence_index","record_type","event_id","session_id","decision_id","protocol",
            "raw_payload_hash","applied_policy_hash","observed_response_hash","fallback_used","timing_scope")
    previous="GENESIS"
    for i,r in enumerate(rows,1):
        assert r["sequence_index"]==i and r["prev_hash"]==previous
        assert r["canonical_payload"]==canonical({k:r[k] for k in fields})
        assert r["record_hash"]==sha(previous+"|"+r["canonical_payload"])
        previous=r["record_hash"]
    assert checkpoint["record_count"]==len(rows)
    assert checkpoint["start_seq"]==1 and checkpoint["end_seq"]==len(rows)
    assert checkpoint["head_hash"]==rows[0]["record_hash"] and checkpoint["tail_hash"]==previous
    assert checkpoint["checkpoint_hash"]==sha(canonical({k:checkpoint[k] for k in
        ("start_seq","end_seq","record_count","head_hash","tail_hash")}))
    d={r["decision_id"]:r for r in rows if r["record_type"]=="decision"}
    ar={r["decision_id"]:r for r in rows if r["record_type"]=="acknowledgement"}
    a={r["decision_id"]:r for r in t["acknowledgements"]}
    assert len(d)+len(ar)==len(rows)
    assert len(a)==len(t["acknowledgements"])
    valid={}
    for id in d.keys() & ar.keys() & a.keys():
        dec,rec,ack=d[id],ar[id],a[id]
        if evidence_identity(dec)!=evidence_identity(rec) or evidence_identity(dec)!=evidence_identity(ack): continue
        if dec["raw_payload_hash"]!=rec["raw_payload_hash"] or rec["observed_response_hash"]!=ack["observed_response_hash"]: continue
        if rec["fallback_used"]!=ack["fallback_used"] or rec["timing_scope"]!=ack["timing_scope"]: continue
        expected_policy_hash=sha(canonical({
            "decision_id":id,"applied_profile":ack["applied_profile"],"applied_level":ack["applied_level"],
            "applied_delay_ms":ack["applied_delay_ms"],"applied_banner":ack["applied_banner"],
            "applied_decoy_files":sorted(ack["applied_decoy_files"]),"fallback_used":ack["fallback_used"],
        }))
        if rec["applied_policy_hash"]!=expected_policy_hash:continue
        valid[id]=ack
    matched_auth=collections.Counter()
    matched_cmd=collections.Counter()
    for id,ack in valid.items():
        dec=d[id]
        if ack["timing_scope"]=="local_auth_outcome":
            matched_auth[(dec["protocol"],dec["raw_payload_hash"],ack["observed_response_hash"])]+=1
            assert ack["applied_profile"]=="local_auth" and ack["applied_level"]=="not_applicable"
            assert not ack["applied_decoy_files"] and ack["applied_delay_ms"]==0 and ack["applied_banner"] is None
        elif dec["protocol"] in ("ssh","telnet"):
            matched_cmd[(dec["protocol"],dec["raw_payload_hash"])]+=1
    expected_auth=collections.Counter()
    http_matches=0
    for ob in t["client_observations"]:
        if ob["kind"]=="auth" and ob["accepted"]==ob["expected"]:
            result="accepted" if ob["accepted"] else "rejected"
            expected_auth[(ob["protocol"],ob["fixture_hash"],sha(f"auth-outcome-v1|{ob['protocol']}|{result}"))]+=1
        if ob["kind"]=="http":
            ack=valid.get(ob["decision_id"])
            http_matches+=bool(ack and ack["observed_response_hash"]==ob["response_hash"] and ack["applied_banner"]==ob["banner"])
    b=t["summary"]["bundles"]
    expected_cmd=collections.Counter({(p,sha(c)):b for p in ("ssh","telnet") for c in ("pwd","ls","exit")})
    return {"policy":t["summary"]["policy"],"seed":t["summary"]["seed"],"planned_decisions":11*b,
            "correlated":len(valid),"auth_expected":4*b,"auth_matched":sum((matched_auth&expected_auth).values()),
            "command_expected":6*b,"command_matched":sum((matched_cmd&expected_cmd).values()),
            "http_expected":b,"http_matched":http_matches,
            "all_decisions_nonfallback":all(not x["fallback_used"] for x in valid.values()),
            "chain_and_checkpoint_valid":True}

def check_cowrie(path):
    t=json.loads(path.read_text())
    s=t["summary"]
    seed=s["seed"]
    cfg=s["reference_config"]
    ports={int(port):proto for proto,port in re.findall(r"\[(ssh|telnet)\][\s\S]*?listen_endpoints = tcp:(\d+):interface=127\.0\.0\.1",cfg)}
    protocols={r["session"]:ports.get(r.get("dst_port"),r.get("protocol")) for r in t["events"] if r.get("eventid")=="cowrie.session.connect"}
    auth=collections.Counter()
    cmds=collections.Counter()
    for r in t["events"]:
        p=protocols.get(r.get("session"))
        if r.get("eventid") in ("cowrie.login.success","cowrie.login.failed"):
            auth[(p,r.get("password"),r["eventid"]=="cowrie.login.success")]+=1
        if r.get("eventid")=="cowrie.command.input":
            cmds[(p,r.get("input"))]+=1
    expected_auth=collections.Counter((r["protocol"],"admin" if r["auth"]=="good" else f"invalid-test-{seed}-0",r["accepted"])
                                     for r in s["actual_observations"] if r["accepted"]==(r["auth"]=="good"))
    expected_cmd=collections.Counter((p,c) for p in ("ssh","telnet") for c in ("pwd","ls","exit"))
    return {"policy":"cowrie_3.1.14","seed":seed,"planned_decisions":None,"correlated":None,
            "auth_expected":4,"auth_matched":sum((auth&expected_auth).values()),
            "command_expected":6,"command_matched":sum((cmds&expected_cmd).values()),
            "http_expected":None,"http_matched":None,"all_decisions_nonfallback":None,
            "chain_and_checkpoint_valid":None}

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--praetor",type=Path,required=True)
    p.add_argument("--cowrie",type=Path,required=True)
    p.add_argument("--output",type=Path,required=True)
    p.add_argument("--blocks",type=int,default=24)
    a=p.parse_args()
    rows=[check_praetor(x) for x in sorted(a.praetor.glob("*_*.json"))]
    rows.extend(check_cowrie(x) for x in sorted(a.cowrie.glob("[0-9]*.json")))
    expected_policies=("static","random","rule_based","adaptive_cmarl","cowrie_3.1.14")
    assert len(rows)==a.blocks*len(expected_policies)
    seeds={r["seed"] for r in rows}
    assert len(seeds)==a.blocks
    assert {(r["policy"],r["seed"]) for r in rows}=={(p,s) for p in expected_policies for s in seeds}
    agg={}
    for policy in expected_policies:
        selected=[r for r in rows if r["policy"]==policy]
        agg[policy]={"blocks":len(selected)}
        for field in ("planned_decisions","correlated","auth_expected","auth_matched","command_expected","command_matched","http_expected","http_matched"):
            val=[r[field] for r in selected]
            agg[policy][field]=sum(v for v in val if v is not None) if all(v is not None for v in val) else None
        agg[policy]["complete_shared_blocks"]=sum(r["auth_matched"]==r["auth_expected"] and r["command_matched"]==r["command_expected"] for r in selected)
        # No per-event independence claim. Exact lower bound if all blocks pass under independent-block assumption.
        agg[policy]["all_success_two_sided_95_lower_bound_if_independent"]=0.025**(1/len(selected)) if agg[policy]["complete_shared_blocks"]==len(selected) else None
    a.output.mkdir(parents=True,exist_ok=False)
    with (a.output/"independent_trial_metrics.csv").open("w",newline="") as f:
        w=csv.DictWriter(f,fieldnames=list(rows[0]));w.writeheader();w.writerows(rows)
    (a.output/"independent_summary.json").write_text(json.dumps(agg,indent=2)+"\n")
    print(json.dumps(agg,indent=2))
if __name__=="__main__":main()
