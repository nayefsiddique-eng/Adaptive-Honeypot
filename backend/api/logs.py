import os
import random as _random
import time
import hashlib
import logging
import uuid
import threading
from datetime import datetime, timedelta, UTC
from fastapi import APIRouter, Depends, Header, HTTPException
from sqlalchemy.orm import Session
from sqlalchemy.exc import SQLAlchemyError
from pydantic import BaseModel, Field
from typing import List, Optional
from backend.database import get_db
from backend.config import settings
from backend.core.evidence_integrity import (
    append_evidence_record,
    canonical_json,
    create_checkpoint,
    sha256_text,
    verify_evidence_chain,
)
from backend.models.evidence import EvidenceRecord, PolicyAcknowledgement

logger = logging.getLogger(__name__)
from backend.models.attack import AttackLog
from backend.models.session import AttackerSession
from backend.models.reputation import AttackerReputation
from backend.core.feature_extractor import extract_features, classify_attack_heuristic
from backend.core.traffic_logger import log_event
from backend.services.mitre_mapper import map_to_mitre
from backend.services.classifier import predict, models_loaded
from backend.services.geoip_enricher import enrich_ip
from backend.core.threat_intel import evaluate_ip_threat
from backend.core.adaptive_engine import decide_behavior
from backend.core.decision_engine import detect_attack_chain, get_deception_profile
from backend.core.cooperative_rl_engine import choose_rl_action, serialize_state, get_history_bucket

router = APIRouter()

class LogRequest(BaseModel):
    ip_address: str
    port: int
    protocol: str
    payload: Optional[str] = ""
    metadata: Optional[dict] = {}

def calculate_risk_score(features: dict, attack_type: str, confidence: float) -> float:
    severity_map = {
        "brute_force": 60, "port_scan": 40, "sql_injection": 80,
        "xss": 70, "command_injection": 90, "malware_delivery": 95,
        "path_traversal": 65, "unknown": 20,
        "ldap_injection": 85, "ssrf": 75, "deserialization": 90,
        "dns_tunneling": 70, "credential_stuffing": 65
    }
    score = severity_map.get(attack_type, 20)
    score += min(features.get("login_attempts", 0) * 2, 20)
    score += min(features.get("ports_scanned", 0) * 3, 15)

    conf_factor = 0.5 + 0.5 * confidence if confidence > 0 else 0.6
    score = score * conf_factor
    return min(round(score, 2), 100.0)

@router.post("/ingest")
async def ingest_log(req: LogRequest, db: Session = Depends(get_db)):
    start_time = time.time()

    raw_event = log_event(req.ip_address, req.port, req.protocol, req.payload, req.metadata)

    features = extract_features(req.ip_address, req.port, req.protocol, req.payload, req.metadata)
    ttp_fingerprint = features.pop("ttp_fingerprint", None)

    ml_disabled = os.environ.get("DISABLE_ML_MODELS", "0") == "1" or os.environ.get("PRAETOR_DISABLE_ML", "0") == "1"
    if (not ml_disabled) and models_loaded():
        ml_result = predict(features)
        attack_type = ml_result["attack_type"]
        confidence = ml_result["confidence"]
        is_anomaly = ml_result["is_anomaly"]
        ml_result = {}
    else:
        attack_type = classify_attack_heuristic(features)
        confidence = 0.0
        is_anomaly = False
        ml_result = {}

    mitre = map_to_mitre(attack_type)
    risk_score = calculate_risk_score(features, attack_type, confidence)

    geo = enrich_ip(req.ip_address)

    intel = await evaluate_ip_threat(req.ip_address)

    try:
        reputation = db.query(AttackerReputation).filter(AttackerReputation.ip_address == req.ip_address).first()
        if not reputation:
            reputation = AttackerReputation(
                ip_address=req.ip_address,
                total_sessions=1,
                attack_count=1,
                previous_attack_types=[attack_type],
                country=geo["country"],
                city=geo["city"],
                isp=geo["isp"],
                latitude=geo["latitude"],
                longitude=geo["longitude"],
                abuse_ip_db_score=intel["abuseipdb_score"],
                alien_vault_score=intel["alienvault_score"],
                reputation_score=max(0.0, 100.0 - intel["reputation_score"])
            )
            db.add(reputation)
        else:
            reputation.attack_count += 1

            prev_attacks = list(reputation.previous_attack_types)
            if attack_type not in prev_attacks:
                prev_attacks.append(attack_type)
                reputation.previous_attack_types = prev_attacks

            local_freq_penalty = min(reputation.attack_count * 2.0, 40.0)
            external_feed_penalty = intel["reputation_score"] * 0.60
            reputation.reputation_score = max(0.0, round(100.0 - local_freq_penalty - external_feed_penalty, 2))

            if reputation.latitude == 0.0 and geo["latitude"] != 0.0:
                reputation.latitude = geo["latitude"]
                reputation.longitude = geo["longitude"]
                reputation.country = geo["country"]
                reputation.city = geo["city"]
                reputation.isp = geo["isp"]

        time_limit = datetime.now(UTC).replace(tzinfo=None) - timedelta(minutes=30)
        session = db.query(AttackerSession).filter(
            AttackerSession.ip_address == req.ip_address,
            AttackerSession.is_active == True,
            AttackerSession.last_seen >= time_limit
        ).first()

        now_dt = datetime.now(UTC).replace(tzinfo=None).replace(tzinfo=None)

        if not session:
            session_id = raw_event["session_id"]
            session = AttackerSession(
                ip_address=req.ip_address,
                session_id=session_id,
                attack_count=1,
                attack_types=[attack_type],
                risk_score=risk_score,
                honeypot_state="default",
                fake_services=[],
                is_active=True,
                session_duration=0.0,
                commands_issued=[],
                payload_hashes=[],
                deception_score_avg=0.0,
                attack_chain_name=None,
                attack_chain_progress=0,
                first_seen=now_dt,
                last_seen=now_dt
            )
            db.add(session)
            reputation.total_sessions += 1
        else:
            session_id = session.session_id
            session.attack_count += 1

            sess_types = list(session.attack_types) if session.attack_types else []
            if attack_type not in sess_types:
                sess_types.append(attack_type)
                session.attack_types = sess_types

            session.risk_score = max(session.risk_score or 0.0, risk_score)

            if session.first_seen:
                if isinstance(session.first_seen, str):
                    try:
                        fs_dt = datetime.fromisoformat(session.first_seen.replace("Z", "+00:00")).replace(tzinfo=None)
                    except Exception:
                        fs_dt = now_dt
                elif hasattr(session.first_seen, "replace"):
                    fs_dt = session.first_seen.replace(tzinfo=None)
                else:
                    fs_dt = session.first_seen
                session.session_duration = max(0.0, (now_dt - fs_dt).total_seconds())
            else:
                session.first_seen = now_dt
                session.session_duration = 0.0

        session_commands = list(session.commands_issued)
        if attack_type == "command_injection" and req.payload:
            session_commands.append(req.payload.strip())
        elif attack_type == "brute_force" and req.payload:
            session_commands.append(f"AUTHENTICATION TRY: {req.payload.strip()}")
        elif req.payload:
            session_commands.append(req.payload.strip())
        session.commands_issued = session_commands

        if features.get("is_fingerprinting_attempt"):
            session.fingerprinting_attempts = (session.fingerprinting_attempts or 0) + 1
        if features.get("is_payload_download_attempt"):
            session.download_attempts = (session.download_attempts or 0) + 1

        session_hashes = list(session.payload_hashes)
        if req.payload:
            p_hash = hashlib.sha256(req.payload.encode()).hexdigest()
            if p_hash not in session_hashes:
                session_hashes.append(p_hash)
        session.payload_hashes = session_hashes

        current_depth = session.interaction_depth or 0
        depth_map = {0: "low", 1: "low", 2: "medium", 3: "high", 4: "high"}
        current_level = depth_map.get(current_depth, "low")

        prev_profile_val = session.honeypot_state or "default"
        prev_risk_val = session.risk_score or 0.0

        from backend.core.decision_engine import (
            AutonomousDecisionEngine,
            DECEPTION_PROFILES,
            get_deception_profile,
        )
        policy_mode = os.environ.get("PRAETOR_POLICY_MODE", "adaptive_cmarl").strip().lower()
        decision_engine = AutonomousDecisionEngine(db)
        decision_eval = decision_engine.evaluate_decision_state(
            req.ip_address, session_id, attack_type, confidence,
            prev_profile=prev_profile_val, prev_risk=prev_risk_val
        )

        if policy_mode == "static":
            profile_key = "unknown"
            level = "low"
            action_str = f"{profile_key}:{level}"
            selected = {"network": level, "service": profile_key, "intel": "log_keystrokes"}
            profile = get_deception_profile(profile_key)
            decision_eval["recommended_strategy"] = action_str
            decision_eval["agents_decisions"] = selected
            decision_eval["profile_details"] = profile
        elif policy_mode == "random":
            seed_val = int(os.environ.get("PRAETOR_POLICY_SEED", "42"))
            rng = _random.Random(seed_val + (reputation.attack_count or 0))
            profile_key = rng.choice(sorted(DECEPTION_PROFILES.keys()))
            level = rng.choice(["low", "medium", "high"])
            action_str = f"{profile_key}:{level}"
            selected = {"network": level, "service": profile_key, "intel": "log_keystrokes"}
            profile = get_deception_profile(profile_key)
            decision_eval["recommended_strategy"] = action_str
            decision_eval["agents_decisions"] = selected
            decision_eval["profile_details"] = profile
        elif policy_mode in {"rule_based", "no_rl"}:
            profile_key = attack_type if attack_type in DECEPTION_PROFILES else "unknown"
            level = "high" if risk_score >= 80 else "medium" if risk_score >= 50 else "low"
            action_str = f"{profile_key}:{level}"
            selected = {"network": level, "service": profile_key, "intel": "enrich_metadata"}
            profile = get_deception_profile(profile_key)
            decision_eval["recommended_strategy"] = action_str
            decision_eval["agents_decisions"] = selected
            decision_eval["profile_details"] = profile
        else:
            action_str = decision_eval["recommended_strategy"]
            selected = decision_eval["agents_decisions"]
            profile = decision_eval["profile_details"]

        policy_confidence = decision_eval["confidence_score"]
        state_str = serialize_state(attack_type, get_history_bucket(reputation.total_sessions), current_level)

        session.rl_state = state_str
        session.rl_action = action_str
        session.rl_network_action = selected.get("network", "default:medium")
        session.rl_intel_action = selected.get("intel", "delayed_response")

        parts = action_str.split(":")
        profile_key = parts[0]
        level = parts[1] if len(parts) > 1 else "low"

        action_map = {"low": "monitor", "medium": "active_deception", "high": "full_deception"}
        deception = {
            "action": action_map.get(level, "monitor"),
            "interaction_level": level,
            "honeypot_state": profile["state"],
            "fake_services": profile["fake_services"],
            "fake_banners": profile["fake_banners"],
            "response_delay_ms": profile["response_delay_ms"],
            "fake_credentials_accepted": profile["fake_credentials_accepted"],
            "decoy_files": profile["decoy_files"],
            "exposed_ports": [80, 22] if level == "low" else [21, 22, 23, 80, 443, 445, 3306, 3389, 8080],
            "reasoning": decision_eval["reasoning_trace"],
            "predicted_next_ttp": decision_eval["predicted_next_ttp"],
            "expected_attacker_objective": decision_eval["expected_attacker_objective"],
            "deception_score": 0.0
        }

        from backend.core.adaptive_engine import calculate_deception_score
        deception["deception_score"] = calculate_deception_score(
            level,
            profile["fake_services"],
            profile["decoy_files"],
            profile["response_delay_ms"]
        )
        session.rl_deception_score = deception["deception_score"]

        session.honeypot_state = deception["honeypot_state"]
        session.fake_services = deception["fake_services"]

        depth_levels = {"low": 1, "medium": 2, "high": 3}
        session.interaction_depth = max(current_depth, depth_levels.get(level, 1))
        session.last_seen = now_dt

        current_count = session.attack_count
        prev_avg = session.deception_score_avg or 0.0
        session.deception_score_avg = round((prev_avg * (current_count - 1) + deception["deception_score"]) / current_count, 4)

        chain_result = detect_attack_chain(reputation.previous_attack_types)
        session.attack_chain_name = chain_result["chain_name"]
        session.attack_chain_progress = chain_result["chain_progress"]

        response_time_ms = round((time.time() - start_time) * 1000.0, 3)

        conn_id = (req.metadata or {}).get("connection_id")
        conn_seq = (req.metadata or {}).get("connection_seq")

        log = AttackLog(
            session_id=session_id,
            connection_id=str(conn_id) if conn_id is not None else None,
            connection_seq=int(conn_seq) if conn_seq is not None else None,
            ip_address=req.ip_address,
            port=req.port,
            protocol=req.protocol,
            attack_type=attack_type,
            confidence=confidence,
            risk_score=risk_score,
            mitre_technique=mitre["technique_id"],
            country=geo["country"],
            city=geo["city"],
            isp=geo["isp"],
            latitude=geo["latitude"],
            longitude=geo["longitude"],
            raw_payload=req.payload,
            features=features,
            ttp_fingerprint=ttp_fingerprint,
            response_time_ms=response_time_ms
        )
        db.add(log)
        # Flush to assign log.id, then commit atomically alongside the evidence record.
        db.flush()

        decision_id = str(uuid.uuid4())
        policy_epoch = int(time.time() * 1000)
        raw_payload_hash = sha256_text(req.payload or "")
        selected_policy_preimage = {
            "decision_id": decision_id,
            "recommended_strategy": action_str,
            "deception": deception,
        }
        applied_policy_hash = sha256_text(canonical_json(selected_policy_preimage))
        if os.environ.get("PRAETOR_DISABLE_EVIDENCE_CORRELATION", "0") == "1":
            db.commit()
            db.refresh(log)
        else:
            append_evidence_record(
                db,
                record_type="decision",
                event_id=log.id,
                session_id=session_id,
                decision_id=decision_id,
                protocol=req.protocol,
                raw_payload_hash=raw_payload_hash,
                applied_policy_hash=applied_policy_hash,
                observed_response_hash="",
                fallback_used=False,
                timing_scope="decision_issued",
                connection_id=log.connection_id,
                connection_seq=log.connection_seq,
                selected_policy_json=canonical_json(selected_policy_preimage),
                commit=True,
            )
            db.refresh(log)
    except SQLAlchemyError as db_err:
        db.rollback()
        logger.error(f"Database transaction failure during log ingestion: {str(db_err)}", exc_info=True)
        raise HTTPException(status_code=500, detail="Database transaction integrity failure.")
    except Exception as e:
        db.rollback()
        logger.error(f"Generic internal failure during log ingestion: {str(e)}", exc_info=True)
        raise HTTPException(status_code=500, detail="Database transaction failure.")

    return {
        "id": log.id,
        "event_id": log.id,
        "decision_id": decision_id,
        "policy_epoch": policy_epoch,
        "raw_payload_hash": raw_payload_hash,
        "applied_policy_hash": applied_policy_hash,
        "selected_policy_preimage": {
            "decision_id": decision_id,
            "recommended_strategy": action_str,
            "deception": deception,
        },
        "session_id": session_id,
        "attack_type": attack_type,
        "confidence": confidence,
        "is_anomaly": is_anomaly,
        "risk_score": risk_score,
        "mitre": mitre,
        "geoip": geo,
        "deception": deception,
        "autonomous_decision": decision_eval,
        "attack_chain": chain_result,
        "response_time_ms": response_time_ms
    }

from backend.api.auth import require_management_key


class PolicyAckRequest(BaseModel):
    decision_id: str
    session_id: str
    event_id: Optional[int] = None
    protocol: str
    applied_profile: str
    applied_level: str = "low"
    applied_delay_ms: int = 0
    applied_banner: Optional[str] = None
    applied_decoy_files: List[str] = Field(default_factory=list)
    fallback_used: bool = False
    fallback_reason: Optional[str] = None
    raw_payload_hash: str = ""
    observed_response_hash: str
    canonical_response_hash: Optional[str] = None
    server_response_b64: Optional[str] = None
    timing_scope: str = "current_interaction"
    ack_latency_ms: float = 0.0
    connection_id: Optional[str] = None
    connection_seq: Optional[int] = None


_ACK_LOCK = threading.Lock()


@router.post("/ack")
def acknowledge_policy(
    req: PolicyAckRequest,
    db: Session = Depends(get_db),
    x_ack_token: Optional[str] = Header(default=None, alias="X-Ack-Token"),
):
    """Record explicit decoy policy-application acknowledgement and append to evidence chain."""
    if os.environ.get("PRAETOR_REQUIRE_ACK_AUTH", "0") == "1":
        expected_token = os.environ.get("PRAETOR_ACK_TOKEN") or settings.MANAGEMENT_API_KEY
        if not x_ack_token or x_ack_token != expected_token:
            raise HTTPException(status_code=401, detail="Invalid or missing X-Ack-Token")
    if os.environ.get("PRAETOR_DISABLE_EVIDENCE_CORRELATION", "0") == "1":
        raise HTTPException(status_code=503, detail="Evidence correlation disabled by runtime configuration")
    # This lock protects identity validation and a single-worker atomic append.
    with _ACK_LOCK:
        decision = db.query(EvidenceRecord).filter_by(
            record_type="decision", decision_id=req.decision_id
        ).one_or_none()
        if decision is None:
            raise HTTPException(status_code=404, detail="Unknown decision")
        identity = (req.session_id, req.event_id, req.protocol.lower(), req.raw_payload_hash)
        expected = (decision.session_id, decision.event_id, decision.protocol, decision.raw_payload_hash)
        if identity != expected:
            raise HTTPException(status_code=409, detail="Decision identity mismatch")
        if db.query(PolicyAcknowledgement).filter_by(decision_id=req.decision_id).first():
            raise HTTPException(status_code=409, detail="Decision already acknowledged")
        return _append_ack(req, db)


def _append_ack(req: PolicyAckRequest, db: Session):
    try:
        ack = PolicyAcknowledgement(
            decision_id=req.decision_id,
            session_id=req.session_id,
            connection_id=req.connection_id,
            connection_seq=req.connection_seq,
            event_id=req.event_id,
            protocol=req.protocol.lower(),
            applied_profile=req.applied_profile,
            applied_level=req.applied_level,
            applied_delay_ms=req.applied_delay_ms,
            applied_banner=req.applied_banner,
            applied_decoy_files=req.applied_decoy_files,
            fallback_used=req.fallback_used,
            fallback_reason=req.fallback_reason,
            observed_response_hash=req.observed_response_hash,
            canonical_response_hash=req.canonical_response_hash,
            server_response_b64=req.server_response_b64,
            timing_scope=req.timing_scope,
            ack_latency_ms=req.ack_latency_ms,
        )
        # The evidence append commits the pending acknowledgement and chain row together.
        db.add(ack)

        applied_policy_hash = sha256_text(canonical_json({
            "decision_id": req.decision_id,
            "applied_profile": req.applied_profile,
            "applied_level": req.applied_level,
            "applied_delay_ms": req.applied_delay_ms,
            "applied_banner": req.applied_banner,
            "applied_decoy_files": sorted(req.applied_decoy_files),
            "fallback_used": req.fallback_used,
        }))
        rec = append_evidence_record(
            db,
            record_type="acknowledgement",
            event_id=req.event_id,
            session_id=req.session_id,
            decision_id=req.decision_id,
            protocol=req.protocol,
            raw_payload_hash=req.raw_payload_hash,
            applied_policy_hash=applied_policy_hash,
            observed_response_hash=req.observed_response_hash,
            fallback_used=req.fallback_used,
            timing_scope=req.timing_scope,
            connection_id=req.connection_id,
            connection_seq=req.connection_seq,
            commit=True,
        )
        db.refresh(ack)
        return {
            "status": "acknowledged",
            "ack_id": ack.id,
            "evidence_seq": rec.sequence_index,
            "record_hash": rec.record_hash,
        }
    except SQLAlchemyError as db_err:
        db.rollback()
        logger.error(f"Database failure recording policy ack: {db_err}", exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to record policy acknowledgement.")


@router.get("/evidence/verify", dependencies=[Depends(require_management_key)])
def verify_evidence(db: Session = Depends(get_db)):
    """Verify the forensic SHA-256 evidence hash chain and checkpoints."""
    return verify_evidence_chain(db)


@router.post("/evidence/checkpoint", dependencies=[Depends(require_management_key)])
def create_evidence_checkpoint(db: Session = Depends(get_db)):
    """Create a cryptographic checkpoint over the current evidence chain."""
    cp = create_checkpoint(db)
    if cp is None:
        return {"status": "empty", "checkpoint": None}
    return {
        "status": "created",
        "checkpoint": {
            "id": cp.id,
            "start_seq": cp.start_seq,
            "end_seq": cp.end_seq,
            "record_count": cp.record_count,
            "head_hash": cp.head_hash,
            "tail_hash": cp.tail_hash,
            "checkpoint_hash": cp.checkpoint_hash,
        },
    }

@router.get("", dependencies=[Depends(require_management_key)])
def get_logs_by_ip(ip: Optional[str] = None, db: Session = Depends(get_db)):
    if ip:
        logs = db.query(AttackLog).filter(AttackLog.ip_address == ip).order_by(AttackLog.timestamp.desc()).all()
    else:
        logs = db.query(AttackLog).order_by(AttackLog.timestamp.desc()).limit(100).all()
    res = []
    for l in logs:
        sess = db.query(AttackerSession).filter(AttackerSession.session_id == l.session_id).first() if l.session_id else None
        chain_name = sess.attack_chain_name if sess else None
        res.append({
            "id": l.id,
            "session_id": l.session_id,
            "ip_address": l.ip_address,
            "port": l.port,
            "protocol": l.protocol,
            "attack_type": l.attack_type,
            "confidence": l.confidence,
            "risk_score": l.risk_score,
            "mitre_technique": l.mitre_technique,
            "country": l.country,
            "city": l.city,
            "isp": l.isp,
            "latitude": l.latitude,
            "longitude": l.longitude,
            "raw_payload": l.raw_payload,
            "features": l.features,
            "ttp_fingerprint": l.ttp_fingerprint,
            "response_time_ms": l.response_time_ms,
            "timestamp": l.timestamp.isoformat() + "Z" if l.timestamp else None,
            "chain_name": chain_name
        })
    return res

@router.get("/recent", dependencies=[Depends(require_management_key)])
def get_recent_logs(limit: int = 50, db: Session = Depends(get_db)):
    # Limit maximum log request size to prevent resource exhaustion
    limit = min(max(1, limit), 100)
    logs = db.query(AttackLog).order_by(AttackLog.timestamp.desc()).limit(limit).all()
    res = []
    for l in logs:
        sess = db.query(AttackerSession).filter(AttackerSession.session_id == l.session_id).first() if l.session_id else None
        chain_name = sess.attack_chain_name if sess else None

        state_val = sess.honeypot_state if sess and sess.honeypot_state else "default:low"
        action_val = sess.rl_action if sess and sess.rl_action else "default:low"

        deception_info = {
            "honeypot_state": state_val,
            "deception_score": sess.deception_score_avg if sess else 0.0,
            "action": action_val
        }

        ai_info = {
            "recommended_strategy": action_val,
            "confidence_score": l.confidence if l.confidence is not None else 0.0,
            "reasoning_trace": f"Autonomous decision engine applied strategy '{action_val}' based on active session telemetry.",
            "predicted_next_ttp": sess.attack_chain_name if sess and sess.attack_chain_name else "unknown",
            "threat_fusion": {
                "threat_actor_profile": "Script Kiddie" if l.risk_score < 60 else "APT Threat Actor"
            }
        }

        res.append({
            "id": l.id,
            "session_id": l.session_id,
            "ip_address": l.ip_address,
            "port": l.port,
            "protocol": l.protocol,
            "attack_type": l.attack_type,
            "confidence": l.confidence,
            "risk_score": l.risk_score,
            "mitre_technique": l.mitre_technique,
            "country": l.country,
            "city": l.city,
            "isp": l.isp,
            "latitude": l.latitude,
            "longitude": l.longitude,
            "raw_payload": l.raw_payload,
            "features": l.features,
            "ttp_fingerprint": l.ttp_fingerprint,
            "response_time_ms": l.response_time_ms,
            "timestamp": l.timestamp.isoformat() + "Z" if l.timestamp else None,
            "chain_name": chain_name,
            "deception": deception_info,
            "autonomous_decision": ai_info
        })
    return res

@router.get("/{log_id}", dependencies=[Depends(require_management_key)])
def get_log(log_id: int, db: Session = Depends(get_db)):
    log = db.query(AttackLog).filter(AttackLog.id == log_id).first()
    if not log:
        raise HTTPException(status_code=404, detail="Log not found")
    return log

