"""Shared internal HTTP ingestion, policy validation, fallback, and ack client for PRAETOR decoys."""

from __future__ import annotations

import hashlib
import ipaddress
import logging
import os
import time
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

import httpx

_FAILED_INGEST_COUNT = 0
MAX_APPLIED_DELAY_MS = int(os.environ.get("PRAETOR_MAX_APPLIED_DELAY_MS", "2000"))
POLICY_MAX_AGE_MS = int(os.environ.get("PRAETOR_POLICY_MAX_AGE_MS", "30000"))

DEFAULT_LOCAL_FALLBACK_POLICY: Dict[str, Any] = {
    "action": "monitor",
    "interaction_level": "low",
    "honeypot_state": "default",
    "fake_services": ["http:80", "ssh:22"],
    "fake_banners": {
        "http": "Apache/2.4.52 (Ubuntu)",
        "ssh": "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6",
    },
    "response_delay_ms": 0,
    "fake_credentials_accepted": False,
    "decoy_files": [],
}


def sha256_response(data: str | bytes) -> str:
    raw = data.encode("utf-8", errors="ignore") if isinstance(data, str) else data
    return hashlib.sha256(raw).hexdigest()


def is_internal_url(url: str) -> bool:
    """Return True for loopback, link-local, or internal single-label service hosts."""
    parsed = urlparse(url)
    host = (parsed.hostname or "").strip().lower()
    if not host:
        return True
    if host in {"localhost", "127.0.0.1", "::1", "0.0.0.0"}:
        return True
    if host.endswith(".local") or host.endswith(".internal"):
        return True
    if "." not in host:
        return True
    try:
        ip = ipaddress.ip_address(host)
        return ip.is_loopback or ip.is_private or ip.is_link_local
    except ValueError:
        return False


def create_ingest_client(ingest_url: str, timeout: float = 3.0) -> httpx.AsyncClient:
    """
    Create an AsyncClient that bypasses ambient proxy env vars for internal/loopback
    ingestion URLs while preserving deliberate proxy config for external URLs.
    """
    trust_env = not is_internal_url(ingest_url)
    return httpx.AsyncClient(timeout=timeout, trust_env=trust_env)


def derive_ack_url(ingest_url: str) -> str:
    if ingest_url.endswith("/ingest"):
        return ingest_url[: -len("/ingest")] + "/ack"
    return ingest_url.rstrip("/") + "/ack"


def get_failed_ingest_count() -> int:
    return _FAILED_INGEST_COUNT


def reset_failed_ingest_count() -> None:
    global _FAILED_INGEST_COUNT
    _FAILED_INGEST_COUNT = 0


def parse_and_validate_policy(
    raw_response: Any,
    *,
    min_epoch: int = 0,
    now_ms: Optional[int] = None,
) -> Dict[str, Any]:
    """
    Validate a backend /api/logs/ingest response and extract a bounded deception policy.
    Handles missing, malformed, and stale responses by returning an explicit fallback.
    """
    if not isinstance(raw_response, dict):
        return {
            "fallback_used": True,
            "fallback_reason": "malformed_or_missing_response",
            "decision_id": "fallback-local",
            "session_id": "fallback-session",
            "event_id": None,
            "policy_epoch": 0,
            "raw_payload_hash": "",
            "profile": "unknown",
            "deception": dict(DEFAULT_LOCAL_FALLBACK_POLICY),
        }

    decision_id = raw_response.get("decision_id")
    session_id = raw_response.get("session_id")
    deception = raw_response.get("deception")
    policy_epoch = raw_response.get("policy_epoch", 0)

    if not isinstance(decision_id, str) or not decision_id.strip():
        return {
            "fallback_used": True,
            "fallback_reason": "malformed_missing_decision_id",
            "decision_id": "fallback-local",
            "session_id": str(session_id or "fallback-session"),
            "event_id": raw_response.get("event_id"),
            "policy_epoch": 0,
            "raw_payload_hash": str(raw_response.get("raw_payload_hash", "")),
            "profile": "unknown",
            "deception": dict(DEFAULT_LOCAL_FALLBACK_POLICY),
        }

    if not isinstance(session_id, str) or not session_id.strip() or not isinstance(deception, dict):
        return {
            "fallback_used": True,
            "fallback_reason": "malformed_missing_deception_or_session",
            "decision_id": decision_id,
            "session_id": "fallback-session",
            "event_id": raw_response.get("event_id"),
            "policy_epoch": 0,
            "raw_payload_hash": str(raw_response.get("raw_payload_hash", "")),
            "profile": "unknown",
            "deception": dict(DEFAULT_LOCAL_FALLBACK_POLICY),
        }

    # Stale policy checks: monotonic epoch regression or expired TTL
    current_ms = now_ms if now_ms is not None else int(time.time() * 1000)
    if not isinstance(policy_epoch, int) or policy_epoch <= 0 or policy_epoch < min_epoch:
        return {
            "fallback_used": True,
            "fallback_reason": "stale_policy_epoch",
            "decision_id": decision_id,
            "session_id": session_id,
            "event_id": raw_response.get("event_id"),
            "policy_epoch": policy_epoch if isinstance(policy_epoch, int) else 0,
            "raw_payload_hash": str(raw_response.get("raw_payload_hash", "")),
            "profile": "unknown",
            "deception": dict(DEFAULT_LOCAL_FALLBACK_POLICY),
        }

    if (current_ms - policy_epoch) > POLICY_MAX_AGE_MS:
        return {
            "fallback_used": True,
            "fallback_reason": "stale_policy_expired",
            "decision_id": decision_id,
            "session_id": session_id,
            "event_id": raw_response.get("event_id"),
            "policy_epoch": policy_epoch,
            "raw_payload_hash": str(raw_response.get("raw_payload_hash", "")),
            "profile": "unknown",
            "deception": dict(DEFAULT_LOCAL_FALLBACK_POLICY),
        }

    # Validate & bound policy fields
    delay_raw = deception.get("response_delay_ms", 0)
    fake_banners = deception.get("fake_banners", {})
    decoy_files = deception.get("decoy_files", [])
    if not isinstance(delay_raw, (int, float)) or isinstance(delay_raw, bool) or not isinstance(fake_banners, dict) or not isinstance(decoy_files, list):
        return {
            "fallback_used": True,
            "fallback_reason": "malformed_deception_fields",
            "decision_id": decision_id,
            "session_id": session_id,
            "event_id": raw_response.get("event_id"),
            "policy_epoch": policy_epoch,
            "raw_payload_hash": str(raw_response.get("raw_payload_hash", "")),
            "profile": "unknown",
            "deception": dict(DEFAULT_LOCAL_FALLBACK_POLICY),
        }

    bounded_delay = max(0, min(int(delay_raw), MAX_APPLIED_DELAY_MS))
    bounded_deception = {
        "action": str(deception.get("action", "monitor")),
        "interaction_level": str(deception.get("interaction_level", "low")),
        "honeypot_state": str(deception.get("honeypot_state", "default")),
        "fake_services": list(deception.get("fake_services", [])),
        "fake_banners": {str(k): str(v) for k, v in fake_banners.items()},
        "response_delay_ms": bounded_delay,
        "fake_credentials_accepted": bool(deception.get("fake_credentials_accepted", False)),
        "decoy_files": [str(f) for f in decoy_files],
    }

    auto_dec = raw_response.get("autonomous_decision") or {}
    rec_strategy = auto_dec.get("recommended_strategy", "unknown:low") if isinstance(auto_dec, dict) else "unknown:low"
    profile_name = str(rec_strategy).split(":")[0]

    return {
        "fallback_used": False,
        "fallback_reason": None,
        "decision_id": decision_id,
        "session_id": session_id,
        "event_id": raw_response.get("event_id") or raw_response.get("id"),
        "policy_epoch": policy_epoch,
        "raw_payload_hash": str(raw_response.get("raw_payload_hash", "")),
        "profile": profile_name,
        "deception": bounded_deception,
    }


async def post_ingest_event(
    client: httpx.AsyncClient,
    ingest_url: str,
    event_payload: dict,
    service_logger: logging.Logger,
    protocol_label: str,
) -> bool:
    """
    Backward-compatible boolean wrapper around report_event_and_get_policy.
    Returns True on 2xx success, False otherwise.
    """
    result = await report_event_and_get_policy(
        client, ingest_url, event_payload, service_logger, protocol_label
    )
    return not result["fallback_used"] or result["fallback_reason"] not in {
        "http_status_error",
        "transport_error",
    }


async def report_event_and_get_policy(
    client: httpx.AsyncClient,
    ingest_url: str,
    event_payload: dict,
    service_logger: logging.Logger,
    protocol_label: str,
    *,
    min_epoch: int = 0,
) -> Dict[str, Any]:
    """
    Post telemetry to /api/logs/ingest, validate HTTP status and policy schema,
    and return a validated, bounded policy envelope (or explicit safe fallback).
    """
    global _FAILED_INGEST_COUNT
    try:
        response = await client.post(ingest_url, json=event_payload)
        response.raise_for_status()
        data = response.json()
        return parse_and_validate_policy(data, min_epoch=min_epoch)
    except httpx.HTTPStatusError as exc:
        _FAILED_INGEST_COUNT += 1
        service_logger.error(
            "Telemetry ingestion rejected for %s (%s): HTTP %s - %s",
            protocol_label,
            ingest_url,
            exc.response.status_code,
            exc.response.text[:200],
        )
        fallback = parse_and_validate_policy(None)
        fallback["fallback_reason"] = "http_status_error"
        return fallback
    except Exception as exc:
        _FAILED_INGEST_COUNT += 1
        service_logger.error(
            "Telemetry ingestion transport failure for %s (%s): %s",
            protocol_label,
            ingest_url,
            exc,
        )
        fallback = parse_and_validate_policy(None)
        fallback["fallback_reason"] = "transport_error"
        return fallback


async def send_policy_ack(
    client: httpx.AsyncClient,
    ingest_url: str,
    ack_payload: Dict[str, Any],
    service_logger: logging.Logger,
    protocol_label: str,
) -> bool:
    """Send explicit policy-application acknowledgement to /api/logs/ack."""
    if ack_payload.get("decision_id") == "fallback-local":
        return False
    ack_url = derive_ack_url(ingest_url)
    try:
        resp = await client.post(ack_url, json=ack_payload)
        resp.raise_for_status()
        return True
    except Exception as exc:
        service_logger.warning(
            "Failed to send policy ack for %s (%s): %s",
            protocol_label,
            ack_url,
            exc,
        )
        return False


def auth_outcome_hash(protocol: str, accepted: bool) -> str:
    """Hash a canonical logical authentication outcome, not encrypted wire bytes."""
    return sha256_response(f"auth-outcome-v1|{protocol.lower()}|{'accepted' if accepted else 'rejected'}")


async def acknowledge_auth_outcome(
    client: httpx.AsyncClient,
    ingest_url: str,
    policy: dict,
    protocol: str,
    accepted: bool,
    started_at: float,
    service_logger: logging.Logger,
) -> bool:
    """Record a locally decided login without claiming application of an RL profile."""
    return await send_policy_ack(
        client, ingest_url,
        {
            "decision_id": policy["decision_id"],
            "session_id": policy["session_id"],
            "event_id": policy["event_id"],
            "protocol": protocol,
            "applied_profile": "local_auth",
            "applied_level": "not_applicable",
            "applied_delay_ms": 0,
            "applied_banner": None,
            "applied_decoy_files": [],
            "fallback_used": policy["fallback_used"],
            "fallback_reason": policy["fallback_reason"],
            "raw_payload_hash": policy["raw_payload_hash"],
            "observed_response_hash": auth_outcome_hash(protocol, accepted),
            "timing_scope": "local_auth_outcome",
            "ack_latency_ms": round((time.perf_counter() - started_at) * 1000, 3),
        },
        service_logger, protocol.upper(),
    )
