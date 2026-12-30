"""Shared internal HTTP ingestion, policy validation, fallback, and ack client for PRAETOR decoys."""

from __future__ import annotations

import base64
import hashlib
import ipaddress
import json
import logging
import os
import re
import threading
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

import httpx

_FAILED_INGEST_COUNT = 0
_BUFFER_OVERFLOW_COUNT = 0
_BUFFER_LOCK = threading.Lock()
MAX_APPLIED_DELAY_MS = int(os.environ.get("PRAETOR_MAX_APPLIED_DELAY_MS", "2000"))
POLICY_MAX_AGE_MS = int(os.environ.get("PRAETOR_POLICY_MAX_AGE_MS", "30000"))
DEFAULT_BUFFER_MAX_ITEMS = 1000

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


_ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]")
_PROMPT_RE = re.compile(r"^root@[^:\s]+:[^\s#]*#\s*$")


def canonicalize_terminal_response(text: str, *, command: Optional[str] = None) -> str:
    """Normalize PTY echo, CRLF/ONLCR, ANSI escapes, and shell prompts."""
    cleaned = _ANSI_RE.sub("", text or "")
    cleaned = cleaned.replace("\r\r\n", "\n").replace("\r\n", "\n").replace("\r", "\n")
    lines = cleaned.split("\n")
    if command is not None and lines and lines[0].strip() == command.strip():
        lines = lines[1:]
    filtered = [ln for ln in lines if not _PROMPT_RE.match(ln.strip())]
    while filtered and not filtered[0].strip():
        filtered.pop(0)
    while filtered and not filtered[-1].strip():
        filtered.pop()
    return ("\n".join(filtered) + "\n") if filtered else ""


def sha256_canonical_response(text: str, *, command: Optional[str] = None) -> str:
    return sha256_response(canonicalize_terminal_response(text, command=command))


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
    ack_token = os.environ.get("PRAETOR_ACK_TOKEN") or os.environ.get("MANAGEMENT_API_KEY") or ""
    headers = {"X-Ack-Token": ack_token} if ack_token else {}
    return httpx.AsyncClient(timeout=timeout, trust_env=trust_env, headers=headers)


def derive_ack_url(ingest_url: str) -> str:
    if ingest_url.endswith("/ingest"):
        return ingest_url[: -len("/ingest")] + "/ack"
    return ingest_url.rstrip("/") + "/ack"


def get_failed_ingest_count() -> int:
    return _FAILED_INGEST_COUNT


def reset_failed_ingest_count() -> None:
    global _FAILED_INGEST_COUNT
    _FAILED_INGEST_COUNT = 0


def _get_buffer_path() -> Optional[Path]:
    raw = os.environ.get("PRAETOR_EVIDENCE_BUFFER_PATH", "").strip()
    if raw:
        return Path(raw)
    if os.environ.get("PRAETOR_ENABLE_LOCAL_BUFFER", "0") == "1":
        return Path("logs/outage_evidence_buffer.jsonl")
    return None


def get_buffer_stats() -> Dict[str, Any]:
    path = _get_buffer_path()
    queued = 0
    if path and path.exists():
        with _BUFFER_LOCK:
            queued = sum(1 for line in path.read_text(encoding="utf-8").splitlines() if line.strip())
    return {
        "buffer_path": str(path) if path else None,
        "queued_items": queued,
        "overflow_dropped_count": _BUFFER_OVERFLOW_COUNT,
        "max_items": int(os.environ.get("PRAETOR_EVIDENCE_BUFFER_MAX_ITEMS", str(DEFAULT_BUFFER_MAX_ITEMS))),
    }


def reset_buffer_stats() -> None:
    global _BUFFER_OVERFLOW_COUNT
    _BUFFER_OVERFLOW_COUNT = 0
    path = _get_buffer_path()
    if path and path.exists():
        with _BUFFER_LOCK:
            path.unlink(missing_ok=True)


def buffer_outage_event(
    event_payload: dict,
    fallback_reason: str,
    service_logger: logging.Logger,
    *,
    observed_response_hash: Optional[str] = None,
    canonical_response_hash: Optional[str] = None,
) -> bool:
    """Persist a sanitized failed/fallback event to a bounded local JSONL buffer."""
    global _BUFFER_OVERFLOW_COUNT
    path = _get_buffer_path()
    if path is None:
        return False
    max_items = int(os.environ.get("PRAETOR_EVIDENCE_BUFFER_MAX_ITEMS", str(DEFAULT_BUFFER_MAX_ITEMS)))
    meta = dict(event_payload.get("metadata") or {})
    event_uuid = str(meta.get("event_uuid") or uuid.uuid4())
    orig_ts = str(meta.get("original_timestamp_utc") or datetime.now(timezone.utc).isoformat())
    meta["event_uuid"] = event_uuid
    meta["original_timestamp_utc"] = orig_ts
    payload_str = str(event_payload.get("payload", ""))
    orig_obs_hash = observed_response_hash or meta.get("original_observed_response_hash")
    orig_canon_hash = canonical_response_hash or meta.get("original_canonical_response_hash")
    entry = {
        "event_uuid": event_uuid,
        "original_timestamp_utc": orig_ts,
        "protocol": str(event_payload.get("protocol", "")).lower(),
        "ip_address": str(event_payload.get("ip_address", "127.0.0.1")),
        "port": int(event_payload.get("port", 0)),
        "payload": payload_str,
        "payload_sha256": sha256_response(payload_str),
        "metadata": meta,
        "fallback_reason": fallback_reason,
        "fallback_policy": dict(DEFAULT_LOCAL_FALLBACK_POLICY),
        "original_observed_response_hash": orig_obs_hash,
        "original_canonical_response_hash": orig_canon_hash,
        "original_server_response_b64": meta.get("original_server_response_b64"),
        "recovery_evidence_source": "original_listener_response" if orig_obs_hash else "synthetic_outage_marker",
    }
    with _BUFFER_LOCK:
        path.parent.mkdir(parents=True, exist_ok=True)
        existing = []
        if path.exists():
            existing = [ln for ln in path.read_text(encoding="utf-8").splitlines() if ln.strip()]
        if len(existing) >= max_items:
            _BUFFER_OVERFLOW_COUNT += 1
            service_logger.error(
                "Local outage evidence buffer capacity exceeded (%d/%d); cannot silently store %s",
                len(existing), max_items, event_uuid,
            )
            return False
        with path.open("a", encoding="utf-8") as f:
            f.write(json.dumps(entry, sort_keys=True) + "\n")
            f.flush()
            os.fsync(f.fileno())
    return True


def attach_listener_response_to_buffer(
    event_uuid: Optional[str],
    observed_response_hash: str,
    *,
    canonical_response_hash: Optional[str] = None,
    server_response_b64: Optional[str] = None,
) -> bool:
    """Update an already-buffered outage record with the actual response produced by the listener."""
    path = _get_buffer_path()
    if not event_uuid or path is None or not path.exists():
        return False
    updated = False
    with _BUFFER_LOCK:
        lines = [ln for ln in path.read_text(encoding="utf-8").splitlines() if ln.strip()]
        new_lines: List[str] = []
        for ln in lines:
            item = json.loads(ln)
            if item.get("event_uuid") == event_uuid:
                item["original_observed_response_hash"] = observed_response_hash
                if canonical_response_hash:
                    item["original_canonical_response_hash"] = canonical_response_hash
                if server_response_b64:
                    item["original_server_response_b64"] = server_response_b64
                item["recovery_evidence_source"] = "original_listener_response"
                updated = True
            new_lines.append(json.dumps(item, sort_keys=True))
        if updated:
            path.write_text("\n".join(new_lines) + ("\n" if new_lines else ""), encoding="utf-8")
    return updated


async def reconcile_buffered_events(
    client: httpx.AsyncClient,
    ingest_url: str,
    service_logger: logging.Logger,
    *,
    protocol_label: str = "RECONCILE",
) -> Dict[str, Any]:
    """Replay locally buffered outage events idempotently after backend recovery."""
    path = _get_buffer_path()
    if path is None or not path.exists():
        return {"attempted": 0, "recovered": 0, "remaining": 0, "acked": 0}
    with _BUFFER_LOCK:
        lines = [ln for ln in path.read_text(encoding="utf-8").splitlines() if ln.strip()]
    remaining: List[str] = []
    recovered = 0
    acked = 0
    seen_uuids = set()
    for ln in lines:
        item = json.loads(ln)
        ev_uuid = item.get("event_uuid")
        if ev_uuid in seen_uuids:
            continue
        seen_uuids.add(ev_uuid)
        meta = dict(item.get("metadata") or {})
        meta["reconciled_from_buffer"] = True
        meta["original_event_uuid"] = ev_uuid
        meta["original_timestamp_utc"] = item.get("original_timestamp_utc")
        meta["buffer_fallback_reason"] = item.get("fallback_reason")
        req_payload = {
            "ip_address": item["ip_address"],
            "port": item["port"],
            "protocol": item["protocol"],
            "payload": item["payload"],
            "metadata": meta,
        }
        try:
            resp = await client.post(ingest_url, json=req_payload)
            resp.raise_for_status()
            data = resp.json()
            pol = parse_and_validate_policy(data)
            if not pol["fallback_used"] and pol.get("decision_id"):
                recovered += 1
                orig_obs = item.get("original_observed_response_hash")
                ack_obs_hash = orig_obs if orig_obs else sha256_response(f"reconciled-buffer|{ev_uuid}")
                ack_ok = await send_policy_ack(
                    client,
                    ingest_url,
                    {
                        "decision_id": pol["decision_id"],
                        "session_id": pol["session_id"],
                        "event_id": pol["event_id"],
                        "connection_id": meta.get("connection_id"),
                        "connection_seq": meta.get("connection_seq"),
                        "protocol": item["protocol"],
                        "applied_profile": str(item.get("fallback_policy", {}).get("honeypot_state", "default")),
                        "applied_level": str(item.get("fallback_policy", {}).get("interaction_level", "low")),
                        "applied_delay_ms": 0,
                        "applied_banner": None,
                        "applied_decoy_files": [],
                        "fallback_used": True,
                        "fallback_reason": item.get("fallback_reason"),
                        "raw_payload_hash": pol["raw_payload_hash"],
                        "observed_response_hash": ack_obs_hash,
                        "canonical_response_hash": item.get("original_canonical_response_hash"),
                        "server_response_b64": item.get("original_server_response_b64"),
                        "timing_scope": "buffered_reconciliation",
                        "ack_latency_ms": 0.0,
                    },
                    service_logger,
                    protocol_label,
                )
                if ack_ok:
                    acked += 1
            else:
                remaining.append(ln)
        except Exception:
            remaining.append(ln)
    with _BUFFER_LOCK:
        path.write_text("\n".join(remaining) + ("\n" if remaining else ""), encoding="utf-8")
    return {"attempted": len(lines), "recovered": recovered, "remaining": len(remaining), "acked": acked}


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
    meta = dict(event_payload.get("metadata") or {})
    if "event_uuid" not in meta:
        meta["event_uuid"] = str(uuid.uuid4())
        event_payload = dict(event_payload, metadata=meta)
    ev_uuid = meta["event_uuid"]
    try:
        response = await client.post(ingest_url, json=event_payload)
        response.raise_for_status()
        data = response.json()
        parsed = parse_and_validate_policy(data, min_epoch=min_epoch)
        parsed["event_uuid"] = ev_uuid
        if parsed["fallback_used"]:
            buffer_outage_event(event_payload, str(parsed.get("fallback_reason") or "malformed_policy"), service_logger)
        return parsed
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
        fallback["event_uuid"] = ev_uuid
        buffer_outage_event(event_payload, "http_status_error", service_logger)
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
        fallback["event_uuid"] = ev_uuid
        buffer_outage_event(event_payload, "transport_error", service_logger)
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
    *,
    connection_id: Optional[str] = None,
    connection_seq: Optional[int] = None,
) -> bool:
    """Record a locally decided login without claiming application of an RL profile."""
    return await send_policy_ack(
        client, ingest_url,
        {
            "decision_id": policy["decision_id"],
            "session_id": policy["session_id"],
            "event_id": policy["event_id"],
            "connection_id": connection_id,
            "connection_seq": connection_seq,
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
