"""Versioned input schema, label mapping, and provenance validation for PRAETOR runtime ML."""

from __future__ import annotations

import math
from typing import Any, Dict, List, Tuple

MODEL_SCHEMA_VERSION = "praetor-runtime-v1"
MODEL_VERSION = "1.0.0"

RUNTIME_FEATURES: List[str] = [
    "port",
    "is_known_vuln_port",
    "is_ssh",
    "is_http",
    "is_ftp",
    "is_rdp",
    "payload_length",
    "has_common_password",
    "has_malware_extension",
    "has_sql_injection",
    "has_xss",
    "has_path_traversal",
    "has_command_injection",
    "protocol_tcp",
    "protocol_udp",
    "protocol_ssh",
    "protocol_http",
    "login_attempts",
    "unique_usernames",
    "unique_passwords",
    "commands_executed",
    "files_requested",
    "ports_scanned",
]

RUNTIME_CLASSES: List[str] = [
    "brute_force",
    "command_injection",
    "malware_delivery",
    "path_traversal",
    "port_scan",
    "sql_injection",
    "unknown",
    "xss",
]

LABEL_TO_ID: Dict[str, int] = {label: idx for idx, label in enumerate(RUNTIME_CLASSES)}
ID_TO_LABEL: Dict[int, str] = {idx: label for idx, label in enumerate(RUNTIME_CLASSES)}


def validate_feature_vector(features: Any) -> List[float]:
    """
    Validate a runtime feature dictionary against RUNTIME_FEATURES.
    Raises ValueError if input is not a dict, is empty, or contains non-numeric/NaN/Inf values.
    """
    if not isinstance(features, dict) or not features:
        raise ValueError("features must be a non-empty dictionary")

    if not any(feat in features for feat in RUNTIME_FEATURES):
        raise ValueError("features dictionary contains none of the expected runtime schema keys")

    row: List[float] = []
    for feat in RUNTIME_FEATURES:
        val = features.get(feat, 0)
        if isinstance(val, bool):
            val = int(val)
        if not isinstance(val, (int, float)):
            raise ValueError(f"Feature '{feat}' must be numeric, got {type(val).__name__}")
        fval = float(val)
        if math.isnan(fval) or math.isinf(fval):
            raise ValueError(f"Feature '{feat}' must be finite, got {val}")
        row.append(fval)
    return row


def validate_model_metadata(metadata: Any) -> Tuple[bool, str]:
    """Verify loaded model metadata matches the expected runtime schema and label contract."""
    if not isinstance(metadata, dict):
        return False, "Missing or malformed model_metadata.json"

    if metadata.get("schema_version") != MODEL_SCHEMA_VERSION:
        return (
            False,
            f"Incompatible schema_version: expected {MODEL_SCHEMA_VERSION}, got {metadata.get('schema_version')}",
        )

    if metadata.get("features") != RUNTIME_FEATURES:
        return False, "Incompatible feature list in model_metadata.json"

    if metadata.get("classes") != RUNTIME_CLASSES:
        return False, "Incompatible class list in model_metadata.json"

    return True, "ok"
