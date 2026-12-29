"""Runtime ML inference loader with schema verification and explicit fallback reporting."""

from __future__ import annotations

import json
import logging
import os
from pathlib import Path
from typing import Any, Dict

import joblib
import numpy as np
import pandas as pd

from backend.services.ml_schema import (
    MODEL_SCHEMA_VERSION,
    RUNTIME_CLASSES,
    RUNTIME_FEATURES,
    validate_feature_vector,
    validate_model_metadata,
)

logger = logging.getLogger("praetor.classifier")

MODEL_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "ml", "models"))

_rf = None
_xgb = None
_iso = None
_le = None
_features = None
_metadata: Dict[str, Any] | None = None
_model_status: Dict[str, Any] = {
    "status": "uninitialized",
    "reason": "load_models() has not been called",
    "schema_version": MODEL_SCHEMA_VERSION,
    "model_version": None,
}


def reset_models() -> None:
    """Clear loaded model state (primarily for deterministic unit testing)."""
    global _rf, _xgb, _iso, _le, _features, _metadata, _model_status
    _rf = None
    _xgb = None
    _iso = None
    _le = None
    _features = None
    _metadata = None
    _model_status = {
        "status": "uninitialized",
        "reason": "reset",
        "schema_version": MODEL_SCHEMA_VERSION,
        "model_version": None,
    }


def load_models(model_dir: str | Path | None = None) -> Dict[str, Any]:
    """Load and schema-validate trained runtime ML artifacts."""
    global _rf, _xgb, _iso, _le, _features, _metadata, _model_status
    reset_models()

    if os.environ.get("DISABLE_ML_MODELS") == "1":
        _model_status = {
            "status": "disabled",
            "reason": "DISABLE_ML_MODELS=1",
            "schema_version": MODEL_SCHEMA_VERSION,
            "model_version": None,
        }
        logger.info("ML model loading disabled via environment — heuristic fallback active")
        return dict(_model_status)

    target_dir = Path(model_dir) if model_dir is not None else Path(MODEL_DIR)
    required_files = [
        "random_forest.pkl",
        "xgboost.pkl",
        "isolation_forest.pkl",
        "label_encoder.pkl",
        "feature_names.pkl",
        "model_metadata.json",
    ]
    missing = [name for name in required_files if not (target_dir / name).exists()]
    if missing:
        _model_status = {
            "status": "missing",
            "reason": f"Missing model artifacts: {', '.join(missing)}",
            "schema_version": MODEL_SCHEMA_VERSION,
            "model_version": None,
        }
        logger.warning("ML artifacts missing (%s) — heuristic fallback active", ", ".join(missing))
        return dict(_model_status)

    try:
        metadata = json.loads((target_dir / "model_metadata.json").read_text(encoding="utf-8"))
        ok, reason = validate_model_metadata(metadata)
        if not ok:
            _model_status = {
                "status": "incompatible",
                "reason": reason,
                "schema_version": metadata.get("schema_version"),
                "model_version": metadata.get("model_version"),
            }
            logger.error("Incompatible ML model metadata: %s", reason)
            return dict(_model_status)

        features = joblib.load(target_dir / "feature_names.pkl")
        le = joblib.load(target_dir / "label_encoder.pkl")
        if list(features) != RUNTIME_FEATURES:
            _model_status = {
                "status": "incompatible",
                "reason": "feature_names.pkl does not match RUNTIME_FEATURES",
                "schema_version": metadata.get("schema_version"),
                "model_version": metadata.get("model_version"),
            }
            return dict(_model_status)
        if list(le.classes_) != RUNTIME_CLASSES:
            _model_status = {
                "status": "incompatible",
                "reason": "label_encoder.pkl classes do not match RUNTIME_CLASSES",
                "schema_version": metadata.get("schema_version"),
                "model_version": metadata.get("model_version"),
            }
            return dict(_model_status)

        _rf = joblib.load(target_dir / "random_forest.pkl")
        _xgb = joblib.load(target_dir / "xgboost.pkl")
        _iso = joblib.load(target_dir / "isolation_forest.pkl")
        _le = le
        _features = list(features)
        _metadata = metadata
        _model_status = {
            "status": "loaded",
            "reason": "ok",
            "schema_version": metadata["schema_version"],
            "model_version": metadata.get("model_version"),
        }
        logger.info("ML models loaded successfully (%s v%s)", metadata["schema_version"], metadata.get("model_version"))
        return dict(_model_status)
    except Exception as exc:
        reset_models()
        _model_status = {
            "status": "error",
            "reason": f"ML model loading failed: {exc}",
            "schema_version": MODEL_SCHEMA_VERSION,
            "model_version": None,
        }
        logger.error("ML model loading failed: %s", exc)
        return dict(_model_status)


def models_loaded() -> bool:
    return _rf is not None and _xgb is not None and _iso is not None and _le is not None


def get_model_status() -> Dict[str, Any]:
    return dict(_model_status)


def predict(features: dict) -> dict:
    """
    Run validated inference against loaded runtime models.
    Raises ValueError if `features` fails runtime schema validation.
    Explicitly reports heuristic fallback status when models are unavailable or low-confidence.
    """
    row = validate_feature_vector(features)
    from backend.core.feature_extractor import classify_attack_heuristic

    if not models_loaded():
        heuristic_label = classify_attack_heuristic(features)
        return {
            "attack_type": heuristic_label,
            "confidence": 0.0,
            "is_anomaly": False,
            "model": "heuristic_fallback",
            "prediction_source": "heuristic_fallback",
            "fallback_active": True,
            "fallback_reason": _model_status.get("reason", "models_not_loaded"),
            "schema_version": MODEL_SCHEMA_VERSION,
        }

    X = pd.DataFrame([row], columns=_features)

    rf_pred = _rf.predict(X)[0]
    rf_proba = _rf.predict_proba(X)[0]
    rf_confidence = float(np.max(rf_proba))
    rf_label = str(_le.inverse_transform([rf_pred])[0])

    xgb_pred = _xgb.predict(X)[0]
    xgb_proba = _xgb.predict_proba(X)[0]
    xgb_confidence = float(np.max(xgb_proba))
    xgb_label = str(_le.inverse_transform([xgb_pred])[0])

    iso_score = float(_iso.decision_function(X)[0])
    is_anomaly = bool(_iso.predict(X)[0] == -1)

    if rf_confidence >= xgb_confidence:
        final_label = rf_label
        final_confidence = rf_confidence
        winning_model = "random_forest"
    else:
        final_label = xgb_label
        final_confidence = xgb_confidence
        winning_model = "xgboost"

    heuristic_label = classify_attack_heuristic(features)
    fallback_active = False
    fallback_reason = None
    prediction_source = "trained_model"

    if heuristic_label != "unknown" and (final_label == "unknown" or final_confidence < 0.35):
        final_label = heuristic_label
        fallback_active = True
        fallback_reason = "low_confidence_or_unknown_model_output"
        prediction_source = "heuristic_fallback"
        winning_model = "heuristic_fallback"

    return {
        "attack_type": final_label,
        "confidence": round(final_confidence, 4),
        "is_anomaly": is_anomaly,
        "anomaly_score": round(iso_score, 4),
        "model": winning_model,
        "prediction_source": prediction_source,
        "fallback_active": fallback_active,
        "fallback_reason": fallback_reason,
        "schema_version": _metadata["schema_version"] if _metadata else MODEL_SCHEMA_VERSION,
        "model_version": _metadata.get("model_version") if _metadata else None,
        "rf_label": rf_label,
        "rf_confidence": round(rf_confidence, 4),
        "xgb_label": xgb_label,
        "xgb_confidence": round(xgb_confidence, 4),
    }
