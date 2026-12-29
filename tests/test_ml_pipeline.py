"""Tests for Phase 3: Versioned runtime ML schema, inference, fallback, and reproducibility."""

import json

import pytest

from backend.core.feature_extractor import extract_features
from backend.services import classifier
from backend.services.ml_schema import MODEL_SCHEMA_VERSION, RUNTIME_FEATURES
from ml.evaluate_models import evaluate_saved_models
from ml.train_classifier import train_and_save


def test_valid_training_loading_and_inference(tmp_path):
    meta = train_and_save(tmp_path, samples_per_class=60, seed=42)
    assert meta["schema_version"] == MODEL_SCHEMA_VERSION
    assert meta["feature_count"] == len(RUNTIME_FEATURES)
    assert meta["dataset_provenance"]["synthetic_rule_generated"] is True
    assert meta["dataset_provenance"]["real_world_validated"] is False

    status = classifier.load_models(tmp_path)
    try:
        assert status["status"] == "loaded"
        assert classifier.models_loaded() is True

        feats = extract_features("127.0.0.1", 80, "HTTP", "GET /?q=1' OR '1'='1", {"event": "http_request"})
        feats.pop("ttp_fingerprint", None)
        res = classifier.predict(feats)
        assert res["prediction_source"] == "trained_model"
        assert res["fallback_active"] is False
        assert res["schema_version"] == MODEL_SCHEMA_VERSION
        assert res["attack_type"] == "sql_injection"
    finally:
        classifier.reset_models()


def test_missing_artifacts_explicit_fallback(tmp_path):
    status = classifier.load_models(tmp_path)
    try:
        assert status["status"] == "missing"
        assert classifier.models_loaded() is False

        feats = extract_features("127.0.0.1", 22, "SSH", "admin:admin", {"event": "login_attempt"})
        feats.pop("ttp_fingerprint", None)
        res = classifier.predict(feats)
        assert res["prediction_source"] == "heuristic_fallback"
        assert res["fallback_active"] is True
        assert res["model"] == "heuristic_fallback"
        assert res["confidence"] == 0.0
    finally:
        classifier.reset_models()


def test_incompatible_schema_rejected(tmp_path):
    train_and_save(tmp_path, samples_per_class=40, seed=42)
    meta_path = tmp_path / "model_metadata.json"
    meta = json.loads(meta_path.read_text(encoding="utf-8"))
    meta["schema_version"] = "praetor-experimental-session-v1"
    meta_path.write_text(json.dumps(meta), encoding="utf-8")

    status = classifier.load_models(tmp_path)
    try:
        assert status["status"] == "incompatible"
        assert classifier.models_loaded() is False

        feats = extract_features("127.0.0.1", 80, "HTTP", "<script>alert(1)</script>", {"event": "http_request"})
        feats.pop("ttp_fingerprint", None)
        res = classifier.predict(feats)
        assert res["prediction_source"] == "heuristic_fallback"
        assert res["fallback_active"] is True
    finally:
        classifier.reset_models()


def test_invalid_input_raises_value_error():
    classifier.reset_models()
    with pytest.raises(ValueError):
        classifier.predict(None)  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        classifier.predict({})
    with pytest.raises(ValueError):
        classifier.predict({"unrelated_key": 1})
    with pytest.raises(ValueError):
        classifier.predict({"port": "bad_string"})
    with pytest.raises(ValueError):
        classifier.predict({"port": float("nan")})


def test_deterministic_evaluation_reproducibility(tmp_path):
    train_and_save(tmp_path, samples_per_class=60, seed=42)
    r1 = evaluate_saved_models(tmp_path, samples_per_class=50, eval_seed=100)
    r2 = evaluate_saved_models(tmp_path, samples_per_class=50, eval_seed=100)
    assert r1 == r2
    assert r1["actual_sample_count"] > 0
    assert "confusion_matrix" in r1["random_forest"]
    assert "f1_macro" in r1["xgboost"]
    assert r1["real_world_validated"] is False
