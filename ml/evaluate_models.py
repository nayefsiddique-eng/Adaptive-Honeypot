"""
Deterministic evaluation of PRAETOR's deployed runtime ML classifier.

Validates model_metadata.json compatibility against praetor-runtime-v1 and evaluates
the saved models on a disjoint synthetic test seed (never overlapping training seed).
"""

from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from pathlib import Path

import joblib
import numpy as np
from sklearn.metrics import (
    accuracy_score,
    balanced_accuracy_score,
    classification_report,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
)

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from backend.services.ml_schema import RUNTIME_FEATURES, validate_model_metadata  # noqa: E402
from ml.train_classifier import generate_runtime_synthetic_dataset  # noqa: E402

EVAL_SEED = 100


def evaluate_saved_models(
    model_dir: Path,
    samples_per_class: int = 500,
    eval_seed: int = EVAL_SEED,
) -> dict:
    meta_path = model_dir / "model_metadata.json"
    if not meta_path.exists():
        raise FileNotFoundError(f"Missing model metadata at {meta_path}")

    metadata = json.loads(meta_path.read_text(encoding="utf-8"))
    ok, reason = validate_model_metadata(metadata)
    if not ok:
        raise ValueError(f"Incompatible runtime model metadata: {reason}")

    rf = joblib.load(model_dir / "random_forest.pkl")
    xgb = joblib.load(model_dir / "xgboost.pkl")
    le = joblib.load(model_dir / "label_encoder.pkl")
    features = joblib.load(model_dir / "feature_names.pkl")
    if features != RUNTIME_FEATURES:
        raise ValueError("Loaded feature_names.pkl does not match RUNTIME_FEATURES")

    df = generate_runtime_synthetic_dataset(samples_per_class=samples_per_class, seed=eval_seed)
    X = df[RUNTIME_FEATURES]
    y_enc = le.transform(df["label"])
    classes = list(le.classes_)

    rf_preds = rf.predict(X)
    xgb_preds = xgb.predict(X)

    def summarize(y_true, y_pred):
        return {
            "accuracy": round(float(accuracy_score(y_true, y_pred)), 4),
            "balanced_accuracy": round(float(balanced_accuracy_score(y_true, y_pred)), 4),
            "precision_macro": round(float(precision_score(y_true, y_pred, average="macro", zero_division=0)), 4),
            "recall_macro": round(float(recall_score(y_true, y_pred, average="macro", zero_division=0)), 4),
            "f1_macro": round(float(f1_score(y_true, y_pred, average="macro", zero_division=0)), 4),
            "confusion_matrix": confusion_matrix(y_true, y_pred).tolist(),
            "per_class": classification_report(
                y_true, y_pred, target_names=classes, output_dict=True, zero_division=0
            ),
        }

    class_dist = {classes[k]: int(v) for k, v in sorted(Counter(y_enc).items())}
    results = {
        "schema_version": metadata["schema_version"],
        "model_version": metadata["model_version"],
        "train_seed": metadata["seed"],
        "eval_seed": eval_seed,
        "actual_sample_count": int(len(df)),
        "class_distribution": class_dist,
        "synthetic_data": True,
        "real_world_validated": False,
        "random_forest": summarize(y_enc, rf_preds),
        "xgboost": summarize(y_enc, xgb_preds),
    }

    out_path = model_dir / "runtime_evaluation_results.json"
    out_path.write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8")
    return results


def main() -> int:
    parser = argparse.ArgumentParser(description="Evaluate PRAETOR deployed runtime ML models")
    parser.add_argument("--model-dir", type=Path, default=ROOT / "ml" / "models")
    parser.add_argument("--samples-per-class", type=int, default=500)
    parser.add_argument("--seed", type=int, default=EVAL_SEED)
    args = parser.parse_args()

    res = evaluate_saved_models(args.model_dir, samples_per_class=args.samples_per_class, eval_seed=args.seed)
    print(f"[+] Runtime model evaluation ({res['schema_version']}, N={res['actual_sample_count']})")
    print(f"    RF  macro-F1: {res['random_forest']['f1_macro']} | accuracy: {res['random_forest']['accuracy']}")
    print(f"    XGB macro-F1: {res['xgboost']['f1_macro']} | accuracy: {res['xgboost']['accuracy']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
