"""
Reproducible training pipeline for PRAETOR's deployed runtime ML classifier.

DISCLOSURE AND PROVENANCE:
Generates a deterministic synthetically engineered dataset aligned to the
versioned runtime feature schema (praetor-runtime-v1, 23 features, 8 classes).
These synthetic results do NOT demonstrate real-world detection performance.
"""

from __future__ import annotations

import argparse
import json
import platform
import sys
from collections import Counter
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
import sklearn
import xgboost as xgb_pkg
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.metrics import (
    accuracy_score,
    balanced_accuracy_score,
    classification_report,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
)
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import LabelEncoder
from xgboost import XGBClassifier

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from backend.services.ml_schema import (  # noqa: E402
    MODEL_SCHEMA_VERSION,
    MODEL_VERSION,
    RUNTIME_CLASSES,
    RUNTIME_FEATURES,
)

DEFAULT_SEED = 42
DEFAULT_SAMPLES_PER_CLASS = 1500


def generate_runtime_synthetic_dataset(
    samples_per_class: int = DEFAULT_SAMPLES_PER_CLASS,
    seed: int = DEFAULT_SEED,
) -> pd.DataFrame:
    """Generate deterministic synthetic per-event telemetry matching RUNTIME_FEATURES."""
    rng = np.random.default_rng(seed)

    def make_samples(attack_type: str, n: int, overrides: dict) -> pd.DataFrame:
        base = {
            "port": rng.choice([22, 80, 443, 21, 3389, 3306], n),
            "is_known_vuln_port": rng.integers(0, 2, n),
            "is_ssh": np.zeros(n, dtype=int),
            "is_http": np.zeros(n, dtype=int),
            "is_ftp": np.zeros(n, dtype=int),
            "is_rdp": np.zeros(n, dtype=int),
            "payload_length": rng.integers(0, 200, n),
            "has_common_password": np.zeros(n, dtype=int),
            "has_malware_extension": np.zeros(n, dtype=int),
            "has_sql_injection": np.zeros(n, dtype=int),
            "has_xss": np.zeros(n, dtype=int),
            "has_path_traversal": np.zeros(n, dtype=int),
            "has_command_injection": np.zeros(n, dtype=int),
            "protocol_tcp": np.zeros(n, dtype=int),
            "protocol_udp": np.zeros(n, dtype=int),
            "protocol_ssh": np.zeros(n, dtype=int),
            "protocol_http": np.zeros(n, dtype=int),
            "login_attempts": np.zeros(n, dtype=int),
            "unique_usernames": np.zeros(n, dtype=int),
            "unique_passwords": np.zeros(n, dtype=int),
            "commands_executed": np.zeros(n, dtype=int),
            "files_requested": np.zeros(n, dtype=int),
            "ports_scanned": np.zeros(n, dtype=int),
            "label": [attack_type] * n,
        }
        for k, v in overrides.items():
            base[k] = v
        return pd.DataFrame(base)

    n = samples_per_class
    frames = [
        make_samples(
            "brute_force",
            n,
            {
                "is_ssh": np.ones(n, dtype=int),
                "port": np.full(n, 22, dtype=int),
                "protocol_ssh": np.ones(n, dtype=int),
                "has_common_password": rng.choice([0, 1], n, p=[0.2, 0.8]),
                "login_attempts": rng.integers(10, 100, n),
                "unique_usernames": rng.integers(1, 20, n),
                "unique_passwords": rng.integers(5, 50, n),
            },
        ),
        make_samples(
            "port_scan",
            n,
            {
                "ports_scanned": rng.integers(5, 50, n),
                "protocol_tcp": np.ones(n, dtype=int),
                "payload_length": rng.integers(0, 20, n),
                "login_attempts": np.zeros(n, dtype=int),
            },
        ),
        make_samples(
            "sql_injection",
            n,
            {
                "is_http": np.ones(n, dtype=int),
                "port": np.full(n, 80, dtype=int),
                "protocol_http": np.ones(n, dtype=int),
                "has_sql_injection": np.ones(n, dtype=int),
                "payload_length": rng.integers(30, 200, n),
            },
        ),
        make_samples(
            "xss",
            n,
            {
                "is_http": np.ones(n, dtype=int),
                "port": np.full(n, 80, dtype=int),
                "protocol_http": np.ones(n, dtype=int),
                "has_xss": np.ones(n, dtype=int),
                "payload_length": rng.integers(20, 150, n),
            },
        ),
        make_samples(
            "command_injection",
            n,
            {
                "has_command_injection": np.ones(n, dtype=int),
                "protocol_http": np.ones(n, dtype=int),
                "payload_length": rng.integers(10, 100, n),
            },
        ),
        make_samples(
            "malware_delivery",
            n,
            {
                "has_malware_extension": np.ones(n, dtype=int),
                "protocol_http": rng.choice([0, 1], n),
                "payload_length": rng.integers(50, 500, n),
                "files_requested": rng.integers(1, 10, n),
            },
        ),
        make_samples(
            "path_traversal",
            n,
            {
                "has_path_traversal": np.ones(n, dtype=int),
                "protocol_http": np.ones(n, dtype=int),
                "payload_length": rng.integers(10, 80, n),
            },
        ),
        make_samples(
            "unknown",
            n,
            {
                "payload_length": rng.integers(0, 50, n),
            },
        ),
    ]

    df = pd.concat(frames, ignore_index=True)
    # Deduplicate exact feature+label rows before splitting to prevent train/test leakage
    df = df.drop_duplicates(subset=RUNTIME_FEATURES + ["label"]).reset_index(drop=True)
    df = df.sample(frac=1, random_state=seed).reset_index(drop=True)
    return df


def _compute_metrics(y_true: np.ndarray, y_pred: np.ndarray, classes: list[str]) -> dict:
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


def train_and_save(
    output_dir: Path,
    samples_per_class: int = DEFAULT_SAMPLES_PER_CLASS,
    seed: int = DEFAULT_SEED,
) -> dict:
    df = generate_runtime_synthetic_dataset(samples_per_class=samples_per_class, seed=seed)
    X = df[RUNTIME_FEATURES]
    y = df["label"]

    le = LabelEncoder()
    le.fit(RUNTIME_CLASSES)
    y_enc = le.transform(y)

    X_train, X_test, y_train, y_test = train_test_split(
        X, y_enc, test_size=0.2, random_state=seed, stratify=y_enc
    )

    rf = RandomForestClassifier(n_estimators=100, random_state=seed, n_jobs=1)
    rf.fit(X_train, y_train)
    rf_preds = rf.predict(X_test)

    xgb = XGBClassifier(
        n_estimators=100,
        random_state=seed,
        eval_metric="mlogloss",
        verbosity=0,
        n_jobs=1,
    )
    xgb.fit(X_train, y_train)
    xgb_preds = xgb.predict(X_test)

    iso = IsolationForest(contamination=0.125, random_state=seed, n_jobs=1)
    iso.fit(X_train)

    classes = list(le.classes_)
    train_dist = {classes[k]: int(v) for k, v in sorted(Counter(y_train).items())}
    test_dist = {classes[k]: int(v) for k, v in sorted(Counter(y_test).items())}

    metadata = {
        "schema_version": MODEL_SCHEMA_VERSION,
        "model_version": MODEL_VERSION,
        "seed": seed,
        "samples_per_class_requested": samples_per_class,
        "total_deduplicated_samples": int(len(df)),
        "train_samples": int(len(X_train)),
        "test_samples": int(len(X_test)),
        "class_distribution_train": train_dist,
        "class_distribution_test": test_dist,
        "features": RUNTIME_FEATURES,
        "feature_count": len(RUNTIME_FEATURES),
        "classes": classes,
        "dataset_provenance": {
            "synthetic_rule_generated": True,
            "real_world_validated": False,
            "description": "Deterministic synthetic per-event telemetry aligned to praetor-runtime-v1",
        },
        "dependency_versions": {
            "python": platform.python_version(),
            "scikit_learn": sklearn.__version__,
            "xgboost": xgb_pkg.__version__,
            "numpy": np.__version__,
            "pandas": pd.__version__,
            "joblib": joblib.__version__,
        },
        "evaluation_metrics": {
            "random_forest": _compute_metrics(y_test, rf_preds, classes),
            "xgboost": _compute_metrics(y_test, xgb_preds, classes),
        },
    }

    output_dir.mkdir(parents=True, exist_ok=True)
    joblib.dump(rf, output_dir / "random_forest.pkl")
    joblib.dump(xgb, output_dir / "xgboost.pkl")
    joblib.dump(iso, output_dir / "isolation_forest.pkl")
    joblib.dump(le, output_dir / "label_encoder.pkl")
    joblib.dump(RUNTIME_FEATURES, output_dir / "feature_names.pkl")
    (output_dir / "model_metadata.json").write_text(
        json.dumps(metadata, indent=2) + "\n", encoding="utf-8"
    )
    return metadata


def main() -> int:
    parser = argparse.ArgumentParser(description="Train PRAETOR runtime ML classifier")
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=ROOT / "ml" / "models",
        help="Directory to store trained model artifacts and metadata",
    )
    parser.add_argument("--samples-per-class", type=int, default=DEFAULT_SAMPLES_PER_CLASS)
    parser.add_argument("--seed", type=int, default=DEFAULT_SEED)
    args = parser.parse_args()

    meta = train_and_save(args.output_dir, samples_per_class=args.samples_per_class, seed=args.seed)
    print(f"[+] Trained runtime models ({meta['schema_version']}, v{meta['model_version']})")
    print(f"    Train samples: {meta['train_samples']}, Test samples: {meta['test_samples']}")
    print(f"    RF macro-F1:   {meta['evaluation_metrics']['random_forest']['f1_macro']}")
    print(f"    XGB macro-F1:  {meta['evaluation_metrics']['xgboost']['f1_macro']}")
    print(f"    Saved to:      {args.output_dir}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
