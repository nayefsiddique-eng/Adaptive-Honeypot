# ML Pipeline Audit

1. **Feature Schema & Compatibility (`backend/services/ml_schema.py`):**
   - Deployed runtime schema `praetor-runtime-v1` defines `23` numeric features and `8` classes (`brute_force`, `command_injection`, `malware_delivery`, `path_traversal`, `port_scan`, `sql_injection`, `unknown`, `xss`).
   - Experimental session benchmark `ml/generate_benchmark_dataset.py` uses `15` different aggregate features and `9` classes (`praetor-experimental-session-v1`), explicitly marked `compatible_with_runtime_classifier: false`.
2. **Model Activation vs. Heuristic Fallback (`backend/services/classifier.py`, `backend/api/logs.py`):**
   - `classifier.py` validates `model_metadata.json` (`schema_version`, `features`, `classes`) on load and returns explicit `prediction_source` (`"trained_model"` vs `"heuristic_fallback"`) and `fallback_active`.
   - **Verified Gap (Medium):** `backend/api/logs.py` discards `ml_result = {}` after reading `attack_type`, `confidence`, and `is_anomaly`, so `AttackLog` rows do not record whether a prediction came from the trained model or heuristic fallback.
3. **Provenance, Leakage & Train/Test Independence:**
   - `ml/train_classifier.py` generates synthetic rule-based samples (`seed=42`), deduplicates exact `(feature, label)` rows before `train_test_split(..., test_size=0.2, stratify=y_enc)`, and evaluates `ml/evaluate_models.py` on a disjoint seed (`eval_seed=100`).
4. **External Dataset Compatibility:**
   - Public IDS datasets (e.g., CICIDS2017, UNSW-NB15, NSL-KDD) provide flow-level packet/byte statistics rather than PRAETOR's 23 application-layer payload/protocol indicator flags. Forcing those datasets into `praetor-runtime-v1` without raw payload re-extraction would be scientifically invalid; therefore, no external dataset was forced into the schema.
