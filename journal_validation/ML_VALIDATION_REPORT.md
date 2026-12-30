# ML Validation Report (`praetor-runtime-v1` & Experimental Session Benchmark)

## 1. Deployed Runtime Classifier (`praetor-runtime-v1`, 23 features, 8 classes)
- **Training (`ml/train_classifier.py`, `seed=42`):** Deduplicated synthetic samples (`N_train=5,647`, `N_test=1,412`).
- **Disjoint Synthetic Evaluation (`ml/evaluate_models.py`, `eval_seed=100`, `N=3,095`):**
  - Class distribution: `brute_force` (500), `port_scan` (486), `malware_delivery` (496), `command_injection` (416), `path_traversal` (371), `unknown` (346), `sql_injection` (257), `xss` (223).
  - **Random Forest & XGBoost:** Accuracy `1.0000`, Balanced Accuracy `1.0000`, Macro Precision `1.0000`, Macro Recall `1.0000`, Macro-F1 `1.0000` (diagonal confusion matrix).
- **Critical Interpretation:** These `1.0` scores reflect **trivially separable synthetic rules** by construction and **do not** demonstrate real-world attack detection or generalization.

## 2. Experimental Session-Level Benchmark (`praetor-experimental-session-v1`, 15 features, 9 classes)
- **Source:** `ml/models/evaluation_results.json` (`N=16,000`, `75/25` stratified split, `seed=20260825`).
- **Observed Held-Out Metrics:** XGBoost (`67.3%` macro-F1, `71.9%` accuracy), Random Forest (`66.0%` macro-F1, `69.4%` accuracy), Isolation Forest (`82.2%` F1, `77.1%` accuracy).
- **Compatibility:** Explicitly marked `compatible_with_runtime_classifier: false`; does **not** validate the deployed 23-feature per-event runtime model.
