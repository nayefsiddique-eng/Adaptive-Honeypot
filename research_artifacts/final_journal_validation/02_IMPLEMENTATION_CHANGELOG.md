# 02 — Implementation & Validation Changelog

1. **Standalone Offline Evidence Verifier (`scripts/verify_exported_evidence.py`):** Verifies exported JSONL/JSON bundles (`04..09`) without a running PRAETOR server across all 10 tamper/correlation failure modes.
2. **Event-Level Ground-Truth Reconstruction Evaluator (`scripts/evaluate_event_reconstruction.py`):** Evaluates all 8 investigator questions per event, computes precision/recall/F1, exact sequence reconstruction, attribution accuracy, incorrect association rate, and 5 negative controls.
3. **Integrated Localhost Fault-Injection Suite (`scripts/run_fault_injection.py`):** Executes 10 real localhost fault-injection tests against live `aiohttp`/`asyncssh`/`telnet` decoys and `uvicorn` + SQLite.
4. **30-Block Controlled Evaluation & Full Evidence Exporter (`scripts/run_phase5_30blocks.py`):** Executes `30` matched seed blocks (`5001–5030`) × `4` configurations (`120` isolated trials) exporting all raw DB records (`04..09`) and trial metrics (`10`).
5. **Component-Level Ablation & Statistical Analysis (`scripts/run_phase6_ablation.py`, `scripts/run_phase7_stats.py`):** Genuine component ablations and Friedman / paired Wilcoxon / Holm–Bonferroni / paired bootstrap CIs + SVG/PDF/PNG figures.
