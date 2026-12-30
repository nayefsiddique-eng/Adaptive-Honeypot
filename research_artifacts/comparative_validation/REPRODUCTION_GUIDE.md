# Reproduction Guide (`research/comparative-validation`)

1. **Run full pytest suite (60 tests, including all 25 strict verifier controls)**:
   ```powershell
   .\.venv\Scripts\python.exe -m pytest -v
   ```
2. **Run strict v2 offline verifier on `confirmatory_20`**:
   ```powershell
   .\.venv\Scripts\python.exe scripts\verify_exported_evidence.py --dir research_artifacts\submission_final\confirmatory_20 --strict-v2
   ```
3. **Run blinded forensic query benchmark**:
   ```powershell
   .\.venv\Scripts\python.exe scripts\run_forensic_query_benchmark.py
   ```
4. **Execute live upstream Cowrie comparison (on Linux/Docker host)**:
   ```bash
   python3 scripts/run_cowrie_comparison.py --check-env
   python3 scripts/run_cowrie_comparison.py --seeds 30 --out-dir research_artifacts/comparative_validation
   ```
