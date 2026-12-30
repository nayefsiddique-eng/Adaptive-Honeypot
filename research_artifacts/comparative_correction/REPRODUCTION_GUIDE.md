# Reproducibility Guide (`research/comparative-correction`)

1. **Run full pytest suite (60 tests, including all 33 strict verifier negative controls)**:
   ```powershell
   .\.venv\Scripts\python.exe -m pytest -v
   ```
2. **Verify `confirmatory_20` under strict v2 verifier**:
   ```powershell
   .\.venv\Scripts\python.exe scripts\verify_exported_evidence.py --dir research_artifacts\submission_final\confirmatory_20 --strict-v2
   ```
3. **Run corrected forensic query benchmark + negative controls**:
   ```powershell
   .\.venv\Scripts\python.exe scripts\run_forensic_query_benchmark.py
   ```
4. **Run 5-config Cowrie comparison (on Linux/Docker host)**:
   ```bash
   python3 scripts/run_cowrie_comparison.py --check-env
   python3 scripts/run_cowrie_comparison.py --seeds 30 --out-dir research_artifacts/comparative_correction
   ```
