# Reproduction Guide (`research/final-integrity-closure`)

1. **Run full regression suite (58 tests, including all 15 strict verifier controls)**:
   ```powershell
   .\.venv\Scripts\python.exe -m pytest -v
   ```
2. **Run 10-condition localhost fault-injection suite**:
   ```powershell
   .\.venv\Scripts\python.exe scripts\run_fault_injection_closure.py
   ```
3. **Run upgraded 30-seed controlled experiment and 10-seed configuration comparison**:
   ```powershell
   .\.venv\Scripts\python.exe scripts\run_closure_experiments.py --full --out-dir research_artifacts\final_integrity_closure
   .\.venv\Scripts\python.exe scripts\run_closure_experiments.py --ablation --out-dir research_artifacts\final_integrity_closure
   ```
4. **Run statistical analysis and verify exported evidence strictly**:
   ```powershell
   .\.venv\Scripts\python.exe scripts\analyze_closure_results.py --dir research_artifacts\final_integrity_closure
   .\.venv\Scripts\python.exe scripts\verify_exported_evidence.py --dir research_artifacts\final_integrity_closure
   ```
