# Reproduction Guide (`research/submission-final`)

1. **Run full pytest regression suite (including all 20 verifier negative controls)**:
   ```powershell
   .\.venv\Scripts\python.exe -m pytest -v
   ```
2. **Run 7-condition actual-listener fault recovery**:
   ```powershell
   .\.venv\Scripts\python.exe scripts\run_fault_recovery_final.py
   ```
3. **Run 5-seed post-fix confirmatory experiment (`20` trials) & strict verification**:
   ```powershell
   .\.venv\Scripts\python.exe scripts\run_closure_experiments.py --pilot --out-dir research_artifacts\submission_final\confirmatory_20
   .\.venv\Scripts\python.exe scripts\verify_exported_evidence.py --dir research_artifacts\submission_final\confirmatory_20
   .\.venv\Scripts\python.exe scripts\analyze_closure_results.py --dir research_artifacts\submission_final\confirmatory_20
   ```
