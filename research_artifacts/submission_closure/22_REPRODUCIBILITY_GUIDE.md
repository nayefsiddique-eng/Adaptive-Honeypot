# Reproducibility Guide (Submission Closure)

## Environment
- Branch: `research/submission-closure` (branched from `research/final-journal-validation` at `daabcd1f964f29425dcb43f39c8ae1a6354a42b5`).
- Python: `.venv\Scripts\python.exe` (dependencies recorded in `25_DEPENDENCY_MANIFEST.txt`).

## Commands

1. **Run full pytest regression suite** (including strict verifier and security hardening tests):
   ```powershell
   .\.venv\Scripts\python.exe -m pytest -v
   ```
2. **Verify historical 120-trial bundle under strict verifier**:
   ```powershell
   .\.venv\Scripts\python.exe scripts\verify_exported_evidence.py --dir research_artifacts\final_journal_validation
   ```
3. **Run 10-condition localhost fault-injection suite**:
   ```powershell
   .\.venv\Scripts\python.exe scripts\run_fault_injection_closure.py
   ```
4. **Run 5-seed pilot, 30-seed full experiment, and 10-seed runtime ablation**:
   ```powershell
   .\.venv\Scripts\python.exe scripts\run_closure_experiments.py --pilot
   .\.venv\Scripts\python.exe scripts\run_closure_experiments.py --full
   .\.venv\Scripts\python.exe scripts\run_closure_experiments.py --ablation
   ```
5. **Run statistical analysis and generate SVG/PDF/PNG figures**:
   ```powershell
   .\.venv\Scripts\python.exe scripts\analyze_closure_results.py
   ```
6. **Verify exported closure evidence bundle strictly**:
   ```powershell
   .\.venv\Scripts\python.exe scripts\verify_exported_evidence.py --dir research_artifacts\submission_closure
   ```
