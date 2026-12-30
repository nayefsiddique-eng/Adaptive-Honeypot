# 19 — Reproducibility Guide

```powershell
# 1. Checkout branch and activate virtual environment
git checkout research/final-journal-validation
.\.venv\Scripts\Activate.ps1

# 2. Verify regression suite (50 tests)
python -m pytest -v

# 3. Run integrated localhost fault-injection suite (10 conditions)
python scripts\run_fault_injection.py

# 4. Run 30-block controlled evaluation & export raw forensic DB artifacts (04..10)
python scripts\run_phase5_30blocks.py

# 5. Verify exported evidence offline (no running server required)
python scripts\verify_exported_evidence.py --dir research_artifacts\final_journal_validation

# 6. Run component-level ablation & statistical analysis + figure export
python scripts\run_phase6_ablation.py
python scripts\run_phase7_stats.py
```
