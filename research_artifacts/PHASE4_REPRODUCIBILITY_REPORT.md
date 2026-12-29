# Phase 4 Research Reproducibility Report

**Branch:** `research/phase4-correlation`  
**Baseline Commit:** `b8e73b20c7e1aa662b86ee3ffa6f6a94ac32d276` (`research/journal-audit`)  
**Dependency Manifest:** [`phase4_dependencies.txt`](phase4_dependencies.txt)  
**Execution Logs:** [`logs/phase4_repro_praetor.log`](logs/phase4_repro_praetor.log), [`logs/phase4_analysis.log`](logs/phase4_analysis.log)  
**Analysis Outputs:** [`phase4_reproduced/analysis/summary.json`](phase4_reproduced/analysis/summary.json), [`phase4_reproduced/analysis/per_trial.csv`](phase4_reproduced/analysis/per_trial.csv)  
**Chart:** [`figures/fig3_phase4_correlation_reproduction.png`](figures/fig3_phase4_correlation_reproduction.png)

---

## 1. Reproduced PRAETOR Results (96 Isolated Trials, Seeds 3001–3024)

Executed locally via:
```powershell
.\.venv\Scripts\python.exe scripts\run_phase4_correlation.py --out research_artifacts\phase4_reproduced\praetor_matched --blocks 24 --bundles 1 --first-seed 3001
```
*(Note: On Windows, `await_ready` in `scripts/run_phase4_correlation.py` was increased from 10s to 25s and `TemporaryDirectory(..., ignore_cleanup_errors=True)` was set after an initial run hit a transient 10s startup timeout at trial 60/96 and a Windows log-handle cleanup lock.)*

| Configuration | Blocks | Planned Decisions | Correlated Decisions | Auth Matched | Shell Commands Matched | HTTP Hashes Matched | Evidence Chains Valid | 95% Lower Bound (Indep. Blocks) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `static` | 24 | 264 | **264** (100%) | **96** (100%) | **144** (100%) | **24** (100%) | **24 / 24** | 0.8575 |
| `random` | 24 | 264 | **264** (100%) | **96** (100%) | **144** (100%) | **24** (100%) | **24 / 24** | 0.8575 |
| `rule_based` | 24 | 264 | **264** (100%) | **96** (100%) | **144** (100%) | **24** (100%) | **24 / 24** | 0.8575 |
| `adaptive_cmarl` | 24 | 264 | **264** (100%) | **96** (100%) | **144** (100%) | **24** (100%) | **24 / 24** | 0.8575 |
| **PRAETOR Total** | **96** | **1,056** | **1,056** | **384** | **576** | **96** | **96 / 96** | — |

---

## 2. Cowrie 3.1.14 Reference Baseline
- **Local Execution Limitation:** `cowrie==3.1.14` installs in an isolated Windows venv, but `cowrie start` exits `0` without starting a foreground listener on Windows (`RuntimeError: service exited 0`). Docker and WSL are not installed on this host. No simulated results were substituted.
- **Independent Verification of Supplied Reference Data:** Running `scripts/analyze_phase4_correlation.py` against the supplied `raw/cowrie_matched` from `PRAETOR_Phase4_Research_Package.zip` verified **24 / 24** blocks, **96 / 96** auth outcomes, and **144 / 144** shell command inputs (`HTTP` and PRAETOR hash-chain checks N/A). Equal logging coverage on this shared fixture is **not** evidence of superiority over Cowrie.
