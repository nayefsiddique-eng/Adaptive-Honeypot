# Experimental Corrections Report (`research/final-integrity-closure`)

## 1. Seed `7107` (`abl_s7107_full_praetor`) Correction
- **Prior Misstatement**: Prior summary text noted "1 dropped/delayed async ack".
- **Actual Observed Ratio**: `correlation_completeness = 0.7273` (`8` acknowledgements / `11` decisions), meaning **exactly 3 acknowledgements were missing**, not 1 (`reconstruction_f1 = 0.7273`, `client_hash_agreement_rate = 0.7500` on `6/8` acked events).
- **Root Cause**: `http_decoy.py`, `ssh_server.py`, and `telnet_server.py` dispatched `send_policy_ack(...)` via fire-and-forget `asyncio.create_task(...)`. Under higher ML inference load (`avg_rss_mb = 218.99 MB` in `abl_s7107_full_praetor`), 3 background ack tasks were terminated before completing when trial processes shut down.
- **Fix Implemented**: Replaced `asyncio.create_task(send_policy_ack(...))` with `await send_policy_ack(...)` across all three decoy listeners.

## 2. Ablation Isolation Labeling Correction
- In `18_ABLATION_RESULTS.csv`, `full_praetor` ran with `DISABLE_ML_MODELS=0` while `without_rl`, `without_shared_reward_coordination`, `without_adaptive_policy_selection`, and `without_evidence_correlation` also had `DISABLE_ML_MODELS=1`.
- Because multiple components changed simultaneously relative to `full_praetor`, those runs are accurately labeled **multi-configuration comparisons** rather than single-factor causal ablations (only `without_ml_classification` vs. `full_praetor`, and `without_evidence_correlation` vs. `without_ml_classification`, isolate a single switch).
- The original `research_artifacts/submission_closure/18_ABLATION_RESULTS.csv` is preserved unmodified.
