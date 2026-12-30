# CMARL Evaluation & Ablation Report

## 1. Architecture Audit (`backend/core/cooperative_rl_engine.py`)
- **State Representation:** `serialize_state(attack_type, history_bucket, interaction_level)` (`new` / `returning` / `persistent`).
- **Action Space:** Factored across 3 agents sharing a joint reward: `NETWORK_ACTIONS` (3), `SERVICE_ACTIONS` (5), `INTEL_ACTIONS` (3).
- **Reward Design (`calculate_joint_reward`):** Bounded `[-20.0, 50.0]` combining duration, depth, `deception_score * 8.0`, fingerprinting/download counts, and attack-type bonuses. **Circularity Audit:** In the original `89f17b9` `digital_twin.py`, `deception_score` rewarded `chosen_profile == attack` directly (circular); in the repaired `digital_twin.py`, continuation depends on observable decoy surface properties, and Q-table updates use actual per-step `(state_str, selected_agents)` transitions.
- **Exploration:** Linear epsilon decay from `0.30` to `0.05` over `150` `RLPolicy` rows (`ALPHA=0.1`, `GAMMA=0.9`).

## 2. Reproducible Ablation Study (`journal_validation/ABLATION_STUDY.csv`, 10 Seeds × 50 Episodes)

| Configuration | Mean Distinct Telemetry ± Std | Mean Distinct Stages | Active Duration (s) | Artificial Delay (s) |
| :--- | :---: | :---: | :---: | :---: |
| `static` | 2.814 ± 0.203 | 1.990 | 1.863 | 0.000 |
| `random` | 4.718 ± 0.332 | 2.022 | 1.862 | 1.248 |
| `rule_based` | **5.370 ± 0.451** | 2.038 | 1.867 | 0.866 |
| `adaptive_cmarl` | 5.250 ± 0.438 | **2.056** | 1.877 | 2.857 |

**Honest Finding:** Both `rule_based` and `adaptive_cmarl` outperform `static` and `random` in the synthetic replay model, but `adaptive_cmarl` does **not** outperform `rule_based` (`5.250` vs. `5.370`) because `rule_based` maps known attack types directly without epsilon exploration overhead and incurs lower artificial delay (`0.866 s` vs. `2.857 s`).
