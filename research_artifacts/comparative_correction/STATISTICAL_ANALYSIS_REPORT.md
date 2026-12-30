# Statistical Analysis Report (`research/comparative-correction`)

## Seed-Block Paired Inference (`N = 5` Independent Seed Blocks, `7001–7005`)
- **Flat-Log Ablation Mean Universal F1**: `0.3333`
- **Correlated PRAETOR Mean Universal F1**: `1.0000`
- **Mean Paired Gain**: `+0.6667`
- **Wilcoxon Signed-Rank Test (`N = 5` seed blocks)**: `W = 0.0`, `p = 0.0625` (exact two-sided minimum at `N = 5` is `2 / 2^5 = 0.0625`).
- **Negative Control Corrupted Bundles (`forensic_query_negative_controls.csv`)**:
  - `corrupted_wrong_auth_outcome`: `TP=28, FP=2, FN=2`, `F1=0.9333`, `q2_auth_outcome_acc=0.75`
  - `corrupted_missing_records`: `TP=21, FP=0, FN=9`, `F1=0.8235`, `missing_evidence_rate=0.30`
  - `corrupted_substituted_response`: `TP=28, FP=2, FN=2`, `F1=0.9333`, `q4_client_resp_acc=0.8182`
