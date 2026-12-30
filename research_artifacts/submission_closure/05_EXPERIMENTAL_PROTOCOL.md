# Experimental Protocol (Submission Closure)

1. **Isolation & Safety**: All listeners (`uvicorn`, `http_decoy`, `ssh_server`, `telnet_server`) bind exclusively to `127.0.0.1` on ephemeral ports with disposable per-trial SQLite databases and synthetic benign credentials (`admin:admin`, `admin:invalid-fixture`).
2. **Configurations Compared**:
   - `static` (`unknown:low` fixed baseline)
   - `random` (seeded uniform random profile and level)
   - `rule_based` (deterministic mapping from `attack_type` and `risk_score`)
   - `adaptive_cmarl` (shared-reward multi-agent tabular Q-learning)
3. **Randomization & Pairing**: `30` matched seed blocks (`7001–7030`). Within each seed block, configuration execution order is shuffled deterministically using `random.Random(seed)`.
4. **Workload Manifest**: `11` fixed multi-protocol interactions per trial (`3` HTTP, `4` SSH across 2 connections, `4` Telnet across 1 connection), tracked by `connection_id` and `connection_seq`.
5. **Primary Metrics**: `evidence_completeness`, `correlation_completeness`, `reconstruction_f1`, `per_conn_seq_preserved`, `client_hash_agreement_rate`, `http_banner_agreement_rate`, `chain_valid`.
6. **Secondary Metrics**: `mean_latency_ms`, `mean_configured_delay_ms`, `throughput_events_per_s`, `avg_cpu_pct`, `peak_cpu_pct`, `avg_rss_mb`, `peak_rss_mb`, `fallback_count`.
7. **Statistical Design**: Seed block (`N = 30`) is the independent experimental unit. Omnibus Friedman test followed by paired Wilcoxon signed-rank tests (`adaptive_cmarl` vs each baseline) with Holm–Bonferroni correction, 95% t-intervals, and Cohen's `d_z`.
8. **Ablation Design**: `10` held-out matched seed blocks (`7101–7110`) across `6` genuine runtime configurations (`full_praetor`, `without_ml_classification`, `without_rl`, `without_shared_reward_coordination`, `without_adaptive_policy_selection`, `without_evidence_correlation`).
