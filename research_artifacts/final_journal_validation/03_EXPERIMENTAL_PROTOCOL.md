# 03 — Experimental Protocol

- **Configurations (4):** `static`, `random`, `rule_based`, `adaptive_cmarl` (counterbalanced/randomized order per seed block). Upstream Cowrie 3.1.14 is unavailable for native execution on this Windows host without Docker/WSL and is not simulated.
- **Sample Size & Experimental Unit:** `30` matched seed blocks (`5001–5030`) = `120` isolated trials; the seed block (`n = 30`) is the independent statistical unit.
- **Primary Endpoints:** `evidence_completeness`, `reconstruction_f1`, `attribution_accuracy`, `policy_response_agreement`, `evidence_integrity_verified`.
- **Secondary Endpoints:** `end_to_end_latency_mean_ms`, `applied_delay_mean_ms`, `processing_latency_mean_ms`, `steady_state_throughput_inter_per_s`, `cpu_percent`, `avg_rss_mb`, `peak_rss_mb`, `decoy_surface_diversity`, `fallback_rate`.
- **Safety & Isolation:** All traffic bound to `127.0.0.1` loopback with disposable SQLite DBs, ephemeral SSH keys, and synthetic credentials (`admin:admin`, `admin:invalid-fixture`).
