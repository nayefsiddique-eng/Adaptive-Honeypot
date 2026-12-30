# Statistical Analysis Report (`research/comparative-validation`)

- **Forensic Query Benchmark (`N = 20` matched trials from `confirmatory_20`)**:
  - Universal F1: Correlated PRAETOR `1.0000` vs. Flat Logs `0.3551` (`+0.6449` gain, Wilcoxon `W = 0.0`, `p = 7.74e-06`).
  - Reconstruction Time: Correlated PRAETOR `0.1082 ms` vs. Flat Logs `0.0436 ms` (`+0.0646 ms` join/verification cost).
- **Prior 30-Seed Comparative Batch (Preserved, `N = 30`)**:
  - Completeness & Reconstruction F1: `1.0000` parity across `static`, `random`, `rule_based`, and `adaptive_cmarl` (no adaptive superiority on forensic completeness).
  - Latency: Adaptive `1551.27 ms` vs. Static `473.00 ms` (`p_Holm < 0.00001`), driven by configured artificial `response_delay_ms`.
- **Upstream Cowrie Comparative Execution**: Pending Linux/Docker host availability (`PENDING_LINUX_DOCKER`).
