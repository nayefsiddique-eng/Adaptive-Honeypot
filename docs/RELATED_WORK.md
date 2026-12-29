# Related Work & Comparative Analysis

This document places PRAETOR within the context of prior research in static honeypots, adaptive/reinforcement learning-based honeypots, and Moving Target Defense (MTD) systems.

---

## Prior Literature

1. **Static Low/Medium-Interaction Honeypots (e.g., Cowrie, Kippo, Honeyd):**  
   Traditional honeypots such as Cowrie provide emulated SSH/Telnet shells and fake filesystems with fixed configurations. While widely used for threat intelligence collection, static banners and deterministic responses can be fingerprinted by automated scanners.

2. **Adaptive RL-Based SSH Honeypots — Q-Cowrie (Var Naseri, Welch, Haseeb, & Mansoori, *International Journal of Information Security*, 2026):**  
   Q-Cowrie applies reinforcement learning on top of Cowrie to adapt honeypot responses dynamically based on attacker behavior, demonstrating that RL-driven SSH honeypots predate PRAETOR.

3. **RL Honeypot Allocation & Cyber Deception — Hawkeyes (Hoang et al., 2026):**  
   Hawkeyes formulates adaptive honeypot allocation as a reinforcement learning problem to optimize cyber deception strategies against probing adversaries.

4. **Single-Agent RL Deception & SDN-Based Moving Target Defense (e.g., Dowling et al., 2020; Al-Shaer et al., 2018):**  
   Single-agent MDP/Q-learning honeypots and SDN-based IP/port shuffling frameworks explore adaptive deception at the host or network layer, respectively.

5. **Game-Theoretic & Rule-Based Adaptive Honeypots (e.g., La et al., 2016; Litchfield et al., 2016):**  
   Game-theoretic models compute equilibrium strategies under payoff assumptions, while rule-based systems transition decoy states using explicit signatures.

---

## Comparative Matrix

| System / Framework | Adaptation Mechanism | Multi-Agent? | Real Traffic Validation? | Reported Latency | Explainability |
| :--- | :--- | :---: | :---: | :---: | :---: |
| **Cowrie (Static)** | None (Fixed emulation) | No | Yes (Literature) | < 1.0 ms | N/A (Static config) |
| **Q-Cowrie** | Q-learning adaptive SSH responses | No | Literature evaluation | Emulation-dependent | Policy table |
| **Hawkeyes** | RL honeypot allocation | No | Literature evaluation | Allocation-dependent | Policy weights |
| **Single-Agent RL** | Unified Q-policy adaptation | No | Simulated | 15 ms – 100 ms | Low |
| **Rule-Based Heuristic** | Signature state machine | No | Yes (Literature) | < 1.0 ms | High (Explicit rules) |
| **PRAETOR (This Repo)** | **Cooperative CMARL + Heuristic Fallback** | **Yes** | **No (Isolated loopback & synthetic simulation only)** | **9.72 ms decision / 47.34 ms step** | **Rule/Counterfactual summary** |

---

## Scope & Honest Positioning

PRAETOR is **not** the first adaptive or RL-based honeypot. Its contribution in this repository is an engineering integration combining SSH/HTTP/Telnet protocol decoys, a FastAPI ingestion and management pipeline, a versioned runtime ML classifier with explicit heuristic fallback, and a multi-agent Q-learning coordinator (`CooperativeRLCoordinator`).

* **Latency note:** `9.72 ms` (mean RL decision latency) and `47.34 ms` (mean end-to-end decision + SQLite persistence step latency) are measured on an isolated local SQLite benchmark (`scripts/run_benchmarks.py`, `N=100`).
* **Evaluation note:** Under our multi-seed isolated replay benchmark (`scripts/run_research_evaluation.py`), `adaptive_cmarl` collects more telemetry than `static` and `random` policies, but does **not** statistically outperform a simple `rule_based` baseline.
