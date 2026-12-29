# PRAETOR — Research & Mathematical Specifications

---

## 1. Threat Model & Security Boundaries

PRAETOR operates under a structured threat model designed to capture remote adversarial interactions while defining defensive boundaries.

```
+-------------------------------------------------------------------------+
|                      Remote Attack Surface (Untrusted)                  |
|  [Port Sweeps]  -->  [Exploit Payloads]  -->  [Interactive Shell Drops] |
+-------------------------------------------------------------------------+
                                     |
                                     v
+-------------------------------------------------------------------------+
|                       PRAETOR Security Boundary                         |
|   +--------------------------+          +---------------------------+   |
|   | iptables Redirect Layer  |  ----->  |  Decoy Container Sandbox  |   |
|   +--------------------------+          +---------------------------+   |
|                                                       |                 |
|                                                       v                 |
|   +--------------------------+          +---------------------------+   |
|   |  Host Operating System   |  <-----  | Ingestion API (Port 8000) |   |
|   | (Kernel, DB, RL Policies)|          |                           |   |
|   +--------------------------+          +---------------------------+   |
+-------------------------------------------------------------------------+
```

### Assumptions (Adversary Capabilities)
1. **Network Access:** The adversary has network visibility, allowing port scanning, metadata probing, and TCP/UDP communication.
2. **Standard Interfaces:** Attacker interaction is restricted to emulated ports and service decoy templates.

### Non-Capabilities (Security Bounding)
1. **Host Integrity:** The adversary cannot escape the docker decoy container sandbox or gain privilege escalation on the host OS.
2. **Database & Memory Isolation:** The adversary has no direct read/write access to the SQLite policy database (`honeypot.db`), local memory logs, or reinforcement learning parameter weights.
3. **Routing Bypass:** The adversary cannot bypass `netfilter`/`iptables` redirects.

---

## 2. Failure Modes & Limitations

PRAETOR is subject to the following structural limitations:
* **Zero-Interaction Probes:** Attackers executing fast, single-packet scans (e.g. `nmap -sS` without TCP handshakes) limit the duration parameters, reducing the reward feedback loop's gradient.
* **Encrypted Command Streams:** Payloads dropped over end-to-end encrypted tunnels (e.g., custom SSH configurations) prevent deep feature inspection, falling back to network-only metadata logs.
* **Supply-Chain & Physical Exploits:** Compromises targeting base dependencies or physical access bypass the software-defined redirect structures entirely.
* **Self-Simulated Benchmark Evaluation:** All current experimental metrics are generated internally via the digital-twin simulator. These results reflect simulated performance under the configured adversary models and have not been validated against real-world attacker traffic, production deployments, or independent red teams. See Section 5 of [docs/BENCHMARK_REPORT.md](docs/BENCHMARK_REPORT.md) for details.

---

## 3. Algorithm Complexity Analysis

| Module component | Algorithmic Process | Time Complexity | Space Complexity |
| :--- | :--- | :--- | :--- |
| **Behavior Graph** | Node Insertion & Path Edge Creation | $\mathcal{O}(V + E)$ | $\mathcal{O}(|V| + |E|)$ |
| **Campaign Similarity** | Cosine Vector Similarity Comparison | $\mathcal{O}(N \cdot |T|)$ | $\mathcal{O}(|T|)$ |
| **Decision Engine** | 9-Stage Ingestion Pipeline | $\mathcal{O}(1)$ | $\mathcal{O}(1)$ |
| **CMARL Policy** | Coordinated Action Search (Epsilon-Greedy) | $\mathcal{O}(|A|)$ | $\mathcal{O}(|S| \cdot |A|)$ |

---

## 4. Parameter Derivations & Reward Boundaries

### Multi-Agent Joint Reward Bounds
In `backend/core/cooperative_rl_engine.py` (`calculate_joint_reward`), the joint reward $R_{\text{joint}}(s)$ is explicitly clamped to:
$$-20.0 \le R_{\text{joint}}(s) \le 50.0$$
Components combine bounded duration (`min(15.0, duration / 10.0)`), interaction depth (`min(15.0, depth * 3.0)`), deception alignment (`deception_score * 8.0`), fingerprinting/download indicators, attack-type bonuses, and an immediate-drop penalty (`-5.0` when `duration < 2.0`, `depth <= 1`, and `deception_score < 0.2`).

All current experimental benchmarks (`scripts/run_research_evaluation.py` and `scripts/run_benchmarks.py`) are synthetic/isolated evaluations and have not been validated against live Internet attack traffic. See [`docs/BENCHMARK_REPORT.md`](BENCHMARK_REPORT.md) for reproducible results and limitations.
