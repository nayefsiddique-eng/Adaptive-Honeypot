<p align="center">
  <img src="assets/branding/banner.svg" alt="PRAETOR — ADAPTIVE CYBER DECEPTION" width="100%"/>
</p>

<p align="center">
  <a href="#working-product-showcase">Demo</a> ·
  <a href="#system-architecture-overview">Overview</a> ·
  <a href="#system-architecture-overview">Architecture</a> ·
  <a href="#scientific-benchmark-empirical-evaluation">Benchmarks</a> ·
  <a href="#quickstart">Quickstart</a> ·
  <a href="#security-contribution-governance">Security</a>
</p>

---

**PRAETOR** — Stateful SSH/HTTP/Telnet honeypot powered by ML ensembles & CMARL Q-learning.

## Working Product Showcase

<p align="center">
  <img src="assets/demos/demo.gif" alt="PRAETOR Live Demonstration" width="92%"/>
</p>

| Api Docs | Mobile |
| :---: | :---: |
| ![Api Docs](assets/screenshots/api-docs.png) | ![Mobile](assets/screenshots/mobile.png) |

| Overview |
| :---: |
| ![Overview](assets/screenshots/overview.png) |

---

## Problem Statement

Static honeypots present predictable banners and filesystem responses that automated scanners fingerprint and abandon within seconds, limiting attacker telemetry depth.

## Proposed Solution

PRAETOR combines stateful protocol decoys (SSH, HTTP, Telnet) with a supervised/unsupervised ML ensemble and a Contextual Multi-Agent Reinforcement Learning (CMARL) Q-learning engine that dynamically adapts decoy delays, prompts, and honeyfiles.

---

## Core Capabilities

- Stateful SSH, HTTP, and Telnet protocol decoys with isolated fake filesystem navigation
- ML ensemble (Random Forest, XGBoost, Isolation Forest) trained on 16,000 synthetic attack samples
- CMARL Q-learning policy engine optimizing attacker dwell time in real time
- FastAPI management API, MITRE ATT&CK mapping, and loop-back isolation verification scripts

---

## System Architecture Overview

<p align="center">
  <img src="docs/architecture/system-architecture.svg" alt="Adaptive-Honeypot System Architecture" width="100%"/>
</p>

---

## Core Architecture

```mermaid
flowchart TB
    subgraph Attacker["Attacker Telemetry Ingestion"]
        SSH[SSH Honeypot]
        HTTP[HTTP Honeypot]
        Telnet[Telnet Honeypot]
    end

    subgraph Analytics["Analytics & ML Engine"]
        Class[ML Ensemble: RF + XGBoost]
        Iso[Isolation Forest Anomaly Detector]
        RL[CMARL Reinforcement Learning Agent]
    end

    subgraph Response["Adaptive Deception Engine"]
        Fuser[Decision Engine & State Transition]
        Output[Dynamic Prompt / Slowdown / Honeyfile Response]
    end

    SSH & HTTP & Telnet --> Class & Iso
    Class & Iso --> RL
    RL --> Fuser --> Output
```

---

## Scientific Benchmark & Empirical Evaluation

> **Scope Disclosure:** All metrics below are from **isolated loopback tests** and **synthetic simulations**. They do not represent live Internet attack traffic or real-world detection accuracy.

### 1. Isolated Replay Deception Comparison (10 Seeds × 100 Episodes)

Reproducible via `python scripts/run_research_evaluation.py` (config: [`validation/research_eval_config.json`](validation/research_eval_config.json), raw output: [`validation/research_evaluation_results.json`](validation/research_evaluation_results.json)):

| Policy | Distinct Telemetry Items (Mean ± Std) | 95% CI | Active Interaction (s) | Artificial Delay (s) |
|---|:---:|:---:|:---:|:---:|
| `static` (`unknown:low`) | 2.738 ± 0.108 | (2.671, 2.805) | 1.833 | 0.000 |
| `random` | 4.619 ± 0.330 | (4.415, 4.824) | 1.865 | 1.212 |
| `rule_based` | 5.235 ± 0.356 | (5.015, 5.456) | 1.873 | 0.890 |
| `adaptive_cmarl` | 5.180 ± 0.324 | (4.979, 5.381) | 1.881 | 2.726 |

Both `rule_based` and `adaptive_cmarl` collect more distinct telemetry than `static` and `random`, while `adaptive_cmarl` does **not** statistically outperform `rule_based` in this synthetic replay simulator.

### 2. Isolated RL Decision & Step Throughput

Reproducible via `python scripts/run_benchmarks.py --sessions 100` (raw output: [`validation/benchmark_decision_results.json`](validation/benchmark_decision_results.json)):

| Metric | Observed Value |
|---|---|
| Mean Decision Latency (RL only) | `9.7209 ms` (max `26.4785 ms`) |
| Mean End-to-End Step Latency (Decision + SQLite commit) | `47.3390 ms` (max `211.9336 ms`) |
| Decision Throughput | `102.87 decisions/sec` |
| Session Step Throughput | `21.12 sessions/sec` |

### 3. ML Classifier & Experimental Session Benchmark

- **Deployed Runtime Classifier (`praetor-runtime-v1`, 23 features, 8 classes):** Trained and evaluated via `python ml/train_classifier.py` and `python ml/evaluate_models.py`. Achieves `1.0` macro-F1 on trivially separable synthetic rule-generated data (`N=1,412` test / `N=3,095` disjoint eval seed); **does not validate real-world traffic detection**. When models are missing or incompatible, `backend/services/classifier.py` explicitly reports `prediction_source: "heuristic_fallback"`.
- **Experimental Session-Level Benchmark (`praetor-experimental-session-v1`, 15 features, 9 classes):** Reproducible via `python ml/generate_benchmark_dataset.py` and `python ml/evaluate_realistic_benchmark.py` (`ml/models/evaluation_results.json`). Uses a separate 15-feature schema (`compatible_with_runtime_classifier: false`) and does **not** validate the deployed runtime model.

---

## Quickstart

### 1. Installation

```bash
# Clone repository
git clone https://github.com/nayefsiddique-eng/Adaptive-Honeypot.git
cd Adaptive-Honeypot

# Create virtual environment
python -m venv .venv
source .venv/bin/activate  # On Windows: .\.venv\Scripts\Activate.ps1

# Install requirements
pip install -r requirements.txt
```

### 2. Running API Server

```bash
uvicorn backend.main:app --reload --port 8000
```
*Access management docs at `http://127.0.0.1:8000/docs`.*

### 4. Reproducing Benchmarks, ML Training, and Isolated Verification

```bash
# 1. Train & evaluate the deployed runtime ML classifier (praetor-runtime-v1)
python ml/train_classifier.py
python ml/evaluate_models.py

# 2. Run isolated RL decision & step throughput benchmark
python scripts/run_benchmarks.py --sessions 100

# 3. Run multi-seed isolated deception baseline comparison
python scripts/run_research_evaluation.py

# 4. Run full loopback integration verification (SSH, HTTP, Telnet, auth, dashboard, persistence)
python scripts/verify_loopback.py

# 5. Reproduce Phase 4 correlation & forensic evidence verification (24 matched seeds, 96 trials)
python scripts/run_phase4_correlation.py --out research_artifacts/phase4_reproduced/praetor_matched --blocks 24 --bundles 1 --first-seed 3001
python scripts/analyze_phase4_correlation.py --praetor research_artifacts/phase4_reproduced/praetor_matched --cowrie /path/to/cowrie_matched --output research_artifacts/phase4_reproduced/analysis --blocks 24
```

### 5. Key Environment Variables & Responsible Deployment

- `DATABASE_URL`: SQLite/DB connection string (defaults to local SQLite; benchmarks use isolated temporary DBs).
- `MANAGEMENT_API_KEY`: Required `X-Management-Key` header for `/api/logs/recent`, `/api/research/*`, and management endpoints.
- `BACKEND_INGEST_URL`: Internal ingestion URL for decoy listeners (loopback/internal hosts automatically bypass `HTTP_PROXY`/`ALL_PROXY` via `trust_env=False`).
- `SSH_HOST_KEY_PATH`: Path to deployment-specific SSH host private key.
- `DISABLE_ML_MODELS=1`: Forces explicit `heuristic_fallback` mode in `backend/services/classifier.py`.
- **Known Limitations & Responsible Deployment:** Deploy protocol decoys only on isolated loopback or authorized lab/DMZ segments. Do not expose management APIs publicly or interpret synthetic evaluation results as real-world detection guarantees.

---

## Documentation Index

| Document | Purpose |
|---|---|
| [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) | System design, event pipeline, security boundaries |
| [`docs/SECURITY.md`](docs/SECURITY.md) | Security controls, isolation rules |
| [`docs/PRODUCTION_DEPLOYMENT.md`](docs/PRODUCTION_DEPLOYMENT.md) | Docker & VM deployment runbook |
| [`docs/RESEARCH_DOCUMENTATION.md`](docs/RESEARCH_DOCUMENTATION.md) | Full IEEE methodology documentation |

---

## License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.

### Local regression tests

Run `python -m pytest tests/` from the repository root. The API management rate
limiter tracks clients within each worker and expires idle client history.
Configure ingress limits for deployments with multiple replicas. Run the
honeypot's protocol listeners in an isolated network segment.

For a stable SSH decoy fingerprint, mount a deployment-specific private host
key and set `SSH_HOST_KEY_PATH` to its container path. The default without a
mounted or locally generated key is a fresh in-memory key per listener startup.

### Reproduce the isolated experiment

Install the requirements in a clean virtual environment and run
`python scripts/verify_loopback.py`. It launches the management API and all
three protocol listeners on loopback with a disposable SQLite database. It
uses harmless commands and a deployment-specific test key. Record the
commit, dependency versions, sample types, counts and observed results before
reporting any detection or performance metric.

The production Compose networks are internal, and published ports default to
loopback. Validate connectivity for the intended Docker host and deployment
before changing that address. For an isolated Docker check, use a disposable
checkout and run `bash scripts/verify_container_isolation.sh`. It creates its
own environment files, volumes and unrelated probe network, and removes them
when finished. The rule-based API works without a trained model. Provide a
separately evaluated model when testing model-backed behavior.

GeoIP uses marked simulated data by default. An operator can configure
`GEOIP_LOOKUP_BASE_URL` with an authorized HTTPS endpoint that accepts an IP
as its last path component and returns the supported GeoIP response fields.
Keep it unset in isolated experiments. Simulated locations are not evidence
of the origin of an interaction.

---

## Security & Contribution Governance

- Vulnerability reporting: [`SECURITY.md`](SECURITY.md)
- Contribution workflow: [`CONTRIBUTING.md`](CONTRIBUTING.md)
- Change history: [`CHANGELOG.md`](CHANGELOG.md)
