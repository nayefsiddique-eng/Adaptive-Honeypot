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

### 1. Deception Baseline Comparison

| Environment Profile | Mean Dwell Time (s) | Median Dwell Time (s) | Std Dev | 95% CI |
|---|:---:|:---:|:---:|:---:|
| Static Honeypot | 17.12 | 17.35 | 4.33 | (15.56, 18.67) |
| Random Deception | 27.61 | 25.50 | 10.15 | (23.98, 31.24) |
| No Deception | 2.70 | 2.49 | 1.37 | (2.21, 3.19) |
| **PRAETOR (CMARL)** | **122.83** | **124.36** | **31.84** | **(111.43, 134.22)** |

### 2. Platform Ablation Metrics

| Configured Stack | Mean Threat Intel Points Captured | Degradation Ratio |
|---|:---:|:---:|
| **Full Architecture** | **68.35** | **0.0%** |
| Without Behavior Graph | 47.25 | 30.87% |
| Without Threat Intelligence | 38.65 | 43.45% |
| Without CMARL Engine | 20.80 | 69.57% |

### 3. ML Classifier Efficacy

Trained on a synthetic benchmark dataset (16,000 samples; 9 attack classes; 75/25 train-test split):

| Model | Accuracy | Precision (macro) | Recall (macro) | F1 Score (macro) |
|---|:---:|:---:|:---:|:---:|
| **XGBoost** | **71.9%** | **69.1%** | **66.1%** | **67.3%** |
| Random Forest | 69.4% | 66.5% | 65.9% | 66.0% |
| Isolation Forest (Anomaly) | 77.1% | 90.1% | 75.6% | 82.2% |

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

### 3. Production Isolation Audit Validation

```bash
python scripts/validate_production_isolation.py
```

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
