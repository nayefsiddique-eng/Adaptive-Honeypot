<p align="center">
  <img src="docs/branding/obsidian-banner.svg" alt="PRAETOR — Adaptive cyber deception" width="100%"/>
</p>

# 🍯 PRAETOR: Research-Grade Stateful Adaptive Honeypot

[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue.svg)](https://www.python.org/)
[![FastAPI](https://img.shields.io/badge/backend-FastAPI-009688.svg)](https://fastapi.tiangolo.com/)
[![Docker](https://img.shields.io/badge/container-Docker%20Compose-2496ED.svg)](https://www.docker.com/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

**PRAETOR** is a stateful adaptive honeypot leveraging a machine learning ensemble (Random Forest, XGBoost, Isolation Forest) and a Contextual Multi-Agent Reinforcement Learning (CMARL) Q-learning engine to dynamically optimize deception environments in real time.

---

<!-- portfolio-project-index -->
## Engineering at a glance

*Defensive deception · Stateful telemetry · Experimental evaluation*

| Capture | Adapt | Evaluate |
| :--- | :--- | :--- |
| SSH, HTTP and Telnet interaction telemetry. [Source](backend) | Ensemble classification and reinforcement-learning decisions. [Source](ml) | Reproduce and inspect controlled deception experiments. [Source](validation) |

**Explore the repository**

[Architecture](docs/ARCHITECTURE.md) · [Benchmark report](docs/BENCHMARK_REPORT.md) · [Threat model](docs/THREAT_MODEL.md) · [Runbook](RUNBOOK.md) · [Tests](tests)

**Verification and scope:** [Deception adaptation flow](docs/figures/adaptation_flow_diagram.svg) · [Model comparison chart](docs/figures/ml_comparison_chart.svg) · [Artifact evaluation](docs/ARTIFACT_EVALUATION.md). Reported results describe the documented experimental setup, not unrestricted real-world performance.

---

## 📌 Core Architecture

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

## 📊 Scientific Benchmark & Empirical Evaluation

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

## 🚀 Quickstart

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

## 📁 Documentation Index

| Document | Purpose |
|---|---|
| [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) | System design, event pipeline, security boundaries |
| [`docs/SECURITY.md`](docs/SECURITY.md) | Security controls, isolation rules |
| [`docs/PRODUCTION_DEPLOYMENT.md`](docs/PRODUCTION_DEPLOYMENT.md) | Docker & VM deployment runbook |
| [`docs/RESEARCH_DOCUMENTATION.md`](docs/RESEARCH_DOCUMENTATION.md) | Full IEEE methodology documentation |

---

## 📜 License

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
