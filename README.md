<p align="center">
  <img src="assets/branding/banner.svg" alt="PRAETOR — ADAPTIVE CYBER DECEPTION" width="100%"/>
</p>

<p align="center">
  <a href="#problem-statement">Problem</a> ·
  <a href="#proposed-solution">Solution</a> ·
  <a href="#core-capabilities">Capabilities</a> ·
  <a href="#system-architecture">Architecture</a> ·
  <a href="#installation">Installation</a> ·
  <a href="#testing--evaluation">Testing</a> ·
  <a href="#security-considerations">Security</a>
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

## System Architecture

<p align="center">
  <img src="docs/architecture/system-architecture.svg" alt="PRAETOR System Architecture" width="100%"/>
</p>

```mermaid
flowchart LR
  A[SSH / HTTP / Telnet Decoys] --> B[Feature Extractor]
  B --> C[RF + XGBoost + IsolationForest]
  C --> D[CMARL Q-Learning Policy]
  D --> E[Adaptive Decoy Response]
```

---

## Technology Stack

Python 3.11+, FastAPI, Scikit-Learn, XGBoost, SQLAlchemy, Docker Compose, Pytest

---

## Installation

```bash
git clone https://github.com/nayefsiddique-eng/Adaptive-Honeypot.git
cd Adaptive-Honeypot
python -m venv .venv && .\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
uvicorn backend.main:app --reload --port 8000
```

See [`.env.example`](.env.example) for required environment variables and [`CONTRIBUTING.md`](CONTRIBUTING.md) for development guidelines.

## API & Interactive Documentation

When running locally, interactive OpenAPI / Swagger documentation is served at `http://127.0.0.1:8000/docs`.

---

## Testing & Evaluation

- **Deception Baseline:** `122.83s` mean dwell time (`95% CI: 111.43–134.22s`) vs `17.12s` static honeypot (`7.17×`) and `2.70s` no-deception baseline.
- **Ablation:** `68.35` mean threat-intel points captured (`69.57%` degradation without CMARL).
- **ML Efficacy:** XGBoost `71.9%` accuracy; Isolation Forest `90.1%` anomaly precision.
- **Verification:** `python -m pytest tests/` and `python scripts/verify_loopback.py`.

---

## Security Considerations

Run protocol listeners strictly inside an isolated network segment. Mount a deployment-specific `SSH_HOST_KEY_PATH` for stable fingerprints and leave `GEOIP_LOOKUP_BASE_URL` unset in isolated experiments (simulated GeoIP is non-evidential).

See [`SECURITY.md`](SECURITY.md) for vulnerability reporting and disclosure practices.

## Known Limitations

Reported dwell and classifier metrics reflect synthetic evaluation runs (`16,000` samples, 9 classes) rather than internet-facing production honeynet exposure.

## Roadmap

- Containerized multi-node sensor federation
- Live eBPF kernel-level syscall telemetry export in OCSF format
