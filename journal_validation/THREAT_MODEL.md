# PRAETOR Forensic Threat Model

## Assets
1. Decoy listeners (`http_decoy.py`, `ssh_server.py`, `telnet_server.py`) and in-memory `FakeFilesystem`.
2. Ingestion & management API (`backend/main.py`, `backend/api/logs.py`).
3. Forensic evidence store (`AttackLog`, `PolicyAcknowledgement`, `EvidenceRecord`, `EvidenceCheckpoint`).

## Trust Boundaries & Adversary Capabilities
- **Untrusted Network Adversary:** Can send arbitrary HTTP, SSH, and Telnet traffic to decoy ports, attempt brute-force/injection payloads, or disconnect abruptly. Cannot access host filesystem or management API (`MANAGEMENT_API_KEY`).
- **Compromised Local DB / Log Tampering Model:** Assumed in `run_forensic_validation.py` to test post-hoc detection of modification, deletion, duplication, reordering, truncation, and full chain replacement against an externally exported checkpoint.
- **Explicit Out-of-Scope Threats:** Full host OS root compromise (which can bypass in-process `threading.Lock` and forge both DB and local checkpoint files unless checkpoints are anchored to external WORM/TSA storage).
