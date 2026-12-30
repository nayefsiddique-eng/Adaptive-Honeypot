# Cowrie Comparative Evaluation Report (`research/comparative-validation`)

## Execution Status: PENDING (Linux / Docker Required)
Live upstream Cowrie comparison could **not** execute on this Windows 10 host (`docker` binary unavailable; `cowrie_env_check.json`). Per research integrity policy, upstream Cowrie was **not** simulated.

## Deliverable Harness
- **Compose Configuration**: `docker/cowrie/docker-compose.cowrie-eval.yml` (`cowrie/cowrie:2.6.1`, `127.0.0.1:2223:2222` SSH, `127.0.0.1:2324:2323` Telnet, `cowrie_logs/` volume for `cowrie.json` + TTY logs).
- **Synthetic Credentials**: `docker/cowrie/userdb.txt` (`admin:x:admin`, `root:x:root`).
- **Harness Driver**: `scripts/run_cowrie_comparison.py` (compares `upstream_cowrie`, `praetor_static`, `praetor_random`, `praetor_rule_based`, `praetor_adaptive_cmarl` across `30` matched seeds `9001–9030` using identical SSH + Telnet workloads; excludes HTTP).

## Resolution Instructions (Linux/Docker Host)
```bash
python3 scripts/run_cowrie_comparison.py --check-env
python3 scripts/run_cowrie_comparison.py --seeds 30 --out-dir research_artifacts/comparative_validation
```
