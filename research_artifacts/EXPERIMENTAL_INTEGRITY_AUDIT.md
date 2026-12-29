# PRAETOR Experimental Integrity Audit

**Audit Branch:** `research/journal-audit`  
**Baseline Commits:** `d0754cf75e37ec146c62ecba1bf72a897db5b9aa`, `89f17b9` (`main`)  
**Phase 2 Freeze Commit:** `5f480f441add3677873ad629b3977582c5288b89`  

---

## 1. Explanation of the ~21.4% Uncorrelated Evidence (`0.7857` / `0.780`)

- **Definition in [`scripts/run_phase3_evaluation.py`](../scripts/run_phase3_evaluation.py):**
  $$\text{evidence\_correlation\_completeness} = \frac{|\text{ack\_by\_dec}|}{\text{total\_decisions}}$$
  where `total_decisions` is the count of `EvidenceRecord(record_type="decision")` rows created by `/api/logs/ingest`, and `ack_by_dec` is the set of distinct `decision_id` keys present in `PolicyAcknowledgement` (`/api/logs/ack`).
- **Exact Numerator & Denominator per 3-Session Trial:**
  - Startup readiness probe (`GET /` on HTTP decoy): `1` decision, `1` ack.
  - Per multi-protocol session (`3` sessions per trial):
    - HTTP probe: `1` decision, `1` ack (`3/3` per trial).
    - SSH session: `1` login attempt (`validate_password`) + `3` shell commands (`<cmd1>`, `ls`, `exit`) = `4` decisions, `3` acks (`9/12` per trial).
    - Telnet session: `1` login attempt + `3` shell commands = `4` decisions, `3` acks (`9/12` per trial).
  - **Total per trial:** `1 + 3 + 9 + 9 = 22` acknowledgements / `1 + 3 + 12 + 12 = 28` decisions = **`22 / 28 = 11 / 14 = 0.785714...`** (`21.43%` uncorrelated).
- **Missing Record Categories & Root Causes:**
  1. **SSH `validate_password` (`backend/honeypot/ssh_server.py`):** Synchronous `asyncssh.SSHServer` callback dispatches `report_event` via `asyncio.create_task()` and does not send `/api/logs/ack`.
  2. **Telnet login loop (`backend/honeypot/telnet_server.py`):** Calls `report_event()` during authentication without sending `/api/logs/ack` (only the shell command loop sends `/api/logs/ack`).
  - *(Note: In `static` seed trials, `0.7797` reflects one seed trial where HTTP startup polling or teardown timing differed by 1 decision/ack before `time.sleep(0.5)`).*

---

## 2. Paired Statistical Analysis Across Matched Seeds (`n = 6` Seeds: `201..206`)

Because `rng = random.Random(seed)` in `run_phase3_evaluation.py` generates the **exact same** HTTP path and SSH/Telnet command sequence for seed `s` across all 4 policies, the `n = 6` seed-level aggregates are **paired** replicates:

- **Omnibus Friedman Test (`unique_telemetry_yield` across 4 paired policies):**
  $$\chi^2 = 18.0000, \quad p = 0.000440$$

- **Pairwise Paired Comparisons (`adaptive_cmarl` minus baseline, `n = 6`):**

| Comparison | Paired Diff (Mean ± Std) | 95% t-CI of Diff | Cohen's $d_z$ | Wilcoxon $W$ | Wilcoxon $p$ | Holm–Bonferroni $p$ | Paired $t$-test $p$ |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `adaptive_cmarl` vs. `static` | $+15.5000 \pm 3.9370$ | $(11.3684, 19.6316)$ | $+3.9370$ | $0.0$ | $0.031250$ | $0.093750$ | $0.000203$ |
| `adaptive_cmarl` vs. `rule_based` | $+15.5000 \pm 3.9370$ | $(11.3684, 19.6316)$ | $+3.9370$ | $0.0$ | $0.031250$ | $0.093750$ | $0.000203$ |
| `adaptive_cmarl` vs. `random` | $-13.6667 \pm 2.3381$ | $(-16.1203, -11.2130)$ | $-5.8452$ | $0.0$ | $0.031250$ | $0.093750$ | $0.000030$ |

**Statistical Note:** For $n = 6$ paired replicates, the minimum achievable two-sided exact Wilcoxon signed-rank p-value is $2 \times (1/2)^6 = 0.031250$; after Holm–Bonferroni correction across 3 comparisons, the adjusted non-parametric p-value is $0.093750$ ($> 0.05$). Increasing $n$ to $\ge 10$ paired seeds is required if non-parametric significance after Holm correction is desired.

---

## 3. Exact Calculation & Interpretation of `unique_telemetry_yield`

In `scripts/run_phase3_evaluation.py`:
```python
unique_artifacts = set()
for a in acks:
    unique_artifacts.add((a.protocol, a.applied_profile))
    for f in (a.applied_decoy_files or []):
        unique_artifacts.add(("file", f))
```
- **What it actually measures:** The cardinality of distinct `(protocol, applied_profile)` and `("file", decoy_file)` tuples emitted by the server in `PolicyAcknowledgement` rows—i.e., **server-generated decoy-surface diversity**, **NOT** useful forensic intelligence, attacker skill, or observed client behavior.
- This explains why `random` (`32.17`) scored higher than `adaptive_cmarl` (`18.50`), which scored higher than `rule_based` (`3.00`) and `static` (`3.00`).

---

## 4. Reconciliation of 24 Experimental Trials vs. 72 Reported Sessions

- **24 Experimental Trials:** `4 configurations × 6 seeds = 24` independent `uvicorn` + `run_honeypots` loopback trials, each with its own isolated SQLite database (`phase3_seed_metrics.csv` has `24` rows; `24` evidence chains verified).
- **72 Reported Sessions:** Each of the `24` trials executes `3` multi-protocol sessions (`24 × 3 = 72` rows in `phase3_session_metrics.csv` and `72` lines in `phase3_raw_transcripts.jsonl`), totaling `72 × 3 = 216` protocol interactions (HTTP, SSH, Telnet).

---

## 5. Independent Client-Side Observations (`phase3_raw_transcripts.jsonl`)

- **HTTP `Server` header (observed by `httpx` client across 18 sessions/policy):**
  - `static`: `Apache/2.4.29` (18/18)
  - `rule_based`: `Apache/2.4.29 (Ubuntu)` (18/18)
  - `random`: 7 distinct banners (`Apache/2.4.52 (Ubuntu)`: 5, `Apache/2.2.15 (CentOS)`: 4, `Apache/2.4.29`: 3, `Apache/2.2.22 (Debian)`: 2, `Apache/2.4.29 (Ubuntu)`: 2, `Apache/2.4.18 (Ubuntu)`: 1, `nginx/1.14.0 (Ubuntu)`: 1)
  - `adaptive_cmarl`: `Apache/2.4.52 (Ubuntu)` (15), `Apache/2.2.15 (CentOS)` (3)
- **SSH `ls` transcript (`passwords.txt` observed by `asyncssh` client):** `adaptive_cmarl` (18/18), `random` (5/18), `static` (0/18), `rule_based` (0/18).
- **Telnet `ls` transcript (`passwords.txt` observed by TCP client):** `adaptive_cmarl` (17/18), `random` (6/18), `static` (0/18), `rule_based` (0/18).

---

## 6. Reproduction Instructions

```powershell
# 1. Activate clean virtual environment with pinned dependencies
.\.venv\Scripts\Activate.ps1

# 2. Run full regression test suite (49 tests)
python -m pytest -v

# 3. Run forensic integrity validation (7/7 tamper & concurrency cases)
python scripts\run_forensic_validation.py

# 4. Run controlled loopback evaluation (4 policies x 6 seeds x 3 sessions)
python scripts\run_phase3_evaluation.py
```
