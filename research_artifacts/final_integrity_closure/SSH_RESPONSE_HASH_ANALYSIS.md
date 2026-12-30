# SSH Response-Hash Discrepancy Analysis (`research/final-integrity-closure`)

## Historical Observation
In the `120`-trial `research/submission-closure` dataset (`1,320` total observations), raw client-side response-hash agreement was `1,080 / 1,320` (`81.82%`). All `240` SSH command interactions (`whoami` and `ls -la /root` across `120` trials) differed between the server-side `PolicyAcknowledgement.observed_response_hash` and the client-captured `observed_response_hash`.

## Byte-Level Root Cause Investigation
Isolated loopback byte capture (`asyncssh` PTY client against `backend/honeypot/ssh_server.py`) revealed **three distinct causes**:
1. **PTY Input Command Echo**: Because `asyncssh` allocates a PTY (`term_type="xterm"`), the server PTY echoes the client's input command (`"whoami\r\n"`, `"ls -la /root\r\n"`). `ssh_server.py` hashed `resp_text = output + "\n"` (excluding the echoed input), whereas the prior client hash included echoed input lines when prompts/lines split across reads.
2. **PTY `ONLCR` Newline Translation (`\n` -> `\r\n`)**: `ssh_server.py` wrote `output + "\r\n"` into the PTY, which `ONLCR` translated into `\r\r\n` on the wire (e.g., `'root\r\r\nroot@prod-web-03:/root# '`), while server hashing used `\n`.
3. **Output Buffering & Prompt Boundary**: Under `report_event_with_policy` / `response_delay_ms` (`up to 2000 ms`), short `read()` timeouts caused `whoami` output to arrive across read boundaries if prompt termination (`\nroot@...@...#`) was not strictly awaited.

## Canonical Response Representation
Implemented `canonicalize_terminal_response(text, command=...)` and `sha256_canonical_response(...)` in `backend/honeypot/internal_client.py`:
- Strips ANSI CSI escape sequences (`\x1b\[[0-9;?]*[ -/]*[@-~]`).
- Normalizes `\r\r\n`, `\r\n`, and `\r` to `\n`.
- Strips optional echoed command line (`command`) and shell prompt lines (`^root@[^:\s]+:[^\s#]*#\s*$`).
- Trims leading/trailing blank lines and terminates non-empty output with a single `\n`.

Both **raw wire hashes** (`raw_wire_hash`) and **canonical response hashes** (`canonical_response_hash`) are preserved in the upgraded experiment, while the `240` historical observations in `research_artifacts/submission_closure/` remain untouched.
