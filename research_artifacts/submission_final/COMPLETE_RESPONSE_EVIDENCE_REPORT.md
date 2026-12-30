# Complete Response Evidence Report (`research/submission-final`)

## Retained Preimages & Digests
For controlled loopback test sessions (`confirmatory_20/`):
- **Server-side**: `PolicyAcknowledgement` exports `server_response_b64` (base64-encoded server response bytes), `observed_response_hash`, and `canonical_response_hash`.
- **Client-side**: `12_SANITIZED_CLIENT_OBSERVATIONS.jsonl` retains `client_wire_b64` (base64-encoded captured client wire bytes), `raw_wire_hash`, `canonical_response_text`, `canonical_response_hash`, and `observed_response_hash`.

## Explicit Normalization Rules (`canonicalize_terminal_response`)
1. Strip ANSI CSI escape sequences (`\x1b\[[0-9;?]*[ -/]*[@-~]`).
2. Normalize `\r\r\n` (`ONLCR` double CR) and `\r\n` and `\r` to `\n` (`LF`).
3. Strip echoed command line if present at line `0`, and strip shell prompt lines (`^root@[^:\s]+:[^\s#]*#\s*$`).
4. Trim leading/trailing blank lines; terminate non-empty output with `\n`.

## Raw-Byte vs. Canonical Distinction
Canonical response hash agreement (`1.0000`) proves equivalence of normalized application-level output text; it does **not** imply raw network wire-byte equality (`raw_wire_hash` includes SSH PTY echo, `ONLCR` `\r\r\n`, and shell prompt framing).
