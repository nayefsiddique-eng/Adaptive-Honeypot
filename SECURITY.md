# Security Policy — PRAETOR

## Scope

This policy covers `Adaptive-Honeypot` (`https://github.com/nayefsiddique-eng/Adaptive-Honeypot`).

## Reporting a Vulnerability

Please report security issues privately via email to `nayefsiddique42@gmail.com` with reproduction steps.
Do not open public issues for unpatched security vulnerabilities or credential exposures.

## Operational Guidance

Run protocol listeners strictly inside an isolated network segment. Mount a deployment-specific `SSH_HOST_KEY_PATH` for stable fingerprints and leave `GEOIP_LOOKUP_BASE_URL` unset in isolated experiments (simulated GeoIP is non-evidential).
