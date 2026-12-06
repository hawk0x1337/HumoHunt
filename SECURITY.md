# Security Policy

## Project Security Posture

HumoHunt is an autonomous, evidence-driven threat hunting engine whose security model treats all ingested telemetry as **untrusted attacker-controlled input** (`docs/threat-model.md`). Key architectural invariants enforced across the codebase include:

- **Fail-closed configuration (`humohunt.core.config`)**: Defaults to `HUMOHUNT_ENV=production`, rejects placeholder secrets (`CHANGE_ME`), enforces minimum secret lengths (`HUMOHUNT_SECRET_KEY` >= 32 characters; store passwords >= 16 characters), uses `SecretStr`, and hides input values from Pydantic validation errors.
- **Structured logging & redaction (`humohunt.core.logging`)**: JSON logging in production with recursive token-based key redaction, URL userinfo masking, `key=value` masking, and CWE-117 log-forging protection.
- **Privacy enforcement (`humohunt.privacy`)**: Supports `STANDARD` and `STRICT` telemetry privacy modes before normalization and projection, with regression coverage in `tests/adversarial/test_privacy_policy.py`.
- **Parser & ingestion safety (`humohunt.data`)**: Bounded line-length framing, strict UTF-8 recovery, JSON depth limits, incremental full-line SHA-256 quarantine hashing, and content-addressed evidence IDs.
- **Read-only hunting & authorization boundaries (`humohunt.hunting`, `humohunt.hunt_planner`, `humohunt.investigation`, `humohunt.counter_hypothesis`)**: Bounded Query v1 validation, scope-preserving plans, independent authorization revalidation before dispatch, and provenance tracking.
- **Container & supply-chain hardening**: Non-root unprivileged runtime user (`hunt`), read-only API container filesystem with `cap_drop: ["ALL"]` and `no-new-privileges:true`, loopback-only dev port bindings (`127.0.0.1`), digest-pinned container images, and commit-SHA-pinned GitHub Actions (`scripts/images.py`).

## Known Open Security & Release Gates

HumoHunt is **not yet production-ready**. Documented open security and release items tracked in `docs/SECURITY_AUDIT.md`, `docs/threat-model.md`, and `docs/PHASE_17_DEPENDENCY_RESOLUTION.md` include:

- **HUMO-001 (High, partial)**: In `STANDARD` privacy mode, recognizable secret parameter names, URLs with credentials, and key material markers are redacted, but unmarked positional secrets in command lines remain a known risk. `STRICT` mode strips command lines and host/user identifiers.
- **X5 (Open)**: Development Compose probes connect using store service accounts; dedicated least-privilege read-only database users are pending external storage schema integration.
- **X6 (Open)**: Secret delivery via `*_FILE` / Docker secrets / Vault is pending production deployment hardening (Compose currently uses environment variable interpolation without defaults).
- **Native collection & physical quota gates**: Live Windows Security/Sysmon subscription qualification, handle lifecycle, external storage integration tests, lightweight packaging isolation, and deployment-level physical disk quota enforcement remain open release gates.

## Supported Versions

HumoHunt is currently in active pre-release development (`0.0.1`, Phase 17.4). Only the `main` branch is maintained.

| Version / Branch | Security Updates |
|---|---|
| `main` (pre-release) | Supported |

## Reporting a Vulnerability

**Do not open public GitHub issues for suspected security vulnerabilities.**

If you discover a vulnerability in HumoHunt, please report it privately to the repository owner (`@hawk0x1337`) via GitHub private vulnerability reporting (Security Advisories) or direct private contact with:

1. A clear description of the vulnerability and affected module(s) or threat ID (`T1`–`T14`, `X1`–`X6`, `HUMO-*`).
2. Steps to reproduce, minimal proof of concept, or failing adversarial test case.
3. Expected vs. actual security boundary behavior and potential impact.

We aim to acknowledge vulnerability reports promptly, assess severity against `docs/threat-model.md`, and include regression tests in `tests/adversarial/` alongside any fix.
