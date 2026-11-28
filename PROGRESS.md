# PROGRESS

Status log per SPEC §9/§10. Newest entry first. Every claim here is backed by command output.

---

## Phase 0 — Foundation — 2026-11-28 — **submitted, NOT accepted**

**Blocker for acceptance:** SPEC §9 requires `docker compose up` to work. Docker is not installed on
the development machine, so compose, the Dockerfile and the integration tests have **never been
executed**. Phase 0 cannot be accepted until the owner (or CI) runs:

```
python scripts/gen_env.py
.\scripts\dev.ps1 up                 # make up
.\scripts\dev.ps1 test-integration   # make test-integration
```

### Done
- Repository skeleton (`src/huntagent/` per SPEC §7 names), `SPEC.md` (owner's text, verbatim),
  `CLAUDE.md`, this file.
- ADRs 0001–0013: OCSF, storage split, LLM provider layer, untrusted-telemetry boundary,
  connectors, hash-chained audit, orchestrator + mandatory Verifier, pySigma, toolchain,
  **OPA policy engine**, **dual-LLM isolation**, **eval integrity / owner-authored hold-out**,
  **parser safety**.
- `docs/threat-model.md`: T1–T14 with mitigation, test, phase and honest status; extra threats
  X1–X6 found during Phase 0; OWASP LLM Top 10 (2025) mapping; ATLAS mapping (only AML.T0051
  verified, others marked "ID to verify").
- Code: fail-closed settings (default env = production), structured JSON logging with recursive
  redaction applied to structlog and stdlib/uvicorn/driver logs, OpenTelemetry setup, storage
  probes with hard deadlines, `/health` and cached single-flight `/ready`.
- `docker-compose.yml` (ClickHouse 24.8, Neo4j 5.26 Community, Postgres 16, OTel collector, API),
  `Dockerfile` (uv.lock, non-root, root-owned code), `Makefile` + `scripts/dev.ps1`,
  `scripts/gen_env.py`, CI (`test`, `supply-chain`, `integration` jobs), Dependabot.

### Verified (real output, Windows, Python 3.12.14, uv 0.12.7)

`scripts\dev.ps1 test` (= `make test`):
```
All checks passed!                                   # ruff check
36 files already formatted                           # ruff format --check
Success: no issues found in 18 source files          # mypy --strict src tests
collected 52 items / 2 deselected / 50 selected
tests\adversarial\test_t12_log_forging.py ..........                     [ 20%]
tests\adversarial\test_x1_secret_leakage.py ....................         [ 60%]
tests\unit\test_api.py .........                                         [ 78%]
tests\unit\test_config.py ........                                       [ 94%]
tests\unit\test_logging.py ...                                           [100%]
================ 50 passed, 2 deselected, 1 warning in 18.40s =================
```
The 2 deselected tests are the integration smoke tests (need the compose stack). The warning is
`StarletteDeprecationWarning` from `fastapi.testclient` (third-party, no functional impact).

`scripts\dev.ps1 audit` → `No known vulnerabilities found` (pip-audit 2.10.1, hashes required).
`scripts\dev.ps1 sbom` → `sbom.cdx.json` written (CycloneDX via cyclonedx-bom 9.0.0).
`uv lock --check` → lockfile consistent. `scripts/gen_env.py` → 4 independent 64-char secrets,
0 placeholders outside comments, refuses to overwrite an existing `.env`.

### Independent security review (SPEC §10.5)
A subagent without development context reviewed the repo: **0 critical, 2 high, 6 medium, 8 low**.

| ID | Finding | Resolution |
|---|---|---|
| H1 | Config validation errors printed DB passwords | Fixed: `hide_input_in_errors`, errors rendered without input, exception not chained. Tests in `test_x1_secret_leakage.py` |
| H2 | Production accepted `.env.example` placeholders | Fixed: `CHANGE_ME` rejected, password ≥ 16, key ≥ 32. Tests |
| M1 | Production checks were opt-in (default env = development) | Fixed: default env = production; image sets it; tests opt into `test` |
| M2 | `/ready` could hang 60 s on Neo4j | Fixed: acquisition timeout, Postgres statement timeout, hard per-round deadline. Test with a hung probe |
| M3 | Unauthenticated `/ready` could fan out DB connections | Fixed: single-flight + TTL cache. Test: 40 concurrent requests → 1 probe round |
| M4 | Passwords on healthcheck command lines | Fixed: ClickHouse `/ping` without credentials; Neo4j password via per-process env |
| M5 | Redaction gaps (nested, in values, exceptions, look-alikes, unbounded containers) | Fixed: recursive token-based redaction, URL/`key=value` masking, redaction after exception formatting, bounds. 14 tests |
| M6 | stdlib/uvicorn logs bypassed JSON + redaction | Fixed: `ProcessorFormatter` on root handler. Tests for uvicorn/driver/root loggers |
| L1 | Images/actions not pinned by digest/SHA; uv unpinned in CI | **Partly**: uv pinned in CI, Dependabot added. Digests/SHAs **open** |
| L2 | Runtime user owned the code | Fixed: venv root-owned |
| L3 | `/ready` disclosed exception types; `/health` version | Fixed: per-store ok only; details in logs |
| L4 | App uses store admin accounts | **Open → Phase 1** (X5) |
| L5 | `pg_isready` via socket could pass on init server | Fixed: `-h 127.0.0.1` |
| L6 | CI generated identical, unmasked secrets | Fixed: `scripts/gen_env.py --github-mask`, independent values |
| L7 | Neo4j Community user must be `neo4j` | Fixed: hardcoded in compose, documented |
| L8 | Docs overclaimed (missing PROGRESS.md, deploy/ description, X2 status) | Fixed |

Additionally found by me while verifying: the CI placeholder check would have matched comment lines
in `.env` and failed every run — fixed (`grep -E '^[^#]*CHANGE_ME'`).

### Known limitations / open items
1. **Compose, Dockerfile, CI never executed** (no Docker/Git on dev machine). Expect first-run fixes.
2. Images pinned by tag, GitHub Actions by major version — not digests/SHAs (T10 partial).
3. Store accounts are admin accounts until Phase 1 creates read-only users (X5).
4. Secrets are plain env vars, visible via `docker inspect` (X6, Vault in Phase 7).
5. Abandoned probe threads (after a deadline) keep running until the driver gives up; they are
   bounded by driver timeouts and no longer block requests.
6. OWASP Agentic-AI and most ATLAS IDs in the threat model are unverified (marked as such).

### Owner decisions recorded
- 2026-11-28: new repo `HuntAgent` (not HAWK rework); OCSF; Neo4j Community (license review if
  distributed); OPA/Rego; hold-out authored by owner/team (ADR-0012).
- 2026-11-28: **SPEC.md replaced** with the owner's extended version (adds §0.9, §6.1–6.7, §8.1,
  chaos tests, §11 vertical slice, phase 6.5). Owner chose the full version over a shorter draft
  sent at the same time.
- 2026-11-28: **SPEC conflict resolved — §11 wins over Phase 1 "auditd":** Phase 1 covers Sysmon,
  Windows Security and Zeek only; the auditd connector starts after the vertical slice is done.
- Pending: SIEM for the vertical slice (Elastic or Splunk) — owner decides later; Phase 1 does not
  depend on it (data goes to ClickHouse).
- Pending (needed before Phase 1.5): reference hardware / cluster for `make bench`.
- Note for planning: §11 "slice done" needs items scheduled in phases 6.5 (ExCyTIn-Bench) and 7
  (SIEM connector), so the slice spans phases rather than ending at one phase.
