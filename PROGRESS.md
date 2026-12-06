# PROGRESS

Status log per SPEC §9/§10. Newest entry first. Every claim here is backed by command output.

> **CI is LOCAL (`make ci`); the remote CI is not connected** (no GitHub). Last local CI run:
> see "Part 1 — CI" below (log file in `ci-logs/`, git-ignored).

---

## Owner task "Part 1" — Phase 0 / 1A follow-ups — 2026-11-28 — done, awaiting owner review

### 1. Honest metrics: parse rate ≠ OCSF mapping rate
`make eval` (= `scripts/normalization_report.py` on the full OTRF datasets, fetched and
sha256-verified by `scripts/fetch_otrf.py`) reports both. Definitions (in code and tested):
parse rate = (unique events + recognized exact duplicates) / non-blank records;
OCSF mapping rate = OCSF-mapped unique events / unique events.
```
dataset                                     records  unique  dup quar   parsed       OCSF-mapped
cmd_lsass_memory_dumpert_syscalls               118     110    8    0   100.0%      47 ( 42.7%)
covenant_sharpwmi_create_dcerpc_wmi            2343    2343    0    0   100.0%     692 ( 29.5%)
psh_lsass_memory_dump_comsvcs                   184     175    9    0   100.0%      73 ( 41.7%)
schtask_create                                 1041    1029   12    0   100.0%     453 ( 44.0%)
TOTAL                                          3686    3657   29    0   100.0%    1265 ( 34.6%)
```
**Corrections to the 1A report:** 3,686 records (not 3,687 — a blank line was counted); 29 exact
duplicates (not 17 — the 12 in `schtask_create` were missing because they were counted on the
fixture subset). The committed fixtures over-represent mappable types (47.0 % mapped vs 34.6 % on
full data); the report prints this warning when run on fixtures. Top unmapped types (priority for
mapping work): Sysmon 7 (668), 12 (552), 13 (378); Security 4656 (158), 4658 (135), 5156 (134).

### 2. Low findings of the Phase 0 review
| ID | Finding | Resolution | Regression test |
|---|---|---|---|
| L1 | Images/actions not pinned | **Fixed**: 7 image pins by digest (+ removed the implicit `# syntax=docker/dockerfile:1` frontend image), 3 actions pinned to release commit SHAs | `test_all_images_and_actions_are_pinned`, `make check-pins` |
| L2 | Runtime user owned the code | Fixed (Phase 0) | `test_runtime_image_code_is_root_owned_and_runs_unprivileged` (new) |
| L3 | `/ready` disclosed exception types | Fixed (Phase 0) | `test_ready_503_without_failure_details` (existing) |
| L4 | App uses store admin accounts | **Moved to increment 1E** (read-only users are created together with the schemas) | — |
| L5 | `pg_isready` via socket | Fixed (Phase 0) | `test_postgres_readiness_uses_tcp_not_socket` (new) |
| L6 | CI secrets identical / unmasked | Fixed (Phase 0) | `test_gen_env_creates_independent_secrets_and_never_overwrites`, `test_gen_env_github_mask_masks_every_secret` (new) |
| L7 | Neo4j Community user must be `neo4j` | Fixed (Phase 0) | `test_neo4j_community_admin_user_is_fixed` (new) |
| L8 | Docs overclaimed | Fixed (Phase 0) | **Accepted without automated test**: documentation honesty is reviewed, not unit-testable |

### 3. Image pinning (T10)
All images in `docker-compose.yml` and `Dockerfile` are `name@sha256:…` with `# tag: …` comments
(digests read from the pulled images; the registry HTTP API returned the same 7 digests).
`api` is built locally and exempt. `make check-pins` fails on any unpinned image/action;
`make check-updates` lists tags that now point to new digests (no pulls, no edits; update manually,
verify with `make ci`). Dependabot config kept but marked inactive until GitHub is connected.

### 4. Local CI
- `make ci` (`scripts/ci.sh`) runs the workflow's steps in the workflow's order through the same make
  targets; `test_local_ci_runs_the_same_steps_as_the_workflow` fails if they drift. Integration runs
  in an isolated compose project `humohunt-ci` with throwaway secrets; the developer's `.env` is never
  read; a running dev stack is stopped (data kept) and restarted afterwards.
- Pre-commit hook (`make hooks`, `.githooks/pre-commit`): ruff + mypy + unit tests. Verified: a clean
  commit passed (`94c1f0a`), a commit with a lint error was **rejected** (exit 1). `--no-verify` is
  forbidden by project rule (CLAUDE.md); git cannot enforce that technically on a local clone, so
  `make ci` is the second gate.
- `act` v0.2.99 (release checksum verified) on the workflow file itself: job `test` **succeeded**,
  job `supply-chain` **succeeded** (incl. pinned `upload-artifact` against act's artifact server).
  Job `integration`: ACT_INTEGRATION_RESULT

### 5. ADR-0015 — graph database options (no code changed)
`docs/adr/0015-graph-database-options.md`: 12 candidates, licenses/activity from primary sources,
decisive facts re-verified. Dropped: Kùzu (archived 2025-10-10), NebulaGraph OSS (no release since
2024-05-17), TigerGraph Community / PuppyGraph (proprietary, no HA). **Owner decision required**;
the graph layer is frozen until then.

### 6. SPEC: ExCyTIn-Bench moved to a separate track after Phase 3 (owner decision, marked in §11,
§8.1 and the phase table).

### 7. HAWK: all "PRODUCTION READY" / "certified" claims replaced (62 occurrences, 9 files);
demo-quality warning added to README, PROJECT_STATUS and IMPLEMENTATION_MATRIX; HAWK tests
still `260 passed`.

---

## Phase 1 — Data & Log Intelligence — in progress

Owner delegated step approvals on 2026-11-28 ("сделай все сам"); phase acceptance stays with the
owner. Scope per SPEC §9 with the owner's §11 decision (auditd after the vertical slice).

| Increment | Content | Status |
|---|---|---|
| **1A** | OCSF 1.10.0 normalization of Windows Sysmon + Security (NDJSON collectors), evidence IDs, per-host time resolution and clock-skew detection, exact-duplicate dedup, quarantine, T12/T13 for this path | **done** (below) |
| 1B | Data Firewall (envelope, limits, injection markers as signal), deobfuscation (Base64/-EncodedCommand/char codes/gzip/XOR, recursive, bounded), RE2 | next |
| 1C | Fuzzy dedup across collectors, gap accounting | planned |
| 1D | Zeek (conn/dns/ssl/http) on real samples | planned |
| 1E | ClickHouse schema + loader, read-only users (closes X5), Neo4j entity writer, time-bounded Entity Resolution (T14) | planned |
| 1F | Format detection (CEF/LEEF/syslog/CSV/kv/multiline/EVTX), template mining, parser validation; LLM parser proposals wired in Phase 3 | planned |

Acceptance (SPEC §9): ≥ 99 % parsing on a reference dirty-log set; T12–T14 + parser fuzzing pass;
entity resolution measured. Not yet claimed.

### 1A — 2026-11-28 — done

Evidence-first approach: real OTRF Security-Datasets (MIT) were downloaded and inspected **before**
writing parsers; OCSF 1.10.0 class/object definitions were fetched from schema.ocsf.io and vendored
unmodified (`src/humohunt/data/ocsf/schema_1_10_0/`), and every emitted event is validated
against them.

Real-data findings that shaped the code (each has a test):
- three collector schemas; `EventID` int vs string; `"-"`, `<unknown process>`, all-zero GUIDs;
- same PID as hex (`NewProcessId=0x1a74`, Security) and decimal (`ProcessId=6772`, Sysmon);
- zone-less `TimeCreated` 16 h off and `EventTime` 4 h off — offsets now estimated per host
  (MAD 5 ms / ~0.2 s) and applied; `schtask_create` host clocks −5 h vs collector — reported as
  skew findings (ADR-0014);
- **exact duplicate records** (8/118 and 9/184 lines) — deduplicated by content-addressed
  evidence ID, duplicates recorded with line numbers;
- OCSF facts verified, not assumed: `logon_type_id` 1 = System (Windows uses 0), network/DNS/auth
  classes need the `host` profile for `device`/`actor`, class 1008 is spelled `event_log_actvity`.

Results on the 4 full datasets (3,687 records; fixtures are a byte-exact subset):
```
cmd_lsass_memory_dumpert_syscalls     lines=118  quarantined=0 parse_rate=1.0000
covenant_sharpwmi_create_dcerpc_wmi   lines=2343 quarantined=0 parse_rate=1.0000
psh_lsass_memory_dump_comsvcs         lines=184  quarantined=0 parse_rate=1.0000
schtask_create                        lines=1042 quarantined=0 parse_rate=1.0000
```
OCSF mapping rate 30–44 %: unmapped types (Sysmon 7/12/13, Security 4656/4658/5156/…) are kept
as `unmapped_event_type` with raw hash and counted — not lost; mapping them is follow-up work.

`scripts\dev.ps1 test`: `All checks passed!`, `Success: no issues found in 31 source files`,
`126 passed, 2 deselected`.

---

## Phase 0 — Foundation — 2026-11-28 — **all acceptance checks pass; awaiting owner confirmation**

### Acceptance evidence (SPEC §9: `docker compose up` and `make test` work)

Environment: Docker Engine 29.1.3 + Compose 2.40.3 installed inside WSL2 (Ubuntu 26.04) from
Ubuntu's repositories; `scripts/dev.ps1` delegates Docker targets and integration tests to WSL when
Docker is not on Windows (compose ports bind to 127.0.0.1 inside WSL and are not forwarded to
Windows — intentionally not changed to 0.0.0.0).

`docker compose up -d --build --wait` (first run, no changes needed):
```
 Container humohunt-postgres-1  Healthy
 Container humohunt-clickhouse-1  Healthy
 Container humohunt-neo4j-1  Healthy
 Container humohunt-api-1  Healthy
== up exit code: 0 ==
SERVICE          STATE     HEALTH
api              running   healthy
clickhouse       running   healthy
neo4j            running   healthy
otel-collector   running
postgres         running   healthy
```
`make test-integration` (Linux, against the live stack):
```
tests/integration/test_storage_smoke.py ..                               [100%]
================= 2 passed, 50 deselected, 1 warning in 7.82s ==================
GET /ready -> {"status":"ready","checks":[{"name":"clickhouse","ok":true},{"name":"neo4j","ok":true},{"name":"postgres","ok":true}]} HTTP 200
```
`make test` on Linux: ruff `All checks passed!`, mypy `Success: no issues found in 18 source files`,
`50 passed, 2 deselected`; `make audit`: `No known vulnerabilities found`.
Git repository initialised; first commit `9f98673` (secret guard: no `.env`/keys staged).

### Done
- Repository skeleton (`src/humohunt/` per SPEC §7 names), `SPEC.md` (owner's text, verbatim),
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
1. Compose and Dockerfile verified locally (WSL). **GitHub Actions CI has not run yet** — the repo
   has no remote; it will run on the first push.
2. Images pinned by tag, GitHub Actions by major version — not digests/SHAs (T10 partial).
3. Store accounts are admin accounts until Phase 1 creates read-only users (X5).
4. Secrets are plain env vars, visible via `docker inspect` (X6, Vault in Phase 7).
5. Abandoned probe threads (after a deadline) keep running until the driver gives up; they are
   bounded by driver timeouts and no longer block requests.
6. OWASP Agentic-AI and most ATLAS IDs in the threat model are unverified (marked as such).

### Owner decisions recorded
- 2026-11-28: new repo `HumoHunt` (not HAWK rework); OCSF; Neo4j Community (license review if
  distributed); OPA/Rego; hold-out authored by owner/team (ADR-0012).
- 2026-11-28: **SPEC.md replaced** with the owner's extended version (adds §0.9, §6.1–6.7, §8.1,
  chaos tests, §11 vertical slice, phase 6.5). Owner chose the full version over a shorter draft
  sent at the same time.
- 2026-11-28: **SPEC conflict resolved — §11 wins over Phase 1 "auditd":** Phase 1 covers Sysmon,
  Windows Security and Zeek only; the auditd connector starts after the vertical slice is done.
- Pending: SIEM for the vertical slice (Elastic or Splunk) — owner decides later; Phase 1 does not
  depend on it (data goes to ClickHouse).
- Pending (needed before Phase 1.5): reference hardware / cluster for `make bench`.
- 2026-11-28: **ExCyTIn-Bench moved out of the vertical-slice criteria (§11)** into a separate
  track "public reasoning benchmarks" after Phase 3 (it tests the agent's reasoning layer on
  Sentinel-style tables, not the Windows/Sysmon pipeline). SPEC.md edited with the owner's mark.
- Note for planning: §11 "slice done" still needs the SIEM connector scheduled in Phase 7, so the
  slice spans phases rather than ending at one phase.
