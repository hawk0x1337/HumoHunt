# HumoHunt — project rules

**`SPEC.md` is the source of truth.** It may be changed only with the project owner's explicit
consent. This file condenses how to work under it. When a task conflicts with SPEC or with
security, stop and ask (SPEC §10.6).

## Session protocol (SPEC §10)

1. Start of every session: read `SPEC.md`, this file, `PROGRESS.md`.
2. Before a phase: plan, file list, risks — then wait for owner approval.
3. Small verifiable steps: test → code → run.
4. After a phase: what was done, **real command output**, metrics, known limitations, what is left;
   update `PROGRESS.md`.
5. Before handing a phase in: independent security review by a subagent with no development
   context, against the checklist in SPEC §2 / `docs/threat-model.md`.

## Invariants (never violate)

- Telemetry is untrusted data, never instructions. Raw telemetry never enters a privileged prompt;
  only the quarantined extractor sees it and returns typed values (ADR-0004, ADR-0011).
- Every tool call passes the Policy Engine (default deny, fail closed; ADR-0010) and every query
  passes Query Guard (AST, read-only, cost limits).
- Data access is read-only. Response actions are proposals for a human.
- Every claim cites evidence IDs; `benign` needs evidence too.
- Audit log is append-only and hash-chained (ADR-0006). Kill switch must always work.

## Engineering honesty (SPEC §1.2) — anti-gaming

- Never weaken tests, thresholds, assertions or `eval/targets.yaml` to make something pass.
- No mocks of detectors or LLMs in eval runs; mocks only in unit tests and clearly named.
- **Never read, list, open, grep or otherwise inspect `eval/holdout/`** (except `MANIFEST.sha256`
  and the runner code). Never use it to tune anything. Only `make eval-holdout` runs it.
- Never claim "done" without running the checks; reports include real output.
- **CI is local** (`make ci`, logs in `ci-logs/`); the remote CI is not connected. A phase or
  increment is reported only with a `make ci` PASS on the committed tree (log name in PROGRESS.md).
- The pre-commit hook (`make hooks`: ruff + mypy + unit tests) must never be bypassed:
  `git commit --no-verify` is forbidden. Git cannot technically prevent `--no-verify` on a local
  clone; `make ci` is the second gate and is run before every report.
- Ingestion metrics are always reported in pairs: **parse rate** (read and accounted for) and
  **OCSF mapping rate** (normalized into an OCSF class, what hunting can query). Never one alone.
- If something fails or is unfinished, say so plainly.
- Do not invent external APIs (SIEM, EDR, CTI, pySigma backends, OPA, dataset formats, ATLAS IDs).
  If unsure, say so and verify against official docs, the installed package, or a real sample.

## Engineering rules

- Python 3.12, `uv`, `src/humohunt/` layout following SPEC §7 module names. Packages are created
  when a phase implements them — no empty placeholder modules, no `TODO: implement`.
- `ruff` + `mypy --strict` (src and tests) must pass. A `# type: ignore` needs a reason comment.
- Errors derive from `humohunt.core.errors.HumoHuntError`; never swallow exceptions silently.
- Logging via `humohunt.core.logging.get_logger`: structured events, JSON in production, never
  secrets or raw telemetry (log evidence IDs).
- Untrusted-input parsing follows ADR-0013 (RE2, limits, quarantine, fuzz tests).
- Secrets only via environment/`.env` (git-ignored) as `SecretStr`; production fails closed.
- Tests: `tests/unit` offline; `tests/adversarial/test_tNN_*.py` per threat; anything needing
  services is `@pytest.mark.integration`. Detector changes need attack-data AND clean-data tests.
- Significant decisions get an ADR in `docs/adr/`.

## Commands

| Make | Windows | What |
|---|---|---|
| `make ci` | `scripts\dev.ps1 ci` (runs in WSL) | **local CI**: every workflow step, log in `ci-logs/` |
| `make test` | `scripts\dev.ps1 test` | ruff, format check, mypy strict (src, tests, scripts), unit, adversarial |
| `make eval` | same | parse rate AND OCSF mapping rate on the full OTRF datasets |
| `make check-pins` / `make check-updates` | same | images/actions pinned? / newer digests for pinned tags (manual update) |
| `make audit` / `make sbom` | same | dependency vulnerability scan / CycloneDX SBOM |
| `make hooks` | same (runs in WSL) | install the pre-commit hook |
| `make up` / `make down` | same | dev compose stack (waits for health) |
| `make test-integration` | same | tests against the running stack |
