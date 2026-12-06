# Contributing to HumoHunt

Thank you for your interest in HumoHunt. Before contributing, please read `SPEC.md`, `CLAUDE.md`, `docs/MASTER_ROADMAP.md`, and `docs/threat-model.md`.

## Licensing Notice

No open-source license has been selected or applied to this repository yet (`pyproject.toml` currently declares `Proprietary`). Please confirm licensing terms with the repository owner before submitting external contributions or redistributing code.

## Engineering & Security Standards

All contributions must uphold the project's core invariants (`CLAUDE.md` and `SPEC.md` §1):

1. **Untrusted Telemetry Boundary**: Telemetry is untrusted data, never instructions. Raw telemetry must not enter privileged reasoning contexts unvalidated.
2. **Fail-Closed Defaults**: Configuration defaults to production mode, checks pass through explicit allowlists/validation, and exceptions inherit from `humohunt.core.errors.HumoHuntError` without silent swallowing.
3. **Evidence Grounding**: Analytical claims, hypotheses, investigation reports, and comparative verdicts must cite verified evidence IDs and preserve explicit unknown/degraded states rather than fabricating coverage.
4. **Honest Metrics & Anti-Gaming**:
   - Never weaken assertions, thresholds, or tests to make checks pass.
   - Always report ingestion metrics in pairs: **parse rate** and **OCSF mapping rate**.
   - Never inspect or tune against sealed hold-out evaluation data (`eval/holdout/`).
   - Report real command outputs and clearly state any skipped, deselected, or partial checks.
5. **Threat Model Regression**: Any new attack surface or fixed security issue must map to `docs/threat-model.md` and include an automated test in `tests/adversarial/`.
6. **Architectural Decisions**: Significant design or boundary changes require an ADR in `docs/adr/`.

## Development Setup

Requirements:
- Python 3.12 (`>=3.12,<3.13`)
- [uv](https://docs.astral.sh/uv/)
- Docker with Compose v2 (for integration tests and backing stores)

```bash
# 1. Install locked dependencies
uv sync --frozen

# 2. Generate a local .env with random development credentials (never commit .env)
python scripts/gen_env.py

# 3. Install the git pre-commit hook (do not bypass with --no-verify)
make hooks
```

On Windows without GNU `make`, use `.\scripts\dev.ps1 <target>` (for example, `.\scripts\dev.ps1 test`).

## Quality Gates & Verification

Before opening a pull request, run the relevant checks and verify all modified code:

```bash
# Lint and formatting
uv run ruff check src tests scripts
uv run ruff format --check src tests scripts

# Static typing (strict mode)
uv run mypy src scripts

# Offline unit & adversarial test suites
uv run pytest tests/unit tests/adversarial -q

# Supply-chain & image pin verification
uv run python scripts/images.py check
```

For full local CI parity (including OTRF evaluation, `pip-audit`, CycloneDX SBOM, and Docker Compose integration tests on Linux/WSL):

```bash
make ci
```

## Pull Request Guidelines

- Keep changes scoped, modular, and strictly typed (`mypy --strict`).
- Preserve existing comments, contracts, and documentation integrity.
- Update relevant specification, architecture, or phase qualification docs when changing contracts or adding capabilities.
- Document exact test commands run, counts (passed/failed/skipped/deselected), and any known environment constraints in your PR description.
