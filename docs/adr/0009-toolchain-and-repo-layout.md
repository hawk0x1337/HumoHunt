# ADR-0009: Toolchain and repository layout

- Status: Accepted (2026-11-28)

## Decision
- Python 3.12 only (`requires-python = ">=3.12,<3.13"`), dependencies locked with `uv.lock`.
- `src/huntagent/` layout; module names follow SPEC §7 (`core`, `data`, `analytics`, `agents`,
  `policy`, `audit`, `api`, `detection`, `purple`, `ingest`, `deobf`, `entity`, `storyline`).
  The `src/` prefix prevents tests from importing an uninstalled tree. Packages are added only
  when a phase implements them (no empty stubs).
- Quality gate (`make test`, CI job `test`): `ruff check`, `ruff format --check`,
  `mypy --strict src tests`, `pytest -m "not integration"`.
- Integration gate (CI job `integration`): `docker compose up -d --wait` then
  `pytest -m integration`. Unit tests stay offline.
- Windows developers use `scripts/dev.ps1` with the same targets as the Makefile.
- Container: multi-stage build from `uv.lock`, non-root UID 10001, read-only root FS,
  all ports bound to 127.0.0.1 in compose.

## Consequences
- The uv version in the Dockerfile must match the one that wrote `uv.lock`.
