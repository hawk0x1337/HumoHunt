# HuntAgent

Autonomous, evidence-driven threat hunting agent with a closed loop:

```
hypothesis → hunt → evidence → detection rule → emulation check → new hypothesis
```

Deterministic engines (SQL, statistics, graphs) reduce telemetry to anomalies and aggregates;
LLM agents reason over those summaries and must cite evidence IDs for every claim.

> **Status: Phase 0 (foundation).** Only configuration, logging, tracing, storage health
> probes and the `/health` + `/ready` API exist. Requirements: [SPEC.md](SPEC.md);
> status: [PROGRESS.md](PROGRESS.md); threats: [docs/threat-model.md](docs/threat-model.md).

## Quick start

Requirements: Docker (Compose v2), [uv](https://docs.astral.sh/uv/), GNU make (Linux/macOS/WSL)
or PowerShell (`scripts/dev.ps1`) on Windows.

```bash
python scripts/gen_env.py        # .env with fresh random secrets (or copy .env.example by hand)
docker compose up -d --wait       # clickhouse, neo4j, postgres, otel-collector, api
curl http://127.0.0.1:8000/ready  # {"status":"ready", ...}

make test                         # ruff + mypy --strict + unit & adversarial tests
make test-integration             # smoke tests against the running stack
make audit && make sbom           # dependency vulnerability scan + CycloneDX SBOM
```

Windows without make:

```powershell
.\scripts\dev.ps1 test
.\scripts\dev.ps1 test-integration
```

## Layout

| Path | Purpose |
|---|---|
| `src/huntagent/core` | settings (fail-closed), errors, structured logging with redaction, OpenTelemetry |
| `src/huntagent/storage` | backing-store clients and health probes |
| `src/huntagent/api` | FastAPI app (`/health`, `/ready`) |
| `deploy/` | compose service configuration (currently: OTel collector) |
| `scripts/` | `dev.ps1` (Windows make), `gen_env.py` (random `.env` from template) |
| `docs/adr/` | architecture decision records |
| `tests/unit`, `tests/integration` | fast offline tests / tests against the compose stack |

Project rules for contributors and coding agents: [CLAUDE.md](CLAUDE.md).
