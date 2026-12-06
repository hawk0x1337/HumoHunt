# HumoHunt — Autonomous Threat Hunting Engine

![Python 3.12](https://img.shields.io/badge/python-3.12-blue.svg)
![OCSF 1.10.0](https://img.shields.io/badge/OCSF-1.10.0-0A66C2.svg)
![Phase 17.4](https://img.shields.io/badge/phase-17.4%20pre--release-orange.svg)
![Security Policy](https://img.shields.io/badge/security-threat--modeled-green.svg)

Developed by Humo Security, **HumoHunt** is an autonomous, evidence-driven threat hunting engine built around a closed analytical loop:

```text
hypothesis → hunt → evidence → counter-hypothesis → verdict → detection rule → emulation → new hypothesis
```

HumoHunt separates deterministic telemetry processing (normalization, privacy redaction, durable spooling, rule matching, behavioral scoring, temporal correlation, evidence graphs, and bounded query execution) from higher-level reasoning. Every analytical claim, hypothesis, investigation step, and comparative assessment must cite verified evidence IDs and preserve explicit unknown or degraded states rather than inferring unsupported certainty.

> **Development Status:** **Pre-release / Engineering Prototype (Phase 17.4).** Offline software subsystems through Phase 17.4 are implemented and verified on local fixtures. **Production readiness is `NOT READY`**, and Phase 18 (`ATT&CK visibility`) has not started. See [Development Status](#development-status) and [ROADMAP.md](ROADMAP.md).

---

## Table of Contents

- [Problems Addressed](#problems-addressed)
- [Architecture & Technical Capabilities](#architecture--technical-capabilities)
- [Architecture Diagrams](#architecture-diagrams)
- [Installation & Configuration](#installation--configuration)
- [Usage Examples](#usage-examples)
- [Development Status](#development-status)
- [Verified Performance Benchmarks](#verified-performance-benchmarks)
- [Integration Capabilities](#integration-capabilities)
- [Development Roadmap](#development-roadmap)
- [Security & Contributing](#security--contributing)
- [License](#license)

---

## Problems Addressed

1. **Untrusted Telemetry & Prompt Injection (`T1`, `T12`, `T13`)**: Adversaries control command lines, DNS queries, file paths, and event payloads. HumoHunt treats all telemetry as untrusted input with bounded line framing, strict UTF-8 recovery, full-payload quarantine hashing, CWE-117 JSON log escaping, and privacy sanitization prior to downstream analysis.
2. **Lossy or Unverified Normalization**: Real endpoint logs exhibit schema drift, mixed hex/decimal process IDs, missing timezones, clock skew, and duplicate records. HumoHunt normalizes Windows Security and Sysmon telemetry into validated **OCSF 1.10.0** events (`Evidence v1`), detects per-host clock skew, deduplicates by content-addressed evidence IDs, and quarantines malformed records without silent data loss.
3. **Unbounded Queries & Hallucinated Claims (`T7`, `T11`)**: Read-only `Query v1` validation, `Hunt Plan v1` budget enforcement, and independent authorization revalidation bound scan/step costs before execution, while `Counter-Hypothesis v1` and `Evidence Qualification` compare competing explanations without fabricating incident verdicts.
4. **Vendor Lock-In**: Core detection, behavioral analytics, entity baselines, temporal correlation, evidence graph storage, threat intelligence fusion, and investigation run completely offline on local SQLite storage with no mandatory cloud, SIEM, or external AI service.

---

## Architecture & Technical Capabilities

HumoHunt is organized into modular packages under `src/humohunt/`:

| Module | Implemented Capability |
|---|---|
| `humohunt.core` | Fail-closed Pydantic Settings (`HUMOHUNT_*`, `SecretStr`, production secret length & placeholder guards), `HumoHuntError` hierarchy, structured JSON logging with recursive secret redaction, and OpenTelemetry tracing. |
| `humohunt.api` | FastAPI operational service exposing `GET /health` and cached single-flight `GET /ready` probes with security headers and production docs disabled. |
| `humohunt.privacy` | `STANDARD` and `STRICT` telemetry privacy modes applied before normalization and projection, with secret-token, URL-userinfo, and key-material redaction. |
| `humohunt.data` | Bounded binary NDJSON reader, two-pass streaming normalization (`streaming.py` / `pipeline.py`), OCSF 1.10.0 schema validation (`ocsf/`), content-addressed evidence identity (`identity.py`), clock-skew timeline resolution (`timeline.py`), and Windows Sysmon/Security mapping (`windows/`). |
| `humohunt.sensor` / `windows_subscription` / `capture` | Foreground Windows Event Log collector with bookmark checkpointing, supervisor loop, and bounded local capture-interval primitives (`capture.py`). |
| `humohunt.storage` | Vendor-neutral `EvidenceStore` and `DeliverySink` contracts, standalone durable `SQLiteSpool` with capacity/reserve accounting and replay CLI, plus health probes (`health.py`) for ClickHouse, Neo4j, and PostgreSQL. |
| `humohunt.detection` | Offline deterministic detection engine over `Evidence v1` (`starter-v1.json` rule format). |
| `humohunt.behavior` | Bounded in-memory behavioral feature extraction and anomaly analysis scoped by trusted asset/boot identity. |
| `humohunt.context` | Persistent historical entity context and reviewed baseline count store (`BaselineStore`) with crash-safe promotion. |
| `humohunt.correlation` | Bounded offline temporal sequence correlation and scoped analytical joins. |
| `humohunt.graph` | Local SQLite evidence graph (`Graph`) with physical v2 compact storage and explicit non-destructive v1-to-v2 migration (`migrate.py`). |
| `humohunt.intelligence` | Passive local threat intelligence ingestion (JSON / supported STIX pages), sharing-policy enforcement, and lifecycle-aware matching. |
| `humohunt.hunting` | Read-only `Query v1` capability discovery, predicate validation, plan inspection, paged results, and cooperative cancellation. |
| `humohunt.hypothesis` | Deterministic offline `Hypothesis v1` generation with evidence grounding and typed query requirements. |
| `humohunt.hunt_planner` | Authorization-bound `Hunt Plan v1` synthesis, structural validation, and resource budget accounting. |
| `humohunt.investigation` | Autonomous offline investigation engine with independent grant/plan revalidation, SQLite journal checkpoints, retained-context fallback, and cursor recovery. |
| `humohunt.counter_hypothesis` & `evidence_qualification` | Symmetric competing-explanation comparison (`Counter-Hypothesis v1`), bounded follow-up dispatch, and opt-in `Evidence Qualification Bridge` verification. |

---

## Architecture Diagrams

### Offline Evidence & Hunting Pipeline (Implemented Core)

```mermaid
flowchart LR
    Src["Windows Event Log / NDJSON"] --> Priv["Privacy Policy (STANDARD / STRICT)"]
    Priv --> Norm["OCSF 1.10.0 Normalizer & Timeline"]
    Norm --> Quar["Quarantine (Full SHA-256)"]
    Norm --> Spool["SQLiteSpool (Evidence v1)"]

    Spool --> Det["Detection Engine"]
    Spool --> Beh["Behavioral Analytics"]
    Spool --> Ctx["Historical Context Store"]
    Spool --> Corr["Temporal Correlator"]
    Spool --> Graph["Local Evidence Graph (SQLite v2)"]
    Intel["Local STIX / JSON Intel"] --> Match["Intelligence Fusion"]

    Det --> Hyp["Hypothesis Engine"]
    Beh --> Hyp
    Ctx --> Hyp
    Corr --> Hyp
    Graph --> Hyp
    Match --> Hyp

    Hyp --> Plan["Hunt Planner (Authorization & Budget)"]
    Plan --> Inv["Investigation Engine (Read-Only Query v1)"]
    Inv --> CH["Counter-Hypothesis & Qualification Bridge"]
```

### Target Five-Plane Security Architecture (`SPEC.md` §3.1)

```mermaid
flowchart TD
    CP["Control Plane: Policy Engine, Budgets, Kill Switch, Tenant Isolation"]
    RP["Reasoning Plane: Orchestrator, Hypothesis, Query, Verifier (Dual-LLM Boundary)"]
    AP["Analytics Plane: Detection, Behavioral Profiles, Correlation, Evidence Graph"]
    DP["Data Plane: Connectors, Privacy Firewall, OCSF Normalizer, SQLite / ClickHouse / Neo4j / Postgres"]
    AU["Audit Plane: Append-Only Hash-Chained Audit Log & OpenTelemetry"]

    CP --> RP
    RP --> AP
    AP --> DP
    RP -. "Read-only bounded queries" .-> DP
    CP --> AU
    RP --> AU
    AP --> AU
    DP --> AU
```

---

## Installation & Configuration

### Prerequisites

- **Python**: `3.12` (`>=3.12,<3.13`)
- **Package Manager**: [`uv`](https://docs.astral.sh/uv/)
- **Containers (optional, for integration stack)**: Docker with Compose v2

### Setup

```bash
# Clone the repository
git clone https://github.com/hawk0x1337/HumoHunt.git
cd HumoHunt

# Install locked dependencies
uv sync --frozen

# Generate a local .env with fresh random secrets (never commit .env)
python scripts/gen_env.py
```

> **Packaging Note:** As documented in [docs/PHASE_06_PACKAGING_QUALIFICATION.md](docs/PHASE_06_PACKAGING_QUALIFICATION.md) and [docs/PRODUCT_RENAME.md](docs/PRODUCT_RENAME.md), `pyproject.toml` still declares the three optional backing-store drivers (`clickhouse-connect`, `neo4j`, `psycopg`) as unconditional dependencies, and clean offline wheel/extras isolation remains an open Phase 06 gate. If running directly from a source checkout without reinstalling editable metadata, set `PYTHONPATH=src` (absolute path for subprocess tests).

### Environment Configuration

Configuration is driven by `HUMOHUNT_*` environment variables (or `.env` in non-production environments; legacy `HUNTAGENT_*` keys are accepted as fallbacks with `HUMOHUNT_*` precedence):

- `HUMOHUNT_ENV`: Defaults to `production` (fail-closed). Set `development` or `test` explicitly for local runs.
- `HUMOHUNT_PRIVACY_MODE`: `standard` (default) or `strict`.
- `HUMOHUNT_SECRET_KEY`: Required in production (`>= 32` chars, no `CHANGE_ME` placeholder).
- `HUMOHUNT_CLICKHOUSE__*`, `HUMOHUNT_NEO4J__*`, `HUMOHUNT_POSTGRES__*`: Backing store connection parameters and secrets (`>= 16` chars in production).

### Docker Compose Stack (Development / Integration)

```bash
# Start ClickHouse, Neo4j, PostgreSQL, OTel Collector, and API (bound to 127.0.0.1)
docker compose up -d --wait

# Verify API readiness
curl http://127.0.0.1:8000/health
curl http://127.0.0.1:8000/ready
```

On Windows without GNU `make`, use `.\scripts\dev.ps1 <target>` (e.g., `.\scripts\dev.ps1 test`, `.\scripts\dev.ps1 up`).

---

## Usage Examples

### 1. Run OCSF Normalization Report on OTRF Fixtures

```bash
# Evaluate parse rate and OCSF mapping rate on committed OTRF fixtures
python -m scripts.normalization_report tests/fixtures/otrf

# Or fetch and verify full OTRF Security-Datasets (requires network; stored in git-ignored data/datasets/otrf)
make eval
```

### 2. Inspect Local SQLite Evidence Spool

```bash
python -m humohunt.storage status path/to/spool.sqlite
python -m humohunt.storage validate path/to/spool.sqlite
python -m humohunt.storage replay path/to/spool.sqlite --after 0 --limit 32
```

### 3. Offline Detection & Behavioral Analysis

```bash
# Evaluate Evidence v1 NDJSON against starter rules
python -m humohunt.detection evidence.ndjson

# Run bounded behavioral analysis for a scoped asset/boot stream
python -m humohunt.behavior evidence.ndjson --asset asset-01 --boot boot-01
```

### 4. Validate Hunting Queries & Hunt Plans

```bash
# Validate and inspect a Query v1 plan
python -m humohunt.hunting query.json --tenant tenant-a

# Inspect default Hunt Plan policy or validate a Hunt Plan v1 document
python -m humohunt.hunt_planner
python -m humohunt.hunt_planner --plan plan.json
```

### 5. Foreground Windows Sensor Diagnostics

```bash
python -m humohunt.sensor capabilities --channel Security
python -m humohunt.sensor validate-config --channel Security --state-dir path/to/state
```

### 6. Run Test Suites & Static Checks

```bash
# Offline unit and adversarial test suites (set PYTHONPATH to absolute ./src if not editable-installed)
pytest tests/unit tests/adversarial -q

# Static typing & supply-chain pin verification
mypy src scripts
python scripts/images.py check
```

---

## Development Status

HumoHunt is in **active pre-release development**. Offline software capabilities through **Phase 17.4** are implemented, while several infrastructure, packaging, and qualification gates remain open:

| Area | Status | Notes |
|---|---|---|
| **Offline Phases 0–17.4** | **Implemented** | Core config/logging/API, OCSF 1.10.0 Windows normalization, SQLite spool, detection, behavioral analytics, historical context, temporal correlation, evidence graph v2, intelligence fusion, Query v1, hypothesis engine, Hunt Plan v1, autonomous investigation, Counter-Hypothesis v1, and Evidence Qualification Bridge |
| **Offline Test Suite** | **Verified** | Offline regression suite runs via `pytest -m "not integration" -k "not real_windows_security_and_sysmon_subscription"` (2 Windows live-channel subscription tests skip without elevated/Sysmon host access; 2 Docker integration tests deselected offline) |
| **Phase 06 Packaging** | **PARTIAL** | Lightweight core vs. store-driver extras split and clean isolated wheel install remain open |
| **Phase 11.1 Graph Perf** | **PARTIAL** | Storage v2 reduces DB size by 59.0%, but durable EPS (452 vs. 1,500 target) and batch P99 (234.44 ms vs. 100 ms target) remain open |
| **Phase 17 Comparative** | **PARTIAL** | Supported follow-up & durable recovery **PASS**; operational longitudinal visibility producer and cause-bearing sequence opposition remain open |
| **Phase 18 (ATT&CK Visibility)** | **Not Started** | Blocked pending limited capture-continuity prerequisite and Phase 17 comparative acceptance |
| **Production Readiness** | **NOT READY** | Open gates: `HUMO-001` (`STANDARD` positional command-line secrets), external storage integration (`X5`), secret manager delivery (`X6`), native Windows live channel delivery, physical disk quota qualification, and lightweight packaging |

---

## Verified Performance Benchmarks

All figures below come directly from recorded local benchmark runs in `benchmarks/results/` and the corresponding qualification reports (CPython 3.12 on Windows 11 x86-64; see individual reports for host and workload details):

| Subsystem / Workload | Metric | Measured Result | Source |
|---|---|---|---|
| **OTRF Full Datasets (4 sets, 3,686 records)** | Parse Rate / OCSF Mapping Rate | **100.0%** parsed (3,657 unique + 29 exact dups, 0 quarantined) / **34.6%** OCSF-mapped (1,265 / 3,657) | [PROGRESS.md](PROGRESS.md) |
| **Streaming Normalization (100k mixed rows, STANDARD)** | Throughput / Peak RSS | **4,304 rows/s** / **45.6 MiB** (vs. 625.2 MiB materialized) | [PERFORMANCE_REPORT.md](docs/PERFORMANCE_REPORT.md) |
| **Streaming Normalization (100k mixed rows, STRICT)** | Throughput / Peak RSS | **3,242 rows/s** / **46.2 MiB** (vs. 600.1 MiB materialized) | [PERFORMANCE_REPORT.md](docs/PERFORMANCE_REPORT.md) |
| **SQLite Spool (`SQLiteSpool`, 10k records)** | Median Durable Throughput | **7,169 durable EPS** | [PERFORMANCE_REPORT.md](docs/PERFORMANCE_REPORT.md) |
| **Evidence Graph v2 (100k events, 400k edges)** | DB Size / Durable EPS / Query P99 | **235.0 MiB** (59.0% smaller than v1's 573.2 MiB) / **452 EPS** / **1.99 ms** query P99 / **234.44 ms** batch P99 | [PHASE_11_OPTIMIZATION_REPORT.md](docs/PHASE_11_OPTIMIZATION_REPORT.md) |
| **Autonomous Investigation Overload (900s + recovery)** | Submissions / Deferrals / Rejections | **24,980** accounted (17,365 terminal receipts, 7,615 deferred, **0 rejected**) | [PHASE_16_FINALIZATION.md](docs/PHASE_16_FINALIZATION.md) |
| **Counter-Hypothesis Mixed Comparison (10k inputs, 4 workers)** | Throughput / Latency / Peak WS | **1,423.2 assessments/s** (Phase 17) / **18.935 ms** P99 / **45.46 MiB**; **1,313 assessments/s** / **17.876 ms** P99 (Phase 17.4) | [COUNTER_HYPOTHESIS_BENCHMARK_REPORT.md](docs/COUNTER_HYPOTHESIS_BENCHMARK_REPORT.md), [PHASE_17_DEPENDENCY_RESOLUTION.md](docs/PHASE_17_DEPENDENCY_RESOLUTION.md) |
| **Counter-Hypothesis + Bridge Proofs (4k inputs, 4 lanes)** | Throughput / P50 / P99 | **211 inputs/s** / **17.649 ms** P50 / **43.417 ms** P99 / **57.47 MiB** | [PHASE_17_DEPENDENCY_RESOLUTION.md](docs/PHASE_17_DEPENDENCY_RESOLUTION.md) |

---

## Integration Capabilities

As specified in [docs/INTEGRATION_ARCHITECTURE.md](docs/INTEGRATION_ARCHITECTURE.md) and [docs/DEPLOYMENT_PROFILES.md](docs/DEPLOYMENT_PROFILES.md):

- **Operational & Backing Stores**: Optional connectivity probes for **ClickHouse**, **Neo4j**, and **PostgreSQL**, plus **OpenTelemetry** (`OTLP/HTTP`) trace export and `/health` + `/ready` HTTP endpoints.
- **Canonical Data & Export Contracts**: Validated **OCSF 1.10.0** (`Evidence v1`), NDJSON streaming, `Query v1`, `Hypothesis v1`, `Hunt Plan v1`, `Investigation Report v1`, and `Counter-Hypothesis v1` typed Pydantic models.
- **Threat Intelligence Exchange**: Passive bounded ingestion of local JSON and supported STIX pages with explicit sharing-policy and source-lineage tracking (designed for future TAXII, MISP, and OpenCTI adapters without adding external coupling to the core).
- **Vendor-Neutral SOC Boundary**: Designed so external SIEM/EDR/SOAR connectors (including HAWK, Splunk, Elastic Security, Microsoft Sentinel, Wazuh, QRadar, TheHive) live strictly at optional adapter boundaries.

---

## Development Roadmap

The full phase allocation and qualification criteria are maintained in [ROADMAP.md](ROADMAP.md) and [docs/MASTER_ROADMAP.md](docs/MASTER_ROADMAP.md):

1. **Immediate Prerequisite**: Bounded, privacy-aware capture-continuity interval producer (`humohunt.capture` integration) and Phase 17 longitudinal visibility & sequence requalification.
2. **Phase 06 Closure**: Optional dependency extras split (`clickhouse`, `neo4j`, `postgres`, `enterprise`) and clean isolated packaging verification.
3. **Phase 18**: ATT&CK visibility preserving known, unknown, and measured coverage separately.
4. **Phases 19–24**: Enterprise release engineering (artifact signing, least-privilege store principals, secret manager integration, `HUMO-001` resolution), performance/reliability qualification (resolving Phase 11.1 graph targets), and the 168-hour stability trial.

---

## Security & Contributing

- **Security Policy & Vulnerability Reporting**: See [SECURITY.md](SECURITY.md) and [docs/threat-model.md](docs/threat-model.md).
- **Contributing Guidelines & Quality Gates**: See [CONTRIBUTING.md](CONTRIBUTING.md), [CLAUDE.md](CLAUDE.md), and [SPEC.md](SPEC.md).

---

## License

`pyproject.toml` currently declares `license = { text = "Proprietary" }`. No open-source license has been selected or applied yet; contact the repository owner before redistributing or deploying externally.
