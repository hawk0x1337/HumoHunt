# ADR-0001: OCSF as the canonical telemetry schema

- Status: Accepted (2026-11-28)
- Deciders: project owner, lead architect

## Context
Telemetry arrives from Sysmon, Windows Security, Zeek and later from external SIEMs/EDRs.
Detectors, agents, the graph and Sigma conversion need one field vocabulary. Candidates:
OCSF (Open Cybersecurity Schema Framework) and Elastic Common Schema (ECS).

## Decision
Normalize every event to **OCSF** classes (initially: Process Activity, Network Activity,
Authentication, DNS Activity, File System Activity; registry and others as sources require).
Each normalized row also keeps:
- `raw` — the original event bytes/JSON, unmodified, plus `raw_sha256`;
- `source_type`, `source_event_id`, `ingest_batch_id` — provenance for evidence citations;
- `tenant_id` — present from day one, even before multi-tenancy (Phase 6).

The exact OCSF version and the list of classes/attributes used are pinned in code in Phase 1
after checking the published OCSF schema (we do not hand-write class IDs from memory).

## Consequences
- Vendor-neutral model; classes map cleanly to typed ClickHouse tables (ADR-0002).
- Sigma rules use source-specific field names (Sysmon `Image`, `CommandLine`, …). We must
  maintain a pySigma processing pipeline mapping those fields to our OCSF columns. Whether an
  existing community pipeline for OCSF is usable will be checked in Phase 1/4; if not, we write
  and test our own.
- Mapping tests run on real sample events (Phase 1 acceptance), not synthetic ones only.

## Alternatives
- **ECS**: mature pySigma support via Elastic pipelines and broad Elastic tooling, but shaped
  around Elastic, deeper nesting, and less natural for per-class typed columnar tables.
- **Own schema**: rejected — reinvents a standard and isolates us from the ecosystem.
