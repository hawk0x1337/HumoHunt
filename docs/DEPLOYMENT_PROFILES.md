# Deployment Profiles

All profiles come from one Python codebase with explicit capability selection and independently configurable optional features.

| Profile | Required capabilities | Optional capabilities |
|---|---|---|
| Lightweight Sensor | Collection, privacy, evidence normalization, bounded local handoff and diagnostics | Durable local delivery when available, export adapters, authorized Windows service mode |
| Standalone Threat Hunter | Local telemetry or evidence input, local processing and hunting, independent operation without external services | Analytics, local indexing, evidence graph, AI reasoning and external exports |
| Enterprise Distributed Engine | Explicitly selected collection and analysis workers, authenticated transport, durable delivery and bounded distributed operation | Graph, AI and vendor integrations, each isolated and configurable |

The lightweight profile must install and run without an LLM, local graph database or heavyweight analytics stack. Split optional packaging and load modules only when selected. Existing dependency declarations do not yet implement that split.

Each profile declares memory, disk, thread and connection limits. Idle workers must wait on bounded I/O or signals. Document offline behavior, degraded capabilities and health reporting. Packaging and deployment qualification cover least privilege, signed releases, authenticated updates and rollback, explicit Windows service control, and future Linux collector portability. Installation and lifecycle changes require authorized deployment.
Phase 06.1 defers external driver imports to probe use. The lightweight package split and minimal install remain pending lockfile verification. See PHASE_06_QUALIFICATION.md.
Phase 06.2 reconfirmed the lightweight packaging verification blocker. Existing package metadata still installs drivers, and runtime-only lazy imports do not qualify a fresh minimal installation.
Phase 06.3 documents the current full locked installation and unapplied lightweight dependency split. See PHASE_06_PACKAGING_QUALIFICATION.md for approved-host verification.
