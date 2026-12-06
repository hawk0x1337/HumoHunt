# HumoHunt Roadmap

This roadmap reflects the verified current state of the HumoHunt project as defined in `docs/MASTER_ROADMAP.md`, `docs/ENGINEERING_PROGRESS.md`, `PROGRESS.md`, and `docs/PHASE_17_DEPENDENCY_RESOLUTION.md`.

> **Current Status:** Offline software capabilities through **Phase 17.4** are implemented and exercised on local fixtures. **Production readiness is NOT READY**, and **Phase 18 (ATT&CK visibility)** has not started pending completion of the Phase 17 comparative acceptance gate and its capture-continuity prerequisite.

---

## Completed & Active Phases (0 – 17.4)

| Phase | Scope | Current Verdict | Key Notes & Open Boundaries |
|---|---|---|---|
| **Phase 0** | Foundation: fail-closed config, JSON logging with redaction, OTel tracing, `/health` & `/ready` API, Docker Compose stack, CI & image pinning | **Implemented** | Store integration uses Compose admin credentials (`X5` open); external storage schemas pending |
| **Phase 1–3** | OCSF 1.10.0 Windows Sysmon/Security NDJSON normalization, `STANDARD`/`STRICT` privacy modes, quarantine, clock-skew detection, bounded two-pass streaming | **PARTIAL** | Real OTRF parse rate 100%, OCSF mapping rate 34.6% (1,265 / 3,657 unique events); `HUMO-001` partial in `STANDARD` mode |
| **Phase 4–4.3** | Foreground Windows collector (`sensor.py`, `windows_subscription.py`), checkpoint batching, supervisor | **PARTIAL** | 250 scheduled EPS synthetic trial passed; live native Security/Sysmon channel subscription & handle lifecycle remain open release gates |
| **Phase 5–5.3** | Shared Evidence v1 quality metadata, conservative identity primitives, mapping v3 parity | **PARTIAL** | Supported offline Evidence v1 / Mapping v3 qualification passed; native & external storage gates remain open |
| **Phase 6–6.3** | Standalone durable SQLite spool (`SQLiteSpool`), vendor-neutral `EvidenceStore` / `DeliverySink` contracts, admission & reserve accounting | **PARTIAL** | 7,169 median durable EPS on 10,000 records; lightweight packaging extras split & isolated clean install remain open |
| **Phase 7** | Vendor-neutral offline detection engine (`humohunt.detection`) over Evidence v1 | **PASS (offline)** | Qualified for offline Evidence v1 detection under Phase 06 engineering exception |
| **Phase 8** | Bounded in-memory behavioral analytics (`humohunt.behavior`) | **PASS (offline)** | Qualified for ordered offline Evidence v1 |
| **Phase 9** | Persistent historical entity context & reviewed baseline statistics (`humohunt.context`) | **PASS (offline)** | Reviewed count profiles with explicit promotion and crash-recovery guarantees |
| **Phase 10** | Bounded offline temporal correlation (`humohunt.correlation`) | **PASS (offline)** | Bounded greedy sequence matching and scoped analytical joins |
| **Phase 11 & 11.1** | Vendor-neutral local SQLite evidence graph (`humohunt.graph`) & physical v2 storage optimization | **Contract: PASS / Perf: PARTIAL** | v2 reduced 100k-event DB size by 59.0% (573.2 -> 235.0 MiB); 452 durable EPS vs. 1,500 target, 234.44 ms batch P99 vs. 100 ms target remain open |
| **Phase 12** | Passive local threat intelligence fusion (`humohunt.intelligence`) & STIX/JSON import | **PASS (offline)** | Attributed Evidence v1 enrichments and sharing-policy enforcement |
| **Phase 13** | Read-only Hunting Query v1 subsystem (`humohunt.hunting`) | **PASS (offline)** | Typed capability discovery, bounded query validation, paged results, cooperative cancellation |
| **Phase 14** | Evidence-grounded offline hypothesis engine (`humohunt.hypothesis`) | **PASS (offline)** | Deterministic propositions with explicit uncertainty and evidence citations |
| **Phase 15** | Authorization-bound offline Hunt Plan v1 (`humohunt.hunt_planner`) | **PASS (offline)** | Budget-bounded, scope-preserving plan synthesis requiring independent authorization |
| **Phase 16–16.2** | Automated offline investigation (`humohunt.investigation`), journal recovery, retained-context fallback, cursor pagination | **PASS (offline)** | Independently revalidates grants and plans; sustained overload trial accounted for all 24,980 submissions |
| **Phase 17–17.4** | Counter-Hypothesis v1 (`humohunt.counter_hypothesis`) & opt-in Evidence Qualification Bridge (`humohunt.evidence_qualification`) | **PARTIAL** | Supported follow-up & durable recovery **PASS**; correlated sequence opposition and operational longitudinal visibility remain open (`docs/PHASE_17_DEPENDENCY_RESOLUTION.md`) |

---

## Near-Term Next Steps

1. **Limited Phase 18 Prerequisite (Capture Continuity Producer)**
   - Explicitly approve and qualify a bounded, privacy-aware capture interval and continuity producer (building on `humohunt.capture` / sensor boundaries) to emit independently attributable interval records without fabricating completeness.
2. **Phase 17 Comparative Re-qualification**
   - Re-run longitudinal behavioral visibility cases over attested capture intervals.
   - Qualify sequence causal alternatives when independent workflow/process evidence is available.
   - Investigate the remaining throughput gap between Phase 17.2 (1,789 assessments/s) and Phase 17.4 (1,313 assessments/s) on the 10,000-input historical comparison workload.
3. **Lightweight Packaging & Extras Isolation (Phase 06 Gate)**
   - Move `clickhouse-connect`, `neo4j`, and `psycopg` into optional extras (`clickhouse`, `neo4j`, `postgres`, `enterprise`) in `pyproject.toml`, update `Dockerfile` and `uv.lock`, and qualify clean isolated core vs. enterprise wheel installs.

---

## Planned Architecture Milestones (`docs/MASTER_ROADMAP.md`)

| Phase | Milestone | Status |
|---|---|---|
| **Phase 18** | **ATT&CK Visibility** — Preserve known, unknown, and measured coverage as distinct first-class states | **Not started** (blocked on Phase 17 gate) |
| **Phase 19–21** | **Enterprise Security & Release Engineering** — Signed artifacts, authenticated updates and rollback, compatibility & migration drills, least-privilege store principals (`X5`), secret manager integration (`X6`), `HUMO-001` policy resolution | **Planned** |
| **Phase 22–23** | **Performance & Reliability Qualification** — Profile- and hardware-specific budget validation, graph throughput optimization (resolving Phase 11.1 targets), selective native optimization where profiling justifies it | **Planned** |
| **Phase 24** | **Final Qualification** — 168-hour stability trial and closure of all native Windows, external storage, physical disk quota, and integration release gates | **Planned** |

For detailed specifications and acceptance criteria, see `SPEC.md`, `docs/MASTER_ROADMAP.md`, `docs/INTEGRATION_ARCHITECTURE.md`, `docs/DEPLOYMENT_PROFILES.md`, and `docs/PERFORMANCE_BUDGETS.md`.
