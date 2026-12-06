# HumoHunt Enterprise Master Roadmap

This is the standing architecture acceptance baseline for HumoHunt. The workspace had no master roadmap file. Existing phase references are preserved below. Later slots are planning allocations reconstructed from the available phase references and requested workstreams. They do not authorize implementation or supersede a separately approved phase brief.

## Permanent acceptance criteria

- HumoHunt remains a standalone, vendor-neutral Threat Hunting Engine. Its basic operation must run offline without HAWK, a SIEM, cloud service, particular database, or external AI provider. Vendor-specific behavior belongs in optional adapters.
- Native collection, privacy, evidence normalization, durable storage and replay, detection, behavioral analytics, correlation, evidence graph, autonomous hunting, AI reasoning, and external integrations own separate responsibilities and state. Dependency direction follows typed, versioned contracts. Prevent cyclic dependencies and allow optional components to be configured independently.
- Public boundaries document schema version, compatibility, error semantics, resource limits, security boundaries, delivery, deprecation, and migration. Measure these properties at the boundary where they are enforced.
- Maintain one Python codebase. Consider Rust only for native collection or a measured bottleneck where integration and maintenance costs are justified. A native component requires a stable versioned interface.
- Apply the integration, deployment, and performance acceptance criteria in [Integration architecture](INTEGRATION_ARCHITECTURE.md), [Deployment profiles](DEPLOYMENT_PROFILES.md), and [Performance budgets](PERFORMANCE_BUDGETS.md) to subsequent phase briefs.

## Phase allocation

| Phase | Workstream and assigned acceptance |
|---|---|
| 01–05.1 | Preserve completed and open qualification evidence. Phase 05.1 remains active and PARTIAL. |
| 06 | Durable storage and replay. Vendor-independent ports, offline operation, bounded storage, idempotency, recovery and migration. Preserve native and storage release gates. |
| 07 | Detection. Consume the versioned evidence contract without vendor adapters or AI dependencies. |
| 08 | Behavioral analytics. Optional activation, explicit data requirements and resource budgets. |
| 09 | Historical entity context. Reviewed baseline updates, bounded persistent profiles and tenant isolation. |
| 10 | Temporal correlation. Separate state and degradation semantics from detection and analytics. |
| 11 | Evidence graph. Optional graph implementation behind versioned interfaces. |
| 12 | Threat intelligence fusion. Consume typed evidence and analytical results while preserving independent operation. |
| 13 | Hunting Query Engine. Bounded typed queries through qualified evidence and graph contracts. |
| 14 | Evidence-grounded offline hypothesis generation. |
| 15 | Authorization-bound offline hunt planning. |
| 16 | Automated offline investigation. Independently revalidate plans and report bounded Query v1 execution with source provenance. |
| 17 | Counter-hypothesis reasoning. Bounded offline comparison and qualified follow-up implemented. Complete independent comparative qualification before the next phase. |
| 18 | ATT&CK visibility. Preserve known, unknown and measured coverage as separate states. |
| 19–21 | Enterprise security and release engineering. Signed artifacts, secure updates and rollback, compatibility and migration drills. |
| 22–23 | Performance and reliability qualification. Validate budgets by profile, hardware and workload. Evaluate native optimization from profiling. |
| 24 | Final qualification. Run the 168-hour stability trial and verify outstanding native, storage, integration and release gates. |

Phase 06 starts only under its own authorization. Permanent criteria apply to existing interfaces when touched and to newly introduced interfaces at design and acceptance.
Phase 07 engineering exception permits local Evidence v1 detection development with independent imports. It leaves Phase 06 PARTIAL and packaging mandatory before production.
Phase 08 adds a bounded in-memory observational reference for behavior. Persistent historical baselines and attack correlation remain later work.
Phase 09 introduces bounded persistent historical count profiles with explicit review. Full attack correlation and graph analytics remain later work.
Phase 10 adds bounded positive temporal sequences and scoped analytical joins. The evidence graph and autonomous investigation remain later phases.

Phase 11 adds the local evidence graph as an optional offline consumer. Phase 10 correlation remains ephemeral, with bounded greedy matching that omits overlapping alternatives.

Phase 11.1 qualifies compact physical SQLite storage and explicit copy migration while preserving graph v1 IDs and the offline contract. Graph performance and production gates are tracked independently. [Graph optimization qualification](PHASE_11_OPTIMIZATION_REPORT.md)

Phase 12 introduces bounded local threat intelligence fusion and attributed Evidence v1 enrichments. Optional external transports consume typed import and export boundaries. Graph storage stays independent and the Phase 11.1 performance targets remain PARTIAL.

Phase 13 qualifies the read-only Query v1 subsystem and optional local evidence, graph and intelligence adapters. Source-specific boundaries and explicit incompleteness remain visible to future planning phases. [Phase 13 report](PHASE_13_REPORT.md)

Phase 14 introduces a bounded, offline hypothesis engine with deterministic propositions, evidence grounding and typed investigation requirements for the future planner. It keeps local group identity, uncertainty, priority and confirmed findings separate. [Phase 14 qualification](PHASE_14_REPORT.md)

Phase 15 adds a bounded offline Hunt Plan v1 interface. It requires independent authorization and reports visibility gaps instead of expanding scope. Phase 16 owns plan execution and must revalidate authority, source freshness and budgets independently. [Phase 15 report](PHASE_15_REPORT.md)

Phase 16 adds bounded, read-only offline Hunt Plan execution. The investigation engine revalidates the current grant and exact plan, records source-specific provenance, and exports Investigation Report v1. See Phase 16 qualification for current coverage and readiness. [Phase 16 report](PHASE_16_REPORT.md)


Phase 16.1 qualifies optional local investigation checkpoints and a one-round, scope-preserving source fallback. Broader fallback, durable throughput qualification and production release gates remain open. Phase 17 remains pending. [Phase 16.1 qualification](PHASE_16_QUALIFICATION.md)

Phase 17 adds offline competing explanation generation, comparative evidence review and one bounded discriminator follow-up through the existing investigation contract. Phase 18 remains pending independent comparative qualification across all profiles. [Phase 17 report](PHASE_17_REPORT.md)

Phase 17.1 qualified supported follow-up and durable recovery across the documented boundary. Comparative qualification remains partial for correlated related-entity scope and three alternative-specific reviewed discriminators. Phase 18 remains pending. [Phase 17.1 qualification](PHASE_17_QUALIFICATION.md)

Phase 17.2 verified the upstream witnesses for the remaining four comparative cases and preserved qualified coverage diagnostics. Related-entity resolution, historical window provenance, longitudinal visibility and intelligence lifecycle review remain explicit dependencies. Phase 18 remains pending. [Phase 17.2 finalization](PHASE_17_FINALIZATION.md)

Phase 17.3 adds the opt-in evidence qualification bridge for Phase 17. The narrow ordered association, historical cohort comparison, attested temporal coverage and shareable lifecycle references have local fixture coverage. Wider comparative gates remain open. [Bridge qualification](PHASE_17_3_REPORT.md)
