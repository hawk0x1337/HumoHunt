# Phase 15 qualification

Hunt Plan v1 translates authorized Hypothesis v1 objectives into bounded, read-only Query v1 requests. The caller provides independent authorization and trusted source bindings. The planner evaluates evidence availability, elides already verified requirements, ranks supported candidates and admits complete dependency groups within a shared resource budget. It preserves opposing evidence and reports unresolved objectives. [Architecture](HUNT_PLANNER_ARCHITECTURE.md) · [Planning policy and profiles](HUNT_PLANNING_POLICY.md)

## Qualification

The planner supports indexed single-source evidence freshness checks, graph-backed observation context, and conditional intelligence review with an indexed prerequisite and a pinned snapshot. Deterministic serialization, structural validation and authorization revalidation are separate contract operations. The planner retains no plan state. The caller can retain exported plans or regenerate them from equivalent inputs. [Plan contract and consumer example](HUNT_PLAN_SPECIFICATION.md) · [Lifecycle, freshness and stop conditions](HUNT_PLAN_LIFECYCLE.md)

Synthetic tests cover all supported profiles, single- and multi-source plans, authorization withdrawal, cross-tenant and scope expansion rejection, predicate substitution, independent source revisions, retention, privacy restrictions, missing sources, dependency cycles, canonical ordering, deterministic regeneration, budget ceilings and concurrent admission. No unauthorized executable step was accepted in the tested scenarios. Validation uses synthetic fixtures and local Query v1 capabilities. [Security boundary](HUNT_PLANNER_SECURITY_MODEL.md) · [Resource budgets](HUNT_PLAN_BUDGET_CONTRACT.md) · [Benchmark](HUNT_PLANNER_BENCHMARK_REPORT.md)

## Remaining limits

Opaque account or process relationships require qualified resolution. Historical reference statistics remain caller-bound. Spool, graph and intelligence snapshot boundaries are independent. Graph results may lag ingestion, and greedy correlation can omit overlapping sequences. Query costs are cooperative reservations. A future executor must independently validate and enforce scope, snapshot requirements, completion conditions and remaining budgets.

The Phase 06 lightweight packaging gate and Phase 11.1 graph performance targets remain PARTIAL. Native Security and Sysmon delivery and handle qualification, external storage qualification, and HUMO-001 remain production release gates. Production remains NOT READY.

## Regression and verdict

The available suite passed 486 tests against the 451-test baseline. There were zero failures, zero skips and four unchanged infrastructure deselections. All 35 planner tests passed, including the targeted rerun after extracting anchor validation. Ruff lint and format, mypy, independent import, planner CLI and installed entry-point module help passed. The suite emitted an existing Starlette TestClient deprecation warning.

Phase 15 is PASS for the supported offline contract. Engineering readiness for Phase 16 is READY under the documented independent validation and execution boundary. Production readiness is NOT READY.
