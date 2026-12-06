# Phase 16.2 investigation finalization

## Qualified fallback

The planner can generate an indexed retained-context step when a current trusted grant supplies two to eight retained evidence IDs for one unmet context requirement, within the same authorized window. The generated query preserves the objective's qualified event-family and predicate filters. A graph-backed plan can reserve this as a supplemental step. A graph gap, incomplete graph result or lost graph capability can leave the full objective unresolved while independently authorized spool reads still contribute evidence. A retained subset never establishes graph coverage. Missing qualifying bindings or budget leave the original requirement unresolved.

Each dispatch independently revalidates the execution plan and live grant. One source-binding replan can select only matching, originally reserved steps. It preserves the original authorization, owner entity, time bounds and expiration. An alternative cannot add a new query to the original execution allowance or displace a primary step solely by making its own joint reservation too large.

## Generated-plan cursor recovery

The retained selector uses indexed ID lookups and a signed spool-generation cursor. The tests commit through a separate writer thread between actual read transactions. One stale-cursor restart per investigation can reuse the original selector within the remaining step, time, attempt, scan and return ceilings. Every dispatch, including a stale-cursor attempt, consumes an attempt. Scans and returns are charged across all snapshots. Rows remain unique by evidence ID, with separate evidence origins for distinct spool boundaries. Repeated mutation ends the step with explicit incomplete coverage. A forged selector with a recomputed plan hash dispatches zero queries.

Memory-only and durable cases exercise mutation. Cancellation and grant revocation after the first page block further dispatch. Durable mode charges and commits before each page. If the next query is interrupted, recovery preserves the earlier committed page with its provenance and accounts for the interrupted reservation. It returns budget exhaustion for that interrupted step while keeping the objective unresolved and issuing no cursor from the previous process.

## Sustained durability

The workload uses four authorized tenants, audit and authentication profiles, a cooperative 45 ms delay for one tenant, and a concurrent writer for each tenant spool. The ordered stages target 8, 20 and 55 offers per second for 300 seconds each, followed by recovery at 8 offers per second. The load driver uses at most eight synchronous lanes. The engine has four active slots, one per tenant and zero pending queue. Each phase accounts separately for submitted calls, driver misses, deferred and rejected calls, and terminal receipts. Cached duplicate terminal receipts are counted separately. The fixture retires terminal checkpoints through the journal's retention API.

The sustained trial uses the established durable indexed path. It began before the retained selector changes were loaded into the runner. The new paginated path has separate end-to-end focused tests, including real spool mutations in durable mode. Local verification ran during portions of the sustained trial.


The sustained driver used a fixed logical evaluation time and normal wall-clock execution budgets. The reported completion rate counts the COMPLETED state. The terminal rate also counts partial, waiting and other explicit terminal outcomes. Latencies cover admitted receipts and use integer-millisecond buckets.

| Stage | Offered/s | Terminal/s | Completed/s | P50/P95/P99 ms | CPU s | Peak MiB | Journal bytes |
| --- | ---: | ---: | ---: | --- | ---: | ---: | ---: |
| Below capacity | 8.00 | 8.00 | 4.00 | 47 / 94 / 108 | 113.97 | 56.40 | 20,480 |
| Near capacity | 20.00 | 18.64 | 9.90 | 63 / 141 / 157 | 227.63 | 57.68 | 24,576 |
| Above capacity | 54.99 | 30.97 | 16.91 | 63 / 140 / 171 | 223.19 | 60.19 | 28,672 |
| Recovery | 8.06 | 8.06 | 4.03 | 30 / 78 / 94 | 2.83 | 60.19 | 28,672 |

Below capacity, all four tenants received 600 terminal receipts each. Near capacity, the tenants received 1,160, 1,493, 1,464 and 1,476 receipts. Of the 6,000 near-capacity submissions, 407 deferred and four admitted calls retrieved cached terminal receipts. One run ended in explicit budget exhaustion. The first two phases had no rejected or unaccounted submissions.


Across 900.01 seconds of load and 9.93 seconds of recovery, all 24,980 submissions were accounted for. There were 17,365 terminal receipts, including 25 cached receipts, 7,615 deferrals, zero rejected submissions and zero driver misses. Terminal states included 9,282 completed, 8,079 waiting for source, and four budget exhausted. Above capacity all four tenants progressed, with 1,669, 2,548, 2,549 and 2,526 terminal receipts respectively. Outstanding calls peaked at five. The engine was idle after each stage. Recovery returned 20 receipts per tenant without deferrals. This demonstrates progress in the observed workload under bounded admission. Strong fairness guarantees require separate validation.

Concurrent ingestion committed 24,668 records. Journal allocation grew from 8,192 to 28,672 bytes, and stayed at that size during recovery. The process finished at 59.82 MiB working set, with 567.61 seconds of phase CPU time. The cancellation probe returned cancelled in 16 ms after signalling the slow source. The sustained indexed fixture exercised no fallback or cursor restart. These were measured separately in the final-build run and focused tests.

A separate 40-second run on the final build enabled the retained-page route for the delayed tenant. It returned 598 terminal receipts, deferred 311 and rejected zero of 909 submitted calls. The driver missed one scheduled offer. There were 45 cursor restarts under concurrent ingestion and zero unaccounted submissions. All four tenants progressed during overload. The final-build overloaded window returned 26.60 terminal receipts/s at 375 ms P99, with five peak outstanding calls. The below-rate recovery window returned 80 terminal receipts with no deferrals. Cooperative cancellation took 16 ms. Final working set was 53.02 MiB and the journal finished at 32,768 bytes.
## Durability performance

A separate instrumented 100-investigation durable run spent 2.947 seconds cumulatively in 400 checkpoint saves and completed all 100 inputs. CPU and wall-clock overhead from instrumentation and the simultaneous load trial limit direct comparison with the Phase 16.1 standalone 22.0 investigations/s result. SQLite transaction work remains material. Existing atomic boundaries, synchronization, cancellation and recovery semantics are preserved.

## Regression

The final suite passed 527 tests, compared with 518 at the Phase 16.1 baseline. There were zero failures, zero skips and four deselections. The deselections were two Docker storage integration cases and the native Windows Security and Sysmon subscription cases, whose previously documented failures were unchanged. The existing Starlette TestClient deprecation warning remains. The focused investigation run passed 39 tests. An earlier broader planner, query and investigation run passed 94 tests. Ruff lint, Ruff format, mypy, independent imports and planner, query and sensor CLI smoke checks passed.

## Existing release gates

Phase 06 remains PARTIAL. Clean offline core packaging and extras isolation are unqualified because the prior approved wheel build, lock and isolated installation attempts were blocked by interpreter access and missing build dependencies. [Packaging qualification](PHASE_06_PACKAGING_QUALIFICATION.md)

Phase 11.1 performance remains PARTIAL. The 1,500 durable EPS target remains open at 452 EPS at reference scale. The 1,000-EPS paced trial delivered 302 durable EPS with backlog. Reference batch P99 was 234.44 ms against the 100 ms target. Bounded query P99 passed at reference scale and exceeded 2 ms in some repeated or contended trials. This phase has no new graph performance trial. [Graph optimization qualification](PHASE_11_OPTIMIZATION_REPORT.md)

Production remains NOT READY. Existing gates include lightweight packaging, native Security and Sysmon delivery and handle lifecycle, external storage qualification, deployment-level physical quota qualification and HUMO-001.


## Verdicts

| Gate | Verdict |
| --- | --- |
| Phase 06 | PARTIAL |
| Phase 11.1 performance targets | PARTIAL |
| Phase 16 | PASS for the supported offline contract |
| End-to-end offline autonomous investigation | PASS for qualified profiles and fallback |
| Engineering readiness for Phase 17 | READY |
| Production readiness | NOT READY |

Phase 17 was not started. The investigation is qualified for local read-only evidence work under its documented ceilings. New query semantics, stronger fairness guarantees and production deployment require their respective qualifications.