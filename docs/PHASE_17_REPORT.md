# Phase 17 counter-hypothesis report

Phase 17 adds an independent deterministic comparison module. The fixed catalog covers the ten existing profiles. It compares the original and three alternatives symmetrically, preserves source provenance, and keeps missing context separate from reviewed contradiction. Independently supplied appraisals must match the current grant, hypothesis revision and qualified investigation origin. There are no incident verdicts, risk probabilities, external model dependencies or endpoint operations. [Architecture](COUNTER_HYPOTHESIS_ARCHITECTURE.md) · [Contract](COUNTER_HYPOTHESIS_CONTRACT.md) · [Evidence policy](COMPARATIVE_EVIDENCE_POLICY.md)

A follow-up uses the existing Planner and Investigation Engine. It shares the original authorization and scope, stays within combined reservations, and consumes one authorization-bound continuation token. The durable token survives reopening the existing journal. Its stored evidence retains its own snapshot boundary. If a discriminator needs a different authorized requirement, the current round leaves it unresolved.

Focused cases cover catalog completeness, reviewed malicious support, reviewed administrative support, simultaneous supporting and contrary reviews, duplicate reviews, invented snapshot references, questionable intelligence context, visibility gaps, privacy restriction, report tenant mismatch, grant revocation, expiry, flood admission, deterministic replay and executable follow-up. The real follow-up fixture produced observed authentication context without promoting its observations to proof of intent. The tested denied and revoked paths accepted no unauthorized follow-up. No fixture yielded fabricated reviewed provenance.

## Validation

The full available regression run recorded 546 passed, zero failed, zero skipped and four deselected, versus 527 passed at the Phase 16 baseline. The four deselections are the existing Docker storage and native Security and Sysmon cases. The suite emitted the existing Starlette TestClient deprecation warning. All 36 focused comparison, pagination and recovery tests passed. Ruff lint, Ruff format, mypy, independent imports and planner, query and sensor CLI smoke checks passed.

The 10,000-input mixed comparison workload measured 1,423 assessments/s, 18.94 ms P99 and 45.46 MiB peak working set. The separate authorized follow-up workload measured 176 assessments/s, 8.32 ms P99 and 45.12 MiB combined peak working set. [Detailed benchmark](COUNTER_HYPOTHESIS_BENCHMARK_REPORT.md)

## Gates

| Gate | Verdict |
| --- | --- |
| Phase 06 | PARTIAL |
| Phase 11.1 performance | PARTIAL |
| Phase 17 | PARTIAL |
| Engineering readiness for Phase 18 | NOT READY |
| Production readiness | NOT READY |

Phase 06 still lacks clean offline packaging and extras isolation qualification. Previously approved wheel, lock and isolated install attempts were blocked by interpreter access and missing build dependencies. [Packaging qualification](PHASE_06_PACKAGING_QUALIFICATION.md)

Phase 11.1 still lacks the 1,500 durable EPS throughput, sustained 1,000 EPS without growing backlog, reference batch P99 at most 100 ms and consistent bounded-query P99 at most 2 ms. Prior evidence measured 452 reference EPS, 302 paced EPS and 234.44 ms reference batch P99, with some repeated and contended queries exceeding 2 ms. [Graph qualification](PHASE_11_OPTIMIZATION_REPORT.md)

Phase 17 lacks independent end-to-end comparative verdict qualification for every profile. The broader catalog is exercised as a contract; real follow-up is qualified on the authentication context scenario. In particular the supplied observations cannot independently establish an organization's approval or an actor's intent. The engine requires independent review for claims that exceed qualified query projections. Facilities for sourcing such reviews and additional discriminators across all profiles remain open. [Benchmarks](COUNTER_HYPOTHESIS_BENCHMARK_REPORT.md)

Production gates remain in force, including lightweight packaging, native Security and Sysmon delivery and handle lifecycle, external storage qualification, deployment-level physical quota qualification, and HUMO-001. Phase 18 has not started.

## Phase 17.1 continuation

The eleven labeled end-to-end cases cover all ten implementation profiles and the separate proactive entry route. Supported follow-up and durable reservation qualification passed. Comparative qualification remains partial for the unresolved related-entity scope and three alternative-specific reviewed discriminators. The available regression suite passed 562 tests with no failures or skips and four infrastructure deselections. [Qualification](PHASE_17_QUALIFICATION.md) · [Profile matrix](COUNTER_HYPOTHESIS_QUALIFICATION_MATRIX.md)

## Phase 17.2 continuation

Independent witnesses now separate the verified upstream evidence from the unqualified comparison directions in all four remaining cases. Comparison reports also retain the baseline and source diagnostics that previously fell out of the visibility allowlist. Comparative qualification remains PARTIAL. Supported follow-up and durable reservation remain PASS. [Phase 17.2 finalization](PHASE_17_FINALIZATION.md)
