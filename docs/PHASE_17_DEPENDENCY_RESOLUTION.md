# Phase 17.4 architecture dependency resolution

## Acceptance classification

| Criterion | Classification | Evidence and smallest justified next action |
| --- | --- | --- |
| Report export on a plain assessment | Existing implementation defect | Profiling counted 600 exports for 300 calls. The first serialization existed only to guard a later follow-up. Plain assessments now enforce the same byte cap once before publication. Follow-up keeps both the pre-dispatch guard and the updated-report check. |
| Mixed historical sampling | Missing capability within Phase 17 and missing qualification | A two-cohort comparison had one alternative outcome and therefore could express only one direction. The bounded bridge now accepts one reference and up to two disjoint, comparably attested alternatives. The test replays the same observed rows against three promoted stores. Separate cohort handles, revisions and outcomes establish one expected and two deviation results. The mixed claim is specific to the selected windows. |
| Mixed intelligence lifecycle | Missing qualification test | The bridge already supported mixed states. A live lookup with one expired reviewed assertion and one active independent source returns MIXED against a prior pinned snapshot. The result keeps both lineage digests, both generation boundaries and the same actual observed DNS evidence ID. |
| Contradictory opaque sequence direction | Fundamentally unsupported inference from the currently available witness | Verified order and shared identity do not determine automation, independent origins or cause. A real different-process observation can fail the ordered relationship, but substituting it for an original stage produces insufficient evidence rather than opposition to the original explanation. A directional verdict requires separately authorized, independently attributable evidence about the broader proposition, such as a qualified workflow record. A real such record can enter the existing trusted review boundary. Additional replay examples cannot supply it. |
| Operational longitudinal visibility | Phase 18 prerequisite | Sensor supervision marks visibility unknown, leaves the end of a possible interruption open, and publishes the last acknowledged collection checkpoint. Spool status reports counts, bytes and acknowledgements. None of these independently establishes a closed, comparable capture interval. The bridge's Coverage attestation contract consumes such evidence without establishing its truth from event presence. Implement an independently attributable, privacy-aware capture interval and continuity producer under separate approval. |
| Release qualification | Later production infrastructure | Clean offline packaging and extras isolation, native delivery and handle lifecycle, real external storage, HUMO-001 and deployment-level physical quota qualification remain release gates. Phase 11.1 throughput and latency targets still require independent qualification. |

The additional evidence scenarios qualify narrow mixed outcomes. The original Counter-Hypothesis v1 explanations retain their existing review semantics. The test suite checks exact reviewed evidence references, trusted scope, cohort comparability, pinned lifecycle lineage and separate source boundaries. No new operational coverage assertions were fabricated or used.

## Circular acceptance gate and proposed amendment

**Circular dependency confirmed at the acceptance-gate level.** The approved roadmap keeps Phase 18 pending comparative qualification across all profiles. The Phase 17.2 and Phase 17.3 contracts require independently verified longitudinal capture context for the remaining visibility case. Existing collector and spool interfaces expose no qualifying period record. Phase 18 is assigned coverage. Enforcing both gates blocks the narrow producer that Phase 17 needs. This is a work-order dependency. The modules have no circular import or runtime dependency.

The following graph is a proposal. The approved MASTER_ROADMAP was left unchanged. Nothing here authorizes Phase 18 work.

```mermaid
flowchart TD
    Approval["Explicit approval for a limited prerequisite"] --> Producer["Bounded capture interval and continuity producer"]
    Producer --> Replay["Phase 17 behavioral visibility requalification"]
    Sequence["Independent cause-bearing sequence evidence if available"] --> Review["Phase 17 sequence requalification"]
    Mixed["Qualified mixed historical and intelligence fixtures"] --> Gate["Phase 17 acceptance review"]
    Replay --> Gate
    Review --> Gate
    Gate --> Full["Separate decision on full Phase 18 readiness"]
    Producer --> Full
    Prod["Packaging, native delivery, external storage, graph performance, HUMO-001 and physical quotas"] --> Release["Production readiness review"]
    Full --> Release
```

The smallest proposed prerequisite emits trusted scoped intervals tied to source and collection policy, qualified event families, retention boundaries, start and recovery/close evidence, interruption periods, privacy eligibility and explicit unknowns. The producer must preserve uncertainty for unresolved starts, open interruptions, stale checkpoints, changed policy and unsupported families. Completeness requires independent positive continuity evidence. It can use existing typed bridge inputs without introducing ATT&CK analysis, detection coverage scoring or mandatory services.

After separate approval and implementation, Phase 17 must rerun the longitudinal cases over actual attributable interval evidence. Include comparable stable and interrupted windows, partial and missing periods, recovery, privacy-policy changes, retention and stale or unauthorized references. Verify both allowed directions, preserved unknowns, evidence provenance and no authorization expansion. Then repeat focused and available regression checks and reassess the outstanding sequence review boundary. Only the existing acceptance criteria can close Phase 17. Full Phase 18 still requires a separate readiness and authorization decision.

## Validation

All 32 focused tests passed. The full available regression suite ran once and passed 602 tests, compared with 597 at the baseline. Zero failed, zero skipped and four were deselected. The same two Docker storage smoke checks and two native Windows subscription checks remain excluded. Ruff lint, Ruff format, mypy, independent imports and planner, hunting and sensor CLI smoke checks passed. The existing Starlette TestClient deprecation warning remains.

## Controlled performance

The three modes used the same authorized sequence receipt, two retained observations, 4,000 assessments, four lanes, and independent read connections to the same local spool. Each mode ran in a separate process with the same worker limit, planner policy and test fixture imports. No authorization checks were bypassed. The post-fix runs took place after regression testing finished.

| Mode | Inputs/s | P50 / P95 / P99 ms | CPU s | Peak MiB |
| --- | ---: | --- | ---: | ---: |
| Disabled | 1,333 | 2.182 / 5.307 / 16.988 | 2.98 | 57.04 |
| Enabled, no requests | 1,258 | 2.224 / 5.657 / 17.745 | 3.00 | 57.05 |
| Enabled, requested | 211 | 17.649 / 33.724 / 43.417 | 19.72 | 57.47 |

Every input was accepted. Requested mode resolved all 4,000 proofs. Enabled-without-requests performed no evidence resolution. Before the fix the same modes measured 1,213, 1,295 and 202 inputs/s. Tail latency varied substantially between runs. The single-worker instrumented run measured the redundant 600 exports for 300 assessments at 60 ms cumulative before the fix. In requested mode, bridge verification cost 1.81 seconds cumulative over 300 calls. Planner revalidation accounted for 1.12 seconds across 901 calls, including fixture admission, and bounded reads plus proof evaluation accounted for 0.58 seconds. These are nested measurements. Authorization still runs before and after source resolution, and again after the read. No caching or check removal was introduced.

The historical comparison workload used the same 10,000-input mixed dataset construction and four workers as the Phase 17.2 and 17.3 reference. It accepted all inputs at 1,313 assessments/s, 0.631 / 1.364 / 17.876 ms P50/P95/P99 and 46.02 MiB peak working set, using 7.55 CPU seconds. This is higher than the 1,213/s Phase 17.3 result and below the 1,789/s Phase 17.2 reference. The remaining gap is not explained by idle reference resolution. Next, compare alternating runs of the exact earlier and current implementations under one fixed host configuration, then profile the remaining comparison-only cost if the gap persists.

## Verdicts

| Gate | Verdict | Remaining criterion or action |
| --- | --- | --- |
| Phase 06 | PARTIAL | Qualify clean offline packaging and extras isolation once an approved interpreter and build dependencies are available. The unchanged blockers were not retried. |
| Phase 11.1 performance | PARTIAL | Prior graph trials measured 452 durable EPS against 1,500 required, 302 paced EPS against 1,000 required without backlog, and 234.44 ms batch P99 against 100 ms. Some query P99s exceeded 2 ms. Qualification needs a separate graph benchmark after a justified performance change. |
| Evidence Qualification Bridge | PARTIAL | Operational longitudinal coverage still needs a trusted interval producer. Broader sequence contradiction remains unsupported by the current verified association. |
| Phase 17 | PARTIAL | Requalify longitudinal visibility with independently attributable coverage. Qualify sequence opposition only when independent evidence actually resolves the broader explanation. |
| All ten comparative profiles | PARTIAL | The correlated sequence and behavioral visibility profile boundaries remain open. Narrow mixed historical and intelligence cases passed. |
| Supported follow-up | PASS | Existing read-only and durable qualification carries forward. |
| Performance regression | OPEN | Comparable throughput did not recover to the Phase 17.2 reference. Repeat alternating, version-paired trials before attributing the remaining gap. |
| Circular dependency | CONFIRMED | The project acceptance order blocks the limited producer that the longitudinal comparison requires. |
| Limited Phase 18 prerequisite | REQUIRED | Separately approve the scoped interval producer and its Phase 17 requalification. |
| Full Phase 18 engineering readiness | NOT READY | Phase 17 comparative acceptance remains open. No prerequisite or Phase 18 implementation was started. |
| Production readiness | NOT READY | All existing release gates remain, including HUMO-001 and deployment-level physical quota qualification. |
