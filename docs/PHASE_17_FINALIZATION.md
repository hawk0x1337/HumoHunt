# Phase 17.2 comparative finalization

Phase 17.2 exercised the four previously open discriminators against local evidence and independently chosen outcomes. The only runtime change preserves three diagnostics already present in qualified investigation inputs. Comparisons now retain caller-bound baseline context, source contention, and graph references missing from the spool. These diagnostics can explain degraded context. They confer no review eligibility and establish no verdict.

## Independent witnesses and comparison outcomes

| Case | Expected supporting and contradictory witnesses | Ambiguous or insufficient witness | Observed comparative boundary |
| --- | --- | --- | --- |
| Opaque sequence | Ordered interpreter and network records with the same qualified process produced the scoped finding. A different process, different boot, or reversed event order yielded no matching chain. | Simultaneous stage times or an absent stage yielded no chain. | Fixture evidence IDs, qualified process scope digest, ordering and time basis matched at the correlator. The planner kept the opaque related scope unresolved and dispatched zero queries. The comparison returned degraded context without support or contradiction. A verified temporal association establishes no cause. |
| Historical sampling window | The same eight retained observations were a deviation against a reviewed earlier two-count cohort and expected against a reviewed later eight-count cohort. A separate stable representative window matched its reference. | Insufficient history, stale references and events outside the declared interval yielded insufficient or unknown historical context. | Both cohorts were computed from observations in the local BaselineStore with explicit reference periods. The genuine deviation reached the authorized comparison through its observed anchor. The comparison rejected both timing review directions because the anchor lacked an independently reviewable historical-window binding. The caller-bound reference remains visible. |
| Behavioral visibility change | A verified graph-only record was absent from a spool join. Adding that exact normalized record to the spool recovered its provenance and cleared the missing-reference diagnostic. The delivered case retained the observed network context. | Unavailable graph, a held spool reader, and a STRICT-privacy fixture exposed distinct limits. | The observed fixture discrepancy was verified locally. The comparison preserved the source and join diagnostics and kept both review directions unresolved. Wider graph coverage remained unverified even after the sampled record became available. Missing evidence did not establish behavioral deviation or benign activity. |
| Intelligence freshness | Current and expired-at-evaluation assertions both matched qualified observations inside their validity window. A later observation outside validity and a revoked current generation yielded no match. | Conflicting sources retained separate lineage; unverified trust and missing privacy-eligible observables remained distinct. | Actual matched evidence IDs, timestamps, source/object lineage and generation were checked. A pinned snapshot reproduced the pre-revocation receipt. A later generation removed the intelligence context origin while retaining the observed DNS anchor. The comparison rejected both freshness review directions. A lifecycle change supplies no benign or malicious verdict. |

The fixture labels distinguish upstream facts supporting or contradicting the narrowly stated witness from a proposition-level review. When the latter cannot bind through Counter-Hypothesis v1, the tested outcome is DEGRADED_CONTEXT with neither directional verdict. The tests check that the comparison exports only receipt evidence IDs and keeps eligible provenance. No completeness claim follows from a verified fixture observation.

## Exact dependencies

- **Opaque sequence:** The correlator can replay and verify the process association from actual process identity fields, tenant, boot and event timestamps. Comparative review still needs a grant-bound resolver connecting that established relationship to the actual candidate steps and receipt observations. The existing planner rejects opaque related-entity scope. This is an identity and provenance contract dependency.
- **Historical sampling:** The historical store computes counts, reference intervals and deviations over caller-closed windows. The comparative contract still needs independently attributable window definitions, qualification of coverage and comparability, and a review reference binding those facts to the report. An authenticated caller-provided statistic alone is insufficient.
- **Behavioral visibility:** Qualified individual observations and explicit local reader or join diagnostics are supported. Independently reviewed longitudinal comparison requires verified capture and health intervals, completeness evidence across periods, and privacy-aware coverage. This is the remaining Phase 18 visibility dependency. Phase 17.2 does not implement it.
- **Intelligence freshness:** The local matcher can distinguish lifecycle at observation and evaluation, revoke a current revision and reproduce a pinned prior generation. A directional review needs independently attestable source and assertion lineage bound to those two times, with sharing restrictions intact. Investigation receipts expose the anchor and snapshot boundary but lack a reviewable intelligence lifecycle reference.

Prior supported follow-up and durable reservation results continue to apply. Phase 17.2 did not alter those paths or repeat their qualification.

## Comparison benchmark

The affected 10,000-input mixed comparison benchmark with four workers measured 1,789 assessments/s, 16.85 ms P99 and 45.35 MiB peak working set. It accounted for every input. The Phase 17 reference measured 1,423 assessments/s, 18.94 ms P99 and 45.46 MiB. These single-host runs show observed performance and do not isolate a speedup from the diagnostic change. Follow-up performance was not rerun.

## Regression and gates

The focused run passed 27 new cases. The available full regression suite recorded 589 passed, zero failed, zero skipped and four deselected, against the 562-pass baseline. The deselections were two unchanged Docker storage smoke checks and the two native Windows Security and Sysmon subscription checks. The existing Starlette TestClient deprecation warning remains. Ruff lint, Ruff format, mypy, independent imports and the planner, hunting and sensor CLI smoke checks passed.

| Gate | Verdict | Boundary |
| --- | --- | --- |
| Phase 06 | PARTIAL | Clean offline core packaging and extras isolation require a working authorized interpreter and available build dependencies. The previously blocked packaging checks were not repeated. |
| Phase 11.1 performance | PARTIAL | The graph reference case measured 452 durable EPS against 1,500 required. The paced case achieved 302 EPS against 1,000 required without backlog. Reference batch P99 was 234.44 ms against 100 ms. Some repeated and contended queries exceeded the 2 ms P99 target. New graph throughput and latency qualification is still required. |
| Phase 17 | PARTIAL | The four dependencies above still prevent directional comparative review on qualified observations. The evidence witnesses and resolution boundaries are qualified. |
| All ten comparative profiles | PARTIAL | Sequence, historical sampling, behavioral visibility and intelligence freshness still lack a reviewable discriminator bound through the existing receipt. |
| Supported follow-up | PASS | Prior supported read-only and durable qualification carries forward. |
| Engineering readiness for Phase 18 | NOT READY | Comparative acceptance remains open. |
| Production readiness | NOT READY | Existing release gates remain in force, including lightweight packaging, native delivery and handle lifecycle, external storage, HUMO-001 and deployment-level physical quota qualification. |

Phase 18 was not started.

## Phase 17.3 continuation

The opt-in bridge binds retained evidence, scope and source boundaries for narrow ordered relationship, sampling, coverage and intelligence lifecycle claims. Positive and negative sampling, attested coverage and lifecycle directions are now tested on local fixtures. Sequence causal alternatives, field-operated longitudinal coverage, and mixed scenario qualification remain open. [Phase 17.3 report](PHASE_17_3_REPORT.md)
