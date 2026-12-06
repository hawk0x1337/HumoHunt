# Phase 17.3 evidence qualification bridge

An opt-in local bridge now verifies retained evidence for four narrow claims. It reuses correlation replay, read-only spool lookups, the existing reviewed baseline calculation and scoped intelligence lifecycle lookup. Counter-Hypothesis v1 exports the resulting direction and provenance separately from the original explanations. [Evidence Qualification v1 contract](EVIDENCE_QUALIFICATION_CONTRACT.md)

## Exercised boundaries

- The sequence fixture replayed the actual interpreter and network stages with the same qualified process. Its verified order and evidence IDs yielded narrow support. A wrong tenant or ungranted ID produced no spool access. Revocation during registry resolution blocked reads. A spool mutation invalidated a prior qualification ID.
- Historical fixtures used actual retained windows and committed reviewed reference counts. Two legitimate cohorts returned separately labeled support and contradiction for sampling sensitivity. An incompatible policy stayed degraded. No caller-supplied deviation or median was used to determine the result.
- Visibility fixtures supplied explicit independent diagnostics for stable, interrupted and unknown windows. Those cases returned contradiction, support and degraded context for the bounded coverage change. Missing handles and a privacy mismatch yielded no qualified claim. Coverage attestations are supplied by the trusted adapter and verified against the retained evidence. This fixture qualification does not establish an automatic capture-health producer.
- Intelligence fixtures bound the observed DNS record to an actual pinned and live shareable revision. Active lineage contradicted a scoped freshness limitation. A later revoked revision supported it, with a separate current boundary and no raw observable export. Earlier phase fixtures continue to cover expired, conflicting and unknown inputs. The bridge does not infer current validity from a pinned historical match.

Evidence IDs and origins stay bounded and deduplicated. Reordered and duplicate requests produced the same report in the tested case. Fabricated references were never accepted as qualified. Tested denied and revoked requests dispatched zero unauthorized evidence reads. Existing follow-up admission and journal recovery were not redesigned.

## Measurements

The isolated 10,000-input, four-worker comparison workload accounted for every input at 1,213 assessments/s, 19.15 ms P99 and 45.80 MiB measured peak working set. The Phase 17.2 reference was 1,789 assessments/s, 16.85 ms P99 and 45.35 MiB. The observed throughput was lower. These host measurements do not isolate the cause.

A paired 1,000-input sequence fixture measured 0.70 ms median and 1.53 ms P99 in comparison-only mode. With qualification verification it measured 4.26 ms median and 7.27 ms P99 at 234 assessments/s and 55.26 MiB combined peak working set. The paired medians differ by 3.56 ms, including resolution, reauthorization, replay and export. Of 1,000 requests, 500 produced a proof and 500 intentionally used stale qualification IDs and returned degraded outcomes. Every input was accounted for.

## Validation and verdicts

The focused run passed 35 tests, including eight new bridge scenarios and the 27 existing discriminator boundaries. The available full suite passed 597, up from 589, with zero failed, zero skipped and four infrastructure deselections. The unchanged deselections cover two Docker storage smoke checks and two native Windows Security and Sysmon cases. The existing Starlette deprecation warning remains. Ruff lint and format, mypy, independent imports and planner, query and sensor CLI smoke checks passed.

| Gate | Verdict | Unmet criterion or tested boundary |
| --- | --- | --- |
| Phase 06 | PARTIAL | Clean offline packaging and extras isolation still require a working approved interpreter and build dependencies from an approved source. |
| Phase 11.1 performance | PARTIAL | Reference throughput was 452 durable EPS against 1,500 required. The 1,000-EPS paced case achieved 302 EPS with backlog. Reference batch P99 was 234.44 ms against 100 ms, and some query cases exceeded 2 ms P99. |
| Evidence qualification bridge | PARTIAL | Sequence contradiction and mixed comparison are unqualified. Attested visibility works for the bounded fixture, while a real verified longitudinal coverage producer is absent. Mixed multi-lineage and mixed historical-cohort scenarios remain unqualified. |
| Phase 17 | PARTIAL | Independent directional qualification for the broader sequence explanations and complete comparative qualification across the four bridge cases remain open. |
| All ten comparative profiles | PARTIAL | Earlier profile cases carry forward. The four bridge rows above retain explicit acceptance gaps. |
| Supported follow-up | PASS | Existing read-only and durable qualification carries forward. |
| Engineering readiness for Phase 18 | NOT READY | Comparative acceptance remains open. |
| Production readiness | NOT READY | Lightweight packaging, real external storage, native delivery and handles, HUMO-001 and deployment-level physical quota qualification remain production gates. |

Phase 18 was not started.
