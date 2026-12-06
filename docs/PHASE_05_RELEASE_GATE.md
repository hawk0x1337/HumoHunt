# Phase 05.3 evidence contract release gate

## Changes and acceptance evidence

| Gate | Previous gap and implementation location | Acceptance evidence | Explicit limits |
|---|---|---|---|
| Field availability | Privacy actions alone could not distinguish absent critical fields from usable or invalid observations. data/windows/qualification.py defines the fixed field lists for all 11 mappings and derives typed states. data/pipeline.py and data/streaming.py carry the actions into the same mapper. | test_availability exercises all seven dispositions and an out-of-list key. The 22 differential cases compare the quality envelope across live, batch and streaming. | Missing means absent from the accepted flattened input, not absent from the original Windows event. Unlisted fields default to unknown. Present describes an observed value passing the applicable local input check, not its authenticity or guaranteed OCSF projection. |
| Semantic qualification | data/windows/mapping.py now gates conflicting known providers and filters invalid identifiers and protocol values before projection. Event-specific field lists restrict claims. Security 4688 uses target logon context, and failed 4625 never projects a target session. | Canonical provider conflicts in both privacy modes, target/creator separation, invalid PID, existing endpoint checks, missing and unsupported versions, all 22 differential cases and prior 4688 STRICT fallback. | Native collection requires an exact provider. Flattened aliases, missing providers and unverified Sysmon versions cannot establish a provider/version claim. Unmapped and quarantine output retain prior semantics. Mapping v3. |
| Temporal qualification | data/timeline.py normalizes zoned host times to UTC. data/pipeline.py marks future and disagreeing source times uncertain. sensor.py preserves valid original timestamp spelling, and malformed or unzoned native stamps reach the sanitizer as invalid markers. | Table-driven valid, missing and invalid cases, offset and microsecond precision, fallback, future/out-of-order records, and contradiction tests. Existing offset and streaming regressions cover offline correction. | A zoned timestamp supplies an offset, not clock accuracy. Online processing uses no historical correction. Future records and out-of-order observations are retained in input order. |
| Contract freeze | data/model.py adds bounded typed field availability to the evidence v1 quality envelope. docs/evidence_v1 publishes derived JSON Schema and four synthetic examples. | Schema equality test, mapped/unmapped/STRICT/legacy round trips, unknown version rejection and separate model-only consumer smoke. Prior same-input evidence identity test remains in suite. | Serialization is deterministic for supported model values and insertion order, without canonical cross-language byte/signature guarantees. OCSF payload validation is a producer invariant and uses the vendored subset. |

## Confirmed corrections

- HUMO-015. The Security 4688 mapper previously used the creator SubjectLogonId as the new process session. It now uses TargetLogonId when available. A missing target does not inherit the creator session.
- HUMO-016. Contradictory zoned source times could be projected with clock uncertainty unset. The finalizer now records a disagreement when the difference reaches the existing five-minute threshold. Future event times are also flagged without rewriting the source timestamp.

Scope or availability beyond the normalized payload remains unknown. Host/log-generation evidence, native subscription validation, external storage integration, and HUMO-001 remain production release gates.

## Final results and disposition

| Software gate | Result | Phase 06 blocker |
|---|---|---|
| Field availability | PASS for the finite field lists and accepted input boundary | No. Unknown values survive for downstream consumers. |
| Semantic qualification | PASS within the supported 11-mapping contract | No. Unverified Sysmon versions and unverified flattened provider aliases require downstream abstention when provenance is mandatory. |
| Temporal qualification | PASS for supported source parsing, fallback, correction and uncertainty | No. Clock relationships remain evidence with explicit uncertainty. |
| Contract freeze | PASS. Evidence v1 and mapping v3 are accepted for downstream development | No. Production infrastructure and other release gates remain separate. |

Final available suite 251 passed, 0 failed, 0 skipped and 4 deselected. Ruff lint, Ruff format, mypy, sensor validate-config and the model-only consumer smoke passed. The same 22 differential cases passed. The two native and two storage tests remain deselected for unchanged infrastructure blockers.

The rerun of the 11-record quality workload retained STANDARD 6 mapped, 2 unmapped, 2 quarantined and 1 duplicate, and STRICT 5 mapped, 3 unmapped, 2 quarantined and 1 duplicate. The 10,000-row STANDARD streaming trial reconciled every row in three repeats. Median 3,636 EPS, range 2,215–4,908, median wall 2.750 s, median CPU 2.688 s, median peak working set 40,263,680 bytes. Output grew from 10,307,950 to 14,594,426 bytes, about 566 bytes per emitted event. The benchmark overlapped validation and host load was uncontrolled, so the throughput comparison against the previous 7,341 EPS median is inconclusive. Results are in benchmarks/results/phase053-performance.jsonl.

Phase 05 overall PASS for the supported software contract. Engineering readiness for Phase 06 READY. Production readiness NOT READY. Native Security and Sysmon delivery, native handle lifecycle, external storage, privacy residuals and other documented release limitations remain mandatory gates. Phase 06 has not started.
