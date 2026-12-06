# Phase 16.1 automated investigation qualification

## Logging regression

The log-forging property assumed byte-for-byte round trips for every string. Existing credential-marker policy normalizes case and classifies AUTHORIZATION as sensitive. The property now checks the policy's two outcomes and requires exactly one JSON record with the expected keys. Independent literal and credential-bearing injection cases verify redaction, preserved event identity, and absence of forged fields or terminal controls. Production logging and redaction code remain unchanged.

## Durable checkpoints

Configure Engine with an optional Journal in a private local directory. SQLite uses a versioned format, rollback journaling, synchronous EXTRA, an exclusive process owner and atomic writes. Each tenant-scoped checkpoint binds the investigation, original plan, hypothesis revision, grant digest and execution policy. It stores charged resource reservations, an absolute execution deadline, the pending step, committed step records and reference-only provenance. Terminal receipts are available after fresh validation. An operator can remove terminal rows with forget_terminal. Row count, SQLite pages and checkpoint size are bounded. The database quota governs the main file. Provision rollback and owner-file space under the existing deployment-level physical quota gate.

Before query dispatch the journal commits the attempt and its resource reservation. A crash during the query or before its completion commit leaves it interrupted with the reservation charged. Recovery preserves completed steps, validates current authority and continues independent work within the original budget. It skips dependent steps when the previous proof came from an earlier execution boundary. Completed evidence retains its original source boundary. Journal records contain opaque evidence and authorization references and sanitized report fields. Storage needs an operator-controlled directory and ACLs. The checksum detects accidental corruption. Read-only attempts can be interrupted, and the contract gives no exactly-once guarantee. Deployments can still run the original memory-only engine.

## Adaptation and saturation

The engine can run one replacement plan after a source-binding change. It rechecks the original grant, tenant, entity, time range and expiry and independently validates the replacement against the current source view. The fallback can retain an independently executable, identically shaped original step when a source drops out. The original charged budget and attempt ceilings apply. Graph lag, partial results and unsupported privacy-restricted requirements stay visible as unresolved coverage. Cursor invalidation stops the affected step. Current Hunt Plan v1 profiles emit indexed or graph-backed steps, so generated multipage cursor-restart qualification remains open. Automatic retries and broader replacement-query generation are outside the supported fallback.

Admission uses zero pending queue and immediate deferral at the global, tenant, duplicate, journal owner and planner capacity boundaries. Tests hold one tenant in a slow source call, admit another tenant, defer the duplicate, and cancel the held investigation. The previously measured 1,299 Phase 15 planner deferrals reflect four workers competing for two nonblocking planner slots. Saturation runs preserve those limits. Deadlines and cancellation are cooperative at trusted adapter boundaries.

## Controlled performance

Equivalent 1,000-investigation and 10,000-retained-record combined workloads on Windows. Both repeat the indexed audit profile, including normalization, rule evaluation, hypothesis, plan, query and report. Measurements use one process per case. Peak working set is measured for the whole process.

| Case | Completed/s | P50/P95/P99 ms | Peak MiB |
| --- | ---: | --- | ---: |
| Phase 16 equivalent cohort | 80.8 | 11.96 / 14.57 / 16.09 | 44.46 |
| Phase 16.1 memory-only | 73.9 | 13.40 / 15.77 / 17.32 | 44.98 |
| Phase 16.1 durable | 22.0 | 45.70 / 53.02 / 59.42 | 44.69 |

Both Phase 16.1 runs completed all inputs, with zero deferred, rejected or unaccounted inputs. Each investigation used one query attempt, scanned one record, and retained one evidence reference. There were zero retries or adaptation rounds. Durable median added about 32 ms in this fixture under synchronous commits. Duplicate terminal recovery P50/P95/P99 was 4.75 / 5.83 / 6.55 ms. An additional 100 recovery trials starting after a successful step commit and before terminal state measured 11.90 / 13.68 / 26.69 ms P50/P95/P99. That measurement covers revalidation and terminal commit in an already running process. Throughput excludes separate lookup and terminal deletion maintenance. Independent imports confirmed the Lightweight Sensor remains independent of the investigation engine and journal. Phase 16's 35.23 MiB sensor startup figure remains the reference.

## Regression

All 42 focused logging, investigation and recovery tests passed. One full available suite run recorded 518 passed, zero failed, zero skipped and four deselected. The four deselections cover the unchanged Docker storage smoke cases and the native Security and Sysmon subscription cases that previously returned Windows errors 5 and 15007. The suite emitted the existing Starlette TestClient deprecation warning. Ruff lint, Ruff format, mypy and both independent import checks passed.

## Qualification limits and gates

The tested paths cover abrupt death during a query, before a step commit and after a step commit, continuation into an independent step, duplicate recovery, revoked authorization, corruption, quota admission, stale-binding fallback, slow-tenant isolation, cancellation, strict privacy, contrary observations and provenance. Interrupted work is explicitly accounted for. Conditional intelligence and duplicate evidence coverage carry through the earlier fixtures. Larger mixed-source saturation and sustained durable throughput remain open.

Phase 06 and Phase 11.1 remain PARTIAL. Phase 16 and end-to-end offline autonomy remain PARTIAL for the documented fallback and performance limits. Engineering readiness for Phase 17 and production readiness are NOT READY. Production gates still include lightweight packaging, native Security and Sysmon delivery and handle lifecycle, external storage qualification, deployment-level physical quota qualification, and HUMO-001.
