# Investigation benchmark report

Windows and CPython 3.12.14, one process per case. The indexed fixture repeats an equivalent audit-log objective. Evidence Schema v1 records are preloaded into SQLite in bounded batches. Combined timing repeats normalization of the audit and context records, rule evaluation, hypothesis generation, plan generation, investigation and report export. Execution timing starts with prepared plan bytes. Both cases include report export. Measured peak working set covers the single process, including fixture loading. Record counts describe retained data. Each timed investigation uses one indexed lookup.

| Mode | Investigations | Retained records | Completed/s | P50/P95/P99 ms | First ledger evidence P50 ms | CPU s | Peak working set MiB |
| --- | ---: | ---: | ---: | --- | ---: | ---: | ---: |
| Execution | 100 | 1,000 | 217.1 | 4.36 / 5.41 / 7.00 | 3.63 | 0.45 | 44.08 |
| Combined | 100 | 1,000 | 101.9 | 9.21 / 13.68 / 22.13 | 4.18 | 0.97 | 43.90 |
| Combined | 1,000 | 10,000 | 80.8 | 11.96 / 14.57 / 16.09 | 5.32 | 12.11 | 44.46 |
| Combined | 10,000 | 100,000 | 83.2 | 12.55 / 15.23 / 16.96 | 5.45 | 115.83 | 46.20 |

The measured runs completed every input with one query, one scanned record, one returned record and one ledger row per investigation. The sanitized report averaged 2,557 bytes. All inputs have an accounted lifecycle outcome. No retry or adaptation work was scheduled in this indexed workload. Other local validation ran during portions of the benchmark sequence. The benchmark gives a controlled single-host result.

The 100,000-record setup first hit the spool's ingestion reserve under a 512 MiB temporary fixture quota. A larger fixture quota preserves the existing storage guards. Production storage sizing still requires physical quota qualification.

## Independent graph and sensor measurements

The existing graph benchmark offered 1,000 events/s for 1,000 synthetic events, with 64-event batches. It durably inserted all 1,000 at 909 events/s. Sampled outstanding work peaked at 85 events and measured completion lag was 100 ms. Peak working set was 42.90 MiB. The graph diagnostic query reached its declared bounds in all sampled traversals. This was a graph-only case.

Lightweight Sensor CLI startup measured 35.23 MiB peak working set and confirmed that the investigation engine was absent from loaded modules. The investigation process also imported independently of the sensor. These measurements compare startup with a standalone investigation workload. Native continuous collection requires its separate qualification.

## Remaining performance coverage

Mixed profiles were exercised for contract correctness. Timed mixed-profile, higher-cardinality, slow and missing source, concurrent ingestion, multi-tenant saturation and durable recovery measurements remain open. A bounded duplicate flood and SQLite reader contention were validated in tests. The indexed measurements do not qualify graph-backed throughput or deployment sizing.

## Phase 15 admission reproduction

The mixed four-worker planning workload admitted 8,701 of 10,000 inputs, deferred 1,299 with concurrent_planning_capacity, and accounted for every input. The Phase 15 run deferred 838 inputs. The two-slot semaphore refuses immediately when both slots are held, so the deferral count depends on overlap and host scheduling. Both runs used the existing safety ceiling.
