# Phase 04.3 — Sensor qualification

The supervisor exposes serialized live snapshots via the status callback and the opt-in sensor collect --live-status switch. The CLI writes diagnostics to stderr. Snapshot fields describe the latest observed worker transition, timestamps of received events, acknowledgments and checkpoint commits, and a bounded counter map. A successful receive after a reconnect marks observed recovery. Log coverage and the interval of possible missing data remain unknown. Quiet subscriptions are not classified as failed.

Cooperative stop flushes earlier successful acknowledgments even if one more item reaches the sink boundary after the stop request. A sink failure leaves the failed item unacknowledged. After two seconds of cooperative shutdown wait, the callback can report shutdown_incomplete with the number of pending workers. The supervisor keeps ownership of those workers until they exit. A blocked sink, callback or Windows operation can still delay exit. Ctrl+C uses the existing exception-based shutdown path.

For each source, counters are attempt-based. Processed equals accepted plus rejected plus quarantined. Outstanding at the sink equals received minus acknowledged and can include an event stopped before processing. Acknowledged minus checkpointed is the replay exposure for the current invocation. No exact loss total is inferred from reconnects. A failed bookmark commit leaves the sink acknowledgment counted and checkpointed unchanged.

## Short trials

Two three-second STRICT runs each at 250 scheduled EPS, checkpoint batch 32. Actual counts reflect whole and partial 100-slot blocks. Latencies measure scheduled slot to sink entry with 1 ms bins. Resource sampling is process-wide.

| Scheduled split | Sink delay | Acknowledged per source | Security P99 ms | Sysmon P99 ms |
|---|---:|---|---|---|
| 50/50 | none | 400 / 350 | 6 / 6 | 6 / 6 |
| 90/10 | none | 680 / 70 | 8 / 5 | 8 / 3 |
| 99/1 | none | 743 / 7 | 5 / 3 | 1 / 1 |
| 99/1 | 2 ms | 743 / 7 | 9 / 7 | 3 / 2 |

Both workers made progress in each trial. The shared lock does not establish strict fairness or a latency bound. The low-volume P99 is based on seven samples per repeat.

## Tests and release gates

194 passed, 0 failed, 2 storage skips and 2 native cases deselected. Ruff lint, Ruff format and mypy passed. CLI smoke confirmed --live-status. Added tests cover cooperative flush, a blocked sink with incomplete shutdown reporting, and failed replacement with temporary-file cleanup. The regression run includes the existing privacy, offline streaming and OCSF paths.

Security delivery remains blocked by error 5 and Sysmon by error 15007. Preserve the authorized lab procedure in PHASE_04_FINALIZATION.md and the required real storage tests. HUMO-001 and HUMO-011 retain their recorded status. No new HUMO identifier was assigned.

Reproduce from the project root with python benchmarks/sensor_qualification.py 3 or python benchmarks/sensor_qualification.py 900 and save stdout as JSON. Benchmark latency histograms have fixed size and the sustained scenario samples process resources every 30 seconds.

## Software acceptance gates

| Gate | Evidence |
|---|---|
| 1 | Live source status through callback and CLI. A quiet source with no observed delivery remains unknown. |
| 2–3 | Repeated scheduled trials measured both sources under skew and slow sink. Strict fairness remains unspecified. |
| 4–5 | Cooperative cancellation, blocked sink reporting, checkpoint failure and replay covered. Hard exit remains outside the thread contract. |
| 6–8 | See sustained results and process resource samples below. The supervisor permits at most two workers and two yielded items. |
| 9–10 | Attempt-based counters and acknowledgment-before-checkpoint regressions passed. |
| 11–12 | Existing privacy and OCSF tests passed in the final available suite. |
| 13–14 | Available regression suite, Ruff and mypy passed. |
| 15 | Engineering verdict below. |

## Completed sustained trial

250 scheduled EPS for 900 seconds, STRICT, 32 acknowledgments per checkpoint. Elapsed 900.007 s and process CPU 285.08 s. Both channels independently received, processed, acknowledged and checkpointed 112,500 events. Total actual throughput was 249.998 EPS with zero rejected, quarantined, outstanding or known dropped events. Two possible gaps were initial attachment without bookmarks. Each worker committed 3,516 checkpoints and left no temporary checkpoint files.

Security P50/P95/P99 was 1/5/11 ms. Sysmon was 1/4/10 ms. The process peaked at 44.76 MiB working set. The final sample at 870.217 s was 44.72 MiB. Startup handles numbered 167, running samples were 187–189, and the final sample was 187. Python thread count was four after startup, including both workers and the benchmark sampler. No growth trend was observed under this workload. The native subscription is absent from this fixture.

The long trial started before the live-status and shutdown changes and used the Phase 04.2 hot path with the same source and checkpoint contracts. The short repeats and regression suite exercised the qualification changes. Live-status output cost, checkpoint commit percentiles and isolated shutdown duration were not measured. The software results support Phase 05 development. Engineering readiness is READY. Phase 04 overall is PARTIAL and production readiness is NOT READY pending native and storage validation.
