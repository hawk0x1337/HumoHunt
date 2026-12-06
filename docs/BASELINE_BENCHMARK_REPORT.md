# Historical Baseline Benchmark

Run python benchmarks/historical_context.py SIZE from the project root. Options include --combined, --expanded, --high-cardinality and --rate 250 or --rate 1000. Windows and CPython 3.12.14 were used. Inputs were synthetic qualified projections, generated in 20-event windows. The benchmark pre-promotes three observed windows for four scopes, then reopens the store and retrieves a reference after the run. Baseline-only EPS includes constructing, evaluating and durably committing each batch. Combined mode adds the existing detector and behavior analyzer. It excludes native collection, normalization, spool writes and network output.

| Scenario | Events | EPS | Window P50/P95/P99 ms | CPU s | Peak working set bytes |
|---|---:|---:|---|---:|---:|
| Default baseline | 1,000 | 7,397 | 2.599 / 2.930 / 3.008 | 0.078 | 36,741,120 |
| Default baseline | 10,000 | 6,543 | 2.656 / 5.134 / 6.418 | 0.625 | 36,564,992 |
| Default baseline | 100,000 | 5,987 | 2.700 / 6.405 / at least 10 | 6.469 | 36,913,152 |
| Combined | 10,000 | 5,722 | 2.636 / 6.118 / 8.828 | 0.938 | 36,593,664 |
| Expanded cap | 10,000 | 6,609 | 2.754 / 3.955 / 6.417 | 0.656 | 36,679,680 |
| High cardinality | 10,000 | 39,108 | 0.127 / 2.905 / 3.386 | 0.188 | 36,691,968 |
| 250 offered EPS | 5,000 | 249.91 | 5.499 / at least 10 / at least 10 | 0.766 | 36,622,336 |
| 1,000 offered EPS | 5,000 | 998.98 | 3.620 / 4.877 / 5.649 | 0.453 | 36,560,896 |

The histogram overflow bucket starts at 10 ms. These are per-window transaction timings, not per-event latencies. Workload pacing is wall time and window timestamps are synthetic event time. The default and expanded runs retained four profiles and allocated 16,384 database bytes. The expanded cap was not saturated. High cardinality retained 64 profiles in 53,248 database bytes and explicitly rejected 8,780 events as degraded context. Its EPS includes fast rejection and does not represent durable admission throughput. Benchmark recovery reopened and read a trusted reference with three windows in 1.24–2.20 ms. There is no application profile cache to warm or measure.

All runs reconciled their input. The 100,000-event default run reported 28,820 expected and 71,180 insufficient-history events when the seed reference aged out. No automatic promotion was done during the measurement. The data does not measure real filesystem capacity, absolute physical journal limits or production time distribution. These were single runs rather than a performance distribution. See benchmarks/results/phase09-context.jsonl.
A separate reactivation trial used 64 cycles of eight tenant-scoped profiles. Each cycle reopened the same isolated store, read the preceding eight profiles, expired them with a strict cutoff and submitted eight new single-record windows. It recovered and expired 504 profiles across restarts in 1.851 s total. Main database allocation stayed at 16,384 bytes. See benchmarks/results/phase09-reactivation.json.
