# Behavioral Benchmark Report

Each run uses a fresh process, seven synthetic qualified feature fixtures and deterministic synthetic scopes on Windows with CPython 3.12.14. Run python benchmarks/behavior_engine.py SIZE. Use --mode combined for detection plus behavior and --mode normalize for one-record normalization plus both engines. --rate sets paced arrivals. --high-cardinality uses a fresh scope per event. The benchmark uses 64 scopes and 65,536 dedup keys. The default engine cap is smaller. All fixtures are synthetic. No storage, remote sinks, native collection, or JSON output is timed.

Evaluation quantiles use bounded microsecond histograms. Throughput includes fixture cloning and any normalization selected. Paced evaluation latency excludes the schedule wait. Peak working set is process-wide. Tracemalloc runs separately because instrumentation changes runtime.

| Workload | Events | EPS | P50/P95/P99 us | CPU s | Peak working set bytes |
|---|---:|---:|---|---:|---:|
| Behavior only | 1,000 | 90,860 | 7/9/15 | Below CPU timer resolution | 41,136,128 |
| Behavior only | 10,000 | 80,142 | 7/12/24 | 0.125 | 44,486,656 |
| Behavior only | 100,000 | 77,635 | 8/11/23 | 1.266 | 68,546,560 |
| Detection plus behavior | 100,000 | 45,805 | 14/25/45 | 2.188 | 68,866,048 |
| Normalization plus both engines | 1,000 | 6,354 | 21/35/50 | 0.156 | 41,156,608 |
| High cardinality | 100,000 | 116,362 | 4/6/9 | 0.813 | 40,337,408 |
| 250 offered EPS | 5,000 | 250.04 | 73/121/193 | 0.719 | 42,389,504 |
| 1,000 offered EPS | 5,000 | 1,000.10 | 41/87/124 | 0.500 | 42,135,552 |

The ordinary 100,000-event workload used eight scopes, 56 active feature states and a peak of 60,001 sampled dedup keys, expiring 39,999 keys as event time advanced. It produced 30,000 insufficient observations and 70,000 observed comparisons. Peak working set increased with the retained key population compared with small runs. The high-cardinality run hit its 64-scope ceiling and reported 99,872 saturated events, 128 admitted insufficient comparisons and 64 timed scope expirations. Its apparent throughput includes fast rejection. A separate tracemalloc run on that high-cardinality profile measured 162,068 bytes of traced Python allocations. This is separate from working set. All runs accounted for all input and produced zero findings. Throughput fixtures use steady activity to measure state operations, with bursts qualified separately.

All measurements are synthetic and single-run. Paced output is not production capacity evidence. Raw records are in benchmarks/results/phase08-behavior.jsonl.

## Extended paced run

Command: python benchmarks/behavior_engine.py 75000 --rate 1000. The 75-second trial achieved 1,000.01 EPS, with evaluation latency 48/95/133 us at P50/P95/P99 and 8.406 CPU seconds. Peak working set was 63,041,536 bytes. Eight scopes and 56 feature states remained active. The duplicate ledger reached 60,001 sampled keys and expired 14,999 without saturation. It recorded 30,000 insufficient and 45,000 observed outcomes, with zero unaccounted events and zero findings. The test configured 65,536 duplicate keys. The default 32,768-key configuration serves smaller streams and would saturate under this rate/horizon. The configured capacity and memory profile belong to optional analytics, separate from the lightweight collector's budgets. Raw output: benchmarks/results/phase08-paced.json.
