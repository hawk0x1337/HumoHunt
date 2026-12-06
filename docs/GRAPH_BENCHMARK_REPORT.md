# Evidence graph benchmark

Single-process synthetic runs on Windows 11 build 26200, Python 3.12.14, SQLite 3.53.1 and 14 logical CPUs. Each run uses a fresh isolated database, zero warm-up and batches of at most 64. The prepared Evidence v1 workload is separate from upstream collection, normalization and replay. Run from the repository root using `python -m benchmarks.evidence_graph 10000`.

The 100,000-event profile uses `--expanded` for a 262,144-page admission budget. Other variants use `--workload cardinality`, `--assets 1`, `--workload cycles`, `--rate 250`, `--rate 1000` or `--combined`. The combined mode adds detection evaluation. It does not measure historical baseline writes or the full pipeline. The 100,000-event workload requires at least 2 GiB of free disk before starting.

| Profile | Events | Durable EPS | Batch P50/P95/P99 ms | Query P50/P95/P99 ms | CPU s | Peak MiB |
|---|---:|---:|---|---|---:|---:|
| Repeated | 1,000 | 975 | 60.18/79.19/79.19 | 0.55/1.08/1.24 | 0.88 | 42.1 |
| Repeated | 10,000 | 378 | 180.23/238.94/250.98 | 0.95/1.87/3.04 | 20.53 | 42.2 |
| Repeated, expanded page budget | 100,000 | 474 | 119.48/220.35/316.86 | 0.46/0.60/1.40 | 143.80 | 42.3 |
| High cardinality | 10,000 | 540 | 112.08/191.59/208.00 | 0.51/0.57/0.61 | 12.23 | 42.2 |
| High degree, one asset | 5,000 | 1,004 | 64.06/79.69/85.65 | 0.42/0.86/0.93 | 3.66 | 42.1 |
| Cyclic process access | 5,000 | 605 | 106.19/140.30/154.14 | 0.24/0.43/0.67 | 5.47 | 42.2 |
| 250 EPS offered | 1,000 | 247 | 43.38/55.07/55.07 | 0.37/0.52/0.77 | 0.59 | 42.0 |
| 1000 EPS offered | 5,000 | 832 | 73.79/98.23/104.34 | 0.43/0.54/1.00 | 3.94 | 42.2 |
| Detection plus graph | 1,000 | 1,401 | 42.72/53.92/53.92 | 0.39/0.47/0.56 | 0.59 | 42.4 |

| Profile | Nodes | Edges | Main DB MiB | Bytes per node+edge combined | Reopen ms |
|---|---:|---:|---:|---:|---:|
| Repeated (1,000) | 1,049 | 4,000 | 5.7 | 1,183 | 3.80 |
| Repeated (10,000) | 10,049 | 40,000 | 56.4 | 1,183 | 3.35 |
| Repeated, expanded page budget (100,000) | 100,049 | 400,000 | 573.2 | 1,202 | 4.29 |
| High cardinality (10,000) | 40,001 | 40,000 | 62.4 | 818 | 3.54 |
| High degree, one asset (5,000) | 5,004 | 20,000 | 28.0 | 1,173 | 3.22 |
| Cyclic process access (5,000) | 5,065 | 30,000 | 40.5 | 1,211 | 2.86 |
| 250 EPS offered (1,000) | 1,049 | 4,000 | 5.7 | 1,183 | 3.96 |
| 1000 EPS offered (5,000) | 5,049 | 20,000 | 28.1 | 1,176 | 2.96 |
| Detection plus graph (1,000) | 1,049 | 4,000 | 5.7 | 1,183 | 3.60 |

The 100,000-event run took 211.05 seconds and persisted every input. Projection-only P50/P95/P99 was 154/186/233 ?s, measured separately. Durable batch latency includes that computation, admission, indexing and the transaction. The benchmark does not isolate disk synchronization from individual SQL statements. The main file consumed 601,014,272 bytes. The per-item measure divides that file by nodes plus edges and does not apportion index or journal bytes.

Every run had zero unaccounted records and zero capacity rejections. The 100 repeated queries in each profile reached their deliberately small traversal limits. Reopen time measures normal open and diagnostics, with crash rollback verified separately in subprocess tests. SQLite was configured for a 2 MiB pager cache, with no hit-ratio measurement. Peak working set includes the runner. Paced trials lasted about 4 and 6 seconds. Their achieved rates were 247 and 832 durable EPS. These are single observations under a synthetic workload and do not qualify production sustained throughput.

[Raw benchmark results](../benchmarks/results/phase11-graph.jsonl)

Phase 11.1 retains these historical v1 observations and repeats comparable runs against physical storage v2 using the qualified graph contract. [Controlled comparison](PHASE_11_OPTIMIZATION_REPORT.md)
