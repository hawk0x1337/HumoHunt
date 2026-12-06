# Phase 11.1 evidence graph optimization

Physical v2 reduced the 100,000-event main database from 573.2 to 235.0 MiB (59.0% smaller). Durable throughput moved from 461 to 452 EPS in the controlled pair. The supported offline graph contract passed. The durable-rate and ingestion-latency targets remain open.

## Controlled measurements

Windows 11 x86-64 with Python 3.12.14 and SQLite 3.53.1. Fresh databases, identical prepared Evidence v1 inputs, batch size up to 64, DELETE journaling, FULL sync, foreign keys and the same per-profile budgets. The 100,000 and 120,000 workloads use the expanded page setting for both formats. Isolated query timing is measured separately from ingestion. The concurrent writer/read pair also records overlapping reader timings.

At 10,000 records, median durable EPS and observed range were **643 (465 to 784)** for v1 and **619 (606 to 692)** for v2. The observed ranges overlap.

| Profile | Format | Durable EPS | Wall s | CPU s | Durable batch P50/P95/P99 ms | Query P50/P95/P99 ms | Peak MiB |
|---|---|---:|---:|---:|---|---|---:|
| 10,000 median wall-time run | v1 | 643 | 15.55 | 11.17 | 94.66/150.67/200.14 | 0.37/0.44/0.56 | 43.8 |
| 10,000 median wall-time run | v2 | 619 | 16.16 | 11.11 | 103.42/136.25/153.08 | 0.84/1.56/2.04 | 43.7 |
| 100,000 reference | v1 | 461 | 217.05 | 153.23 | 111.34/266.13/305.40 | 0.51/0.98/1.08 | 44.1 |
| 100,000 reference | v2 | 452 | 221.14 | 148.22 | 131.31/205.98/234.44 | 1.12/1.81/1.99 | 43.5 |
| High degree | v1 | 585 | 8.55 | 6.25 | 103.79/165.54/169.29 | 0.43/0.47/0.58 | 43.4 |
| High degree | v2 | 1,004 | 4.98 | 3.73 | 65.45/94.23/110.51 | 0.84/1.24/1.84 | 43.6 |
| High degree, concurrent reader | v1 | 358 | 13.96 | 10.91 | 193.37/270.45/277.65 | 1.76/4.79/5.37 | 44.1 |
| High degree, concurrent reader | v2 | 845 | 5.91 | 4.67 | 73.85/100.62/106.36 | 0.79/2.24/3.20 | 43.8 |
| 250 EPS offered, 5,000 records | v1 | 218 | 22.90 | 13.28 | 285.87/347.94/353.03 | 1.49/1.92/2.65 | 43.9 |
| 250 EPS offered, 5,000 records | v2 | 248 | 20.14 | 8.03 | 161.62/199.99/206.00 | 1.51/2.13/2.90 | 44.0 |
| 1,000 EPS offered, 120,000 records | v1 | 408 | 294.08 | 213.02 | 131.83/252.95/314.43 | 0.84/1.20/1.34 | 43.9 |
| 1,000 EPS offered, 120,000 records | v2 | 302 | 397.61 | 250.81 | 202.14/304.35/320.76 | 1.71/2.67/2.99 | 44.1 |

All timed input records were durably accounted for. The 100,000-event datasets contained 100,049 nodes and 400,000 edges. Main-file bytes per event fell from 6,010 to 2,465. At 10,000 events, separate journal-sampled runs measured 3.59 MiB v1 and 2.21 MiB v2 immediately before commit. The uninstrumented large runs have no journal samples. Isolate these samples from filesystem allocation and hard-quota claims.

At 1,000 offered EPS, sampled schedule deficits reached 62,144 v1 and 75,051 v2 records. Completion lag was 174.1 and 277.6 seconds. The offered schedule spanned 120 seconds. The deficit represents scheduled records awaiting an attempt or commit, with no unbounded application queue. In the single concurrent-reader profile, reader P99 moved from 172.48 to 81.30 ms. This includes lock waiting.

## Qualification

| Target | Evidence | Status |
|---|---|---|
| At least 1,500 durable EPS | 452 EPS at reference scale | Open |
| Sustain 1,000 EPS without growing backlog | 302 EPS in the paced run | Open |
| Main file at most 300 MiB | 235.0 MiB at 100,000 records | Met |
| Batch P99 at most 100 ms | 234.44 ms at reference scale | Open |
| Bounded query P99 at most 2 ms | 1.99 ms at reference scale. Some repeat and contended trials exceeded 2 ms | Mixed |
| Peak working set at most 60 MiB | 44.1 MiB across v2 trials | Met |
| Zero unaccounted input and logical preservation | All timed inputs accounted for. Full logical comparison of 1,049 nodes, 4,000 edges, 1,000 provenance records and 16 bounded query results across v1, v2 replay and migrated v2 | Met in qualification |

SQLite edge maintenance and durable batch completion remain material costs. The next experiment should compare transaction-grouped degree and count updates with the current per-edge triggers under identical admission, integrity and rollback tests. The observed 250-EPS qualification is a short synthetic graph-only trial. Keep the graph as an optional consumer, with explicit retry or replay after busy or quota failures. Local limits apply to the main-file page count, node and edge counts, per-node degree and batch size. A deployment-managed physical cap must reserve rollback-journal headroom.

369 passed, 0 failed, 0 skipped, and four unchanged infrastructure cases deselected. Ruff lint and format, mypy and CLI help checks passed. Migration tests covered parity, source preservation, dependency protection through existing regressions, malformed legacy provenance and failed publication under capacity limits. Evidence v1, Mapping v3 and the graph's external identifiers are preserved.

| Verdict | Status |
|---|---|
| Phase 06 | PARTIAL |
| Phase 11 supported offline contract | PASS |
| Phase 11.1 performance targets | PARTIAL |
| Engineering readiness for Phase 12 | READY |
| Production readiness | NOT READY |

Release gates remain open for lightweight packaging, native Windows delivery and handle lifecycle, external storage integration, deployment-level physical quota qualification and HUMO-001. Phase 12 has not started.

- [SQL profiling and migration](GRAPH_STORAGE_PROFILING.md)
- [v1 throughput results](../benchmarks/results/phase11-1-v1.jsonl)
- [v2 throughput results](../benchmarks/results/phase11-1-v2.jsonl)
- [Additional v1 journal and concurrent results](../benchmarks/results/phase11-1-v1-extra.jsonl)
- [Paced 250 EPS v1](../benchmarks/results/phase11-1-v1-250.json) and [paced 250 EPS v2](../benchmarks/results/phase11-1-v2-250.json)
- [Logical equivalence result](../benchmarks/results/phase11-1-equivalence.json)
