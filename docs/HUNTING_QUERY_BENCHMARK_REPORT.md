# Hunting query benchmark

Controlled synthetic Windows x86-64 trial using Python 3.12.14 and SQLite 3.53.1. Each spool has prepared Evidence v1 records, and the graph contains 128 seeded evidence nodes at every scale. The graph's coverage gap is known from fixture construction. Graph ingestion lag is outside the query timer and was not measured as a duration. The initial large fixture was rejected by the spool's acknowledgment reserve at a 512 MiB main-file budget. Its successful rerun uses a 1 GiB benchmark budget with the original spool durability and admission rules. No spool or graph optimization was performed.

| Evidence rows | Profile | Request P50/P95/P99 ms | Plan P99 ms | First admitted item P99 ms | CPU s | Scanned / observations / links / groups | Read operations | Max output bytes |
|---:|---|---|---:|---:|---:|---|---:|---:|
| 1,000 | indexed | 0.502/1.211/1.364 | 0.088 | 0.983 | 0.047 | 100/100/0/0 | 100 | 1,107 |
| 1,000 | time_scan | 34.191/38.407/38.407 | 0.132 | 34.148 | 0.359 | 5,300/300/0/0 | 10 | 14,438 |
| 1,000 | aggregate | 65.314/70.910/70.910 | 0.115 | 1.177 | 0.641 | 10,000/0/0/10 | 10 | 683 |
| 1,000 | graph | 5.341/6.205/6.381 | 0.176 | 4.767 | 0.188 | 0/0/1,500/0 | 30 | 25,397 |
| 1,000 | entity_join | 8.241/9.840/10.690 | 0.250 | 4.254 | 0.266 | 720/720/0/0 | 750 | 11,784 |
| 1,000 | cancelled | 0.119/0.164/0.164 | 0.046 | -- | 0.016 | 0/0/0/0 | 0 | 635 |
| 1,000 | resource_bound | 2.366/2.884/2.884 | 0.068 | 0.887 | 0.031 | 80/80/0/0 | 10 | 4,465 |
| 10,000 | indexed | 0.867/1.110/1.394 | 0.155 | 0.982 | 0.109 | 100/100/0/0 | 100 | 1,108 |
| 10,000 | time_scan | 48.757/53.884/53.884 | 0.169 | 48.274 | 0.469 | 5,420/300/0/0 | 10 | 14,438 |
| 10,000 | aggregate | 101.577/116.750/116.750 | 0.142 | 1.237 | 0.984 | 10,240/0/0/10 | 10 | 680 |
| 10,000 | graph | 5.419/6.918/7.140 | 0.171 | 5.316 | 0.203 | 0/0/1,500/0 | 30 | 25,397 |
| 10,000 | entity_join | 7.841/9.297/9.323 | 0.215 | 3.982 | 0.250 | 720/720/0/0 | 750 | 11,784 |
| 10,000 | cancelled | 0.121/0.143/0.143 | 0.029 | -- | 0.000 | 0/0/0/0 | 0 | 635 |
| 10,000 | resource_bound | 2.410/3.333/3.333 | 0.087 | 0.969 | 0.031 | 80/80/0/0 | 10 | 4,465 |
| 100,000 | indexed | 0.470/0.607/0.838 | 0.059 | 0.573 | 0.062 | 100/100/0/0 | 100 | 1,108 |
| 100,000 | time_scan | 31.970/35.510/35.510 | 0.163 | 32.349 | 0.344 | 5,420/300/0/0 | 10 | 14,438 |
| 100,000 | aggregate | 58.106/60.400/60.400 | 0.133 | 0.928 | 0.547 | 10,240/0/0/10 | 10 | 679 |
| 100,000 | graph | 2.467/3.580/3.789 | 0.083 | 2.743 | 0.109 | 0/0/1,500/0 | 30 | 25,397 |
| 100,000 | entity_join | 2.993/4.347/4.407 | 0.170 | 2.407 | 0.109 | 720/720/0/0 | 750 | 11,784 |
| 100,000 | cancelled | 0.052/0.064/0.064 | 0.013 | -- | 0.000 | 0/0/0/0 | 0 | 634 |
| 100,000 | resource_bound | 0.892/1.708/1.708 | 0.045 | 0.594 | 0.016 | 80/80/0/0 | 10 | 4,464 |

Indexed evidence performs one record read per query. Time scan stops after 30 returned records. Aggregation is limited to 1,024 evidence records per request. Graph depth and result budgets are held fixed and graph query timing includes provenance lookup. Storage reads count logical adapter calls rather than SQLite pages or filesystem operations. CPU time spans all iterations of the profile. Reported P99 is an observed quantile on short repeated trials.

| Seed evidence | Peak process MiB | Concurrent writer committed | Concurrent writer ms | Shared-reader complete / unavailable |
|---:|---:|---:|---:|---|
| 1,000 | 47.54 | 1,024 | 587.02 | 60 / 60 |
| 10,000 | 47.16 | 1,024 | 588.55 | 60 / 60 |
| 100,000 | 47.91 | 1,024 | 517.19 | 60 / 60 |

The 10,000-row comparison committed 1,024 records in 284.77 ms with the writer alone and 1,024 in 370.12 ms during read overlap. These are single sequential trials on the same growing fixture. They show the observed timing and contention without isolating causality. Readers share one serialized reader connection. Busy outcomes are explicit, with no automatic retry or queued work.

All query attempts were accounted for by completion status, including deliberate pre-cancellation and capped scans. The 100,000-row indexed profile returned all 100 expected hits. Its 10 time scans returned the expected 300 observations and marked the pages truncated. Incomplete graph coverage and result caps are explicit. Benchmarks do not estimate real-world threat detection quality.

Run `python -m benchmarks.hunting_queries 100000` on a local Windows workspace with 2 GiB free. Use `10000 --writer-baseline` for the controlled write-overlap follow-up. [Raw query profiles](../benchmarks/results/phase13-hunting.jsonl) and [write-overlap comparison](../benchmarks/results/phase13-hunting-overlap.json)
