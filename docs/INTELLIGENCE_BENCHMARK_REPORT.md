# Intelligence benchmark

Synthetic domain lookup and enrichment on Windows x86-64, Python 3.12.14 and SQLite 3.53.1. Fresh SQLite store per profile, DELETE journal, FULL synchronization and up to 512 assertions per transaction. Fixed fixture traffic alternates exact hits and misses. Template normalization is outside the matching timer. Graph storage, collection and remote transports are excluded.

| Profile | Indicators | Observations | Import EPS | Eval EPS | Import batch P50/P95/P99 ms | Enrichment P50/P95/P99 ms | Indexed positive lookup P50/P95/P99 ms |
|---|---:|---:|---:|---:|---|---|---|
| Reference 1k | 1,000 | 1,000 | 6,874 | 1,763 | 59.581/59.581/59.581 | 0.489/0.877/1.100 | 0.287/0.722/0.963 |
| Reference 10k | 10,000 | 10,000 | 7,304 | 1,168 | 63.768/76.202/76.202 | 0.812/1.190/1.566 | 0.611/0.925/1.229 |
| Reference 100k | 100,000 | 100,000 | 4,888 | 1,195 | 103.719/110.675/131.119 | 0.793/1.153/1.473 | 0.634/0.935/1.248 |
| Paced 250 EPS | 10,000 | 5,000 | 7,573 | 250 | 61.559/69.599/69.599 | 1.247/1.892/2.266 | 0.597/0.939/1.233 |
| Paced 1,000 EPS | 10,000 | 10,000 | 7,672 | 1,000 | 61.911/66.674/66.674 | 0.854/1.245/1.605 | 0.610/0.922/1.109 |
| Concurrent revisions | 10,000 | 5,000 | 7,674 | 986 | 62.114/65.291/65.291 | 0.828/1.370/1.941 | 0.643/0.997/1.274 |

| Profile | Import CPU s | Evaluation CPU s | Eval wall s | Peak MiB | Main file MiB | Matches / misses / unknown |
|---|---:|---:|---:|---:|---:|---|
| Reference 1k | 0.11 | 0.56 | 0.57 | 41.59 | 0.65 | 500/500/0 |
| Reference 10k | 1.23 | 8.19 | 8.56 | 43.70 | 6.27 | 5,000/5,000/0 |
| Reference 100k | 18.23 | 80.84 | 83.69 | 48.47 | 62.89 | 50,000/50,000/0 |
| Paced 250 EPS | 1.22 | 6.84 | 20.00 | 43.95 | 6.27 | 2,500/2,500/0 |
| Paced 1,000 EPS | 1.22 | 8.69 | 10.00 | 43.74 | 6.27 | 5,000/5,000/0 |
| Concurrent revisions | 1.23 | 4.73 | 5.07 | 45.03 | 6.91 | 2,500/2,500/0 |

The final 100,000-record reference consumed 65,949,696 main-file bytes. Total evaluation and enrichment used 80.84 CPU seconds. The standalone indexed positive lookup includes SQLite access, version filtering, fingerprint verification and decode. At this scale, indexed positive-lookup P50 was 634 ?s and mixed enrichment P50 was 793 ?s. These paths differ in workload mix, so their timings do not isolate enrichment by subtraction.

All input observations were accounted for. The 250 and 1,000 offered EPS trials lasted 20.00 and 10.00 seconds, with sampled schedule deficits of 1 and 12. The concurrent profile imported 1,024 revisions on a separate connection while reads remained pinned to the original generation. The raw results include unknown/busy outcomes, if any. The timed successful imports did not encounter capacity rejection. Row/page and candidate limits were exercised separately in tests.

The program uses a fixed maximum sample count. The SQLite pager targets 2 MiB. Pager hit rates and physical page/journal peaks were not recorded. There is no application-wide cache or graph backlog in these profiles. Rates cover domain matching only. The short paced runs do not establish long-duration production throughput.

Run `python -m benchmarks.intelligence_fusion 100000 --events 100000`. Use `10000 --events 5000 --rate 250`, `10000 --events 10000 --rate 1000`, or `10000 --events 5000 --concurrent` for paced and overlap profiles. The raw initial series retains preliminary reference measurements followed by the paced and concurrent runs. The final reference series supersedes its first three rows.

[Final reference series](../benchmarks/results/phase12-intelligence-final.jsonl) and [initial, paced and concurrent series](../benchmarks/results/phase12-intelligence.jsonl)
