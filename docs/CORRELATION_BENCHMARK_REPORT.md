# Correlation benchmark

Windows x86-64 synthetic runs, one process per row. From the repository root, run `python -m benchmarks.temporal_correlation 100000` with the repository's Python environment. Select alternatives using `--mode combined`, `--mode normalize`, `--workload cardinality|overlap|reorder`, `--expanded` and `--rate 250|1000`. The paired workload uses generated process and network observations. Combined mode includes upstream analytics, and normalize mode includes normalization. These profiles measure different work.

| Records | Profile | Actual EPS | P50/P95/P99 µs | CPU s | Peak MiB | Findings |
|---:|---|---:|---|---:|---:|---:|
| 1,000 | Correlation | 15,341 | 48/80/114 | 0.06 | 39.6 | 500 |
| 10,000 | Correlation | 8,507 | 81/182/295 | 1.14 | 39.8 | 5,000 |
| 100,000 | Correlation | 6,408 | 116/201/349 | 15.27 | 39.5 | 50,000 |
| 10,000 | Combined | 8,415 | 95/159/281 | 1.19 | 43.0 | 5,000 |
| 1,000 | Normalize and analytics | 2,372 | 114/193/276 | 0.42 | 40.0 | 500 |
| 10,000 | Cardinality, default | 15,915 | 43/73/139 | 0.63 | 39.4 | 0 |
| 10,000 | Cardinality, expanded | 16,426 | 42/72/136 | 0.59 | 41.3 | 0 |
| 10,000 | Overlap | 15,994 | 44/76/137 | 0.63 | 39.7 | 1,250 |
| 10,000 | Reorder | 14,614 | 60/96/146 | 0.67 | 39.8 | 5,000 |
| 5,000 | Offered 250 EPS | 250 | 232/356/461 | 1.55 | 39.9 | 2,500 |
| 5,000 | Offered 1,000 EPS | 999 | 135/221/299 | 0.97 | 39.9 | 2,500 |

All runs had zero unaccounted inputs. Evaluation latency is host-side call latency and excludes time waiting for watermark release. The paced runs lasted about 20 and 5 seconds. Resource figures are process-wide and internal depth maxima are sampled. The JSONL includes raw timing, partial/reorder depth, saturation, expiration, overlap and accounting diagnostics. Single runs per scenario establish observed results only. [Raw measurements](../benchmarks/results/phase10-correlation.jsonl)
