# Hunt planner benchmark

Run with the project Python and src on PYTHONPATH using python benchmarks/hunt_planning.py 1000, 10000 or 100000. The additional workloads use --workload cardinality, repeats, missing or complex. Use --workers 4 for contention against the default two-slot admission gate. The Windows run used isolated processes and synthetic Hypothesis v1 inputs with fixed analytical time. It includes input preparation, generation, plan size measurement and separately timed sampled structural validation. It uses no query execution, graph storage or normalization.

| Workload | Inputs | Inputs/sec | Plans/sec | Planning P50/P95/P99 ms | Validation P99 ms | CPU s |
|---|---:|---:|---:|---|---:|---:|
| Mixed | 1,000 | 536 | 536 | 1.407 / 2.436 / 3.135 | 0.710 | 1.78 |
| Mixed | 10,000 | 511 | 511 | 1.479 / 2.496 / 3.247 | 1.042 | 18.58 |
| Mixed | 100,000 | 499 | 499 | 1.483 / 2.598 / 3.659 | 1.136 | 191.06 |
| High cardinality | 10,000 | 465 | 465 | 1.532 / 3.111 / 4.904 | 1.410 | 19.94 |
| Repeated | 10,000 | 735 | 735 | 0.953 / 1.847 / 2.602 | 0.885 | 13.14 |
| Missing sources | 10,000 | 2,013 | 2,013 | 0.328 / 0.551 / 0.792 | 0.252 | 4.88 |
| Complex | 1,000 | 335 | 335 | 2.303 / 3.266 / 3.983 | 1.035 | 2.94 |
| Four callers | 10,000 | 744 | 682 | 1.018 / 4.340 / 18.626 | 1.007 | 13.53 |

The 100,000-input workload admitted 133,333 steps with 4,266,656 reserved scan records and 23,999,940 reserved deadline milliseconds across all plans. Those figures measure budget allocation. The average plan was 3,806 bytes and the maximum 4,905 bytes. Peak process working set was 45.7 MiB, including benchmark instrumentation. Complex plans reached 9,293 bytes. The repeated case avoided 10,000 redundant queries. The missing-source case returned 10,000 deferred plans with empty steps. Four callers produced 9,162 plans and 838 explicit admission deferrals without plan envelopes. Every workload reported zero unaccounted inputs.

The mixed benchmark preceded the addition of the separately tested standalone indexed freshness profile; none of the benchmark fixtures request that route. Synthetic timing measures local planning and carries no claim about sensor EPS or query execution speed. [Raw benchmark data](../benchmarks/results/phase15-hunt-planning.jsonl)
