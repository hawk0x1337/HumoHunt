# Detection Benchmark Report

Run python benchmarks/detection_engine.py with 1000, 10000 or 100000. Add --normalize for one-record offline normalization plus detection. A fresh process per scenario used Windows and Python 3.12.14. Three synthetic 4688 observations rotate through positive, negative and absent process names, with eight rules loaded and one applicable to each event. Detection-only reuses three already normalized objects. No storage, transport, CLI JSON serialization or native collection is included. Histograms are fixed-size and process working set includes the interpreter.

| Scenario | EPS | P50/P95/P99 evaluation | CPU | Peak working set |
|---|---:|---|---|---|
| 1,000 detection-only | 186,905 | 3/8/10 us | 0.016 s | 39,198,720 bytes |
| 10,000 detection-only | 200,062 | 3/7/12 us | 0.047 s | 39,194,624 bytes |
| 100,000 detection-only | 187,764 | 3/8/16 us | 0.531 s | 39,354,368 bytes |
| 1,000 normalization plus detection | 9,098 | 6/18/38 us | 0.109 s | 39,436,288 bytes |

The 100,000-event run produced 33,334 matches/findings, 33,333 no-matches and 33,333 unknowns. All inputs were accounted for. On the 66,667 determinate synthetic cases, precision, recall and F1 were 1.0. This is a repeated three-observation fixture and measures no production accuracy. The separate starter rule tests exercise other families. In a separate 10,000-event cProfile run, evaluation accounted for 0.105 s of 0.141 s total, including 0.021 s field access, 0.013 s predicate evaluation and 0.002 s SHA-256. Samples are in benchmarks/results/phase07-detection.jsonl.
