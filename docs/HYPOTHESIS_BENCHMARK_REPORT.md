# Hypothesis benchmark

Controlled Windows x86-64 synthetic workload using Python 3.12.14. Mixed inputs alternate qualified audit clearing, SMB and failed-logon detections, and ordinary network observations. Anchors and source IDs are deterministic. Fixed-window mixed keeps samples in one investigation window and deliberately stresses reference capacity. Rotating mixed advances time after each 1,024 inputs to measure production of hypotheses and expiry without filling per-candidate reference caps. Each profile uses a fresh engine.

| Profile | Inputs | Achieved inputs/sec | Evaluation P50/P95/P99 ?s | CPU s | Engine call s | Peak MiB |
|---|---:|---:|---|---:|---:|---:|
| Mixed 1k | 1,000 | 3,073 | 274/446/610 | 0.328 | 0.260 | 40.53 |
| Mixed 10k | 10,000 | 3,154 | 261/425/612 | 3.141 | 2.505 | 41.88 |
| Fixed-window mixed 100k | 100,000 | 3,221 | 258/411/584 | 30.328 | 24.479 | 44.48 |
| Rotating mixed 100k | 100,000 | 3,012 | 282/442/625 | 32.422 | 26.252 | 45.63 |
| High cardinality | 10,000 | 4,398 | 174/299/464 | 2.219 | 1.962 | 43.91 |
| Duplicate flood | 10,000 | 3,639 | 233/392/560 | 2.688 | 2.623 | 40.28 |
| Plan validation | 1,000 | 2,511 | 331/610/868 | 0.391 | 0.326 | 41.31 |
| Paced 250 | 5,000 | 250 | 436/717/1048 | 3.344 | 2.112 | 41.29 |
| Paced 1,000 | 10,000 | 1,000 | 381/557/721 | 4.844 | 3.471 | 41.58 |

| Profile | Generated | Updated | Duplicate | No candidate | Degraded | Tracked at end | Max support | Operator transition P99 ?s |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Mixed 1k | 96 | 654 | 0 | 250 | 0 | 96 | 8 | 76 |
| Mixed 10k | 96 | 1,440 | 0 | 2,500 | 5,964 | 96 | 16 | 47 |
| Fixed-window mixed 100k | 96 | 1,440 | 0 | 25,000 | 73,464 | 96 | 16 | 64 |
| Rotating mixed 100k | 9,408 | 65,592 | 0 | 25,000 | 0 | 96 | 8 | 47 |
| High cardinality | 2,048 | 0 | 0 | 0 | 7,952 | 2,048 | 1 | 54 |
| Duplicate flood | 1 | 0 | 9,999 | 0 | 0 | 1 | 1 | 57 |
| Plan validation | 96 | 654 | 0 | 250 | 0 | 96 | 8 | 62 |
| Paced 250 | 96 | 1,440 | 0 | 1,250 | 2,214 | 96 | 16 | 53 |
| Paced 1,000 | 96 | 1,440 | 0 | 2,500 | 5,964 | 96 | 16 | 57 |

The rotating reference processed 100,000 inputs, created 9,408 hypotheses, revised 65,592 existing records, and expired 9,312 tracked records. All submitted inputs were accounted for. The fixed-window workload explicitly reported reference saturation. High-cardinality input explicitly reported capacity after reaching its tracked limit. The duplicate flood retained one hypothesis.

The paced profiles were short. They ran for 20.00 and 10.00 seconds, with sampled schedule deficits of 4 and 5 inputs. Throughput counts analytical inputs including deliberate capacity outcomes. It includes fixture preparation in the wall rate. Evaluation latency times only the engine call. Storage allocation and query execution are absent. The plan-validation profile measures requirement plan construction and validation when capabilities are supplied. Operator transition latency is measured separately from generation.

Run `python -m benchmarks.hypothesis_generation 100000 --workload rotating` for the rotating reference. Use `100000` for fixed-window saturation, `10000 --workload cardinality`, `10000 --workload duplicates`, `1000 --validate-plans`, `5000 --rate 250`, and `10000 --rate 1000` for companion workloads. The initial raw series retains preliminary reference results followed by the companion profiles. The final series supersedes its first three rows.

Synthetic figures describe pipeline behavior under this fixture and configuration. They do not estimate threat detection accuracy or native telemetry EPS.

[Final reference measurements](../benchmarks/results/phase14-hypothesis-final.jsonl) and [companion workloads](../benchmarks/results/phase14-hypothesis.jsonl)
