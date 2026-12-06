# Phase 13 hunting query qualification

HumoHunt now has a typed, read-only hunting query engine for authorized local evidence. It provides indexed evidence lookup, bounded sequence filtering and aggregation, graph traversal and entity joins, retained finding support, and intelligence lookup against a supplied snapshot. The evidence spool, graph, and intelligence sources keep independent read boundaries. Entity queries use trusted asset, boot, and account authority alongside the existing qualified identifier resolver.

| Qualification | Result |
|---|---|
| Query validation | Finite operations and fields, explicit plans, bounded Boolean expressions, authenticated evidence pagination and cooperative cancellation. |
| Substance and privacy | Evidence and provenance remain the primary results. Unknown or redacted fields remain unknown under negation. Aggregation excludes unavailable keys. Cross-tenant candidates fail closed. |
| Source availability | Missing sources, historical retention risk, graph-to-spool gaps and bounded output are explicit. Full analytical payloads remain unavailable unless owned elsewhere. Existing graph and correlation limits remain in force. |
| Adversarial tests | 22 targeted cases tested expected filtering, identity, clock and retention gaps, unsupported inputs, redaction, quotas, cycles, read-only SQL, cursor mutation and source contention. Matching checks observed no incorrect or missed results in their expected complete subsets. Unknown and truncated cases were verified separately. |
| Regression | 427 passed, 0 failed, 0 skipped, 4 existing infrastructure deselections. Ruff, mypy, independent import and CLI tests passed. |

The 100,000-event run produced 100 expected indexed hits, with one scanned record per hit and 0.838 ms P99. Time-bounded sequence scans reached 35.51 ms P99 under a 30-item result page. The 1,024-record bounded aggregation reached 60.40 ms P99. Graph traversal and entity join reached 3.79 and 4.41 ms P99 respectively with explicit truncation. The process peaked at 47.9 MiB. Graph seeding was limited to 128 records and graph lag was not timed. A 10,000-row follow-up measured 285 ms for 1,024 writes alone and 370 ms with concurrent readers. Both committed all writes. These single trials do not isolate the cause of the timing difference.

| Gate | Verdict |
|---|---|
| Phase 06 | PARTIAL |
| Phase 11.1 performance targets | PARTIAL |
| Phase 13 supported offline contract | PASS |
| Engineering readiness for Phase 14 | READY |
| Production readiness | NOT READY |

Indexed time/family reads, stable continuation through source mutations, global cross-source snapshots, complete graph coverage and full analytical history are outside the qualified contract. Production gates remain open for lightweight packaging, native Windows delivery and handle lifecycle, external storage integration, deployment-level physical quotas and HUMO-001. Phase 14 has not started.

- [Architecture and source capabilities](HUNTING_QUERY_ARCHITECTURE.md)
- [Query specification](HUNTING_QUERY_SPECIFICATION.md)
- [Benchmark results](HUNTING_QUERY_BENCHMARK_REPORT.md)
