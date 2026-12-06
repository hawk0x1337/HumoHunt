# Phase 11 evidence graph qualification

Phase 11 adds a tenant-bound, durable SQLite evidence graph. Evidence v1 and Mapping v3 remain unchanged. The graph stores deterministic observation and entity nodes and typed provenance edges. It imports no external database adapter or Windows collector. Graph writes are independent of spool and sensor acknowledgment.

| Qualification | Evidence |
|---|---|
| Projection and identity | Tested parent, access, file, destination and DNS relationships, boot isolation, ambiguous account names, cross-tenant rejection, restricted DNS and missing process identity. The outbound test caught and verified the fix for a graph node-kind mismatch. |
| Provenance | Tested duplicate replay, conflicting IDs, missing dependencies, scope mismatches, detection, behavioral, historical and correlation attachments. Findings protect retained graph provenance until authorized expiration. |
| Durability | Tested batch rollback, page and logical quota rejection, writer contention and abrupt process exit before and after commit. Reopen preserved the committed state and integrity checks passed. |
| Traversal | Tested cyclic adjacency, path discovery, time filters and explicit bounded truncation. References are scoped associations with no causal inference. |
| Performance | 100,000 events at 474 durable EPS and 42.3 MiB peak working set with the expanded page budget. All inputs accounted for. Paced 250/1000 EPS workloads achieved 247/832 durable EPS in short trials. |
| Regression | 366 passed, 0 failed, 0 skipped and 4 unchanged native/storage deselections, up from 345 passed. The 21 new graph cases passed. Mypy, scoped Ruff lint and format, independent import and CLI help smoke checks passed. |

The Phase 09 Markdown Python sample received a formatting-only correction. Active validation ran on source, tests, scripts, benchmarks and documentation as applicable. Historical work snapshots are outside that scope and were left intact.

The supported offline graph contract passes. Main-file page limits exclude journal and filesystem overhead. Deployments requiring a hard physical limit need external quotas. Reference availability inside the graph and original evidence retention are distinct. Historical assessments carry caller-supplied anchors and correlation relies on Phase 10's ephemeral, greedy bounded matching. The graph does not authenticate upstream producers or prove compromise.

Phase 06 remains PARTIAL. Phase 11 is PASS for the supported offline contract. Engineering readiness for Phase 12 is READY. Production readiness remains NOT READY pending lightweight packaging, native Windows Security and Sysmon delivery and handle qualification, external storage integration, physical quota qualification and the HUMO-001 residual privacy risk. Phase 12 has not started.

- [Architecture and contracts](EVIDENCE_GRAPH_ARCHITECTURE.md)
- [Benchmark results](GRAPH_BENCHMARK_REPORT.md)
