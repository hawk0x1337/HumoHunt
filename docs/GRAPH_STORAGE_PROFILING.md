# Evidence graph storage profiling

Phase 11.1 held Evidence v1, Mapping v3, the record generator, SQLite DELETE journaling, FULL synchronization, foreign keys and 64-record durable batches fixed. Each run built a fresh database. Opt-in instrumentation measures time entering and returning from SQLite calls, counts trace callbacks and samples rollback-journal length immediately before commit. Cursor iteration and Python work outside these calls are excluded from the call totals. Windows CPU timers are coarse for individual statements. Measure process CPU over the full run.

Run `python -m benchmarks.evidence_graph 1000 --profile` from the repository root. The profile includes per-B-tree allocation from SQLite's dbstat virtual table when available. `--journal` samples journal length without the SQL trace callback. Commit time includes pager and filesystem work and cannot be attributed solely to disk sync. Journal values are observed pre-commit samples, with no hard peak or filesystem-quota guarantee.

## Reproduced layout and hot calls

The v1 1,000-event profile allocated 5,971,968 bytes overall. The edge table and four edge indexes allocated 5,042,176 bytes, about 84%. Three 64-character digests occurred in each edge payload, and adjacency and uniqueness indexes repeated those keys. The v1 profile recorded 4,000 edge inserts, 4,000 lookup calls checking degree, 5,000 attempted node inserts and 3,951 conflict lookups. Timed edge insert calls consumed about 262 ms and commit calls about 230 ms. These measurements include SQLite trigger and pager work. They do not isolate foreign-key validation from index updates. Total allocation is reproducible at a fixed dataset and layout even when wall time varies.

## Physical storage v2

- Keep external hex IDs unchanged. Encode digest keys in 32-byte BLOBs internally, preserving lexical ordering.
- Encode relationship and inference types with frozen integer codes. Use signed UTC microsecond stamps in the adjacency keys.
- Use a WITHOUT ROWID edge table clustered by forward adjacency. The reverse and evidence indexes remain. The evidence ID determines the edge timestamp across all supported write and migration paths, so the clustered key preserves logical edge identity.
- Reuse entity validation within one bounded evidence transaction. Use one parameterized edge statement for the batch and verify affected degree limits in bounded groups before commit. Retain SQLite constraints, trigger accounting and foreign-key validation.
- Keep the same lossless evidence provenance and finding fingerprints. Store no raw event payload. Graph node IDs, tie order, range filters and conflict behavior remain public contracts.

Migration is explicit and copy-based. The source is checked in a read-only SQLite snapshot. The converter checks ownership, schema version, counts, timestamps and foreign-key integrity. It writes to a new private database, verifies it, then publishes it without overwriting any existing destination. The old file remains intact. A failure before publication leaves the destination unpublished. The source and destination coexist during migration, so allocate disk headroom and use a local filesystem supporting atomic hard-link creation. Run with writers stopped. A source with a pending rollback journal may require recovery with the previous release first. Use a fresh destination, the original authorized tenant and the same serialized resource limits.

```powershell
python -m humohunt.graph.migrate .\graph-v1.sqlite .\graph-v2.sqlite --tenant tenant-id
```

Use `--limits-json` for a source with custom limits. Switch readers and writers only after validation. For deployment rollback before v2 writes, reopen the retained v1 source with the previous software. After v2 writes, reconcile newer evidence through authorized replay before switching back. The converter does not downgrade or mutate the source.

## Profile comparison

| Sample | v1 | v2 |
|---|---:|---:|
| 1,000-event main file, bytes | 5,971,968 | 2,527,232 |
| Edge B-trees, bytes | 5,042,176 | 1,634,304 |
| Sampled rollback journal, bytes | 2,221,776 | 1,100,384 |
| Python edge SQL calls | 4,000 | 16 bulk calls |
| Python degree lookup calls | 4,000 | 16 |
| Attempted node writes | 5,000 | 1,784 |
| SQL trace callbacks, including triggers | 34,841 | 24,424 |
| Traced Python peak bytes in separate allocation runs | 736,744 | 818,546 |

The bulk call count excludes rows executed internally by SQLite. The v2 profile spent 321.9 ms inside bulk edge statements and 213.0 ms inside commit calls. The SQL counts and B-tree savings are direct observations. Individual timing comparisons still vary with the host. The allocation run uses tracemalloc and excludes native SQLite allocations. It is separate from process working-set measurements.

For throughput, run `python -m benchmarks.evidence_graph 10000` three times, and `python -m benchmarks.evidence_graph 100000 --expanded`. Use `120000 --expanded --rate 1000`, `5000 --rate 250 --journal` and `5000 --assets 1 --concurrent --journal` for qualified variants. Use `1000 --allocations` for Python allocation measurement. For comparison, use the same runner with the Phase 11 store before physical v2. The measured v1 store SHA-256 is `8f94a03cdfc116159aac55b176c235c8c3752372bd214cb1171080c0ef7d75fc`.

[Raw v1 SQLite profile](../benchmarks/results/phase11-1-v1-profile.json) and [raw v2 SQLite profile](../benchmarks/results/phase11-1-v2-profile.json)
