# Phase 06/24 — Reliable Evidence Storage and Replay

Implemented one local SQLite spool, a typed storage and delivery contract, an opt-in durable sensor sink, and CLI inspection. See STORAGE_ARCHITECTURE.md, DURABILITY_CONTRACT.md, EVIDENCE_REPLAY_CONTRACT.md and STORAGE_RETENTION_POLICY.md.

## Targeted audit and changes

Existing storage contained only external connectivity probes. The foreground collector already documented stdout flush as an OS handoff. Phase 06 adds the separate durable acknowledgment boundary and spool-specific checkpoint namespaces. No preexisting integrity vulnerability was assigned solely for the absence of a durable sink. The benchmark exposed acknowledged-prefix scans at increasing backlog sizes during development. The final consumer state tracks the acknowledged prefix and retains sparse acknowledgment rows.

Failure tests cover process exit before and after local commit, duplicate retry, conflicting-batch rollback, two concurrent SQLite connections, real SQLite page-capacity exhaustion, corrupted payload rejection, unsupported format rejection, partial acknowledgment, transient outage and retry exhaustion, independent destination state, pending-row retention safety, legacy replay, and sensor commit failure before source checkpoint advancement. The native integration tests remain deselected with their documented access and channel blockers.

## Acceptance criteria

| Criteria | State and evidence |
|---|---|
| 1–3 | Typed protocol, local SQLite spool and sensor commit-before-bookmark tested. |
| 4 | Synthetic subprocess exits before and after commit verified. Power loss and native host-level failure qualification remain outstanding. |
| 5–7 | Bounded retries, explicit partial acknowledgments, ordered replay, content preservation, conflict rollback and idempotent local replay tested. |
| 8 | Record and batch caps and main database page quota enforced. Aggregate disk including rollback journal, explicit control-write reserve and host process limits remain open. |
| 9–10 | Pending evidence retained. Payload checksums, format checks and validation detect corruption without discarding evidence. |
| 11–12 | Existing privacy and evidence regressions passed. The durable sink stores normalized evidence and fixed diagnostic codes. Legacy Evidence v1 records remain readable. |
| 13 | SQLite runs locally without external service clients. Existing default package metadata still requires external driver installations. Lockfile modernization remains open. |
| 14 | See benchmark results below. Synthetic destination recovery exercised in the benchmark and tests. |
| 15–16 | Available regression, Ruff and mypy results below. |
| 17 | Native collection, native handle lifecycle, real external storage, HUMO-001 and previous release qualifications remain mandatory. |

Operational limitations include no hard callback cancellation, no production OS-volume exhaustion test, no configured volume-level encryption, no distributed consumer lease, no externally verified backend, and no automatic retention of diagnostic rows.

## Final benchmark and quality results

Command python benchmarks/storage_spool.py SIZE, with --rate 250 for the paced run. Fixtures are synthetic Evidence v1 with distinct IDs. Commit and delivery percentiles measure one batch of at most 64, from the start of the operation, excluding event arrival wait. Every run injected one retryable destination failure and completed backlog drain with zero pending records. The sink was an in-process reference acknowledgment, so these are not external delivery rates.

| Records | Offered profile | Durable EPS | Delivery EPS | Replay EPS | Commit batch P99 | Disk bytes |
|---:|---|---:|---:|---:|---:|---:|
| 1,000 | Two saturation runs | 6,712–6,961 | 7,674–7,794 | 30,624–32,594 | 10–11 ms | 2,191,360 |
| 10,000 | Two saturation runs | 4,820–4,939 | 6,861–7,428 | 17,668–18,385 | 26–43 ms | 21,549,056 |
| 10,000 | 250 scheduled EPS for 40 s | 249.88 | 6,083 | 16,225 | 32 ms | 21,549,056 |
| 100,000 | One saturation run | 2,539 | 5,707 | 16,833 | 43 ms | 215,613,920 |

The 100,000-record run used 27.69 s CPU during append and 38,704,464 bytes peak working set. Its commit P50/P95/P99 was 24/35/43 ms and delivery was 10/13/20 ms. It replayed and integrity-checked all records. SQLite used about 2,156 bytes per persisted fixture after delivery. Phase 05 normalization and end-to-end per-event latency are different measurements. These runs overlapped other checks and are not performance budgets or speedup claims. No remote-network, slow-consumer performance, native P99 or total journal peak was measured. See benchmarks/results/phase06-final-spool.jsonl.

Final available suite 262 passed, 0 failed, 0 skipped, 4 deselected. Ruff lint, format, mypy, CLI inspection and vendor-neutral import smoke passed. Page-capacity exhaustion was exercised through SQLite max_page_count. A true OS disk-full incident and an actual power failure were not simulated.

Phase 06 PARTIAL. Engineering readiness for Phase 07 NOT READY because aggregate disk and acknowledgment headroom and optional driver packaging remain open software acceptance items. Production NOT READY. Phase 07 has not started.
Packaging verification blocker was uv lock --check --offline failing to query Python with Windows error 5. Tried a workspace-local cache. The optional-extra edit was reverted to preserve the existing lockfile and image build contract. The superseded pre-cursor benchmark was stopped after the final 100,000-record run completed.
