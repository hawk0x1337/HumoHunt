# Phase 06.2 final storage qualification

## Performance diagnosis

Three isolated reruns of the unchanged Phase 06.1 code used the same 10,000-event seed, 64-record batch, 512 MiB main-file cap, DELETE journal, EXTRA synchronization, and local reference sink. Durable append measured 6,935–7,861 EPS, median 7,768 EPS. The historical 1,221 EPS median did not reproduce. An application-level profile on another identical run measured 1.635 s in append_batch and 1.318 s across 316 SQLite commit calls (append, acknowledgment and setup combined). Payload serialization cost 0.373 s. Bulk insert-path time was 0.716 s inclusive. Across 157 transactions, admission was 0.040 s and filesystem capacity lookups were 0.024 s across 158 calls. File stat calls were 0.011 s across the complete benchmark. The profile did not isolate OS fsync, lock wait or antivirus effects inside the SQLite commit routine. Retention ran in the qualification test and is outside the timed append profile.

Commit was the largest measured single cost. Admission checks were comparatively small. The earlier fourfold difference cannot be assigned to a code change from this evidence. No cached admission, weaker synchronization, larger batches or unsupported throughput optimization were introduced.

## Multi-consumer reserve

The supported maximum remains eight registered consumers, each with a 64-character ASCII identifier. Admission now charges 512 bytes per retained record per supported consumer, rounded to SQLite pages, in addition to the original control reserve. The charge covers the ordinary acknowledgment row and its composite index entry plus estimated B-tree growth. It includes future registrations, duplicate/partial delivery obligations and sparse confirmations. Fixed per-consumer progress and retention bookkeeping use the separate control reserve. The budget is conservative and the implementation charges full obligations even if some acknowledgments already occupy pages. It is not a formal bound on arbitrary SQLite page fragmentation.

The full-bound regression fills a 512 KiB spool to the new admission limit, registers eight maximum-length consumer IDs, rejects a ninth, acknowledges alternating records for every consumer, expires only universally acknowledged rows, restarts, reconciles every remaining obligation, and resumes ingestion after approved retention. Existing tests exercise concurrent writers, reader contention, journal appearance and cleanup, and filesystem headroom failure. Old spools may already exceed the stronger admission threshold. New inserts are rejected until sufficient pages become reusable; existing evidence is never discarded to meet the new limit.

## Disk boundary and deployment qualification

The configured page quota covers the SQLite database and indexes. The combined modeled budget adds rollback allowance of twice the database cap plus 64 KiB. Physical measurements sample the database and rollback journal at the admission point and again after close. They may miss transient commit phases and filesystem allocation granularity. DELETE mode does not use a WAL or shared-memory sidecar. Automated maintenance is disabled. Reserve additional disk space for backups or offline rebuilds.

For hard enforcement, provision an isolated lab volume or filesystem quota and place all spool sidecars on that volume. Set the application database cap below the filesystem quota, with room for the modeled journal allowance and any other files. Use a separate temporary spool and the benchmark command with its documented workspace free-space preflight. Exercise fixed batches and a contending reader, record physical high-water marks with an external sampler, then verify replay and acknowledged retention after the low-space failure. Do not fill the host volume. This environment was not used for an actual filesystem-quota or power-loss incident.

## Packaging

The health boundary imports external drivers only on probe invocation. Default project metadata still lists the three drivers. uv 0.12.7 continued to fail at its interpreter query using an already runnable isolated venv, with Windows error 5. The configured-index request for hatchling>=1.25 returned no matching distribution. No new lockfile was generated and no minimal installation is claimed. Keep the existing lock metadata intact. See PHASE_06_QUALIFICATION.md for the exact uv reproduction and clean-host verification sequence. Once a trusted build wheel source and a working uv interpreter query are available, move the existing constraints to an external-storage extra and regenerate the lock with uv on the authorized host before the core and extra installation tests.

## Comparable measurements

Three repetitions before and after with no concurrent validation. Run python benchmarks/storage_spool.py 10000 and add --rate 250 or --rate 1000 for paced arrivals. Histograms are batch commit latency including admission and sync, excluding scheduled arrival wait. Delivery is a synthetic local callback.

| Workload | Durable EPS | Commit P50/P95/P99 | Append CPU |
|---|---:|---|---:|
| Phase 06.1 isolated, three runs | 6,935–7,861, median 7,768 | Median 8/9/12 ms | Median 0.81 s |
| Phase 06.2, three runs | 6,910–7,467, median 7,169 | Median 8/11/13 ms | Median 0.95 s |
| Phase 06.2, 250 offered for 40 s | 249.86 | 20/27/28 ms | 2.22 s |
| Phase 06.2, 1,000 offered for 10 s | 998.05 | 15/22/26 ms | 1.98 s |

Every trial wrote, delivered, validated and replayed 10,000 events with zero pending, zero unaccounted events and one injected retry. Max final-revision working set was 38,535,168 bytes. Main file size was 21,549,056 bytes, maximum journal observed at admission was 304,208 bytes, and maximum combined sampled footprint including the final checkpoint was 21,549,056 bytes. Transaction-time peaks may exceed samples. At 10,000 records the modeled acknowledgment allowance was 40,960,000 bytes in addition to the 64 MiB control reserve. Measured median append rate declined by about 8% on the more conservative admission revision and remained above the 3,000 EPS provisional target. No broader production performance inference is warranted. Raw samples are in benchmarks/results/phase062-baseline.jsonl and phase062-final.jsonl.

The 64 KiB and 512 KiB reserve cases passed. The recorded 512 KiB run admitted 87 rows and reserved 356,352 bytes for 696 obligations plus a 65,536-byte control reserve. After sparse acknowledgments, expiry and restart, all remaining obligations were fulfilled, all 87 eligible rows expired, and ingestion resumed. Reopen through resumed append took 33 ms. The allocated database grew by 57,344 bytes across the acknowledgment and recovery scenario. See benchmarks/results/phase062-reserve.json.

## Acceptance and readiness

| Gate | Verdict | Remaining limitation and readiness impact |
|---|---|---|
| Performance root cause and target | PASS | Historical slowdown did not reproduce. Synthetic measured commit dominates and throughput exceeds target. Native sensor and remote delivery are separate production checks. |
| Maximum-consumer reserve | PASS within qualified workloads | Near-capacity tests cover all eight consumers and maximum key widths. Model charge is not a filesystem guarantee or proof for arbitrary page fragmentation. Existing oversized spools remain under backpressure until retention frees space. |
| Disk contract | PASS for the supported deployment contract | A deployment filesystem quota is required for a hard cap. Physical quota and power-loss qualification are still open production checks. |
| Lightweight packaging and lockfile | PARTIAL | Current pyproject.toml still requires external drivers. Lazy import alone does not complete the independent package. The uv interpreter query returns error 5 and the trusted-index Hatchling request has no matching distribution. Optional-extra lock generation, isolated core install and full-extra install remain open. This blocks lightweight engineering acceptance, independently of native services. |
| Final benchmark and regression | See test results below | Reference callback and synthetic fixtures only. |

Phase 06 overall PARTIAL. Phase 07 engineering readiness NOT READY because the required dependency split and lock/install qualification are incomplete. Production readiness NOT READY. Preserve native Security and Sysmon delivery and handle tests, external storage integration, HUMO-001, and prior production release gates. Phase 07 has not started.
Final validation: 18 targeted spool cases passed. Full available suite: 269 passed, 0 failed, 0 skipped, 4 deselected. Ruff lint/format, mypy, sensor configuration and spool status smoke passed.
