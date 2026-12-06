# Phase 06.1 storage qualification

## Confirmed defects and changes

- HUMO-017. The original SQLite page limit covered the main database only and allowed ordinary ingestion to consume pages needed by acknowledgments. SQLiteSpool now checks database utilization, journal visibility and filesystem headroom while holding the SQLite write transaction. New evidence or diagnostic rows that cross the admission line roll back. Existing rows and exact duplicate receipts remain available. Source checkpoints still advance after successful local commit only.
- External database imports previously happened when the health module loaded. Each probe now loads its own driver when invoked and returns a safe OptionalStorageDriverError if it is absent. The default package dependency declaration is a separate unresolved packaging requirement.

## Combined budget and lifecycle

Let D be configured capacity rounded down to SQLite pages. Main file max_page_count is D, including tables, indexes, and freelist. New evidence and diagnostic transactions may use at most D minus R in live pages, where R is the larger of two pages and one eighth of the page cap. The rollback-journal allowance J is 2D plus 64 KiB. The modeled combined budget is D plus J. Under BEGIN IMMEDIATE, admission checks committed-plus-proposed page count and observed journal size, and rejects if free filesystem space is less than J plus R. Concurrent spool instances therefore cannot independently commit across the same logical admission line. Another process can allocate disk after the check. Temporary transaction work and journaling can occur before a rejection, and commit can add transient journal overhead. This is conservative admission control with a modeled budget. A filesystem quota is needed for an absolute physical limit.

The actual journal mode is DELETE, with EXTRA synchronization and no WAL/shared-memory growth. SQLite temp_store is MEMORY and cache spilling is disabled for the bounded write transaction, so working set includes dirty transaction pages. There are no automatic vacuum or maintenance loops. A manual offline copy or rebuild needs additional disk capacity and is outside the spool. SQLite busy timeout remains one second for contested locks. Replay materializes a bounded page without exposing a cursor that can hold a reader open across caller processing. A separate slow SQLite reader can block commit and causes a retryable failure. An injected zero-free-space reading exercised a fail-closed rollback. Exhausting the actual host volume and forcing a power failure were outside the isolated tests.

The reserve makes room for acknowledgments and retention after ingress stops. It is neither a physical guarantee nor a proof that every allowed combination of consumer count, row size and retained acknowledgment history fits. SQLite FULL remains an explicit failure. No pending evidence is automatically deleted. A new consumer receives all still-retained evidence. Removal is explicit via unregister_empty and succeeds only when the evidence table is empty, so it cannot change eligibility of undelivered records.

## Packaging investigation and reproduction

Both the portable CPython executable and the project-local .phase061-install/Scripts/python.exe run directly. uv 0.12.7 returns Failed to query Python interpreter, Windows error 5, with both paths and a workspace-local cache. The exact failing boundary is uv's interpreter query. The underlying Windows component returning the denial was not established. No Windows security settings were changed. The isolated environment is empty and is not a verified basic installation. Its Pydantic dependency is absent.

On an authorized packaging host, open a shell in HuntAgent and verify the intended Python 3.12 executable with python -I -c "import sys; print(sys.executable)". Then run uv lock --check --offline --python PATH_TO_PYTHON to reproduce the preflight. After the optional-extra split is implemented and uv lock succeeds, verify in fresh environments with uv sync --locked --no-dev for core and uv sync --locked --no-dev --extra external-storage for the optional driver profile. The current package metadata still installs all three drivers. The extra command applies to the pending packaging split.

## Acceptance gates

| Criteria | State | Phase 07 impact |
|---|---|---|
| 1–2 | Admission headroom and reserve implemented. No physical hard quota. Coverage of the full multi-consumer acknowledgment reserve envelope remains open. | Reserve-envelope verification remains a software blocker. |
| 3–5, 9–11 | Pending evidence retained, sensor checkpoint contract preserved, locking and near-capacity recovery tested, local replay and privacy regressions retained. | No blocker identified within the tested limits. |
| 6–8 | Lazy driver behavior implemented. pyproject.toml still installs drivers and uv interpreter verification fails. Fresh minimal package install, regenerated lock and full optional install remain unverified. | Blocks the standalone lightweight packaging acceptance criteria. |
| 12–14 | See final measurements and validation below. | No separate performance threshold claimed. |
| 15 | Native collection, handle lifecycle, external storage and HUMO-001 remain production gates. | External infrastructure alone does not block engineering readiness. |

## Final qualification evidence

- Near-capacity run with a 128 KiB main-file ceiling stopped ingestion at 112 KiB, leaving 16 KiB logical reserve and 36 pending records. The reopened store acknowledged and expired all 36 under the explicit policy and committed the next record. The local reopen-through-resume interval was 13 ms. Journal budget was 320 KiB and modeled combined budget 448 KiB. See benchmarks/results/phase061-near-capacity.json.
- Three 10,000-record batches-of-64 trials, run after pytest, measured 989–1,347 durable EPS with median 1,221 EPS. Commit P50/P95/P99 medians were 52/73/82 ms. Peak working set was 38,428,672 bytes. All trials verified and replayed 10,000 records, injected one destination failure and ended with zero pending. Main file 21,549,056 bytes. Largest journal observed at ingress precommit 304,208 bytes. Maximum sampled combined size including final database size 21,549,056 bytes. The 512 MiB main-file benchmark ceiling reserved 64 MiB of logical capacity. Samples exclude commit-phase and OS-level transient allocations. See benchmarks/results/phase061-spool.jsonl.
- The Phase 06 baseline measured 4,820–4,939 EPS and P99 26–43 ms for the 10,000-record workload. The current observed append rate is lower. No controlled A/B isolated filesystem load, cache-spill policy or instrumented admission cost, so the difference cannot be attributed to one change.
- Full available pytest 267 passed, 0 failed, 0 skipped and 4 deselected. Ruff lint/format and mypy passed. Sensor config and spool status, validate, replay and delivery-status smokes passed. External driver import was not required for local operation in the existing environment.
- Offline minimal install from the workspace into .phase061-install failed before runtime dependencies because pip could not find hatchling>=1.25 in offline sources. wsl --list --quiet returned Wsl/EnumerateDistros/Service/E_ACCESSDENIED. No fresh installation, lock regeneration or external-extra package is verified. Package metadata and uv.lock remain at their existing consistent declaration rather than carrying an unverifiable change.

Phase 06 overall PARTIAL. Engineering readiness for Phase 07 NOT READY. Production readiness NOT READY. The remaining software gates are verifying the reserve under the full supported multi-consumer workload and completing the optional package split, locked resolution and fresh install. Phase 07 has not started.
