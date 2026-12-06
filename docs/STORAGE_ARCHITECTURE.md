# Storage Architecture

Phase 06 adds a local SQLite spool and vendor-neutral EvidenceStore protocol. Existing ClickHouse, PostgreSQL and Neo4j modules are connectivity probes. They perform bounded read-only checks and do not implement evidence persistence, transactions or replay. The spool requires only the Python standard-library SQLite module and the Evidence v1 model. It does not import native Windows, external database clients, HAWK or an AI provider. The existing distribution still declares the three external driver packages. A packaging split was attempted and reverted when uv lock verification could not access the interpreter. This is a packaging gap independent of local runtime operation.

## ADR

SQLite provides a rollback journal, atomic batches, stable commit sequence, uniqueness constraints and concurrent-process locking without a custom parser or recovery engine. A segmented append-only journal offers predictable sequential writes and segment quotas but would require custom handling for truncated records, indexes, acknowledgments and retention. Existing network probes provide no local persistence. SQLite is the only Phase 06 storage implementation.

One serialized SQLite connection per spool object, no internal worker and a one-second SQLite busy timeout. Multiple processes use SQLite locking and must agree on the persisted capacity. Deploy one sensor owner per spool/channel checkpoint. The main database quota is configured in bytes, rounded down to page size. DELETE-journal rollback storage is additional and must be budgeted on the same local filesystem. The implementation does not enforce a combined filesystem quota. Production should provision headroom for transactions and acknowledgment writes, and monitor application capacity and filesystem space separately.

Application ID, format version, capacity and spool identity are persisted. Open rejects foreign/nonmatching formats, inconsistent capacities and invalid instance metadata. The application does not migrate versions automatically. Keep the spool in an operator-provisioned private local directory with restrictive ACLs before creating files. File confidentiality inherits the directory/host security configuration.

Storage, replay and delivery inspection use python -m humohunt.storage with status, validate, replay or delivery-status. Inspection requires an existing file. Use the same capacity argument used when creating the spool. The status output reports database bytes, reclaimed pages as remaining capacity, persisted counts, diagnostic counts and optional consumer acknowledgment and pending-age counters.

## CLI examples

Choose an existing private state directory. The spool file may be new. The sensor associates channel bookmarks with the spool instance ID.

    python -m humohunt.sensor collect --channel Security --state-dir .sensor-state --spool .sensor-state/evidence.sqlite
    python -m humohunt.storage status .sensor-state/evidence.sqlite
    python -m humohunt.storage validate .sensor-state/evidence.sqlite
    python -m humohunt.storage replay .sensor-state/evidence.sqlite --after 0 --limit 32
    python -m humohunt.storage delivery-status .sensor-state/evidence.sqlite --consumer reference

Register consumer IDs through the storage API before querying delivery status. Replay writes sanitized evidence to stdout. Protect that output according to the selected privacy mode.
Phase 06.1 adds modeled combined storage admission and logical acknowledgment reserve. The qualification report supersedes earlier statements about the absence of headroom.
Phase 06.2 charges acknowledgment space for up to eight consumers, even before they register. See PHASE_06_FINALIZATION.md for validated limits and deployment-level quota instructions.
