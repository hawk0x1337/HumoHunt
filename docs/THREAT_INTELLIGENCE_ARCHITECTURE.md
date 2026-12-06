# Threat intelligence architecture

The optional `humohunt.intelligence` package consumes qualified Evidence v1 and local intelligence pages. `ingest` bounds input, validates formats and normalizes indicators. `store` owns tenant binding, indexed assertion revisions and read snapshots. `match` extracts approved observations, evaluates validity, and issues attributed enrichments. The engine has no network client, Windows collector, graph adapter, external database or AI dependency.

Use a separate SQLite file per authorized tenant. Transactions use DELETE rollback journaling and FULL synchronization. The database binds the tenant, local source policy and resource settings at creation. A failed import leaves the previous snapshot intact. Imports do not advance evidence or sensor checkpoints. An independent sidecar can enrich replayed evidence and hand resulting assertions to an optional graph consumer.

The defaults cap pages at 65,536, retained revisions at 250,000, sources at 32, and candidate rows at 64 per lookup. A connection admits one operation at a time, with a 100 ms SQLite contention wait and cooperative 100 ms query execution budget. SQLite cache target is 2 MiB and there is no application-wide indicator cache. Limits cover the main database. Rollback journals, OS cache and filesystem overhead need separate deployment headroom. Use an OS-managed private directory and a filesystem-level cap where a hard physical quota is required.

The schema is independent of Evidence v1, graph v2 and the evidence spool. Integrity checks verify SQLite structure, row counts and retained assertion fingerprints, and do not authenticate the supplier. [Source policy](INTELLIGENCE_SOURCE_TRUST_POLICY.md)
