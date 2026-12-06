# Hunting query security model

Query and source data are treated as untrusted. Typed request validation permits a finite AST, fixed fields and a finite operation matrix. SQL statements are static and parameterized. SQLite file paths are supplied by trusted deployment configuration. Spool and graph connections open in read-only and query-only mode. The intelligence adapter calls snapshot lookup and matching through an independently authorized store. Query inputs cannot alter a source, trust policy, file or process.

Authorize the tenant and store paths before creating an engine. Provision tenant-dedicated spool files. Evidence candidates are individually checked against tenant binding and mismatches fail closed. Graph and intelligence stores require their persisted tenant bindings. Entity identity uses trusted asset/boot and account authority scopes. Hostname, username, PID and IP cannot authorize a join. This contract assumes local filesystem authorization and does not provide an external authentication service.

The projection allowlist omits raw content, command lines, paths, names, addresses, hashes and hidden source values. Privacy actions exclude the associated value from comparisons, output and counting. Enrichment export is restricted by existing sharing policy. Results still contain sensitive evidence and finding identifiers and require normal access control.

Signed cursors prevent client-selected offsets or replay across engines, query shapes or evaluation times. SQLite read transactions, per-query budgets, narrow AST typing and cooperative cancellation limit work. External transports must add their own authentication, rate limits and per-principal concurrency limits before exposing the engine.
