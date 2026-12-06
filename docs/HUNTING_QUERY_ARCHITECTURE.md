# Hunting query architecture

`humohunt.hunting` is an optional read-only subsystem. `model` validates Query v1 and serialization. `planner` selects finite execution strategies. `predicates` projects a fixed allowlist and applies three-valued filtering. `adapters` binds the physical spool v1 and graph v2 read contracts. `engine` owns admission, bounded execution, cancellation, provenance and cursor integrity. `templates` supplies reviewable version-one query builders.

Evidence-ID access uses the spool's unique index. Family and normalized time filters apply after the bounded sequence read because the spool lacks indexes that guarantee a bounded timestamp/family scan. Qualified entity queries resolve trusted authority to a graph node, perform bounded incoming adjacency, and join resulting evidence IDs against a separate spool snapshot. Arbitrary cross-asset joins are outside the supported plan. The intelligence path looks up one evidence reference and uses the supplied immutable intelligence generation and evaluation time.

| Source | Supported path | Snapshot and limitations |
|---|---|---|
| Evidence spool | Indexed evidence ID, sequence scan, filters and grouped counts | SQLite read transaction per page. Pagination restarts when a committed mutation is observed. Event-time coverage and native visibility are unknown. |
| Graph v2 | Indexed adjacency, qualified entity join, evidence supporting a retained finding | Independent SQLite read transaction, including edge provenance. Graph coverage and ingestion lag are unverified. |
| Detection and behavior | Graph support references when retained | Full finding history is ephemeral or externally owned. |
| Historical baselines | Graph assessment anchors when retained | Stored reference profiles do not represent assessment history. |
| Correlation | Graph supports for retained sequences | Full correlation findings are ephemeral. Greedy bounded matching omits overlapping alternatives. |
| Intelligence | One evidence lookup and a caller-supplied intelligence snapshot | Source-specific generation. Results use the local sharing policy. |

The engine owns no worker pools, database writes, collectors or network transports. An authorized Python consumer can run it against private local paths. Future hypothesis and planning components can consume typed plans and results. [Execution contract](QUERY_EXECUTION_CONTRACT.md)
