# ADR-0002: Storage split — ClickHouse, Neo4j, Postgres

> **2026-11-28:** the graph-database choice is reopened in ADR-0015 (on-prem licensing, HA,
> multi-tenancy, project activity). Until the owner decides, the graph layer is not developed.

- Status: Accepted (2026-11-28)

## Context
Three access patterns with different needs: (1) scanning and aggregating billions of events
(stacking, long-tail, time series); (2) multi-hop entity traversal (user → host → process →
connection → domain) for pivoting and attack paths; (3) transactional state — cases,
hypotheses, findings, approvals, and the append-only audit log.

## Decision
| Store | Holds | Notes |
|---|---|---|
| ClickHouse 24.8 (LTS) | normalized telemetry | one MergeTree table per OCSF class, `PARTITION BY (tenant_id, toDate(time))`, TTL per tenant retention |
| Neo4j 5.26 Community | entities and relationships | every edge carries the evidence IDs (ClickHouse row keys) it was derived from; no edge without provenance |
| Postgres 16 | cases, hypotheses, findings, rules, audit | audit table is append-only (ADR-0006) |

Access control: agents connect with dedicated **read-only** users to ClickHouse and Neo4j;
only ingestion has write access to telemetry. Read-only users and schemas are created in
Phase 1 (Phase 0 only starts the services and proves connectivity).

## Consequences
- Three systems to operate; justified by workload shape. Compose provides all three for dev/CI.
- Neo4j Community is GPLv3: fine for internal use; distribution to customers requires a
  licensing review (decision recorded by project owner, 2026-11-28).
- Cross-store consistency is by reference (evidence IDs), not transactions; graph is rebuildable
  from ClickHouse.

## Alternatives
- Postgres-only (with recursive CTEs): simpler ops, weak for large scans and deep traversal.
- Elasticsearch/OpenSearch for telemetry: good search, weaker for heavy aggregation and costlier.
- Memgraph instead of Neo4j: Cypher-compatible, BSL license, smaller ecosystem.
