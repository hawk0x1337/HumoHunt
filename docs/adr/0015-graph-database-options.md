# ADR-0015: Graph database — options for on-prem delivery

- Status: **Proposed — decision by the project owner.** Until decided, the graph layer is not
  developed further (ADR-0002's Neo4j Community choice is on hold for the graph layer).
- Date: 2026-11-28. All facts checked on that date; licenses change — re-verify before deciding.
- Method: facts were collected from primary sources (repository LICENSE files, GitHub API, vendor
  documentation) by a research subagent; the decisive ones were re-checked directly (marked ✔).
  Anything not verified is labelled **UNVERIFIED**. This is not legal advice.

## Why this is revisited
ADR-0002 chose Neo4j Community. The product may be **installed on-prem at customers**, which makes
the license of whatever we ship decisive, together with HA, multi-tenancy (SPEC §6) and project health.

## Criteria
1. License when shipping inside a commercial on-prem product.
2. HA / clustering in the edition we would ship.
3. Multi-tenancy (separate databases, per-database access control).
4. Performance of hunting queries (multi-hop pivots, variable-length paths, attack paths).
5. Maturity (production releases, query language, ecosystem).
6. Project activity: archived or not, latest release, who maintains it. An abandoned candidate is
   dropped with evidence.

## Candidates

| Candidate | License (self-hosted) | On-prem shipping | HA / cluster | Multi-tenancy | Query language | Activity (2026-11-28) |
|---|---|---|---|---|---|---|
| **Neo4j Community** | GPLv3 ✔ (repo LICENSE; a commercial agreement supersedes GPL) | Copyleft obligations when distributed — **legal review** | No — single instance; clustering is Enterprise | One standard database; RBAC is Enterprise | Cypher, variable-length & shortest paths | Active; tag 2026.10.2; Neo4j Sweden AB |
| **Neo4j Enterprise** | Commercial (Neo4j Software Agreement / OEM license) | Requires commercial/OEM agreement | Yes | Many databases, RBAC, LDAP | Cypher | as above |
| **Apache AGE** (PostgreSQL extension) | Apache-2.0 ✔ | Permissive (attribution/NOTICE) | Inherits PostgreSQL HA — UNVERIFIED in detail | Inherits PostgreSQL databases/schemas/roles — UNVERIFIED in detail | Cypher inside SQL (openCypher coverage UNVERIFIED) | Active (push 2026-11-23 ✔); **only release candidates published** (e.g. PG15/v1.8.0-rc0); ASF |
| **JanusGraph** | Apache-2.0 | Permissive | Via storage backend (e.g. Cassandra); not built-in | No built-in multi-tenancy/authorization found | Gremlin (TinkerPop) | Active; v1.2.0 (2026-10-25) |
| **Dgraph** | Apache-2.0 | Permissive | Distributed (Raft) — docs UNVERIFIED | UNVERIFIED | DQL / GraphQL (not Cypher) | Active; v25.5.1 (2026-10-22); **owner changed: Istari Digital acquired it Oct 2025** |
| **Memgraph** | Community: BSL 1.1 with an additional-use grant ✔; Enterprise: proprietary | **Not allowed** to embed/distribute to third parties under BSL ✔ → OEM license | Enterprise only | Enterprise only | Cypher, BFS/weighted shortest paths | Active; v3.14.0 (2026-10-21). Note: the BSL "Change Date" is printed as `2030-21-10` (malformed) ✔ |
| **ArangoDB** | BSL 1.1 since 3.12 (was Apache-2.0) | Distributing CE with your software not allowed since 3.12; commercial license also above 100 GiB | UNVERIFIED for CE | UNVERIFIED | AQL | Active; tag v3.12.14 |
| **FalkorDB** | SSPL-1.0 or AGPL-3.0 (licensee's choice) | Strong copyleft — **legal review / commercial license** | Redis-style replication + Sentinel/cluster | No per-graph RBAC found | openCypher + extensions | Active; v6.2.1 (2026-11-24) |
| **TigerGraph Community** | Proprietary, free | Redistribution not addressed — **legal review** | No (single server) | Limited | GSQL | Closed source |
| **PuppyGraph** | Proprietary | Not addressed | Developer edition single node | Single-instance tenancy | Gremlin / Cypher (query engine over other stores, not a store) | Closed source |
| **NebulaGraph** (OSS) | Apache-2.0 | Permissive | Distributed by design | Graph spaces + built-in roles, no custom roles | nGQL | **Stagnant**: latest release v3.8.0 on 2024-05-17; push 2026-09-08 ✔; new features ship as Enterprise/Cloud 5.x |
| **Kùzu** | MIT | — | — | — | Cypher | **Archived 2025-10-10** ✔ |

## Dropped (with evidence)
- **Kùzu** — repository archived on 2025-10-10 (`archived: true` in the GitHub API, README announces
  the archive); vendor site no longer resolves.
- **NebulaGraph OSS** — no release for ~2.5 years while development moved to the commercial 5.x line.
  Not archived; dropped as a dependency risk unless the owner wants to evaluate NebulaGraph Enterprise.
- **TigerGraph Community, PuppyGraph** — proprietary free editions without HA/multi-tenancy and
  without published redistribution terms.

## Observations (for the owner's decision)
- **No permissively licensed candidate is both mature and complete:** Apache AGE publishes only
  release candidates; JanusGraph needs a separate distributed storage backend and has no built-in
  authorization; Dgraph changed owner in 2025 and does not speak Cypher.
- **Mature + complete options need a commercial/OEM agreement:** Neo4j Enterprise or Memgraph
  Enterprise/OEM. Neo4j Community lacks clustering and multi-database regardless of license.
- **Copyleft / source-available** options (Neo4j Community GPLv3, FalkorDB SSPL/AGPL, ArangoDB and
  Memgraph BSL) require legal review before any customer delivery.
- **Performance:** independent audited LDBC SNB results exist, but none of the shortlisted candidates
  appear there (listed: Galaxybase, GraphScope Flex, TuGraph, TigerGraph, others). Vendor benchmarks
  (e.g. Memgraph "benchgraph") are self-reported and could not be read (UNVERIFIED). Proposal: once
  the owner shortlists 2–3 options, benchmark **our** hunting queries (k-hop pivot from a host,
  logon-chain paths, process-tree ancestry, attack path to Tier 0) on the same haystack data in
  increment 1E.

## Decision options
| Option | Summary | Main cost / risk |
|---|---|---|
| A | Neo4j Enterprise (OEM agreement) | License cost; vendor dependency |
| B | Apache AGE on our existing Postgres | Maturity (RC-only releases), performance unproven for deep traversals |
| C | Memgraph Enterprise/OEM | License cost; smaller ecosystem |
| D | JanusGraph + Cassandra | Operational weight; Gremlin; build authorization ourselves |
| E | Keep Neo4j Community for internal use only, decide before first customer delivery | Defers the decision; no HA/multi-tenancy meanwhile |

## Sources (opened 2026-11-28)
GitHub API: `repos/{neo4j/neo4j, JanusGraph/janusgraph, vesoft-inc/nebula, arangodb/arangodb,
memgraph/memgraph, kuzudb/kuzu, FalkorDB/FalkorDB, dgraph-io/dgraph, apache/age, tigergraph/ecosys}`
(+ `/releases/latest`, `/tags`). LICENSE files:
raw.githubusercontent.com/neo4j/neo4j/dev/LICENSE.txt ·
.../arangodb/arangodb/devel/LICENSE · .../memgraph/memgraph/master/LICENSE ·
.../memgraph/memgraph/master/licenses/BSL.txt · .../FalkorDB/FalkorDB/main/LICENSE ·
.../JanusGraph/janusgraph/master/LICENSE.txt · .../vesoft-inc/nebula/master/LICENSE ·
.../dgraph-io/dgraph/main/LICENSE.txt · .../apache/age/master/LICENSE.
Vendor pages: https://neo4j.com/licensing/ ·
https://neo4j.com/docs/operations-manual/current/introduction/ ·
https://neo4j.com/docs/operations-manual/current/clustering/introduction/ ·
https://memgraph.com/docs/clustering/high-availability ·
https://memgraph.com/docs/database-management/multi-tenancy ·
https://arango.ai/blog/update-evolving-arangodbs-licensing-model-for-a-sustainable-future ·
https://docs.falkordb.com/ · https://docs.nebula-graph.io/3.8.0/ · https://docs.janusgraph.org/ ·
https://age.apache.org/ · https://www.tigergraph.com/community-edition/ ·
https://www.puppygraph.com/pricing · https://discuss.dgraph.io/t/dgraph-welcome-to-istari/20021 ·
https://github.com/kuzudb/kuzu · https://ldbcouncil.org/benchmarks/snb/interactive/ ·
https://ldbcouncil.org/benchmarks/snb/bi/
