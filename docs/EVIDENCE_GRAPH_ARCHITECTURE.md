# Evidence graph architecture

Phase 11 projects normalized Evidence v1 into a local graph with a typed Python interface. `project.py` owns the finite projection matrix, `findings.py` validates analytical attachments and `store.py` owns transaction boundaries and bounded query execution. The graph is an optional consumer. Collectors and the spool operate independently, and graph commits do not change their acknowledgment semantics.

SQLite adjacency provides indexed incoming and outgoing edges, transaction-wide provenance checks and restart recovery using the standard library. An in-memory graph would require full replay on restart and an additional durable format. An external graph server would add a service and dependencies. Future graph adapters can consume the versioned, bounded export contract.

One database belongs to one externally authorized tenant. The caller supplies opaque asset, boot and account authority bindings independently of telemetry. Unavailable authority, ambiguous identifiers and privacy restrictions limit projection. Original evidence and analytical records remain with their respective owners.

- [Graph model](GRAPH_SCHEMA_SPECIFICATION.md)
- [Projection matrix](GRAPH_RELATIONSHIP_MATRIX.md)
- [Provenance](GRAPH_PROVENANCE_CONTRACT.md)
- [Persistence](GRAPH_PERSISTENCE_CONTRACT.md)
- [Queries and export](GRAPH_QUERY_CONTRACT.md)
