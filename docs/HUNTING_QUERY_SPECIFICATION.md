# Hunting Query v1

Send one bounded UTF-8 JSON object. Unknown keys, duplicate keys, excessive depth, type mismatches and unsupported operation combinations are rejected.

```json
{
  "schema_version": 1,
  "operation": "evidence",
  "family": "windows.sysmon",
  "since": "2026-01-01T00:00:00Z",
  "until": "2026-01-02T00:00:00Z",
  "where": {
    "op": "and",
    "args": [
      {"op": "eq", "field": "code", "value": 3},
      {"op": "in", "field": "dst_port", "values": [80, 443]}
    ]
  },
  "order": "asc",
  "page_size": 50
}
```

- `evidence` supports one indexed evidence ID or a bounded sequence scan. The order is ascending or descending spool sequence. Dates are timezone-aware and paired, with inclusive start and exclusive end. Temporal scope evaluates retained normalized timestamps and marks uncertain candidate time explicitly.
- `aggregate` counts matching observations by one allowlisted field value. A group with unavailable evidence is excluded and contributes to the unknown count. The result identifies incomplete aggregation and has no cursor.
- `entity` takes an asset, boot, account SID or process GUID selector. Asset and boot come from the supplied trusted authority. Account authority and process boot/asset bindings use the existing identity resolver.
- `graph` uses an opaque graph root ID with incoming, outgoing or bidirectional adjacency and a bounded depth. An optional fixed relationship filter selects parent, process access, network, file or association edges.
- `finding` uses a supported graph finding kind and identifier to return retained provenance links. Full analytical payload availability is reported separately.
- `intelligence` uses a single evidence ID and a supplied intelligence snapshot. Shareable attributed references are returned in fixed fields.

Predicates allow `eq`, `ne`, `lt`, `le`, `gt`, `ge`, `in`, `exists`, `and`, `or`, and `not`. Numeric operators require bounded integers. Family operands use the two supported source families. The allowed fields are family, event code, OCSF class and activity IDs, Sysmon destination port and Security logon type. Membership admits at most 16 operands.

Version-one templates provide process history (Sysmon 1 and Security 4688), process ancestry (qualified parent edges), network activity (Sysmon 3), authentication (Security 4624/4625), process access (Sysmon 10), log clearing (Security 1102), file creation (Sysmon 11), graph-supported behavioral/correlation references, intelligence lookup, and evidence supporting findings. Each template inherits the corresponding source retention, availability and visibility limits. [Visibility contract](QUERY_VISIBILITY_CONTRACT.md)
