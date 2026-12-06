# Hunting result v1

Each result contains a stable query hash, query and plan versions, tenant scope, evaluation time, source capabilities and available snapshot references. The hash incorporates normalized query shape and resolved scope for entity queries. Spool and graph revisions are connection-local. They are observational snapshot references rather than globally transferable tokens. Intelligence uses a source generation and explicit evaluation time.

Evidence observations expose identifiers, qualified safe fields, field availability, normalized timestamp and basis, and mapping version. Graph links expose directed relationship, inference class, evidence reference, stage, and available provenance. Finding lookups include the retained identifier and supporting links. Intelligence lookups include only shareable attribution identifiers and status. The result contains no original payload and makes no probabilistic threat or causality claim.

Runtime diagnostics expose scanned records, unknown predicates, adapter operations, elapsed time and time to first admitted item. Time to first item is an internal processing measure. Bounded results or pages are sent after evaluation. Use `serialize(result, logical=True)` to drop timing, adapter-operation counts and the session cursor for deterministic logical comparison on equivalent supported snapshots.

```python
from datetime import UTC, datetime
from pathlib import Path

from humohunt.context.entities import Authority
from humohunt.hunting.adapters import SpoolReader
from humohunt.hunting.engine import Engine
from humohunt.hunting.model import load_query, serialize


def query_evidence(path: Path, authority: Authority, request: bytes) -> str:
    source = SpoolReader(path, authority.tenant)
    try:
        result = Engine(authority, source).execute(load_query(request), datetime.now(UTC))
        return serialize(result)
    finally:
        source.close()
```

Use a trusted tenant-bound path. Maintain the same engine and evaluation time for a continuation.
