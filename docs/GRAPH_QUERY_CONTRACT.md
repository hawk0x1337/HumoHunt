# Graph query and export contract

Use `lookup` for an opaque node ID, `provenance` for an edge evidence ID, and `traverse` for indexed incoming, outgoing or bidirectional adjacency. Depth one returns direct neighbors. Incoming finding traversal retrieves supports. An evidence-to-finding traversal from an entity yields associated findings. Direction, relationship filter and UTC `since` inclusive / `until` exclusive bounds support timeline extraction. For a single root and direction, indexed adjacency is ordered by observation time with a deterministic tie-breaker. Multi-hop output is breadth-first discovery order. Use `target` to discover one bounded path. No arbitrary SQL or executable user queries are accepted.

Query budgets cover depth, discovered nodes, examined edges (including filtered rows), returned edges and execution time. Defaults are depth 2, 128 nodes, 256 examined edges, 128 returned edges and 100 ms. SQLite progress interruption supplements cooperative checks. A lock wait or uninterruptible OS operation can extend wall time; this is a work budget, with one active query per connection. Check `incomplete` and `reason` before interpreting an empty or partial result. A completed graph traversal concerns retained records only.

An independent consumer can export an authorized bounded result as canonical JSON. Feed the existing externally verified authority rather than deriving asset identity from the event's hostname.

```python
from dataclasses import asdict
from pathlib import Path

from humohunt.context.entities import Authority
from humohunt.data.model import NormalizedEvent
from humohunt.graph.model import NodeKind, QueryLimits, canonical
from humohunt.graph.project import reference_node
from humohunt.graph.store import Graph


def neighborhood(payload: bytes, path: Path, authority: Authority) -> str:
    evidence = NormalizedEvent.model_validate_json(payload)
    node_id = reference_node(authority.tenant, NodeKind.EVIDENCE, evidence.event_id).id
    with Graph(path, authority.tenant) as graph:
        graph.ingest(evidence, authority)
        result = graph.traverse(node_id, limits=QueryLimits(depth=1))
        return canonical(asdict(result))
```

The graph package imports no Windows collector or external database adapter. There is no active graph worker, cache service or external dependency to provision for the Lightweight Sensor profile.
