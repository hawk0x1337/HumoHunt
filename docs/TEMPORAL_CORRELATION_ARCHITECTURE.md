# Temporal Correlation Architecture

The temporal engine consumes Evidence v1 / mapping v3 and optional typed Phase 07 detection and Phase 08 behavioral findings. No collector, external database, AI provider or vendor connector is required. The input boundary is already-sanitized normalized evidence. Authenticated tenant and opaque asset scopes come from the caller. Trust control and cross-asset joins are outside this module.

Rules are validated and indexed by event family. An admitted raw event is reduced to its opaque references, qualified time, applicable rule IDs, entity join digests and necessary boolean qualifiers before it enters the heap. No raw command line, IP, SID, username, hostname or event projection is retained. Process joins require a qualified ProcessGuid and caller-established boot scope. Process-access joins use the target process. Account joins use an authority-scoped target SID and stay asset-local. An asset-only rule claims co-observation on one asset, not a shared process or causal relation.

Partial state stores one greedy chain per rule and qualified scope. New first-stage occurrences during the existing chain can be suppressed, with an explicit counter. Stage references, reorder depth, duplicate keys, scopes, total partials and per-rule partials are bounded. A deadline heap expires chains incrementally and compacts stale entries at twice the partial cap. Active state is never evicted to admit another scope. Cap rejections and incomplete replay endings are explicit. This policy trades exhaustive overlap enumeration for predictable work and memory.

```python
from pathlib import Path
from humohunt.context.entities import Authority
from humohunt.correlation.engine import Correlator
from humohunt.correlation.rules import load_rules

engine = Correlator(load_rules(Path("src/humohunt/correlation/starter-v1.json")))
scope = Authority("tenant", "asset", "boot", "account-authority")
for event in normalized_events:
    handle(engine.push(event, scope))
handle(engine.finish())
```

CLI: python -m humohunt.correlation evidence.ndjson --tenant TENANT --asset ASSET --boot BOOT. One trusted scope per file, a 1 MiB line cap, and versioned findings. Typed callers can attach analytics and supply different trusted scopes per record. The CLI consumes evidence-only rules unless a downstream caller supplies analytical references through the typed API.
