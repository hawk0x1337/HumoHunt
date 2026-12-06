# Entity Context Architecture

The historical context module consumes normalized Evidence v1 and Phase 08 feature extraction. It runs without the sensor, external drivers, an AI service, or HAWK. Phase 07 detection and the Phase 08 in-memory observation engine remain independent.

An outer application supplies authenticated routing scope. A tenant comes from that authority. Asset and boot IDs are opaque identifiers established outside telemetry. Accounts require an authority-scoped SID, and process observations require a valid ProcessGuid plus asset and boot. PID, username and hostname do not establish identity. A destination is a scoped observation consisting of asset, protocol, IP and port. It does not establish an enduring remote asset. The baseline store hashes the scoped entity key and never exports the input identifier tuple into its tables. Hashing does not guarantee anonymity.

Typed controls include resolve, observe, snapshot, promote, reset, expire and diagnostics. The caller must enforce tenant authorization and route observations to the entity they actually concern. An evidence tenant mismatch is rejected before durable update. A tenant-specific query returns only that tenant's profile count. Database allocation bytes are instance-wide and belong in local administrative diagnostics.

SQLite reads the one relevant profile per operation. There is no application cache of inactive profiles. This lets a caller reactivate previously observed context after restart without allocating a Phase 08 active scope. A short-lived operation can access one bounded record. New entities are rejected when the profile cap is reached. Explicit tenant retention recovers capacity in bounded batches. The Phase 08 high-cardinality policy intentionally saturates at its active-state cap. Historical persistence reduces memory pressure for inactive profiles and does not eliminate admission limits or guarantee high-cardinality coverage.

The context CLI reports diagnostics for an existing default-config store. It does not accept raw telemetry.

```python
from pathlib import Path
from humohunt.behavior.features import FeatureKind
from humohunt.context.entities import Authority, resolve
from humohunt.context.store import BaselineStore

entity = resolve(Authority("approved-tenant", asset="approved-asset"), "asset")
if entity is not None:
    with BaselineStore(Path("private-context.sqlite")) as store:
        result = store.observe(
            entity, FeatureKind.EXECUTION, closed_window_start, normalized_window
        )
        print(result.kind, result.decision)
```
