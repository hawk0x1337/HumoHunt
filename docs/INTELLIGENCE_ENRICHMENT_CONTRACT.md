# Evidence enrichment v1

`match(store, event, snapshot)` returns MATCH, NO_MATCH, UNKNOWN or CONFLICTED. MATCH is a qualified selector match with attribution. NO_MATCH is scoped to available qualified selectors and the selected snapshot. UNKNOWN reports missing, private, unsupported or unreliable evidence, or bounded lookup failure. Conflicts preserve each participating assertion.

Mapping v3 evidence coverage includes Sysmon network source/destination IP, Security logon source IP, Sysmon DNS query names and Sysmon process file hashes. Projection requires validated mapping, present field availability and no privacy action. The match reads neither raw telemetry nor unmapped fields. Unverified source versions follow the existing mapping's bounded support policy. Source/record UTC time is required. Domain proximity, destination infrastructure and hash equality alone establish no compromise.

The enrichment ID is derived from tenant, evidence ID, local source identity/version, object ID, revision and a fixed observation field label. It does not encode the observed value. The object carries version, qualified field, match kind, time, source provenance, references, validity, lifecycle, limitations and conflict. Separate field slots can yield separate enrichments from the same assertion. Evidence v1 stays unchanged. Export serializes bounded metadata and omits observed values and the imported selector. Stable evidence and source IDs are still sensitive under the deployment's data handling policy.

```python
from datetime import UTC, datetime
from pathlib import Path

from humohunt.intelligence.match import match
from humohunt.intelligence.model import Source
from humohunt.intelligence.store import Store


def enrich(payload, evidence):
    source = Source(id="lab-feed", version="1", upstream="lab-owner")
    now = datetime.now(UTC)
    with Store(Path("private-intelligence.sqlite"), evidence.tenant_id, (source,)) as store:
        store.import_bytes(source.id, payload, "json", now)
        return match(store, evidence, store.snapshot(now))
```

Use a trusted tenant binding in production. The optional `GraphConsumer` receives versioned attributed assertions for a sidecar export. The core creates no graph v2 edges and makes no claim of observed actor attribution or ATT&CK technique evidence.
