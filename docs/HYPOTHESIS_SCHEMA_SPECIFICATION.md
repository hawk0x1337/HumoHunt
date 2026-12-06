# Hypothesis v1 schema

A candidate includes schema version, stable ID, profile, template ID/version, generation policy version, tenant, opaque asset or boot scope, half-open investigation bounds and a code-owned testable proposition. Supporting evidence IDs and analytical finding IDs remain separate. Opposing reviewed baseline context carries its own evidence references. Additional requirement references report qualified observations in the scope without asserting a causal relation.

Candidate IDs derive from tenant, authority-resolved scope, fixed template semantics, policy, activation subtype, time window and explicit objective provenance. The investigation window begins one hour before the anchor's bucket and ends at the bucket boundary. The engine groups records only for an equivalent proposition in that scope and window. Correlation rule and qualified entity subtypes remain separate, including distinct accounts on the same asset. Behavior and baseline separate by feature. Intelligence groups by evidence ID and public observation field. Candidate updates retain the ID and advance the revision.

Serialization emits fixed text, qualifiers, limited identifiers and supported Query v1 requests. It omits raw commands, source contents, account names, IPs, indicators and analyst-provided rationale strings. ATT&CK references are limited to the verified existing log-clearing rule association. The association remains local detection context.

```python
from datetime import datetime

from humohunt.context.entities import Authority
from humohunt.hunting.model import Capability
from humohunt.hypothesis.engine import Engine
from humohunt.hypothesis.grounding import Inputs
from humohunt.hypothesis.model import serialize


def generate(
    authority: Authority, inputs: Inputs, evaluated: datetime, coverage: tuple[Capability, ...]
) -> tuple[str, ...]:
    engine = Engine(authority.tenant, capabilities=coverage)
    return tuple(
        serialize(item) for item in engine.generate(authority, inputs, evaluated).hypotheses
    )
```

Keep the engine alive when maintaining lifecycle state. Result and evidence identifiers remain subject to deployment access control.
