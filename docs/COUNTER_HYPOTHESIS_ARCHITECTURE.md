# Counter-hypothesis architecture

The Phase 17 module consumes an authorized Hunt Plan v1 and the original Investigation Report v1 retrieved by a trusted local adapter. A fixed catalog emits three alternatives alongside the original proposition for each of the ten Hypothesis v1 profiles. Its comparison policy binds propositions to qualified observations and independently reviewed discriminators. The module owns neither query adapters nor workers. The Lightweight Sensor never imports it.

Engine.assess is the typed admission and retrieval surface. It bounds and parses plan bytes, checks current scope through the existing investigation authorization boundary, and retrieves the matching terminal receipt. The Read adapter must retrieve the actual receipt from trusted local execution or an authenticated journal. It also owns the authorization and semantic validation of independent reviews. Forwarding a caller-supplied receipt or review through this adapter breaks the trust boundary.

Follow-up is opt-in. The existing planner regenerates a candidate against current source views. Every executable requirement must be a prioritized unresolved discriminator, and the candidate must preserve the original authorization digest, tenant, entity and half-open window. Original reservations plus the candidate fit the existing planner limits. The configured attempt ceiling accounts for prior attempts. One reservation is consumed before dispatch. The existing Investigation Engine independently admits and runs the candidate, rechecking the original grant and expiry throughout. Observations from the new receipt remain nondiscriminating until independently reviewed.

A configured Investigation Journal consumes and persists the single continuation token on the original terminal checkpoint. The memory-only adapter retains a bounded process-local set of used tokens. A multi-owner adapter needs a shared atomic reservation authority. Assessment results are returned synchronously as immutable reports. The caller owns their retention and retrieval authorization.

```python
from humohunt.counter_hypothesis.engine import Engine, Read
from humohunt.investigation.admission import Resolve


def compare(resolve: Resolve, read: Read, admitted_plan: bytes) -> str | None:
    outcome = Engine(resolve, read).assess(admitted_plan)
    return outcome.report.export() if outcome.report else None
```

For a durable follow-up, reuse a long-lived Engine configured with the same local Journal that holds the original checkpoint. Invoke assess with follow_up=True under current trusted authorization.
