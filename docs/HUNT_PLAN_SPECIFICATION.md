# Hunt Plan v1

A plan binds the Hypothesis v1 ID/revision, planning-policy version, tenant, trusted entity digest, authorization digest, code-owned objective description, evaluation and expiry times, and the authorized hypothesis time window. Objective rows separately identify already verified evidence, expected context, and unresolved gaps. They include only verified retained bindings. Independently verified contrary evidence and fixed benign explanation categories are separate fields.

Each step has a stable ID, investigation purpose, Query v1 request, lowered Query v1 budget, resource reservation, source requirements, expected output type, dependencies and typed preconditions. Success is evaluated by a future executor against the expected output and condition contract. An incomplete or failed parent records a gap and prevents its dependent step. The sole supported dependent operation is a pinned, authorized intelligence lookup after a complete indexed check returns the same retained evidence ID. Root steps still require current authorization and remaining budgets.

The validator rejects duplicate step IDs, missing dependencies, cycles, malformed conditions, noncanonical topological order, invalid source constraints and inconsistent reservations. Ready steps are sorted by score, then step ID among currently eligible nodes. The plan identifier is a SHA-256 digest of deterministic plan content. It is an integrity identifier. Authorization is independently revalidated, including exact regeneration of the proposed plan.

```python
from datetime import datetime

from humohunt.hunt_planner.engine import Planner
from humohunt.hunt_planner.model import Authorization, SourceView, canonical
from humohunt.hunting.model import Capability
from humohunt.hypothesis.model import Hypothesis

def propose(
    hypothesis: Hypothesis,
    authorization: Authorization,
    now: datetime,
    capabilities: tuple[Capability, ...],
    views: tuple[SourceView, ...] = (),
) -> str | None:
    result = Planner().generate(hypothesis, authorization, now, capabilities, views)
    return canonical(result.plan) if result.plan is not None else None
```

Keep plan values in the authorized caller. `retrieve` looks up a step in that value. The Phase 16 executor must independently enforce the authorization, query shape, bound sources, result conditions and remaining budgets.
