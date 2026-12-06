# Investigation execution contract

Use one engine per local admission boundary. Construct its resolver from an independently authenticated local caller and a tenant-bound grant registry, hypothesis store and Query v1 reader. The callable must be bounded, synchronous and thread-safe if shared. Return None when the caller is unauthorized. Resolve intelligence through a local store. Set its SourceView revision using intelligence_revision(snapshot) and its evaluation time from the same snapshot.

```python
from threading import Event

from humohunt.investigation.admission import Resolve
from humohunt.investigation.engine import Engine, Submission


def investigate(resolve_trusted: Resolve, plan_bytes: bytes, cancel: Event) -> Submission:
    engine = Engine(resolve_trusted)
    return engine.submit(plan_bytes, cancel=cancel)
```

A long-lived adapter should reuse the Engine across submissions. Engine.validate checks admission and returns a validated receipt. Engine.submit validates and runs. Engine.recover validates and restarts from the original plan bytes. A cooperative cancellation signal can be set by the caller while the run is active. The submission receipt exposes the state and ledger. Engine.diagnostics exposes counters for active, accepted, deferred and rejected work.

The scheduler follows the planner's canonical topological order. A conditional intelligence step requires the exact retained evidence ID from a complete prerequisite query. The execution path uses the Query v1 resource profile, clipped by remaining scan, return, step and investigation time budgets. Paging stops at the declared bounds. A changed or invalid cursor terminates the step with a recorded gap. Source contention or stale capabilities can return a deferred or waiting receipt. A waiting report can request replanning by its caller. Query retries, cursor restarts and in-run plan regeneration have a budget of zero. New fallback queries and opaque-identity expansion require a newly qualified plan and trusted submission.

The event and SQLite progress handlers provide cooperative execution limits. A lock wait or blocking trusted resolver can outlast a deadline. Source snapshots are independent. Retention, capture coverage, graph lag and intelligence sharing limitations remain visible. [Query contract](QUERY_EXECUTION_CONTRACT.md)

For Phase 16.1 durable execution, pass a local Journal to Engine. Recovery requires the original plan bytes and current authorization. A source-binding change can trigger one independently validated replacement plan over eligible original steps and remaining reservations. [Phase 16.1 qualification](PHASE_16_QUALIFICATION.md)

Phase 16.2 permits one stale-cursor restart for the generated retained-ID subset step under the existing attempt ceiling and remaining scan, return and time budgets. Durable mode checkpoints each dispatched page. Snapshot origins are retained independently and subset observations leave wider source coverage unresolved. [Final investigation qualification](PHASE_16_FINALIZATION.md)
