# Investigation state machine

An accepted run transitions CREATED > VALIDATED > RUNNING. Validation-only calls return VALIDATED. RUNNING may finish as COMPLETED, PARTIAL, WAITING_FOR_SOURCE, BUDGET_EXHAUSTED, CANCELLED, FAILED, INVALIDATED or EXPIRED. Those outcomes are terminal for the invocation. An admission refusal returns an explicit rejected or deferred receipt before dispatch. A completed report can still carry an unresolved hypothesis assessment.

The engine holds per-invocation state in memory and suppresses duplicate active plan IDs. The caller owns report retention, storage admission and access. A process exit can discard active progress. Recovery takes the original immutable plan bytes and freshly resolves authorization, source views and hypothesis revision before replay. Replaying may repeat read-only queries against different source boundaries. Report persistence and interrupted-step resumption need an independent durable journal contract. Crash-commit semantics are inapplicable to this implementation.

Phase 16.1 adds an optional durable recovery mode with committed step boundaries and charged interrupted attempts. [Phase 16.1 qualification](PHASE_16_QUALIFICATION.md)
