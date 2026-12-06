# Automated investigation architecture

Phase 16 introduces a caller-driven offline engine under `humohunt.investigation`. Evidence normalization, analytics, hypothesis generation and planning remain owned by their existing components. The engine consumes a bounded serialized Hunt Plan v1 and dispatches through Hunting Query v1. It has no sensor collection dependency and owns no worker pool, endpoint interface or remote service.

- `admission.py` resolves the current trusted grant, hypothesis revision, reader authority and source metadata. It invokes the established planner validator for exact regeneration.
- `engine.py` bounds parsing and active execution, schedules canonical steps, checks authorization before dispatch, and accounts for outcomes. A caller may validate a plan without executing it.
- `provenance.py` validates query envelopes and projects a reference-only evidence ledger.
- `model.py` defines the execution policy, state transitions and versioned report. Runtime diagnostics travel on the submission receipt.

The adapter owns the trusted context and local reader lifetimes. The engine owns per-invocation state. Operators can archive sanitized reports independently of the evidence spool. [Execution contract](INVESTIGATION_EXECUTION_CONTRACT.md) · [State machine](INVESTIGATION_STATE_MACHINE.md)
