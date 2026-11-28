# ADR-0010: Policy Engine — Open Policy Agent (Rego)

- Status: Accepted (2026-11-28, project owner)
- Implements: SPEC 1.1.3, threats T7, T8

## Context
Every tool call by an agent must be authorized against: the initiating user's rights, tenant,
autonomy level (L0–L3), remaining budget, and data scope. Default deny. Decisions must be
auditable and the policies testable independently of application code.

Options: OPA (Rego) and Cedar.

## Decision
Use **Open Policy Agent** as a separate service:
- Runs as its own container in compose (`openpolicyagent/opa`, version pinned in Phase 3),
  serving its REST data API; HuntAgent queries a single decision document per tool call with an
  `input` containing `{principal, tenant_id, autonomy_level, tool, arguments_summary, budget}`.
- Policies live in `policy/` in this repo, written in Rego with `default allow := false`, and are
  unit-tested with `opa test` in CI. Every rule has positive and negative tests.
- **Fail closed:** OPA unreachable, timeout, malformed answer or missing `allow` ⇒ deny. The
  client never caches an `allow` across calls with different input.
- The decision (allow/deny, policy bundle revision, reasons) is written to the audit log
  (ADR-0006) for every call, including denials.
- Policy changes go through code review and CI like code; production loads a versioned bundle.

Exact OPA API paths, response shape and the Rego syntax version are confirmed against the OPA
documentation for the pinned version when implementing (Phase 3), not assumed here.

## Consequences
- One extra service; network hop per tool call (local, sub-millisecond to low-ms range expected,
  to be measured in Phase 3).
- Policies are language-independent and reviewable by security staff without reading Python.

## Alternatives
- **Cedar**: formally analyzable, clean authorization model, but at decision time the Python
  integration options appeared to be community bindings rather than an official SDK (to be
  re-checked if this ADR is revisited). Smaller ecosystem for general-purpose policy (budgets,
  query shapes).
- **In-code checks**: rejected — not independently testable/auditable, easy to bypass by
  adding a new code path.
