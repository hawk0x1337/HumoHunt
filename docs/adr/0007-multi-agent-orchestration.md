# ADR-0007: Deterministic orchestrator with typed agents and a mandatory Verifier

- Status: Accepted (2026-11-28)

## Context
Agents: Orchestrator, Hypothesis, Query, Analyst, Verifier/Critic, Detection Engineer, Reporter.
Free-form agent-to-agent chat is hard to audit, budget and test.

## Decision
- The **Orchestrator is code**, not an LLM: an explicit state machine
  (`hypothesize → plan_queries → validate_queries → execute → analyze → verify → (pivot | conclude)
  → detect → report`) with budgets (tokens, time, queries, depth) checked at every transition.
- Each agent is a function with a typed input and a Pydantic output model; outputs are stored
  and audited. Agents never call each other directly.
- Every `Claim` carries `evidence_ids` that must resolve to stored query results.
- The **Verifier is a mandatory node**: it (1) mechanically checks every cited ID exists and
  supports the claim's entities/time range, (2) attempts refutation (benign explanations,
  missing telemetry). Unverified claims are dropped from the report, not softened.
- Query Agent output goes through static validation (read-only, syntax, cost estimate, time
  bounds) before execution; rejected queries are fed back with the reason.

## Consequences
- Predictable, replayable hunts; each step is unit-testable with fixed inputs.
- Less "emergent" behaviour than free agent chat — intended.
