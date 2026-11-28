# ADR-0005: Pluggable read-only connector interface (MCP-compatible)

- Status: Accepted (2026-11-28)

## Context
New data sources (Splunk, Sentinel, Elastic, EDR APIs) must be added without changing the core.

## Decision
- A `Connector` protocol with a declared capability manifest (data classes it can return,
  query languages, limits) and read-only operations only (`search`, `get_entity`, `health`).
- Each tool exposed to agents is described by a JSON Schema (name, description, input, output),
  i.e. the same shape MCP tools use, so the registry can later be served over MCP unchanged.
- Plugins register via Python entry points (`huntagent.connectors`).
- Every call passes through a wrapper that enforces: read-only, per-connector rate limit,
  timeout, result size cap, audit entry, tracing span, and tenant scoping.
- External API details (endpoints, auth, pagination) are implemented only against official
  documentation and recorded fixtures; nothing is guessed.

## Consequences
- The internal ClickHouse/Neo4j access is itself a connector — agents have one code path.
- MCP server exposure is a later, additive step.
