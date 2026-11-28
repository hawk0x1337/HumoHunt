# ADR-0003: Model-independent LLM provider layer

- Status: Accepted (2026-11-28)

## Context
The agent must run on the Claude API and on any OpenAI-compatible endpoint (e.g. local vLLM in
air-gapped sites). Core logic must not depend on a vendor SDK, and analytics must keep working
when no model is reachable.

## Decision
- A single `LLMProvider` protocol: `complete(messages, response_schema, budget) -> StructuredResult`.
  Implementations: `AnthropicProvider` (Claude API) and `OpenAICompatibleProvider`
  (configurable base URL). Selected by configuration only.
- **Structured outputs only**: every call declares a JSON Schema generated from a Pydantic model;
  responses are validated; invalid output is retried within budget, then fails explicitly.
- **Budgets**: per-hunt token and wall-clock budgets enforced in the provider wrapper, recorded
  in the audit log and traces.
- **Degradation**: if the provider is unavailable, the orchestrator continues with deterministic
  detectors and marks LLM-dependent steps as skipped (never silently fabricated).
- Exact SDK calls are implemented in Phase 3 against the current official SDK docs.

## Consequences
- Prompts and schemas are provider-neutral; provider quirks are isolated in adapters.
- Contract tests run every agent against a recorded/fake provider offline; live-model tests are
  opt-in.

## Alternatives
- Framework (LangChain/LlamaIndex): faster start, but hides prompt boundaries we must control
  for injection safety (ADR-0004) and adds heavy dependencies for air-gapped builds.
