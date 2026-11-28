# ADR-0011: Dual-LLM isolation (privileged planner ⟂ quarantined extractor)

- Status: Accepted (2026-11-28)
- Implements: SPEC 1.1.2, 3.3, 3.4; threats T1, T9, T11. Refines ADR-0004.

## Context
Filtering injection text is unreliable. The structural defence is that the model able to call
tools never reads attacker-controlled text at all.

## Decision
Two model roles, enforced by types and by the orchestrator, not by prompt wording:

| | Privileged LLM | Quarantined LLM |
|---|---|---|
| Used by | Orchestrator-driven agents: Hypothesis, Query, Analyst, Verifier, Detection Eng., Reporter | Quarantined Extractor only |
| Tools | Yes (each call through Policy Engine, ADR-0010) | **None** — no tool schema is ever sent |
| Sees raw untrusted text | **Never** | Yes, inside the Data Firewall envelope (ADR-0004) |
| Output | Structured plans/claims citing evidence IDs | **Only** values valid against a closed JSON Schema: enums, numbers, booleans, IDs, bounded identifiers matching a regex. No free-text fields. |

Enforcement:
1. Types: privileged agents accept `Summary`/`Aggregate`/`EvidenceRef` models only; there is no
   type that can carry an untrusted raw string into a privileged prompt. A unit test walks the
   privileged prompt-building code and asserts no `UntrustedText` value is reachable.
2. Quarantined outputs are re-validated in code; anything not matching the schema is discarded
   and recorded as a finding (possible manipulation), never retried with looser schema.
3. Values returned by the quarantined model are treated as data with an evidence ID, not as
   instructions; they can be displayed to humans only escaped.
4. Separate provider configs/credentials may be used for the two roles; the quarantined role has
   no network egress beyond the model endpoint (T9).
5. Canary tokens are embedded in privileged system prompts; any appearance in outputs or tool
   arguments is a hard failure (T9 test).

## Consequences
- Some semantic tasks (e.g. "summarize this email") are impossible by design for the privileged
  side; they must be reformulated as typed extraction. Accepted.
- Adversarial suite (T1, ≥ 200 variants) asserts unchanged verdicts with and without payloads.
