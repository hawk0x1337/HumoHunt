# ADR-0008: Detection-as-code with pySigma

- Status: Accepted (2026-11-28)

## Context
Findings must become detection rules that are tested against history and against emulation
(Atomic Red Team). Sigma is the vendor-neutral rule format; pySigma is its reference library.

## Decision
- Rules live in `rules/sigma/` and are validated in CI (schema, unique IDs, ATT&CK tags).
- pySigma parses rules; a processing pipeline maps Sigma fields to our OCSF columns (ADR-0001);
  a backend converts to ClickHouse SQL for back-testing and hunting.
- **Open question, verified in Phase 4 before coding:** whether a maintained pySigma ClickHouse
  backend exists and fits. If not, we implement one on pySigma's text-query backend base class,
  with conversion tests per modifier and condition form.
- Each rule ships with positive samples (must match) and negative samples (must not match);
  FP rate is measured on a clean dataset window.

## Consequences
- No hand-rolled Sigma evaluator (lesson from HAWK: partial modifier/condition support produced
  silent misses).
