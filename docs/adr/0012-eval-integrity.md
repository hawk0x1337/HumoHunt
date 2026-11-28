# ADR-0012: Evaluation integrity — sealed hold-out and anti-gaming controls

- Status: Accepted (2026-11-28, project owner)
- Implements: SPEC 0, 1.2, 8

## Context
Metrics are only meaningful if the system was not tuned on the test data and if thresholds and
targets cannot be relaxed to turn CI green.

## Decision

### Hold-out ownership and sealing
- The hold-out set is **authored by the project owner or their team**, outside the development
  context (decision 2026-11-28). The development agent never authors, reads, or inspects it.
- The repository contains only `eval/holdout/MANIFEST.sha256` (hash of the sealed archive) and
  the runner. Data is git-ignored (`eval/holdout/data/`).
- The archive is stored encrypted outside the repo; the decryption key is held by the owner and
  provided only to the CI job that runs `make eval-holdout` (protected environment with required
  reviewer). Development sessions never receive the key.
- `make eval-holdout` verifies the archive hash against the manifest, runs, and prints
  **aggregate metrics only** (no per-event output, no scenario names, no failing samples).
- Each hold-out run is appended to `eval/history/holdout.jsonl` with code revision and dataset hash.

### Anti-gaming checks in CI
- `eval/targets.yaml`: a CI check compares against the base branch and fails if any target is
  lowered (recall/precision/storyline metrics down, FP-rate or cost ceilings up).
- Eval code may not import test doubles: a CI check fails if modules under `eval/` import from
  `tests/` or any module named `*fake*`/`*mock*`.
- Changes to thresholds in detectors require a linked eval report in `PROGRESS.md`.

### Baselines
- (a) Sigma-only and (b) LLM-without-tools baselines run on the same dev sets; comparisons report
  confidence intervals (bootstrap over scenarios). Method fixed in Phase 5 before first run.

## Consequences
- The owner must operate the hold-out key and periodic refresh of hold-out scenarios.
- Developers get no feedback from hold-out beyond aggregates — intended.
