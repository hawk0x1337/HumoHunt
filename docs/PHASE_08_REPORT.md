# Phase 08 Behavioral Analytics

A separate bounded short-window analyzer consumes scoped normalized evidence. It measures observed frequency, interpretable burst deviation and category novelty or rarity. It abstains on ambiguous scope and uncertain clocks, never reconstructs private telemetry and retains no raw events. See the architecture, feature matrix and finding contract for exact guarantees.

Labeled core scenarios include repetitive behavior, cold start, threshold bursts and reset/replay, alongside independent feature fixtures, privacy, duplicates across scopes, late/future timestamps, capacity and category overflow checks. The small scenario sets establish software behavior only. No production accuracy conclusion can be drawn.

Phase 06 remains PARTIAL. Lightweight packaging, native Windows collection and handle lifecycle, external storage, physical quota qualification and HUMO-001 remain production gates. Phase 09 has not started.

## Qualification evidence

The labeled scenario subset produced two true deviations for an execution burst and an authentication burst. Repetitive execution and a legitimate rare category produced zero findings. The cold-start and missing-window cases stayed insufficient and were excluded from the binary tally. Thus the four determinate scenarios had zero false positives and zero false negatives, with two explicitly insufficient scenarios outside that tally. Other tests verify feature extraction, privacy, ambiguity, duplication, jitter-free ordering and reset behavior. This suite is too small to estimate production precision or recall.

The 100,000-event behavior-only mix achieved 77,635 EPS with a 23 us evaluation P99. The 75-second paced trial at 1,000 EPS retired duplicate keys without exceeding the configured ledger bounds. See BEHAVIORAL_BENCHMARK_REPORT.md for memory, high-cardinality saturation and mixed pipeline details.

Known limits include caller-owned scope establishment, global ordering, category-only novelty, short reference horizon, capped evidence samples and susceptibility to below-threshold reference contamination. Real native coverage and production quality remain unverified.
Final validation: 16 targeted cases passed. Full available suite 309 passed, 0 failed, 0 skipped and 4 known native/storage cases deselected. Ruff lint and format, mypy and isolated import/behavior CLI smoke passed. Phase 08 PASS for the supported offline contract. Engineering readiness for Phase 09 READY. Production readiness NOT READY.
