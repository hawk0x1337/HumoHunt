# Query visibility and completeness

| Outcome | Meaning |
|---|---|
| COMPLETE_FOR_DECLARED_SCOPE | The supported retained scope of the plan was exhausted within limits, with no relevant unknowns detected. |
| PARTIAL | Some declared source coverage, join targets, time quality or relevant fields are uncertain or missing. |
| TRUNCATED | A scan, result, aggregation, byte, time, concurrency or graph resource limit prevented full evaluation. |
| UNKNOWN | An evaluated condition depended on unavailable evidence, qualified identity was absent, or source integrity prevented a safe conclusion. |
| SOURCE_UNAVAILABLE | A required source or snapshot was absent or could not be read under the current admission constraints. |
| CANCELLED | Cooperative cancellation stopped the request. Any admitted prefix is partial. |

A zero-result query gives evidence about the selected retained projection only. Missing telemetry and retention history prior to the spool are unknown. Sequence gaps are possible retention gaps rather than observed event losses. Physical availability bounds for arbitrary event timestamps remain unknown because the supported spool does not expose an event-time coverage index. Queries use the specified stored normalized timestamp range and flag uncertain records encountered within it.

Strong Kleene logic preserves UNKNOWN under negation. Field existence is false only for an explicitly missing supported field. Comparisons with missing, redacted, removed, invalid, unsupported or unknown data yield UNKNOWN. Boolean combinations honor known facts without inferring the unknown operand. Aggregation counts only qualified groups.

Graph coverage is always qualified as partial. The engine reports graph references that lack retained spool records and cannot infer graph freshness or native visibility. Findings reference stored supports only. Correlation's bounded greedy sequence contract remains in effect. Intelligence scope is additionally constrained by frozen source configuration, generation, validity and sharing policy.
