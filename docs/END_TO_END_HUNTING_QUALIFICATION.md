# End-to-end hunting qualification

Offline scenarios combine synthetic normalized Evidence v1, qualified local analytics, Hypothesis v1, Hunt Plan v1, Hunting Query v1 and Investigation Report v1. The proactive objective originates through the existing authorized objective path. No synthetic detection accuracy claim follows from these scenarios.

| Scenario | Expected outcome |
| --- | --- |
| Audit-log clearing with retained anchor | Indexed observation returns with spool provenance. Execution completes and the hypothesis assessment stays unresolved. |
| Suspicious interpreter, network, authentication, process access and file creation | Real rule-engine finding references bind to the generated hypothesis. Graph coverage remains partial. Returned evidence IDs must come from the fixture. |
| Behavioral deviation | Analyzer and rule-engine inputs produce the behavior profile and qualified finding references. The report stays partial. |
| Historical deviation | Caller-bound baseline context generates the historical candidate. The report remains unresolved. |
| Correlated sequence | Correlator produces the hypothesis inputs. Report evidence remains bounded to the sequence fixture and graph coverage stays partial. |
| Intelligence review | A complete indexed prerequisite enables a pinned local intelligence query. Multiple origins retain a single evidence ID. Sharing coverage stays partial. A missing anchor skips the dependent step. |
| Authorized proactive objective over benign process activity | Scoped authentication goal remains unresolved and the report contains no authentication observation. |

Tests additionally cover plan mutation with recomputed hash, invalid dependencies, control-path revocation, expiry on recovery, cancellation, elapsed budget, missing retained evidence, graph lag, SQLite source contention, duplicate submission pressure, read-only replay and deterministic logical output. Direct cursor-mutation qualification is limited to Query v1 because generated Hunt Plan v1 steps currently have no multi-page scan path.

Phase 16.1 adds process-exit tests around query and checkpoint boundaries, revocation before recovery, independent-step continuation, terminal replay, corrupt checkpoint and quota rejection, stale-binding fallback, and cancellation with another tenant admitted during a slow query. A STRICT opposing-context fixture verifies a sanitized journal row with source provenance and an explicit privacy-restricted objective. [Phase 16.1 qualification](PHASE_16_QUALIFICATION.md)

Phase 16.2 qualifies a bounded retained-context fallback when the trusted grant supplies a finite set of references for the same context requirement. The step offers partial coverage. Generated retained pages can restart once after spool mutation under the original reservations. Recovery preserves committed page provenance and abandons the interrupted reservation. [Final investigation qualification](PHASE_16_FINALIZATION.md)
