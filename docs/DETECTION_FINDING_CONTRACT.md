# Detection Finding Contract

Evaluation reports a rule ID, version, outcome, fixed limitations and a finding only for MATCH. UNKNOWN covers missing, privacy-restricted or invalid evidence and can also describe an unmapped or unqualified event. A missing required field blocks the rule. NOT preserves UNKNOWN. AND and OR can be decisive when known operands establish the result. A family with no configured rule produces zero evaluations.

A version-1 finding includes scoped evidence and rule references, timestamp, severity, rule rationale, ATT&CK references, matched predicate indexes and limitations. Indexes refer to true conditions in the declared postfix script, including conditions evaluated in branches that did not decide the result. The rule expression and immutable evidence reference allow replay. Diagnostics never contain predicate values or reconstructed private evidence. Evidence and tenant IDs are the producer's scoped identifiers and come from the trusted normalized contract.

Finding identity hashes contract version, tenant, persisted evidence ID, rule ID and rule version. Duplicate replay generates the same ID. A consumer can deduplicate it at its own persistence boundary. No engine-side deduplication or exactly-once delivery is claimed. Severity comes from the rule author. No calibrated confidence is emitted.
