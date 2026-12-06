# Hypothesis templates v1

A catalog is bounded JSON with version 1 and up to 16 unique template IDs and profiles. Each entry selects an enumerated profile, template version 1 and bounded impact. The proposition, signal binding and evidence requirements come from the built-in reviewed catalog. Unknown operators, free-form text and duplicate keys are rejected. No template runs executable expressions. Large or malformed inputs fail closed.

| Profile | Activation | Plausible benign context |
|---|---|---|
| Interpreter | Replayed script-host or encoded-argument finding | Administration or deployment automation |
| Network | Replayed SMB-destination finding | File shares, backup or management traffic |
| Process access | Replayed broad access finding | Diagnostic or endpoint security tooling |
| Authentication | Replayed failed-logon finding | Mistyped credentials or a stale service password |
| File creation | Replayed script-created finding | Signed update or internal packaging |
| Audit log | Qualified Security 1102 or replayed log-clear finding | Approved maintenance and capacity management |
| Behavior with detection | Replayed default burst and verified finding sharing its current evidence window, with distinct supporting observations | Workload or maintenance burst |
| Historical deviation | Caller-bound established reference assessment checked against the referenced observations and deviation arithmetic | Legitimate workload change relative to reviewed reference windows |
| Correlated sequence | Exact default correlator replay of the available cited stages and recognized analytical links | Independent approved activity within a correlated window |
| Intelligence context | Re-evaluated active, reviewed, non-conflicting and shareable suspicious assertion at the same snapshot evaluation time | Shared infrastructure and unrelated local use |

A replay requires the supported qualified input context. Historical baseline profiles and their creation history are supplied by an authorized local producer. The module checks scope, evidence membership, feature, reviewed lifecycle, time ordering and arithmetic. It cannot reconstruct the reference sample history from an assessment alone.

The separate objective route requires explicit policy enablement and an operator-selected built-in single-signal profile. A bounded past window creates an investigation proposition with no asserted support. Evidence-driven inputs cannot call that route. Objective windows and evidence-driven groups have separate identities.
