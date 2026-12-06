# Correlation Rule Specification

Schema v1 is a bounded JSON document of at most 128 KiB and 32 rules. A rule supplies ID, version, join kind, window and gap, severity, rationale, stages and enabled state. Two to six mandatory stages and at most sixteen evidence references per sequence are admitted. Each stage accepts one existing event family and up to eight distinct accepted occurrences. Optional qualifiers include visible interpreter, attached detection rule ID and attached behavioral feature. An occurrence advances only the current stage. A record cannot satisfy two stages of one chain.

Maximum total window is 600 seconds. Gap is bounded by the window. Times must strictly increase at every counted occurrence. Limits are inclusive. Rule compilation rejects unknown event families, unsupported process/account joins, wrong interpreter family, duplicate IDs and invalid windows. Unknown JSON properties are rejected. Optional stages, missing-event predicates, cross-asset joins, arbitrary expressions and historical baseline assessments as point observations are unsupported. Baseline assessments describe closed windows and currently lack a correlation-ready event attachment contract.

| Starter hypothesis | Join | Conditions |
|---|---|---|
| Interpreter then network | Boot-scoped process GUID | Visible interpreter launch, then network observation |
| Execution then file creation | Boot-scoped process GUID | Launch, then file creation |
| Failed then successful logon | Asset-local authority-scoped target SID | Three observed failures, then success |
| Execution then broad access | Boot-scoped target process GUID | Launch, then a broad-access detection linked to the access event |
| Script host then log clear | Trusted asset | Script-host detection, then Security audit-log clear |
| Network finding then burst | Trusted asset | Port detection, then attached network-frequency deviation |

Each is an investigation hypothesis. Temporal proximity does not establish causal linkage or compromise. No ATT&CK mapping is claimed for these complete sequences.
