# Graph relationship matrix

All edges carry an evidence node ID. Relationship semantics describe the normalized observation with attribution to its source and authority. A graph path cannot establish causality or compromise.

| Edge | Direction | Admission |
|---|---|---|
| OBSERVED_ON | Evidence to asset | Trusted routing scope, including unmapped evidence |
| ASSOCIATED_WITH | Evidence to tenant, boot, process, account, file/DNS observation or destination | Bound tenant/boot or qualified evidence identifying the specific endpoint |
| PARENT_OF | Parent to child process | Sysmon 1 with two qualified distinct boot-scoped GUIDs |
| ACCESSED_PROCESS | Actor to target process | Sysmon 10 with qualified source and target boot-scoped GUIDs |
| CREATED_FILE | Process to file observation | Sysmon 11 with a qualified path and process GUID |
| CONNECTED_TO | Process to destination | Sysmon 3 with qualified outbound direction, IP, TCP/UDP port and protocol plus process GUID |
| QUERIED_DOMAIN | Process to DNS observation | Sysmon 22 with a qualified query name and process GUID |
| SUPPORTS_FINDING | Evidence to detection, behavior or baseline assessment | Present same-asset support, version and type checks |
| PART_OF_SEQUENCE | Evidence or analytical finding to correlation finding | Present same-asset support, ordered anchors scoped to the existing correlation join, prior analytical links where referenced |

Sysmon 5 contributes a process observation. Security 4624/4625 may contribute an account association. Other recognized Security families contribute evidence and routing nodes. No EXECUTED_BY edge is emitted because current mappings do not provide enough qualified process and account context. No cross-asset relationship is inferred. Process and account scalar fields must be present and unaffected by privacy actions. Unverified Sysmon source versions remain within the existing Mapping v3 support boundary.
