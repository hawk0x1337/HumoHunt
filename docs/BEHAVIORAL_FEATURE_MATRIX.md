# Behavioral Feature Matrix

| Feature | Evidence families | Observation and limits |
|---|---|---|
| Execution frequency | Security 4688, Sysmon 1 | Qualified launch event count. Does not establish process identity or lifetime. |
| Interpreter frequency | Security 4688, Sysmon 1 | Recognized visible process basename. Missing and privacy-limited names cannot establish interpreter activity. |
| Process access frequency | Sysmon 10 | Qualified process-access event count with no claim about what the requesting process did. |
| Destination observations | Sysmon 3 | Event count plus valid destination port category. No destination address or packet contents retained. |
| DNS characteristics | Sysmon 22 | Count plus visible query-length bucket. Actual DNS query text is not retained. |
| File creation frequency | Sysmon 11 | Qualified creation count. No content or path history. |
| Authentication failure frequency | Security 4625 | Failure count from qualified mapped event family, at asset/boot scope. No account-name grouping. |

Redacted, removed, invalid, unsupported and unknown source fields carry bounded reason codes. Categories can be unavailable while the qualified event still supports a count. Unmapped and unsupported version evidence produce UNKNOWN. Lack of collection is not evidence of inactivity. Other event codes do not contribute to these features.

First occurrence of a visible category within the current window may be marked novel if absent from the previous observed complete category window, or rare if that category accounted for at most 10% of the prior distribution. The reference requires the configured minimum sample count. This population is one scope and one feature in the immediately preceding nonempty window. Neither result alone creates a finding.
