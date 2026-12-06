# Event mapping matrix

The input contract requires a parseable EventID and Channel. Source context is optional unless the vendored schema requires it. Empty required actor containers carry no inferred identity. Paths, account names, arguments and addresses are subject to the configured privacy policy.

| Channel | Event | OCSF projection | Main source fields |
|---|---:|---|---|
| Sysmon Operational | 1 | Process Launch | Image, ProcessId, ProcessGuid, Parent fields, hashes and arguments |
| Sysmon Operational | 3 | Network Open | Initiated, Protocol, Source and Destination endpoints, process |
| Sysmon Operational | 5 | Process Terminate | Image, ProcessId, ProcessGuid |
| Sysmon Operational | 10 | Process Open | Source and Target process fields, GrantedAccess |
| Sysmon Operational | 11 | File Create | TargetFilename and actor process |
| Sysmon Operational | 22 | DNS Query | QueryName, QueryResults, QueryStatus and actor |
| Security | 1102 | Event Log Clear | Subject fields and Security log name |
| Security | 4624 | Authentication success | Target identity, logon type, source endpoint, protocol and session |
| Security | 4625 | Authentication failure | Target identity, logon type, endpoint and failure status |
| Security | 4688 | Process Launch | NewProcessId, NewProcessName, creator process, subject and arguments |
| Security | 4689 | Process Terminate | ProcessId, ProcessName, subject and exit status |

Sysmon uses Microsoft-Windows-Sysmon. Security uses Microsoft-Windows-Security-Auditing except 1102, which uses Microsoft-Windows-Eventlog. Live projection validates the channel and provider. Offline exports may lack provider metadata. Security 4688 recognizes versions 0–2, aligned with Microsoft documentation. Missing versions have an explicit unknown flag. Other present versions are unverified and use the existing field-based projections. The mapper covers the local OCSF 1.10.0 subset and its validator.

- [Microsoft Sysmon events](https://learn.microsoft.com/en-us/windows/security/operating-system-security/sysmon/sysmon-events)
- [Microsoft Security event 4688](https://learn.microsoft.com/windows/security/threat-protection/auditing/event-4688)

## Version qualification

| Source event | Documented versions used for the contract | Boundaries |
|---|---|---|
| Security 1102 | 0 | Subject fields are in the eventlog namespace under UserData/LogFileCleared. |
| Security 4624 | 0, 1, 2 | Projects common authentication fields. Later-version fields such as linked logon and restricted-admin mode are outside the projection. |
| Security 4625 | 0 | Failed logon status and target identity. Caller logon identity does not identify a newly established target session. |
| Security 4688 | 0, 1, 2 | Command line was added in v1. v2 adds target subject and creator process name. Missing optional fields are not inferred. |
| Security 4689 | 0 | Process ID, image, actor and exit status. |
| Sysmon 1, 3, 5, 10, 11, 22 | Unverified per-event versions | Current field-based projections. A Sysmon configuration-schema version does not establish the Windows event version. |

For Security, an explicit version outside the documented set is retained as unmapped evidence. Missing versions use a compatibility projection with an unknown-version flag. Sysmon versions remain explicitly unverified.

- [1102](https://learn.microsoft.com/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-1102)
- [4624](https://learn.microsoft.com/windows/security/threat-protection/auditing/event-4624)
- [4625](https://learn.microsoft.com/windows/security/threat-protection/auditing/event-4625)
- [4688](https://learn.microsoft.com/windows/security/threat-protection/auditing/event-4688)
- [4689](https://learn.microsoft.com/windows/security/threat-protection/auditing/event-4689)
Phase 05.2 verifies missing versions and explicit version 255 for all 11 families. Security rejects the explicit unsupported projection. Sysmon emits an unverified-version flag and uses the field-based mapper.
