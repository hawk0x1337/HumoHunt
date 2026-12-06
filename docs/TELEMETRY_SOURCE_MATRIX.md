# Telemetry Source Matrix

| Source | Phase 04 scope | Availability on test host | Requirements and gaps |
|---|---|---|---|
| Sysmon Operational | IDs 1, 3, 5, 10, 11, 22 | Channel missing | Existing Sysmon deployment and policy; volume depends on rules; command lines and network metadata require privacy controls |
| Security | IDs 1102, 4624, 4625, 4688, 4689 | Enabled; subscription denied | Channel read access and relevant audit subcategories; process arguments depend on separate policy; authentication records can contain identities |
| System | Outside allowlist | Unchecked | Channel ACL; service and system events; normalization outside this sensor |
| PowerShell Operational | Outside allowlist | Unchecked | Channel ACL and logging policy; script content carries significant privacy risk |
| Defender Operational | Outside allowlist | Unchecked | Product, channel ACL and policy; detection paths may identify users |
| Task Scheduler Operational | Outside allowlist | Unchecked | Channel enablement and ACL; task metadata can contain arguments |
| WMI Activity Operational | Outside allowlist | Unchecked | Channel ACL and activity; client/process metadata |
| Windows Firewall | Outside allowlist | Unchecked | Firewall logging and file permissions for text logs; Security audit events require separate policy |
| ETW | Outside allowlist | Unchecked | Provider-specific access, session and schema; volume and privacy vary by provider |
Phase 04.1 read-only diagnostics confirmed Security and System are listed for a non-Administrator token. Sysmon is absent. System remains outside the sensor allowlist.
