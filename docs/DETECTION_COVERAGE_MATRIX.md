# Detection Coverage Matrix

| Rule | Event family | Observable signal | Limit |
|---|---|---|---|
| script-host-process | Security 4688 | Selected script-host basenames | Legitimate administration can match |
| powershell-encoded-argument | Sysmon 1 | PowerShell basename and visible option spelling | Redaction and alternate spellings limit coverage |
| broad-process-access | Sysmon 10 | Broad exact GrantedAccess mask | No claim about what happened after opening the process |
| smb-destination-port | Sysmon 3 | Destination port 445 | Port alone does not establish application protocol or malicious use |
| script-file-created | Sysmon 11 | File basename suffix .ps1 | No content inspection |
| security-log-cleared | Security 1102 | Security log clearing record | Authorized clearing is possible |
| failed-logon | Security 4625 | Failure classification | A single failure cannot establish an attack pattern |
| dynamic-dns-review | Sysmon 22 | One visible hostname suffix | No reputation verification or DNS baseline |

Sysmon 5 and Security 4624/4689 have no enabled starter rule. No native visibility, fleet baselines, exhaustive ATT&CK coverage or compromise determination is claimed. Sysmon source versions can remain unverified and retain that limitation on finding output. Explicitly unsupported versions abstain.
