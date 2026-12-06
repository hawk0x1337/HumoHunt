# Phase 04.1/24 — PARTIAL

The 300-record STRICT profile spent 2.047 of 2.687 seconds in checkpoint persistence, including 0.841 seconds in fsync and 0.552 in the native replace call. Normalization took 0.402 seconds inclusive, including schema validation 0.111 and privacy sanitization 0.027. XML projection took 0.146 seconds inclusive. Native read and render were outside the synthetic profile.

The CLI now accepts --checkpoint-every 1..1024 and preserves the default of 1. Successful sink returns are accounted separately from processing and checkpoint commits. Retry uses the latest position acknowledged within the process. Abnormal termination uses the last committed position on restart. Sink exceptions leave pending acknowledgments uncommitted. See LIVE_PROCESSING_CONTRACT.md.

A two-channel supervisor remains open. Independent foreground processes can be used with separate channel checkpoint names and separate sinks. This avoids shared sink failure and provides one in-flight event per process. Supervisor failure isolation has not been tested. The probe and counters distinguish missing channel, permission denial and stale bookmark where returned by Windows. Disabled state, delay classification, log generations and timed gap intervals remain open.

## Windows lab procedure

1. Use a dedicated authorized Windows lab with an already configured Sysmon instance and Security audit policy. Consult Microsoft's Sysmon documentation for OS requirements and deployment. Provision read access to the relevant channels for the lab collector identity and confirm it with the same token that runs Python.
2. Run wevtutil gl Security and wevtutil gl Microsoft-Windows-Sysmon/Operational. Run python -m huntagent.sensor capabilities --channel Security and repeat for Microsoft-Windows-Sysmon/Operational. An available subscription does not establish effective audit coverage.
3. Run python -m pytest -q tests/test_sensor.py in the lab to check both native subscription opens. The automated native cases do not exercise delivery.
4. In separate foreground terminals run python -m huntagent.sensor collect --channel Security --state-dir .sensor-state and the equivalent Sysmon command. Use an existing restricted state directory and approved sinks. With collection running, launch a benign process in the lab and verify its expected 4688 and Sysmon event 1 records against Windows Event Viewer.
5. Restart using the committed bookmarks, exercise a slow and a failing test consumer, and measure process working set, thread and handle counts before and after reconnect and shutdown. Validate stale recovery using a disposable lab log and record the expected visibility gap. Keep the production release gates for all real storage integrations.

Current process does not have an active Administrator token. Security is listed but its prior subscription returned error 5. Sysmon is absent. Native delivery remains blocked. No Windows settings were changed.

## Acceptance

| Criteria | State |
|---|---|
| 1 | Synthetic profile completed. Native read/render unmeasured. |
| 2 | Acknowledgment, batch completion and replay boundary documented and tested. |
| 3–4 | Separate processes supported. Supervisor and failure isolation validation outstanding. |
| 5–6 | Single in-flight record and constant batch bookkeeping. Synthetic acknowledgment and committed counts verified. |
| 7 | Partial reason classification. Full visibility state outstanding. |
| 8–9 | Existing privacy, streaming and OCSF regression suite passed. |
| 10 | Synthetic throughput, CPU and acknowledgment latency measured. RSS and native handles unmeasured. |
| 11 | Open. The longest comparison run lasted 2.51 seconds. A 15-minute load run was not executed in this pass. |
| 12 | Synthetic cleanup regression passed. Native lifecycle remains blocked. |
| 13–14 | 188 passed, 4 skipped. Ruff lint and format and mypy passed. CLI config smoke passed. |
| 15 | Blocked on authorized Windows delivery. |
| 16 | Limitations and release gates recorded. |

HUMO-011 (Informational, sensor.py, save_position and collect) records the profiled per-event synchronization cost. Mitigated by opt-in batching. No vulnerability is implied. HUMO-001 and the prior storage release gates remain open. Phase 05 readiness is unconfirmed.
