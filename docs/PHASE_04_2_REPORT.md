# Phase 04.2/24 — PARTIAL

Repeat --channel on sensor collect to select both supported channels. Duplicate configuration is rejected. The single-channel CLI retains its original path. Each worker owns its subscription, retention position, retry budget and counters. Native source failures and checkpoint errors terminate only the affected worker. A shared sink exception requests cooperative stop across the supervisor and leaves the failed item unacknowledged. The aggregate CLI status is emitted when the session ends.

One worker per selected channel, at most two workers, and at most one yielded event per worker. There is no application-side event queue. The raw render ceiling is 256 KiB per event, or 512 KiB of native XML render buffers across both workers, excluding Python representation and transformation overhead. The sink lock serializes output and coalesces backpressure without buffering. It has no strict fairness guarantee. A blocked sink or native operation may delay cooperative shutdown. The supervisor never spawns replacement workers.

The terminal report has a channel key, failure classification, last acknowledged collection timestamp and bounded possible-gap metadata for a terminal failure. The gap starts when the supervisor observes the failure and its end is unknown. Audit visibility remains unknown. Existing collector counters separately track possible reconnect gaps and fresh-tail starts. Delivery delay, confirmed gaps, log-reset detection and live health snapshots remain open.

## Scheduled synthetic load

Each channel received alternating slots at a shared scheduled rate for one second using Security 4688 and Sysmon 1 fixtures, batch size 32 and a timestamping sink. Delivery latency below measures scheduled slot to sink entry, including scheduling lag. Counts for received, accepted, acknowledged and checkpointed matched the offered event count in every run. Two possible gaps mark the initial starts without bookmarks. No event was lost in these fixtures.

| Mode | Offered EPS | Elapsed s | CPU s | P50/P95/P99 ms |
|---|---:|---:|---:|---|
| STANDARD | 100 | 1.001 | 0.125 | 1.74 / 3.76 / 17.72 |
| STANDARD | 250 | 1.011 | 0.359 | 1.72 / 3.56 / 11.19 |
| STANDARD | 500 | 1.007 | 0.641 | 1.51 / 8.22 / 15.38 |
| STANDARD | 1000 | 1.060 | 0.922 | 10.66 / 34.52 / 52.82 |
| STRICT | 100 | 0.999 | 0.203 | 2.19 / 3.33 / 5.23 |
| STRICT | 250 | 1.008 | 0.516 | 1.90 / 4.16 / 8.55 |
| STRICT | 500 | 1.013 | 0.656 | 1.56 / 7.09 / 12.08 |
| STRICT | 1000 | 1.009 | 0.859 | 1.57 / 11.35 / 15.13 |

These are single-run synthetic results. A 15-minute run, uneven-rate and slow-consumer load, peak working set, handle count, commit percentiles and shutdown duration were not measured.

## Acceptance and release gates

| Criteria | Status |
|---|---|
| 1–4 | Implemented. Two healthy sources, permission denial isolation, separate commits and shared sink failure covered by synthetic regressions. |
| 5–6 | Worker and in-flight limits enforced by construction. Fairness and hard shutdown deadlines remain open. |
| 7 | Partial terminal classification and possible-gap reporting. |
| 8–10 | Tested accounting, cross-channel event IDs, privacy and OCSF regression paths. |
| 11 | Four scheduled rates in both privacy modes completed. Additional profiles and resource measurements remain open. |
| 12 | Open. No sustained trial. |
| 13 | 191 passed, 2 storage skips, 2 known-blocked native tests explicitly deselected. Ruff lint, Ruff format and mypy passed. |
| 14 | Blocked by unchanged authorization and availability. Security error 5 and Sysmon error 15007. |
| 15 | Documented. Use the authorized lab procedure in PHASE_04_FINALIZATION.md with the same Security and Sysmon release gates. |

Changed sensor.py, test_sensor.py and Phase 04.2 documentation. HUMO-001, HUMO-011 and the storage release gates retain their recorded status. No new HUMO finding was assigned. Engineering and production readiness remain unconfirmed.
