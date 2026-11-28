# ADR-0014: Event time normalization and clock-skew handling

- Status: Accepted (2026-11-28)
- Implements: SPEC §3.5.5; evidence for this design comes from real OTRF datasets

## Context (observed in real data, not assumed)
| Dataset | Observation |
|---|---|
| `cmd_lsass_memory_dumpert_syscalls` | `TimeCreated` is zone-less local time, exactly **16 h** behind Sysmon `UtcTime` on the same host; Security events carry only `TimeCreated` |
| `covenant_sharpwmi_create_dcerpc_wmi` | `EventTime` zone-less, **4 h** behind (US EDT) on 3 hosts; `@timestamp` (shipper, UTC) ~2–3 s after the event |
| `schtask_create` | Sysmon `UtcTime` is **5 h ahead** of both `TimeCreated …Z` and `@timestamp` on two hosts |

A single "timestamp" field would silently misorder events by hours.

## Decision
1. Keep every time value per record (`TimeEvidence`): host UTC, record time (aware or naive),
   local time, collector time, plus the original strings.
2. Choose `event_time` by explicit priority and record the **basis**: `host_utc` →
   `record_utc` → `local_corrected` → `collector` → `local_unverified` → `missing`.
   Consumers (detectors, correlation, Storyline) must consult `time_basis`.
3. Estimate local-time offsets per (host, field) from records that carry both a host-UTC stamp
   and the naive field: robust median, accepted with ≥ 3 samples and MAD ≤ 2 s, snapped to a
   15-minute multiple when within 5 s of one (time-zone offsets are such multiples).
4. Detect clock skew per host (`collector − event` median ≥ 300 s) and disagreement between two
   zone-aware times on the same record. Findings are **reported, not silently applied**: the host
   clock is the evidence; correction is applied at correlation time (Phase 2/3.5) with the
   finding's provenance.
5. `ingest_time` is always separate (`metadata.logged_time` in OCSF).

## Consequences
- Batch mode needs a per-host view before finalizing times; streaming will keep incremental
  per-host estimators (Phase 1.5).
- Skew findings are also security signals (T5: tampering with time/sources).
