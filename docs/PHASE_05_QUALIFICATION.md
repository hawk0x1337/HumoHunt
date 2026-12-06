# Phase 05.1 qualification

HUMO-013 (Medium) corrects missing Security 1102 actor provenance in the live XML adapter. Native 1102 carries subject fields in UserData/LogFileCleared. The adapter now admits the documented fields from the explicit Windows eventlog namespace and passes them through the existing privacy policy. Synthetic live/batch/stream comparison verifies the corrected path in STANDARD and STRICT. Native delivery is still an external release gate.

The Security allowlist documents and enforces versions for all five families. Explicit versions outside that set produce unmapped evidence. Sysmon event-version contracts remain unverified. Missing or unparseable versions remain unknown. Live provider mismatches are rejected through the existing provider check. Offline provider validation remains limited to the existing flattened record contract.

Evidence schema v1 and mapping v2 add bounded field_actions. Only compile-time labels are recorded, with removed, redacted or invalid dispositions when observed by the sanitizer. No source field names outside that allowlist and no sensitive values enter attribution. Unlisted fields have unknown disposition. This does not provide a complete present/absent/unsupported inventory or layer-by-layer attribution. STRICT remains in force. HUMO-001 stays open.

## Differential and quality checks

All 22 synthetic parity cases passed. Each covers a supported class in one privacy mode with equivalent Windows XML and flattened data. Legacy and streaming events matched. The live path matched their OCSF projection, quality envelope and event time for the fixtures. Identity hashes can differ by framing. Deduplication, record ordering and historical clock correction retain their original contracts. This matrix uses synthetic XML and does not verify native rendering or all field/version combinations.

The deterministic 11-row workload accounted for all inputs in both modes. STANDARD had 6 mapped, 2 unmapped, 2 quarantined and 1 duplicate, with 5 timestamp fallbacks. STRICT had 5 mapped, 1 unmapped, 4 quarantined and 1 duplicate, with 3 timestamp fallbacks. Removed/redacted actions are reported separately from validation outcomes. This dataset is a smoke workload, not an exhaustively labeled corpus.

## Gates

| Gates | Status |
|---|---|
| 1–3 | Mapping catalog comparison passed. Security versions explicit. Sysmon versions unverified. |
| 4–7 | Bounded attribution, invalid endpoints, scoped identities and timestamp quality covered within the existing targeted contract. Broader availability attribution and temporal edge-case qualification remain open. |
| 8 | All 11 mappings exercised across three entry points and both privacy modes. Missing-field/version cross-product remains open. |
| 9–10 | Deterministic quality smoke completed and every row reconciled. Broader labeled disruption scenarios remain open. |
| 11–12 | Local OCSF subset and privacy regressions passed. |
| 13 | Additive evidence schema v1 documented. Contract freeze deferred while quality semantics remain incomplete. |
| 14 | See repeated benchmark record below. |
| 15–16 | 219 passed, 0 failed, 0 skipped, 4 deselected. Ruff lint/format, mypy and CLI smoke passed. |
| 17 | No critical issue was established in the tested scope. Engineering qualification remains incomplete. |

Phase 05 overall PARTIAL. Phase 06 engineering readiness NOT READY due to incomplete software qualification. Production readiness NOT READY. The two native and two external storage cases were deselected because the documented Windows and storage blockers remain unchanged.

## Repeated performance measurements

Three fresh-process runs per size and revision, identical STANDARD mixed generator and bounded streaming settings. Median followed by observed range. Peak working set values use bytes in the JSONL results.

| Rows | Before EPS | After EPS | Wall median s | CPU median s | Peak working-set median MiB | Output bytes |
|---:|---:|---:|---|---|---|---|
| 1,000 | 3353 (3337–3459) | 3476 (3001–3589) | 0.298 to 0.288 | 0.297 to 0.266 | 37.99 to 37.81 | 983395 to 1030453 |
| 10,000 | 3121 (3103–3535) | 3463 (3347–3527) | 3.204 to 2.887 | 3.016 to 2.875 | 38.41 to 38.44 | 9837990 to 10307950 |
| 100,000 | 2849 (2848–2873) | 2908 (2768–3218) | 35.098 to 34.389 | 33.906 to 33.469 | 46.51 to 46.64 | 98540177 to 103239157 |

All 18 runs reconciled every row. The 100,000-row envelope overhead was 4,698,980 bytes, about 62 bytes per emitted event. Run-to-run throughput varied and part of the after series overlapped other checks. The observed medians do not establish a speed improvement. Full samples and ranges are in benchmarks/results/phase051-before.jsonl and phase051-after.jsonl. Use python benchmarks/benchmark_pipeline.py SIZE --stream for a fresh run. Run python benchmarks/evidence_quality.py for the separate quality workload.
