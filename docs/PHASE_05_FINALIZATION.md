# Phase 05.2 evidence finalization

## STRICT quarantine investigation

Rows are the deterministic fixture positions in benchmarks/evidence_quality.py. Quarantined evidence has a safe diagnostic and fingerprint, not an OCSF projection or raw payload.

| Row | Observation | STANDARD | STRICT before | STRICT after |
|---:|---|---|---|---|
| 1–3 | Sysmon process start with PID, host and timestamp | Mapped | Host removed, mapped | Same |
| 4 | Sysmon connection with invalid IP and port | Invalid fields omitted, mapped | IP removed, invalid port omitted, mapped | Same |
| 5 | Security 4624 version 255 | Unsupported, unmapped | Unsupported, unmapped | Same |
| 6 | Security 4688 with command line as sole process attribute and invalid time | Command line masked, mapped with fallback | Command line removed, required process absent, schema quarantine | Sanitized unmapped evidence with fallback and privacy-projection flag |
| 7 | DNS query with nested QueryStatus | Nested value discarded, mapped | Query name masked, nested value discarded, mapped | Same |
| 8 | Unknown channel/provider | Unmapped | Channel removed, missing routing field quarantine | Channel masked, generic Windows unmapped evidence |
| 9 | Termination with no process fields | Schema quarantine | Schema quarantine | Same |
| 10 | Exact repeat of row 1 | Duplicate | Duplicate | Same |
| 11 | Malformed JSON | Parse quarantine | Parse quarantine | Same |

HUMO-014 (Medium) tracks loss of minimal sanitized evidence for rows 6 and 8. The 4688 fallback is limited to the sole required-process validator failure with observed STRICT removal of process context. A source-incomplete termination or other schema violation still quarantines. No invalid OCSF is emitted. The 11-row rerun accounts for all rows. STANDARD retained 6 mapped, 2 unmapped, 2 quarantined and 1 duplicate. STRICT now retains 5 mapped, 3 unmapped, 2 quarantined and 1 duplicate.

## Verification boundaries

| Gate | Result |
|---|---|
| 1–2 | Row-level explanation and targeted regression coverage for both losses. |
| 3 | Input scope, same-input determinism and reframing differences verified. |
| 4 | Fixed observable privacy actions preserved. Present/missing/unsupported classification remains incomplete for optional fields. |
| 5–7 | The synthetic 22-case differential matrix and 11-family missing/explicit-version tests passed. Existing timestamp and identity regressions preserved. Exhaustive semantic, provider, field-type and temporal qualification remains open. |
| 8–10 | Quality schema v1 rejects version 2, legacy absent envelope is accepted, deterministic same-model JSON round trip tested. Windows-independent evidence model. Full contract freeze remains open. |
| 11–14 | Existing privacy and OCSF validation preserved. Regression and static checks below. |
| 15 | No critical issue established in the tested scope. Remaining software gates preclude Phase 06 readiness. |

Synthetic 10,000-record STANDARD rerun, three repetitions, median 7,341 EPS (range 5,579–8,979), 1.362 s wall, 1.359 s CPU and 40,509,440 bytes peak working set. Counts and output size match Phase 05.1. Host conditions were not controlled against the historical 3,463 EPS median, so the difference does not establish a speedup. Results are in benchmarks/results/phase052-performance.jsonl and phase052-quality.json.

Native Security delivery error 5, absent Sysmon error 15007 and external storage integration remain release gates. HUMO-001 remains open. Phase 05 overall PARTIAL. Phase 06 engineering readiness NOT READY. Production readiness NOT READY.
Final available suite: 233 passed, 0 failed, 0 skipped and 4 deselected. Ruff lint, Ruff format, mypy and the sensor configuration CLI smoke passed.
