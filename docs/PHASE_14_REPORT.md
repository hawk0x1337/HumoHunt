# Phase 14 autonomous hypothesis qualification

HumoHunt now provides a tenant-bound offline hypothesis engine. It emits typed, testable investigation questions grounded in qualified evidence, recognized analytical artifacts or an explicitly authorized operator objective. Its output preserves supporting and contradictory observations, investigative priority, lifecycle and bounded Query v1 requirements. It does not execute investigations.

| Qualification | Evidence |
|---|---|
| Supported propositions | Ten reviewed profiles cover interpreter, network, process access, authentication, script file creation, log clearing, combined behavior and detection, historical deviation, sequences and reviewed intelligence. |
| Grounding | Replayed built-in detections, default behavior and sequence findings against available evidence. Rechecked intelligence through the supplied local snapshot. Preserved independent account scopes in overlapping correlation windows. |
| Safety and lifecycle | Tested restricted metadata, spoofed findings, cross-tenant input, ambiguous asset scope, temporal gaps, objective authorization, duplicate inflation, explicit terminal state, bounded history and saturation. |
| Synthetic validation | All six expected single-signal cases generated their expected profile. A benign correlation-free coincidence and a forged finding generated no candidates. Multi-source, contradiction, replay, update and stale-intelligence cases passed. These fixtures qualify the bounded behavior only. |
| Performance | Rotating 100,000-input run achieved 3,012 analytical inputs/sec at 625 µs evaluation P99 and 45.6 MiB peak working set. Fixed-window stress reported 73,464 reference-capacity outcomes. Every benchmark input was accounted for. |
| Regression | 24 targeted cases and 451 available tests passed, with zero failures, zero skips and four unchanged infrastructure deselections. Ruff lint and format, mypy, independent import and CLI tests passed. |

The phase supports bounded, ordered in-memory replay. Historical assessment reference statistics remain caller-bound. Cross-source snapshot consistency, full analytical history and comprehensive ATT&CK coverage remain outside this contract. A template requesting more evidence keeps visibility limitations explicit. No persistence or automatic investigation is introduced.

| Gate | Verdict |
|---|---|
| Phase 06 | PARTIAL |
| Phase 11.1 performance targets | PARTIAL |
| Phase 14 supported offline contract | PASS |
| Engineering readiness for Phase 15 | READY |
| Production readiness | NOT READY |

Production gates remain open for lightweight packaging, native Windows delivery and handle lifecycle, external storage integration, deployment-level physical quotas and HUMO-001. Existing graph throughput and cross-source snapshot limitations remain in force. Phase 15 has not started.

- [Architecture](HYPOTHESIS_ENGINE_ARCHITECTURE.md)
- [Template contract](HYPOTHESIS_TEMPLATE_SPECIFICATION.md)
- [Evidence requirements](HYPOTHESIS_EVIDENCE_REQUIREMENTS.md)
- [Benchmark results](HYPOTHESIS_BENCHMARK_REPORT.md)
